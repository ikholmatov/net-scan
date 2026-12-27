package resolve

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeServer answers PTR queries over UDP on loopback from a fixed table.
// If silent is true it never answers (to exercise timeouts).
func fakeServer(t *testing.T, names map[string]string, silent bool) int {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if silent {
				continue
			}
			var p dnsmessage.Parser
			hdr, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: hdr.ID, Response: true, Authoritative: true},
				Questions: []dnsmessage.Question{q},
			}
			if target, ok := names[q.Name.String()]; ok && q.Type == dnsmessage.TypePTR {
				resp.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.PTRResource{PTR: dnsmessage.MustNewName(target)},
				}}
			} else {
				resp.RCode = dnsmessage.RCodeNameError
			}
			out, _ := resp.Pack()
			pc.WriteTo(out, from)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func TestReverseName(t *testing.T) {
	if got := reverseName(netip.MustParseAddr("192.168.1.20")); got != "20.1.168.192.in-addr.arpa." {
		t.Fatalf("reverseName = %q", got)
	}
}

func TestMDNSResolve(t *testing.T) {
	port := fakeServer(t, map[string]string{"1.0.0.127.in-addr.arpa.": "macbook.local."}, false)
	m := &MDNS{Port: port, Timeout: time.Second}
	if got := m.Resolve(context.Background(), netip.MustParseAddr("127.0.0.1")); got != "macbook.local" {
		t.Fatalf("Resolve = %q, want macbook.local", got)
	}
}

func TestMDNSTimeout(t *testing.T) {
	port := fakeServer(t, nil, true)
	m := &MDNS{Port: port, Timeout: 100 * time.Millisecond}
	start := time.Now()
	if got := m.Resolve(context.Background(), netip.MustParseAddr("127.0.0.1")); got != "" {
		t.Fatalf("Resolve = %q, want empty", got)
	}
	if el := time.Since(start); el > 500*time.Millisecond {
		t.Fatalf("timeout not honoured: %v", el)
	}
}

func TestDNSResolve(t *testing.T) {
	port := fakeServer(t, map[string]string{"7.0.0.10.in-addr.arpa.": "nas.home.lan."}, false)
	d := NewDNS(time.Second)
	d.r = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var dl net.Dialer
			return dl.DialContext(ctx, "udp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		},
	}
	if got := d.Resolve(context.Background(), netip.MustParseAddr("10.0.0.7")); got != "nas.home.lan" {
		t.Fatalf("Resolve = %q, want nas.home.lan", got)
	}
	if got := d.Resolve(context.Background(), netip.MustParseAddr("10.0.0.8")); got != "" {
		t.Fatalf("Resolve(unknown) = %q, want empty", got)
	}
}
