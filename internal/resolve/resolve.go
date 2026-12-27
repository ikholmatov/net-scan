// Package resolve finds hostnames for addresses via reverse DNS and unicast
// mDNS (which names Apple devices, printers, Linux boxes running Avahi, …).
package resolve

import (
	"context"
	"math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DNS resolves PTR records through the system resolver.
type DNS struct {
	Timeout time.Duration
	r       *net.Resolver
}

func NewDNS(timeout time.Duration) *DNS {
	return &DNS{Timeout: timeout, r: net.DefaultResolver}
}

func (d *DNS) Resolve(ctx context.Context, addr netip.Addr) string {
	ctx, cancel := context.WithTimeout(ctx, d.Timeout)
	defer cancel()
	names, err := d.r.LookupAddr(ctx, addr.String())
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(names[0], ".")
}

// MDNS sends a unicast PTR query straight to the host's mDNS responder
// (RFC 6762 §5.1 "one-shot" query from a non-5353 source port, so the
// responder answers us directly).
type MDNS struct {
	Port    int // 5353 unless testing
	Timeout time.Duration
}

func NewMDNS(timeout time.Duration) *MDNS { return &MDNS{Port: 5353, Timeout: timeout} }

func (m *MDNS) Resolve(ctx context.Context, addr netip.Addr) string {
	ctx, cancel := context.WithTimeout(ctx, m.Timeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp4", net.JoinHostPort(addr.String(), strconv.Itoa(m.Port)))
	if err != nil {
		return ""
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}

	qname, err := dnsmessage.NewName(reverseName(addr))
	if err != nil {
		return ""
	}
	id := uint16(rand.Uint32())
	q := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id},
		Questions: []dnsmessage.Question{{Name: qname, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}},
	}
	pkt, err := q.Pack()
	if err != nil {
		return ""
	}
	if _, err := conn.Write(pkt); err != nil {
		return ""
	}

	buf := make([]byte, 9000)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return "" // timeout, ICMP port unreachable, cancelled
		}
		if name := parsePTR(buf[:n], id); name != "" {
			return name
		}
	}
}

func parsePTR(msg []byte, id uint16) string {
	var p dnsmessage.Parser
	hdr, err := p.Start(msg)
	if err != nil || !hdr.Response || (hdr.ID != id && hdr.ID != 0) {
		return ""
	}
	if err := p.SkipAllQuestions(); err != nil {
		return ""
	}
	for {
		h, err := p.AnswerHeader()
		if err != nil {
			return ""
		}
		if h.Type != dnsmessage.TypePTR {
			if err := p.SkipAnswer(); err != nil {
				return ""
			}
			continue
		}
		r, err := p.PTRResource()
		if err != nil {
			return ""
		}
		return strings.TrimSuffix(r.PTR.String(), ".")
	}
}

func reverseName(addr netip.Addr) string {
	b := addr.As4()
	return strconv.Itoa(int(b[3])) + "." + strconv.Itoa(int(b[2])) + "." +
		strconv.Itoa(int(b[1])) + "." + strconv.Itoa(int(b[0])) + ".in-addr.arpa."
}
