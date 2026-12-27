package output

import (
	"bytes"
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"gitlab.com/ikholmatov/net-scan/internal/model"
)

func hosts() []model.Host {
	return []model.Host{
		{Addr: netip.MustParseAddr("192.168.1.20"), Status: model.Alive, RTT: 2500 * time.Microsecond, Method: "arp",
			Hostname: "pi.lan", MAC: net.HardwareAddr{0xb8, 0x27, 0xeb, 1, 2, 3}, Vendor: "Raspberry Pi Foundation", Ports: []int{22, 80}, Final: true},
		{Addr: netip.MustParseAddr("192.168.1.3"), Status: model.Dead, Final: true},
		{Addr: netip.MustParseAddr("192.168.1.1"), Status: model.Alive, RTT: 400 * time.Microsecond, Method: "icmp", Final: true},
	}
}

func write(t *testing.T, format string, all bool) string {
	t.Helper()
	var buf bytes.Buffer
	w, err := New(format, &buf, all)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts() {
		if err := w.Host(h); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestTableSortedAliveOnly(t *testing.T) {
	out := write(t, "table", false)
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("want header + 2 alive rows, got:\n%s", out)
	}
	if !strings.HasPrefix(lines[0], "IP") || !strings.Contains(lines[0], "VENDOR") {
		t.Fatalf("bad header: %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], "192.168.1.1 ") || !strings.HasPrefix(lines[2], "192.168.1.20 ") {
		t.Fatalf("rows not sorted numerically:\n%s", out)
	}
	for _, want := range []string{"pi.lan", "b8:27:eb:01:02:03", "Raspberry Pi Foundation", "22/ssh,80/http", "2.5ms", "<1ms"} {
		if !strings.Contains(out, want) {
			t.Errorf("table missing %q:\n%s", want, out)
		}
	}
}

func TestTableAllIncludesDead(t *testing.T) {
	if out := write(t, "table", true); !strings.Contains(out, "192.168.1.3") || !strings.Contains(out, "dead") {
		t.Fatalf("dead host missing:\n%s", out)
	}
}

func TestJSONArray(t *testing.T) {
	var got []map[string]any
	if err := json.Unmarshal([]byte(write(t, "json", false)), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0]["ip"] != "192.168.1.1" || got[1]["ip"] != "192.168.1.20" {
		t.Fatalf("got %v", got)
	}
	pi := got[1]
	if pi["mac"] != "b8:27:eb:01:02:03" || pi["hostname"] != "pi.lan" || pi["rtt_ms"] != 2.5 || pi["method"] != "arp" {
		t.Fatalf("pi = %v", pi)
	}
	ports := pi["ports"].([]any)
	if p := ports[0].(map[string]any); p["port"] != 22.0 || p["service"] != "ssh" {
		t.Fatalf("ports = %v", ports)
	}
	if _, has := got[0]["mac"]; has {
		t.Fatal("empty fields must be omitted")
	}
}

func TestNDJSONStreamsInArrivalOrder(t *testing.T) {
	lines := strings.Split(strings.TrimSpace(write(t, "ndjson", false)), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"192.168.1.20"`) || !strings.Contains(lines[1], `"192.168.1.1"`) {
		t.Fatalf("ndjson = %q", lines)
	}
}

func TestCSV(t *testing.T) {
	out := write(t, "csv", false)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if lines[0] != "ip,status,rtt_ms,method,hostname,mac,vendor,ports" {
		t.Fatalf("header = %q", lines[0])
	}
	if lines[1] != "192.168.1.20,alive,2.500,arp,pi.lan,b8:27:eb:01:02:03,Raspberry Pi Foundation,22 80" {
		t.Fatalf("row = %q", lines[1])
	}
}

func TestCSVEmptyWritesOnlyHeader(t *testing.T) {
	var buf bytes.Buffer
	w, _ := New("csv", &buf, true)
	w.Close()
	if got := strings.TrimSpace(buf.String()); got != "ip,status,rtt_ms,method,hostname,mac,vendor,ports" {
		t.Fatalf("empty csv = %q", got)
	}
}

// The engine may send a late update (e.g. a MAC learned after enrichment
// finished) for a host that was already final.
func TestRepeatedHostIsWrittenOnce(t *testing.T) {
	first := hosts()[2] // 192.168.1.1, no MAC
	late := first
	late.MAC = net.HardwareAddr{0xb8, 0x27, 0xeb, 9, 9, 9}
	for _, format := range Formats {
		var buf bytes.Buffer
		w, _ := New(format, &buf, false)
		w.Host(first)
		w.Host(late)
		w.Close()
		if n := strings.Count(buf.String(), "192.168.1.1"); n != 1 {
			t.Errorf("%s: host written %d times:\n%s", format, n, buf.String())
		}
		if (format == "table" || format == "json") && !strings.Contains(buf.String(), "b8:27:eb:09:09:09") {
			t.Errorf("%s: buffered output should keep the latest snapshot:\n%s", format, buf.String())
		}
	}
}

func TestUnknownFormat(t *testing.T) {
	if _, err := New("xml", &bytes.Buffer{}, false); err == nil {
		t.Fatal("expected error")
	}
}
