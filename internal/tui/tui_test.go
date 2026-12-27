package tui

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"

	"gitlab.com/ikholmatov/net-scan/internal/model"
)

func init() { lipgloss.SetColorProfile(termenv.Ascii) }

var (
	a1 = netip.MustParseAddr("192.168.1.1")
	a2 = netip.MustParseAddr("192.168.1.2")
	a3 = netip.MustParseAddr("192.168.1.3")
	a4 = netip.MustParseAddr("192.168.1.4")
)

func aliveHost(a netip.Addr, name string, rtt time.Duration, ports ...int) model.Host {
	return model.Host{Addr: a, Status: model.Alive, Hostname: name, RTT: rtt, Ports: ports, Final: true,
		MAC: net.HardwareAddr{0xb8, 0x27, 0xeb, 0, 0, a.As4()[3]}, Vendor: "Raspberry Pi Foundation", Method: "arp"}
}

func deadHost(a netip.Addr) model.Host { return model.Host{Addr: a, Status: model.Dead, Final: true} }

func updates(hs ...model.Host) []model.Event {
	evs := make([]model.Event, len(hs))
	for i, h := range hs {
		evs[i] = model.HostUpdate{Host: h}
	}
	return evs
}

// fakeScanner replays one scripted scan per Run call.
type fakeScanner struct {
	scans [][]model.Event
	runs  int
}

func (f *fakeScanner) Run(ctx context.Context, _ []netip.Addr) <-chan model.Event {
	ch := make(chan model.Event, 64)
	evs := f.scans[min(f.runs, len(f.scans)-1)]
	f.runs++
	go func() {
		for _, e := range evs {
			ch <- e
		}
		<-ctx.Done() // only used by tests that cancel; others close below
	}()
	return ch
}

func newTestModel(t *testing.T) (Model, *fakeScanner, *string) {
	t.Helper()
	var copied string
	fs := &fakeScanner{}
	m := New(Config{
		Scanner:     fs,
		Targets:     []netip.Addr{a1, a2, a3, a4},
		TargetLabel: "192.168.1.0/29",
		Iface:       "en0",
		Mode:        "raw",
		Clipboard:   func(s string) error { copied = s; return nil },
		ExportDir:   t.TempDir(),
		Now:         func() time.Time { return time.Unix(0, 0) },
	})
	m, _ = step(m, tea.WindowSizeMsg{Width: 120, Height: 30})
	return m, fs, &copied
}

func step(m Model, msg tea.Msg) (Model, tea.Cmd) {
	next, cmd := m.Update(msg)
	return next.(Model), cmd
}

func keys(m Model, ks ...string) Model {
	for _, k := range ks {
		var msg tea.KeyMsg
		switch k {
		case "enter":
			msg = tea.KeyMsg{Type: tea.KeyEnter}
		case "esc":
			msg = tea.KeyMsg{Type: tea.KeyEsc}
		case "down":
			msg = tea.KeyMsg{Type: tea.KeyDown}
		case "backspace":
			msg = tea.KeyMsg{Type: tea.KeyBackspace}
		default:
			msg = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}
		}
		m, _ = step(m, msg)
	}
	return m
}

// feed simulates a scan: started, events, done.
func feed(m Model, evs []model.Event) Model {
	m, _ = step(m, scanStartedMsg{cancel: func() {}})
	m, _ = step(m, eventsMsg{events: append(evs, model.Done{Elapsed: time.Second})})
	m, _ = step(m, eventsMsg{closed: true})
	return m
}

func tableLines(view string) []string {
	var out []string
	for _, l := range strings.Split(view, "\n") {
		if strings.Contains(l, "192.168.1.") && !strings.Contains(l, "/29") {
			out = append(out, l)
		}
	}
	return out
}

func TestAliveOnlyByDefaultAndToggle(t *testing.T) {
	m, _, _ := newTestModel(t)
	m = feed(m, updates(aliveHost(a1, "router.lan", 2*time.Millisecond, 53, 80), deadHost(a2), aliveHost(a3, "pi.lan", 5*time.Millisecond, 22)))

	v := m.View()
	if strings.Contains(v, "192.168.1.2 ") || !strings.Contains(v, "router.lan") || !strings.Contains(v, "pi.lan") {
		t.Fatalf("alive-only view wrong:\n%s", v)
	}
	if !strings.Contains(v, "53/dns,80/http") || !strings.Contains(v, "Raspberry Pi") {
		t.Fatalf("columns missing:\n%s", v)
	}
	if !strings.Contains(v, "2 alive / 4") {
		t.Fatalf("header counts missing:\n%s", v)
	}
	m = keys(m, "a")
	if v := m.View(); !strings.Contains(v, "192.168.1.2 ") || !strings.Contains(v, "dead") {
		t.Fatalf("show-all view missing dead host:\n%s", v)
	}
}

func TestFilter(t *testing.T) {
	m, _, _ := newTestModel(t)
	m = feed(m, updates(aliveHost(a1, "router.lan", time.Millisecond), aliveHost(a3, "pi.lan", time.Millisecond)))
	m = keys(m, "/", "p", "i", ".", "l", "enter") // "pi" alone would also match vendor "Raspberry Pi"
	rows := tableLines(m.View())
	if len(rows) != 1 || !strings.Contains(rows[0], "pi.lan") {
		t.Fatalf("filter rows = %q", rows)
	}
	m = keys(m, "/", "esc") // clear
	if rows := tableLines(m.View()); len(rows) != 2 {
		t.Fatalf("cleared filter rows = %q", rows)
	}
}

func TestSortCycle(t *testing.T) {
	m, _, _ := newTestModel(t)
	m = feed(m, updates(aliveHost(a1, "zeta", 9*time.Millisecond), aliveHost(a3, "alpha", time.Millisecond+500*time.Microsecond)))
	if rows := tableLines(m.View()); !strings.Contains(rows[0], "zeta") {
		t.Fatalf("default sort by IP: %q", rows)
	}
	m = keys(m, "s", "s") // ip -> status -> latency
	if !strings.Contains(m.View(), "sort:latency") {
		t.Fatalf("footer should show sort column:\n%s", m.View())
	}
	if rows := tableLines(m.View()); !strings.Contains(rows[0], "alpha") {
		t.Fatalf("latency sort: %q", rows)
	}
}

func TestRescanHighlightsChanges(t *testing.T) {
	m, fs, _ := newTestModel(t)
	fs.scans = [][]model.Event{nil}
	m = feed(m, updates(aliveHost(a1, "r", time.Millisecond, 80), aliveHost(a2, "gone-soon", time.Millisecond), deadHost(a3), deadHost(a4)))

	m, cmd := step(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("r")})
	if cmd == nil {
		t.Fatal("r must start a rescan")
	}
	m = feed(m, updates(aliveHost(a1, "r", time.Millisecond, 80, 443), deadHost(a2), aliveHost(a3, "newcomer", time.Millisecond), deadHost(a4)))

	v := m.View()
	rows := tableLines(v)
	if len(rows) != 3 {
		t.Fatalf("want a1 (changed), a2 (gone, still shown), a3 (new); got:\n%s", v)
	}
	expect := map[string]string{"192.168.1.1 ": "*", "192.168.1.2 ": "-", "192.168.1.3 ": "+"}
	for _, r := range rows {
		for ip, mark := range expect {
			if strings.Contains(r, ip) && !strings.HasPrefix(strings.TrimLeft(r, "> "), mark) {
				t.Errorf("row %q should be marked %q", r, mark)
			}
		}
	}
}

func TestCopyIP(t *testing.T) {
	m, _, copied := newTestModel(t)
	m = feed(m, updates(aliveHost(a1, "a", time.Millisecond), aliveHost(a3, "b", time.Millisecond)))
	m = keys(m, "down", "c")
	if *copied != "192.168.1.3" {
		t.Fatalf("copied %q", *copied)
	}
	if !strings.Contains(m.View(), "copied 192.168.1.3") {
		t.Fatalf("status message missing:\n%s", m.View())
	}
}

func TestExportJSON(t *testing.T) {
	m, _, _ := newTestModel(t)
	m = feed(m, updates(aliveHost(a1, "router.lan", time.Millisecond), deadHost(a2)))
	m = keys(m, "e", "j")
	files, _ := filepath.Glob(filepath.Join(m.cfg.ExportDir, "net-scan-*.json"))
	if len(files) != 1 {
		t.Fatalf("export files = %v; view:\n%s", files, m.View())
	}
	data, _ := os.ReadFile(files[0])
	var got []map[string]any
	if err := json.Unmarshal(data, &got); err != nil || len(got) != 1 || got[0]["hostname"] != "router.lan" {
		t.Fatalf("exported %s (err %v)", data, err)
	}
	if !strings.Contains(m.View(), "exported") {
		t.Fatal("status message missing")
	}
}

func TestEscCancelsRunningScan(t *testing.T) {
	m, _, _ := newTestModel(t)
	cancelled := false
	m, _ = step(m, scanStartedMsg{cancel: func() { cancelled = true }})
	m, _ = step(m, eventsMsg{events: updates(aliveHost(a1, "x", time.Millisecond))})
	m = keys(m, "esc")
	if !cancelled {
		t.Fatal("esc must cancel the running scan")
	}
	if !strings.Contains(m.View(), "192.168.1.1") {
		t.Fatal("table must be kept after cancel")
	}
}

func TestDetails(t *testing.T) {
	m, _, _ := newTestModel(t)
	m = feed(m, updates(aliveHost(a1, "router.lan", time.Millisecond, 22)))
	m = keys(m, "enter")
	v := m.View()
	for _, want := range []string{"Host 192.168.1.1", "router.lan", "b8:27:eb:00:00:01", "22/ssh", "arp"} {
		if !strings.Contains(v, want) {
			t.Errorf("details missing %q:\n%s", want, v)
		}
	}
	if v := keys(m, "esc").View(); strings.Contains(v, "Host 192.168.1.1") {
		t.Fatal("esc must close details")
	}
}

func TestLogPane(t *testing.T) {
	m, _, _ := newTestModel(t)
	logs := NewLogBuffer(10)
	logs.Write([]byte("level=INFO msg=\"hello from engine\"\n"))
	m.cfg.Logs = logs
	if strings.Contains(m.View(), "hello from engine") {
		t.Fatal("log pane must start hidden")
	}
	if !strings.Contains(keys(m, "l").View(), "hello from engine") {
		t.Fatal("l must show the log pane")
	}
}

func TestHeaderShowsHint(t *testing.T) {
	m, _, _ := newTestModel(t)
	m.cfg.Hint = "run with sudo for ARP/MAC discovery"
	m.cfg.Mode = "unprivileged"
	v := m.View()
	if !strings.Contains(v, "unprivileged") || !strings.Contains(v, "run with sudo") || !strings.Contains(v, "en0") {
		t.Fatalf("header:\n%s", v)
	}
}

func TestNarrowTerminalDropsLowPriorityColumns(t *testing.T) {
	long := "conference-room-display.local" // 29 chars: must survive at 80 columns
	m, _, _ := newTestModel(t)
	m = feed(m, updates(aliveHost(a1, long, time.Millisecond, 22)))

	m, _ = step(m, tea.WindowSizeMsg{Width: 80, Height: 30})
	v := m.View()
	if !strings.Contains(v, long) {
		t.Fatalf("hostname truncated at 80 cols:\n%s", v)
	}
	if strings.Contains(v, "VENDOR") {
		t.Fatalf("vendor column should be hidden at 80 cols:\n%s", v)
	}
	for _, l := range strings.Split(v, "\n") {
		if w := len([]rune(strings.TrimRight(l, " "))); w > 80 {
			t.Fatalf("line wider than terminal (%d): %q", w, l)
		}
	}

	m, _ = step(m, tea.WindowSizeMsg{Width: 140, Height: 30})
	if v := m.View(); !strings.Contains(v, "VENDOR") || !strings.Contains(v, "MAC") || !strings.Contains(v, long) {
		t.Fatalf("wide terminal should show every column:\n%s", v)
	}

	m, _ = step(m, tea.WindowSizeMsg{Width: 60, Height: 30})
	if v := m.View(); strings.Contains(v, "MAC ") || !strings.Contains(v, "192.168.1.1") {
		t.Fatalf("very narrow terminal should drop MAC too:\n%s", v)
	}
}

func TestLogBufferKeepsLastLines(t *testing.T) {
	b := NewLogBuffer(2)
	b.Write([]byte("one\ntwo\n"))
	b.Write([]byte("three\n"))
	if got := strings.Join(b.Lines(), "|"); got != "two|three" {
		t.Fatalf("Lines = %q", got)
	}
}
