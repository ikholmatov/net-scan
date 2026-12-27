package tui

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/exp/golden"
	"github.com/charmbracelet/x/exp/teatest"

	"gitlab.com/ikholmatov/net-scan/internal/model"
)

// TestGoldenFullRun drives a real Bubble Tea program end to end. Regenerate
// with: go test ./internal/tui -run Golden -update
func TestGoldenFullRun(t *testing.T) {
	evs := updates(
		aliveHost(a1, "router.lan", 1800*time.Microsecond, 53, 80, 443),
		deadHost(a2),
		aliveHost(a3, "pi.lan", 4200*time.Microsecond, 22),
		deadHost(a4),
	)
	evs = append(evs, model.Progress{Probed: 4, Total: 4, Alive: 2}, model.Done{Elapsed: 1234 * time.Millisecond})
	fs := &fakeScanner{scans: [][]model.Event{evs}}

	m := New(Config{
		Scanner: fs, Targets: []netip.Addr{a1, a2, a3, a4}, TargetLabel: "192.168.1.0/29",
		Iface: "en0", Mode: "raw", Now: func() time.Time { return time.Unix(0, 0) }, ExportDir: t.TempDir(),
	})
	tm := teatest.NewTestModel(t, m, teatest.WithInitialTermSize(110, 14))

	teatest.WaitFor(t, tm.Output(), func(b []byte) bool {
		return strings.Contains(string(b), "scan finished")
	}, teatest.WithDuration(3*time.Second))
	tm.Send(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})

	final := tm.FinalModel(t, teatest.WithFinalTimeout(3*time.Second)).(Model)
	golden.RequireEqual(t, []byte(final.View()))
}
