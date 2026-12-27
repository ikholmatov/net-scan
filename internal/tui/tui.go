// Package tui is the interactive Bubble Tea front-end. It consumes the same
// engine event stream as headless mode.
package tui

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"gitlab.com/ikholmatov/net-scan/internal/model"
	"gitlab.com/ikholmatov/net-scan/internal/output"
)

// Scanner is satisfied by *engine.Engine.
type Scanner interface {
	Run(ctx context.Context, targets []netip.Addr) <-chan model.Event
}

// Config wires the TUI.
type Config struct {
	Scanner     Scanner
	Targets     []netip.Addr
	TargetLabel string
	Iface       string
	Mode        string
	Hint        string
	Logs        *LogBuffer
	Clipboard   func(string) error
	ExportDir   string
	Now         func() time.Time
}

type sortCol int

const (
	sortIP sortCol = iota
	sortStatus
	sortLatency
	sortHostname
	sortMAC
	sortVendor
	sortPorts
	numSortCols
)

var sortNames = [...]string{"ip", "status", "latency", "hostname", "mac", "vendor", "ports"}

// Model is the Bubble Tea model.
type Model struct {
	cfg Config

	hosts     map[netip.Addr]model.Host // what is displayed
	scanHosts map[netip.Addr]model.Host // results of the scan in progress
	prev      map[netip.Addr]model.Host // last completed scan, for diffing
	progress  model.Progress
	scanning  bool
	start     time.Time
	elapsed   time.Duration
	cancel    context.CancelFunc
	events    <-chan model.Event

	rows  []model.Host
	dirty bool

	cursor, offset int
	width, height  int

	showAll   bool
	sort      sortCol
	filter    string
	filtering bool
	input     string
	details   bool
	showLogs  bool
	exporting bool
	status    string
}

func New(cfg Config) Model {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.ExportDir == "" {
		cfg.ExportDir = "."
	}
	return Model{cfg: cfg, hosts: map[netip.Addr]model.Host{}, dirty: true, width: 100, height: 30}
}

// Messages.
type (
	scanStartedMsg struct {
		ch     <-chan model.Event
		cancel context.CancelFunc
	}
	eventsMsg struct {
		events []model.Event
		closed bool
	}
)

func (m Model) Init() tea.Cmd { return m.startScan() }

func (m Model) startScan() tea.Cmd {
	scanner, targets := m.cfg.Scanner, m.cfg.Targets
	return func() tea.Msg {
		ctx, cancel := context.WithCancel(context.Background())
		return scanStartedMsg{ch: scanner.Run(ctx, targets), cancel: cancel}
	}
}

// waitEvents blocks for one event, then drains what is already queued so a
// burst of updates costs a single re-render.
func waitEvents(ch <-chan model.Event) tea.Cmd {
	return func() tea.Msg {
		ev, ok := <-ch
		if !ok {
			return eventsMsg{closed: true}
		}
		evs := []model.Event{ev}
		for len(evs) < 1024 {
			select {
			case ev, ok := <-ch:
				if !ok {
					return eventsMsg{events: evs, closed: true}
				}
				evs = append(evs, ev)
			default:
				return eventsMsg{events: evs}
			}
		}
		return eventsMsg{events: evs}
	}
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil

	case scanStartedMsg:
		m.scanning = true
		m.cancel = msg.cancel
		m.events = msg.ch
		m.start = m.cfg.Now()
		m.elapsed = 0
		m.progress = model.Progress{Total: len(m.cfg.Targets)}
		m.scanHosts = map[netip.Addr]model.Host{}
		hosts := make(map[netip.Addr]model.Host, len(m.hosts))
		for a, h := range m.hosts {
			if h.Change == model.Gone {
				continue // already reported as gone last time
			}
			h.Change = model.None
			hosts[a] = h
		}
		m.hosts, m.dirty = hosts, true
		if msg.ch == nil {
			return m, nil
		}
		return m, waitEvents(msg.ch)

	case eventsMsg:
		for _, ev := range msg.events {
			m.apply(ev)
		}
		if msg.closed || m.events == nil {
			return m, nil
		}
		return m, waitEvents(m.events)

	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

func (m *Model) apply(ev model.Event) {
	switch e := ev.(type) {
	case model.HostUpdate:
		h := e.Host
		if m.prev != nil {
			if old, ok := m.prev[h.Addr]; ok && h.Status == model.Alive {
				// keep last scan's details visible until this scan fills them in
				if h.Hostname == "" {
					h.Hostname = old.Hostname
				}
			}
		}
		m.scanHosts[h.Addr] = e.Host
		m.hosts[h.Addr] = h
		m.dirty = true
	case model.Progress:
		m.progress = e
	case model.Done:
		m.scanning = false
		m.elapsed = e.Elapsed
		m.cancel = nil
		if e.Err != nil {
			m.status = "scan stopped: " + e.Err.Error()
			return
		}
		m.hosts = model.Diff(m.prev, m.scanHosts)
		m.prev = m.scanHosts
		m.dirty = true
		m.status = fmt.Sprintf("scan finished in %s", e.Elapsed.Round(time.Millisecond))
	}
}

func (m Model) handleKey(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := k.String()
	slog.Debug("key", "key", key)
	if key == "ctrl+c" {
		return m.quit()
	}

	if m.filtering {
		switch k.Type {
		case tea.KeyEnter:
			m.filter, m.filtering = m.input, false
		case tea.KeyEsc:
			m.filter, m.input, m.filtering = "", "", false
		case tea.KeyBackspace:
			if r := []rune(m.input); len(r) > 0 {
				m.input = string(r[:len(r)-1])
			}
			m.filter = m.input
		case tea.KeyRunes, tea.KeySpace:
			m.input += string(k.Runes)
			m.filter = m.input
		}
		m.dirty, m.cursor = true, 0
		return m, nil
	}

	if m.exporting {
		m.exporting = false
		switch key {
		case "j":
			m.export("json")
		case "c":
			m.export("csv")
		default:
			m.status = "export cancelled"
		}
		return m, nil
	}

	switch key {
	case "q":
		return m.quit()
	case "esc":
		switch {
		case m.details:
			m.details = false
		case m.scanning && m.cancel != nil:
			m.cancel()
			m.status = "cancelling scan…"
		case m.filter != "":
			m.filter, m.input, m.dirty = "", "", true
		}
	case "up", "k":
		m.move(-1)
	case "down", "j":
		m.move(1)
	case "pgup":
		m.move(-m.tableHeight())
	case "pgdown", " ":
		m.move(m.tableHeight())
	case "home", "g":
		m.cursor = 0
	case "end", "G":
		m.cursor = len(m.visibleRows()) - 1
	case "enter":
		m.details = !m.details && len(m.visibleRows()) > 0
	case "/":
		m.filtering, m.input = true, m.filter
	case "s":
		m.sort = (m.sort + 1) % numSortCols
		m.dirty = true
	case "a":
		m.showAll = !m.showAll
		m.dirty, m.cursor = true, 0
	case "l":
		m.showLogs = !m.showLogs
	case "r":
		if m.scanning {
			m.status = "scan already running"
			return m, nil
		}
		m.status = "rescanning…"
		return m, m.startScan()
	case "e":
		m.exporting = true
		m.status = "export as [j]son or [c]sv?"
	case "c":
		if h, ok := m.selected(); ok && m.cfg.Clipboard != nil {
			if err := m.cfg.Clipboard(h.Addr.String()); err != nil {
				m.status = "copy failed: " + err.Error()
			} else {
				m.status = "copied " + h.Addr.String()
			}
		}
	}
	return m, nil
}

func (m Model) quit() (tea.Model, tea.Cmd) {
	if m.cancel != nil {
		m.cancel()
	}
	return m, tea.Quit
}

func (m *Model) move(d int) {
	n := len(m.visibleRows())
	m.cursor = max(0, min(m.cursor+d, n-1))
}

func (m *Model) selected() (model.Host, bool) {
	rows := m.visibleRows()
	if m.cursor < 0 || m.cursor >= len(rows) {
		return model.Host{}, false
	}
	return rows[m.cursor], true
}

// visibleRows applies the alive/all toggle, filter and sort, cached until
// the data or view settings change.
func (m *Model) visibleRows() []model.Host {
	if !m.dirty {
		return m.rows
	}
	m.rows = make([]model.Host, 0, len(m.hosts)) // fresh slice: Model values are copied by Bubble Tea
	f := strings.ToLower(m.filter)
	for _, h := range m.hosts {
		if !m.showAll && h.Status != model.Alive && h.Change != model.Gone {
			continue
		}
		if f != "" && !matches(h, f) {
			continue
		}
		m.rows = append(m.rows, h)
	}
	slices.SortFunc(m.rows, m.less())
	m.dirty = false
	m.cursor = max(0, min(m.cursor, len(m.rows)-1))
	return m.rows
}

func matches(h model.Host, f string) bool {
	hay := strings.ToLower(strings.Join([]string{
		h.Addr.String(), h.Hostname, h.MAC.String(), h.Vendor, output.FormatPorts(h.Ports), h.Status.String(),
	}, " "))
	return strings.Contains(hay, f)
}

func (m *Model) less() func(a, b model.Host) int {
	byIP := func(a, b model.Host) int { return a.Addr.Compare(b.Addr) }
	then := func(c int, a, b model.Host) int {
		if c != 0 {
			return c
		}
		return byIP(a, b)
	}
	str := func(get func(model.Host) string) func(a, b model.Host) int {
		return func(a, b model.Host) int {
			x, y := get(a), get(b)
			switch { // empty values last
			case x == "" && y != "":
				return 1
			case y == "" && x != "":
				return -1
			}
			return then(strings.Compare(strings.ToLower(x), strings.ToLower(y)), a, b)
		}
	}
	switch m.sort {
	case sortStatus:
		return func(a, b model.Host) int { return then(int(a.Status)-int(b.Status), a, b) }
	case sortLatency:
		return func(a, b model.Host) int {
			x, y := a.RTT, b.RTT
			if x <= 0 {
				x = time.Hour
			}
			if y <= 0 {
				y = time.Hour
			}
			return then(int(x-y), a, b)
		}
	case sortHostname:
		return str(func(h model.Host) string { return h.Hostname })
	case sortMAC:
		return str(func(h model.Host) string { return h.MAC.String() })
	case sortVendor:
		return str(func(h model.Host) string { return h.Vendor })
	case sortPorts:
		return func(a, b model.Host) int { return then(len(b.Ports)-len(a.Ports), a, b) }
	}
	return byIP
}

func (m *Model) export(format string) {
	name := filepath.Join(m.cfg.ExportDir, fmt.Sprintf("net-scan-%s.%s", m.cfg.Now().Format("20060102-150405"), format))
	f, err := os.Create(name)
	if err != nil {
		m.status = "export failed: " + err.Error()
		return
	}
	defer f.Close()
	w, _ := output.New(format, f, m.showAll)
	for _, h := range m.visibleRows() {
		w.Host(h)
	}
	if err := w.Close(); err != nil {
		m.status = "export failed: " + err.Error()
		return
	}
	m.status = "exported " + name
}
