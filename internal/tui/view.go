package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"gitlab.com/ikholmatov/net-scan/internal/model"
	"gitlab.com/ikholmatov/net-scan/internal/output"
	"gitlab.com/ikholmatov/net-scan/internal/ports"
)

var (
	stTitle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39"))
	stDim     = lipgloss.NewStyle().Faint(true)
	stHint    = lipgloss.NewStyle().Foreground(lipgloss.Color("214"))
	stHeader  = lipgloss.NewStyle().Bold(true).Underline(true)
	stSel     = lipgloss.NewStyle().Reverse(true)
	stNew     = lipgloss.NewStyle().Foreground(lipgloss.Color("42"))
	stGone    = lipgloss.NewStyle().Foreground(lipgloss.Color("196")).Faint(true)
	stChanged = lipgloss.NewStyle().Foreground(lipgloss.Color("220"))
	stAlive   = lipgloss.NewStyle().Foreground(lipgloss.Color("42"))
	stBar     = lipgloss.NewStyle().Foreground(lipgloss.Color("39"))
	stBox     = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("240")).Padding(0, 1)
)

const logPaneLines = 8

func (m Model) View() string {
	var b strings.Builder
	b.WriteString(m.viewHeader())
	b.WriteByte('\n')
	if m.details {
		b.WriteString(m.viewDetails())
	} else {
		b.WriteString(m.viewTable())
	}
	if m.showLogs {
		b.WriteByte('\n')
		b.WriteString(m.viewLogs())
	}
	b.WriteByte('\n')
	b.WriteString(m.viewFooter())
	return b.String()
}

func (m Model) headerLines() int {
	if m.cfg.Hint != "" {
		return 3
	}
	return 2
}

func (m Model) tableHeight() int {
	h := m.height - m.headerLines() - 1 /* column header */ - 2 /* footer */
	if m.showLogs {
		h -= logPaneLines + 2
	}
	return max(h, 1)
}

func (m Model) elapsedNow() time.Duration {
	if m.scanning {
		return m.cfg.Now().Sub(m.start)
	}
	return m.elapsed
}

func (m Model) viewHeader() string {
	left := stTitle.Render("net-scan") + stDim.Render(" · ") + m.cfg.TargetLabel +
		stDim.Render(" · ") + m.cfg.Iface + stDim.Render(" · ") + m.cfg.Mode
	alive := 0
	for _, h := range m.hosts {
		if h.Status == model.Alive {
			alive++
		}
	}
	right := fmt.Sprintf("%s alive / %d · %s", stAlive.Render(fmt.Sprint(alive)), len(m.cfg.Targets), m.elapsedNow().Round(10*time.Millisecond))
	gap := max(m.width-lipgloss.Width(left)-lipgloss.Width(right), 1)
	lines := []string{left + strings.Repeat(" ", gap) + right, m.viewProgress()}
	if m.cfg.Hint != "" {
		lines = append(lines, stHint.Render("! "+m.cfg.Hint))
	}
	return strings.Join(lines, "\n")
}

func (m Model) viewProgress() string {
	p := m.progress
	total := max(p.Total, 1)
	done := min(p.Probed, total)
	if !m.scanning && m.scanHosts != nil {
		done = total
	}
	const w = 30
	fill := w * done / total
	bar := stBar.Render(strings.Repeat("█", fill)) + stDim.Render(strings.Repeat("░", w-fill))
	state := "scanning"
	if !m.scanning {
		state = "idle"
		if m.scanHosts != nil {
			state = "done"
		}
	}
	return fmt.Sprintf("%s %d/%d %s", bar, done, p.Total, stDim.Render(state))
}

// columns holds cell widths; mac/vendor == 0 means the column is hidden.
type columns struct{ ip, status, latency, host, mac, vendor, ports int }

const (
	macWidth    = 17
	minPorts    = 12
	maxHostCol  = 32
	maxVendor   = 24
	minVendor   = 10
	fixedPrefix = 3 /* cursor, mark, space */ + 15 + 1 + 8 + 1 + 7 + 1 // through the space before HOSTNAME
)

// columns fits the table to the terminal. Priority: full hostname, then
// ports, then vendor (shrunk before ports are truncated). When space runs
// out the vendor column is dropped first, then MAC.
func (m Model) columns(rows []model.Host) columns {
	hostWant, vendorWant, portsWant := len("HOSTNAME"), len("VENDOR"), len("PORTS")
	for _, h := range rows {
		hostWant = max(hostWant, ansi.StringWidth(h.Hostname))
		vendorWant = max(vendorWant, ansi.StringWidth(h.Vendor))
		portsWant = max(portsWant, ansi.StringWidth(output.FormatPorts(h.Ports)))
	}
	hostWant, vendorWant = min(hostWant, maxHostCol), min(vendorWant, maxVendor)

	base := columns{ip: 15, status: 8, latency: 7}
	layouts := []struct{ mac, vendor bool }{{true, true}, {true, false}, {false, false}}
	for _, l := range layouts {
		c := base
		avail := m.width - fixedPrefix - 1 /* space before PORTS */
		if l.mac {
			c.mac = macWidth
			avail -= macWidth + 1
		}
		if l.vendor {
			avail--
			// give ports what they need first; vendor takes the rest, but at least minVendor
			c.vendor = min(vendorWant, max(avail-hostWant-portsWant, minVendor))
		}
		if avail >= hostWant+c.vendor+minPorts {
			c.host = hostWant
			c.ports = avail - c.host - c.vendor
			return c
		}
	}
	// Nothing fits comfortably: share what is left between hostname and ports.
	avail := max(m.width-fixedPrefix-1, 16)
	c := base
	c.host = avail * 55 / 100
	c.ports = avail - c.host
	return c
}

// cells renders values for the visible columns only.
func (c columns) cells(ip, status, latency, host, mac, vendor, portsCell string, portsStyled bool) string {
	parts := []string{cell(ip, c.ip), cell(status, c.status), cell(latency, c.latency), cell(host, c.host)}
	if c.mac > 0 {
		parts = append(parts, cell(mac, c.mac))
	}
	if c.vendor > 0 {
		parts = append(parts, cell(vendor, c.vendor))
	}
	if !portsStyled {
		portsCell = cell(portsCell, c.ports)
	}
	return strings.Join(append(parts, portsCell), " ")
}

func cell(s string, w int) string {
	s = ansi.Truncate(s, w, "…")
	return s + strings.Repeat(" ", max(w-ansi.StringWidth(s), 0))
}

func (m Model) viewTable() string {
	rows := m.visibleRows()
	c := m.columns(rows)
	header := "   " + c.cells("IP", "STATUS", "LATENCY", "HOSTNAME", "MAC", "VENDOR", "PORTS", false) // cursor + mark + space
	lines := []string{stHeader.Render(strings.TrimRight(header, " "))}

	height := m.tableHeight()
	offset := m.offset
	if m.cursor < offset {
		offset = m.cursor
	}
	if m.cursor >= offset+height {
		offset = m.cursor - height + 1
	}
	if len(rows) == 0 {
		msg := "no hosts yet…"
		if !m.scanning && m.scanHosts != nil {
			msg = "no alive hosts (press a to show all)"
		}
		lines = append(lines, stDim.Render("  "+msg))
	}
	for i := offset; i < len(rows) && i < offset+height; i++ {
		lines = append(lines, m.viewRow(rows[i], c, i == m.cursor))
	}
	for len(lines) < height+1 {
		lines = append(lines, "")
	}
	return strings.Join(lines, "\n")
}

func (m Model) viewRow(h model.Host, c columns, selected bool) string {
	mark := " "
	switch h.Change {
	case model.New:
		mark = "+"
	case model.Gone:
		mark = "-"
	case model.PortsChanged:
		mark = "*"
	}
	status := h.Status.String()
	if h.Change == model.Gone {
		status = "gone"
	}
	portsCell := cell(output.FormatPorts(h.Ports), c.ports)
	if h.Change == model.PortsChanged && !selected {
		portsCell = stChanged.Render(portsCell)
	}
	body := mark + " " + c.cells(h.Addr.String(), status, output.FormatRTT(h), h.Hostname, macString(h), h.Vendor, portsCell, true)
	cursor := " "
	switch {
	case selected:
		cursor = ">"
		body = stSel.Render(body)
	case h.Change == model.New:
		body = stNew.Render(body)
	case h.Change == model.Gone:
		body = stGone.Render(body)
	case h.Status != model.Alive:
		body = stDim.Render(body)
	}
	return cursor + body
}

func macString(h model.Host) string {
	if len(h.MAC) == 0 {
		return ""
	}
	return h.MAC.String()
}

func (m Model) viewDetails() string {
	h, ok := m.selected()
	if !ok {
		return stDim.Render("  nothing selected")
	}
	field := func(k, v string) string {
		if v == "" {
			v = stDim.Render("—")
		}
		return fmt.Sprintf("%-10s %s", k, v)
	}
	var portLines []string
	for _, p := range h.Ports {
		portLines = append(portLines, "  "+ports.Label(p))
	}
	body := strings.Join([]string{
		stTitle.Render("Host " + h.Addr.String()),
		"",
		field("Status", h.Status.String()),
		field("Latency", output.FormatRTT(h)),
		field("Found by", h.Method),
		field("Hostname", h.Hostname),
		field("MAC", macString(h)),
		field("Vendor", h.Vendor),
		field("Change", h.Change.String()),
		field("Ports", fmt.Sprint(len(h.Ports))+" open"),
	}, "\n")
	if len(portLines) > 0 {
		body += "\n" + strings.Join(portLines, "\n")
	}
	box := stBox.Render(body)
	if pad := m.tableHeight() + 1 - lipgloss.Height(box); pad > 0 {
		box += strings.Repeat("\n", pad)
	}
	return box
}

func (m Model) viewLogs() string {
	var lines []string
	if m.cfg.Logs != nil {
		lines = m.cfg.Logs.Lines()
	}
	if len(lines) > logPaneLines {
		lines = lines[len(lines)-logPaneLines:]
	}
	for i, l := range lines {
		lines[i] = ansi.Truncate(l, max(m.width-4, 10), "…")
	}
	for len(lines) < logPaneLines {
		lines = append(lines, "")
	}
	return stBox.Render(strings.Join(lines, "\n"))
}

func (m Model) viewFooter() string {
	show := "alive"
	if m.showAll {
		show = "all"
	}
	keys := stDim.Render(fmt.Sprintf("↑↓ move · enter details · / filter · s sort:%s · a %s · r rescan · e export · c copy · l logs · esc cancel · q quit",
		sortNames[m.sort], show))
	var line string
	switch {
	case m.filtering:
		line = "/ " + m.input + "█"
	case m.filter != "":
		line = fmt.Sprintf("filter: %s %s", m.filter, stDim.Render("(esc clears)"))
		if m.status != "" {
			line += "  " + m.status
		}
	default:
		line = m.status
	}
	return ansi.Truncate(keys, m.width, "…") + "\n" + line
}
