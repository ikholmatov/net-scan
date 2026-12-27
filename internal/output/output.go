// Package output renders scan results as table, JSON, NDJSON or CSV. It is
// shared by headless mode and the TUI's export.
package output

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"gitlab.com/ikholmatov/net-scan/internal/model"
	"gitlab.com/ikholmatov/net-scan/internal/ports"
)

// Formats lists the supported -o values.
var Formats = []string{"table", "json", "ndjson", "csv"}

// Writer receives final host snapshots and flushes on Close.
type Writer interface {
	Host(h model.Host) error
	Close() error
}

// New returns a writer for format. Dead hosts are dropped unless all is set.
func New(format string, w io.Writer, all bool) (Writer, error) {
	f := filter{all: all}
	switch format {
	case "table":
		return &buffered{filter: f, flush: func(hs []model.Host) error { return writeTable(w, hs) }}, nil
	case "json":
		return &buffered{filter: f, flush: func(hs []model.Host) error { return writeJSON(w, hs) }}, nil
	case "ndjson":
		return &once{Writer: &ndjsonWriter{filter: f, enc: json.NewEncoder(w)}, filter: f}, nil
	case "csv":
		return &once{Writer: &csvWriter{filter: f, w: csv.NewWriter(w)}, filter: f}, nil
	}
	return nil, fmt.Errorf("unknown output format %q (want one of %v)", format, Formats)
}

type filter struct{ all bool }

func (f filter) keep(h model.Host) bool { return f.all || h.Status == model.Alive }

// once drops repeated addresses on streaming writers: a row that was
// already written cannot be taken back, so the first final snapshot wins.
type once struct {
	Writer
	filter
	seen map[netip.Addr]bool
}

func (o *once) Host(h model.Host) error {
	if o.seen[h.Addr] {
		return nil
	}
	if o.keep(h) {
		if o.seen == nil {
			o.seen = map[netip.Addr]bool{}
		}
		o.seen[h.Addr] = true
	}
	return o.Writer.Host(h)
}

// buffered collects hosts and renders them sorted by address on Close. A
// repeated address replaces the earlier snapshot.
type buffered struct {
	filter
	hosts map[netip.Addr]model.Host
	flush func([]model.Host) error
}

func (b *buffered) Host(h model.Host) error {
	if b.hosts == nil {
		b.hosts = map[netip.Addr]model.Host{}
	}
	if b.keep(h) {
		b.hosts[h.Addr] = h
	} else {
		delete(b.hosts, h.Addr)
	}
	return nil
}

func (b *buffered) Close() error {
	out := slices.Collect(maps.Values(b.hosts))
	slices.SortFunc(out, func(x, y model.Host) int { return x.Addr.Compare(y.Addr) })
	return b.flush(out)
}

func writeTable(w io.Writer, hs []model.Host) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "IP\tSTATUS\tLATENCY\tHOSTNAME\tMAC\tVENDOR\tPORTS")
	for _, h := range hs {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			h.Addr, h.Status, FormatRTT(h), dash(h.Hostname), dash(h.MAC.String()), dash(h.Vendor), dash(FormatPorts(h.Ports)))
	}
	return tw.Flush()
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// FormatRTT renders latency for humans ("2.5ms", "<1ms", "" when unknown).
func FormatRTT(h model.Host) string {
	if h.Status != model.Alive || h.RTT <= 0 {
		return ""
	}
	if h.RTT < time.Millisecond {
		return "<1ms"
	}
	ms := float64(h.RTT) / float64(time.Millisecond)
	if ms >= 100 {
		return strconv.Itoa(int(ms+0.5)) + "ms"
	}
	return strconv.FormatFloat(ms, 'f', 1, 64) + "ms"
}

// FormatPorts renders "22/ssh,80/http".
func FormatPorts(ps []int) string {
	labels := make([]string, len(ps))
	for i, p := range ps {
		labels[i] = ports.Label(p)
	}
	return strings.Join(labels, ",")
}

type jsonPort struct {
	Port    int    `json:"port"`
	Service string `json:"service,omitempty"`
}

type jsonHost struct {
	IP       string     `json:"ip"`
	Status   string     `json:"status"`
	RTTms    float64    `json:"rtt_ms,omitempty"`
	Method   string     `json:"method,omitempty"`
	Hostname string     `json:"hostname,omitempty"`
	MAC      string     `json:"mac,omitempty"`
	Vendor   string     `json:"vendor,omitempty"`
	Ports    []jsonPort `json:"ports,omitempty"`
	Change   string     `json:"change,omitempty"`
}

func toJSON(h model.Host) jsonHost {
	j := jsonHost{
		IP: h.Addr.String(), Status: h.Status.String(), Method: h.Method,
		Hostname: h.Hostname, Vendor: h.Vendor, Change: h.Change.String(),
	}
	if h.RTT > 0 {
		j.RTTms = rttMillis(h.RTT)
	}
	if len(h.MAC) > 0 {
		j.MAC = h.MAC.String()
	}
	for _, p := range h.Ports {
		j.Ports = append(j.Ports, jsonPort{Port: p, Service: ports.Name(p)})
	}
	return j
}

func rttMillis(d time.Duration) float64 {
	return float64(d.Microseconds()) / 1000
}

func writeJSON(w io.Writer, hs []model.Host) error {
	out := make([]jsonHost, len(hs))
	for i, h := range hs {
		out[i] = toJSON(h)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

type ndjsonWriter struct {
	filter
	enc *json.Encoder
}

func (n *ndjsonWriter) Host(h model.Host) error {
	if !n.keep(h) {
		return nil
	}
	return n.enc.Encode(toJSON(h))
}

func (n *ndjsonWriter) Close() error { return nil }

type csvWriter struct {
	filter
	w      *csv.Writer
	header bool
}

func (c *csvWriter) writeHeader() error {
	if c.header {
		return nil
	}
	c.header = true
	return c.w.Write([]string{"ip", "status", "rtt_ms", "method", "hostname", "mac", "vendor", "ports"})
}

func (c *csvWriter) Host(h model.Host) error {
	if err := c.writeHeader(); err != nil {
		return err
	}
	if !c.keep(h) {
		return nil
	}
	rtt := ""
	if h.RTT > 0 {
		rtt = strconv.FormatFloat(rttMillis(h.RTT), 'f', 3, 64)
	}
	mac := ""
	if len(h.MAC) > 0 {
		mac = h.MAC.String()
	}
	ps := make([]string, len(h.Ports))
	for i, p := range h.Ports {
		ps[i] = strconv.Itoa(p)
	}
	err := c.w.Write([]string{h.Addr.String(), h.Status.String(), rtt, h.Method, h.Hostname, mac, h.Vendor, strings.Join(ps, " ")})
	c.w.Flush() // stream rows as they complete
	return err
}

func (c *csvWriter) Close() error {
	if err := c.writeHeader(); err != nil { // no hosts at all: still emit the header
		return err
	}
	c.w.Flush()
	return c.w.Error()
}
