// Command net-scan is a fast LAN/IP scanner with an interactive TUI and a
// scriptable headless mode.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/atotto/clipboard"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/mattn/go-isatty"
	"github.com/muesli/termenv"
	flag "github.com/spf13/pflag"

	"gitlab.com/ikholmatov/net-scan/internal/discover"
	"gitlab.com/ikholmatov/net-scan/internal/engine"
	"gitlab.com/ikholmatov/net-scan/internal/model"
	"gitlab.com/ikholmatov/net-scan/internal/netif"
	"gitlab.com/ikholmatov/net-scan/internal/oui"
	"gitlab.com/ikholmatov/net-scan/internal/output"
	"gitlab.com/ikholmatov/net-scan/internal/ports"
	"gitlab.com/ikholmatov/net-scan/internal/portscan"
	"gitlab.com/ikholmatov/net-scan/internal/resolve"
	"gitlab.com/ikholmatov/net-scan/internal/target"
	"gitlab.com/ikholmatov/net-scan/internal/tui"
)

var version = "dev" // set by -ldflags "-X main.version=..."

const (
	exitOK          = 0
	exitError       = 1
	exitUsage       = 2
	exitInterrupted = 130
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

type options struct {
	file, iface, portSpec, method, format, debugFile string
	topPorts, retries, rate, concurrency, verbose    int
	listIfaces, noPorts, all, interactive, showVer   bool
	timeout, dnsTimeout                              time.Duration
}

func parseFlags(args []string, stderr io.Writer) (*options, []string, error) {
	o := &options{}
	fs := flag.NewFlagSet("net-scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, `net-scan — fast network scanner

Usage:
  net-scan [targets...] [flags]

Targets: CIDR (10.0.0.0/24), ranges (192.168.1.10-200, 10.0.0.1-10.0.1.255),
IPs, hostnames, comma lists. No target = the default interface's subnet.

Flags:
`)
		fs.PrintDefaults()
	}
	fs.StringVarP(&o.file, "file", "f", "", "read targets from file (one per line, # comments)")
	fs.StringVarP(&o.iface, "iface", "I", "", "network interface to scan from (default: default route)")
	fs.BoolVar(&o.listIfaces, "list-ifaces", false, "list interfaces and exit")
	fs.StringVarP(&o.portSpec, "ports", "p", "", "ports to scan, e.g. 22,80,1000-2000 (default: common LAN ports)")
	fs.IntVar(&o.topPorts, "top-ports", 0, fmt.Sprintf("scan the N most common ports (max %d)", ports.MaxTop))
	fs.BoolVar(&o.noPorts, "no-ports", false, "skip port scanning")
	fs.StringVarP(&o.method, "method", "m", "auto", "discovery method: "+strings.Join(discover.MethodNames, "|"))
	fs.StringVarP(&o.format, "output", "o", "", "headless output: "+strings.Join(output.Formats, "|")+" (default: TUI on a terminal, table otherwise)")
	fs.BoolVar(&o.all, "all", false, "include dead hosts in headless output")
	fs.BoolVarP(&o.interactive, "interactive", "i", false, "force the TUI")
	fs.DurationVar(&o.timeout, "timeout", 0, "TCP connect timeout (default 300ms on the local subnet, 1s routed)")
	fs.DurationVar(&o.dnsTimeout, "dns-timeout", 500*time.Millisecond, "reverse DNS / mDNS timeout")
	fs.IntVar(&o.retries, "retries", discover.DefaultSweep.Retries, "discovery retries for silent hosts")
	fs.IntVar(&o.rate, "rate", discover.DefaultSweep.Rate, "max probe packets per second (0 = unlimited)")
	fs.IntVarP(&o.concurrency, "concurrency", "c", 1024, "max simultaneous connections")
	fs.CountVarP(&o.verbose, "verbose", "v", "log to stderr (-vv for debug)")
	fs.StringVar(&o.debugFile, "debug-file", "", "write debug logs to file")
	fs.BoolVar(&o.showVer, "version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(stderr, "net-scan: %v\nRun 'net-scan --help' for usage.\n", err)
		}
		return nil, nil, err
	}
	return o, fs.Args(), nil
}

func run(args []string, stdout, stderr io.Writer) int {
	o, specs, err := parseFlags(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if o.showVer {
		fmt.Fprintln(stdout, "net-scan", version)
		return exitOK
	}
	if o.listIfaces {
		return listIfaces(stdout, stderr)
	}
	usage := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "net-scan: "+format+"\n", a...)
		return exitUsage
	}

	tuiMode := o.interactive || (o.format == "" && stdout == os.Stdout && isatty.IsTerminal(os.Stdout.Fd()))
	format := o.format
	if format == "" {
		format = "table"
	}
	if _, err := output.New(format, io.Discard, false); err != nil {
		return usage("%v", err)
	}

	// Logging: TUI → log pane (+file), headless → stderr when -v (+file).
	logs := tui.NewLogBuffer(200)
	logger, closeLog, err := setupLogging(o, tuiMode, logs, stderr)
	if err != nil {
		return usage("%v", err)
	}
	defer closeLog()
	slog.SetDefault(logger)

	ifc, err := pickIface(o.iface)
	if err != nil {
		fmt.Fprintln(stderr, "net-scan:", err)
		return exitError
	}

	if o.file != "" {
		f, err := os.Open(o.file)
		if err != nil {
			return usage("%v", err)
		}
		more, err := target.ReadSpecs(f)
		f.Close()
		if err != nil {
			return usage("%s: %v", o.file, err)
		}
		specs = append(specs, more...)
	}
	label := strings.Join(specs, ",")
	if len(specs) == 0 {
		label = ifc.ScanPrefix().String()
		specs = []string{label}
	}
	lookup := func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	}
	targets, err := target.Parse(context.Background(), specs, lookup)
	if err != nil {
		return usage("%v", err)
	}

	portList, err := choosePorts(o)
	if err != nil {
		return usage("%v", err)
	}

	tcpTimeout := func(a netip.Addr) time.Duration {
		switch {
		case o.timeout > 0:
			return o.timeout
		case ifc.Contains(a) || a.IsLoopback():
			return 300 * time.Millisecond
		default:
			return time.Second
		}
	}
	sweep := discover.DefaultSweep
	sweep.Rate, sweep.Retries = o.rate, o.retries
	setup, err := discover.Build(discover.Options{
		Iface: ifc, Method: o.method, Sweep: sweep, TCPTimeout: tcpTimeout, Concurrency: o.concurrency,
	})
	if err != nil {
		return usage("%v", err)
	}
	defer setup.Close()
	slog.Info("scan configured", "targets", len(targets), "iface", ifc.Name, "mode", setup.Mode, "method", o.method, "ports", len(portList))

	eng := engine.New(engine.Config{
		Discoverer: setup.Discoverer,
		Resolvers:  []engine.Resolver{resolve.NewDNS(o.dnsTimeout), resolve.NewMDNS(o.dnsTimeout)},
		Ports:      portscan.New(o.concurrency, tcpTimeout),
		PortList:   portList,
		MACLookup:  setup.MACLookup,
		Vendor:     oui.Lookup,
	})

	if tuiMode {
		return runTUI(tui.Config{
			Scanner: eng, Targets: targets, TargetLabel: label, Iface: ifc.Name,
			Mode: string(setup.Mode), Hint: setup.Hint, Logs: logs, Clipboard: copyToClipboard,
		}, stderr)
	}
	if setup.Hint != "" {
		fmt.Fprintln(stderr, "note:", setup.Hint)
	}
	return runHeadless(eng, targets, format, o.all, stdout, stderr)
}

func choosePorts(o *options) ([]int, error) {
	switch {
	case o.noPorts:
		return nil, nil
	case o.portSpec != "":
		return ports.Parse(o.portSpec)
	case o.topPorts > 0:
		return ports.Top(o.topPorts), nil
	}
	return ports.Default, nil
}

func pickIface(name string) (netif.Iface, error) {
	if name != "" {
		return netif.ByName(name)
	}
	return netif.Default()
}

func listIfaces(stdout, stderr io.Writer) int {
	list, err := netif.List()
	if err != nil {
		fmt.Fprintln(stderr, "net-scan:", err)
		return exitError
	}
	def, _ := netif.Default()
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "\tNAME\tADDRESS\tSUBNET\tMAC\tSTATE")
	for _, i := range list {
		mark, state := "", "up"
		if i.Name == def.Name && i.Addr == def.Addr {
			mark = "*"
		}
		if !i.Up {
			state = "down"
		}
		if i.Loopback {
			state += ",loopback"
		}
		mac := i.MAC.String()
		if mac == "" {
			mac = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", mark, i.Name, i.Addr, i.Prefix, mac, state)
	}
	tw.Flush()
	return exitOK
}

func setupLogging(o *options, tuiMode bool, pane io.Writer, stderr io.Writer) (*slog.Logger, func(), error) {
	level := slog.LevelWarn
	switch {
	case o.verbose == 1:
		level = slog.LevelInfo
	case o.verbose >= 2:
		level = slog.LevelDebug
	}
	var handlers []slog.Handler
	closeFn := func() {}
	switch {
	case tuiMode:
		handlers = append(handlers, slog.NewTextHandler(pane, &slog.HandlerOptions{Level: min(level, slog.LevelInfo)}))
	case o.verbose > 0:
		handlers = append(handlers, slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))
	}
	if o.debugFile != "" {
		f, err := os.OpenFile(o.debugFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return nil, nil, err
		}
		closeFn = func() { f.Close() }
		handlers = append(handlers, slog.NewTextHandler(f, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return slog.New(fanout(handlers)), closeFn, nil
}

func runTUI(cfg tui.Config, stderr io.Writer) int {
	p := tea.NewProgram(tui.New(cfg), tea.WithAltScreen())
	if _, err := p.Run(); err != nil {
		fmt.Fprintln(stderr, "net-scan:", err)
		return exitError
	}
	return exitOK
}

func copyToClipboard(s string) error {
	if err := clipboard.WriteAll(s); err == nil {
		return nil
	}
	termenv.DefaultOutput().Copy(s) // OSC 52: works over SSH in most terminals
	return nil
}

func runHeadless(eng *engine.Engine, targets []netip.Addr, format string, all bool, stdout, stderr io.Writer) int {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigs)
	go func() {
		<-sigs
		fmt.Fprintln(stderr, "\ninterrupted: finishing in-flight probes (Ctrl+C again to quit now)")
		cancel()
		<-sigs
		os.Exit(exitInterrupted)
	}()

	w, _ := output.New(format, stdout, all)
	showProgress := stderr == os.Stderr && isatty.IsTerminal(os.Stderr.Fd())
	code := exitOK
	for ev := range eng.Run(ctx, targets) {
		switch e := ev.(type) {
		case model.HostUpdate:
			if e.Host.Final {
				if err := w.Host(e.Host); err != nil {
					fmt.Fprintln(stderr, "net-scan:", err)
					code = exitError
				}
			}
		case model.Progress:
			if showProgress {
				fmt.Fprintf(stderr, "\r\033[K%d/%d probed, %d alive", e.Probed, e.Total, e.Alive)
			}
		case model.Done:
			if showProgress {
				fmt.Fprint(stderr, "\r\033[K")
			}
			if e.Err != nil {
				code = exitInterrupted
				if !errors.Is(e.Err, context.Canceled) {
					fmt.Fprintln(stderr, "net-scan:", e.Err)
					code = exitError
				}
			}
			slog.Info("scan done", "elapsed", e.Elapsed)
		}
	}
	if err := w.Close(); err != nil {
		fmt.Fprintln(stderr, "net-scan:", err)
		return exitError
	}
	return code
}
