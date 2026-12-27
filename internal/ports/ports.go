// Package ports parses port specs and knows common port rankings and names.
package ports

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Default is the curated LAN port list scanned when -p is not given.
var Default = []int{21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 554, 631, 3306, 3389, 5432, 5900, 8000, 8080, 8443, 9100}

// ranked lists common TCP ports, most frequently open first. Hand-curated
// from general scanning experience (not copied from nmap-services).
var ranked = []int{
	80, 23, 443, 21, 22, 25, 3389, 110, 445, 139, 143, 53, 135, 3306, 8080, 1723,
	111, 995, 993, 5900, 1025, 587, 8888, 199, 1720, 465, 548, 113, 81, 6001, 10000,
	514, 5060, 179, 1026, 2000, 8443, 8000, 32768, 554, 26, 1433, 49152, 2001, 515,
	8008, 49154, 1027, 5666, 646, 5000, 5631, 631, 49153, 8081, 2049, 88, 79, 5800,
	106, 2121, 1110, 49155, 6000, 513, 990, 5357, 427, 49156, 543, 544, 5101, 144,
	7, 389, 8009, 3128, 444, 9999, 5009, 7070, 5190, 3000, 5432, 1900, 3986, 13,
	1029, 9, 5051, 6646, 49157, 1028, 873, 1755, 2717, 4899, 9100, 119, 37,
	6379, 27017, 9200, 1883, 5672, 11211, 62078, 8883, 5353, 9090,
}

// MaxTop is the largest meaningful --top-ports value.
var MaxTop = len(ranked)

var names = map[int]string{
	7: "echo", 9: "discard", 13: "daytime", 21: "ftp", 22: "ssh", 23: "telnet",
	25: "smtp", 26: "rsftp", 37: "time", 53: "dns", 79: "finger", 80: "http",
	81: "http-alt", 88: "kerberos", 106: "pop3pw", 110: "pop3", 111: "rpcbind",
	113: "ident", 119: "nntp", 135: "msrpc", 139: "netbios", 143: "imap",
	144: "news", 179: "bgp", 199: "smux", 389: "ldap", 427: "svrloc", 443: "https",
	444: "snpp", 445: "smb", 465: "smtps", 513: "rlogin", 514: "rsh", 515: "lpd",
	543: "klogin", 544: "kshell", 548: "afp", 554: "rtsp", 587: "submission",
	631: "ipp", 646: "ldp", 873: "rsync", 990: "ftps", 993: "imaps", 995: "pop3s",
	1025: "msrpc", 1026: "msrpc", 1027: "msrpc", 1028: "msrpc", 1029: "msrpc",
	1110: "nfsd-status", 1433: "mssql", 1720: "h323", 1723: "pptp", 1755: "mms",
	1883: "mqtt", 1900: "upnp", 2000: "sccp", 2001: "dc", 2049: "nfs", 2121: "ftp-alt",
	2717: "pn-requester", 3000: "http-dev", 3128: "squid", 3306: "mysql", 3389: "rdp",
	3986: "mapper-ws", 4899: "radmin", 5000: "upnp", 5009: "airport-admin",
	5051: "ida-agent", 5060: "sip", 5101: "talarian", 5190: "aim", 5353: "mdns",
	5357: "wsd", 5432: "postgres", 5631: "pcanywhere", 5666: "nrpe", 5672: "amqp",
	5800: "vnc-http", 5900: "vnc", 6000: "x11", 6001: "x11", 6379: "redis",
	6646: "mcafee", 7070: "realserver", 8000: "http-alt", 8008: "http-alt",
	8009: "ajp", 8080: "http-proxy", 8081: "http-alt", 8443: "https-alt",
	8883: "mqtts", 8888: "http-alt", 9090: "http-alt", 9100: "jetdirect",
	9200: "elasticsearch", 9999: "abyss", 10000: "webmin", 11211: "memcached",
	27017: "mongodb", 32768: "filenet", 49152: "msrpc", 49153: "msrpc",
	49154: "msrpc", 49155: "msrpc", 49156: "msrpc", 49157: "msrpc", 62078: "iphone-sync",
}

// Parse parses "22,80,1000-2000" into a sorted, deduplicated list.
func Parse(spec string) ([]int, error) {
	var out []int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := parsePort(lo)
		if err != nil {
			return nil, err
		}
		b := a
		if isRange {
			if b, err = parsePort(hi); err != nil {
				return nil, err
			}
			if b < a {
				return nil, fmt.Errorf("port range %q is reversed", part)
			}
		}
		for p := a; p <= b; p++ {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("empty port list")
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func parsePort(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return n, nil
}

// Top returns the n most common ports, sorted ascending.
func Top(n int) []int {
	n = min(max(n, 0), len(ranked))
	out := slices.Clone(ranked[:n])
	slices.Sort(out)
	return out
}

// Name returns a short service name, or "" if unknown.
func Name(port int) string { return names[port] }

// Label renders "22/ssh", or just "65000" for unknown ports.
func Label(port int) string {
	if n := names[port]; n != "" {
		return strconv.Itoa(port) + "/" + n
	}
	return strconv.Itoa(port)
}
