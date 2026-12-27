// Package target turns user-supplied target specs (CIDRs, ranges, IPs,
// hostnames) into a sorted, deduplicated list of IPv4 addresses.
package target

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// MaxHosts caps a single scan so a typo like /8 doesn't allocate 16M targets.
const MaxHosts = 1 << 20

// LookupFunc resolves a hostname to addresses. net.DefaultResolver.LookupNetIP
// adapted via Lookup matches this signature.
type LookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)

// Parse expands specs. Each spec may itself be a comma-separated list.
func Parse(ctx context.Context, specs []string, lookup LookupFunc) ([]netip.Addr, error) {
	seen := make(map[netip.Addr]struct{})
	var out []netip.Addr
	add := func(a netip.Addr) error {
		if _, ok := seen[a]; ok {
			return nil
		}
		if len(out) >= MaxHosts {
			return fmt.Errorf("too many targets (limit %d)", MaxHosts)
		}
		seen[a] = struct{}{}
		out = append(out, a)
		return nil
	}

	for _, spec := range specs {
		for _, item := range strings.Split(spec, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if err := expand(ctx, item, lookup, add); err != nil {
				return nil, fmt.Errorf("target %q: %w", item, err)
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no targets")
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out, nil
}

func expand(ctx context.Context, item string, lookup LookupFunc, add func(netip.Addr) error) error {
	switch {
	case strings.Contains(item, "/"):
		return expandPrefix(item, add)
	case strings.Contains(item, "-"):
		if start, end, ok, err := parseRange(item); ok {
			if err != nil {
				return err
			}
			return expandRange(start, end, add)
		}
	}
	if a, err := netip.ParseAddr(item); err == nil {
		if !a.Is4() {
			return errors.New("only IPv4 is supported")
		}
		return add(a)
	}
	if strings.Contains(item, ":") {
		return errors.New("only IPv4 is supported")
	}
	ips, err := lookup(ctx, item)
	if err != nil {
		return err
	}
	found := false
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.Is4() {
			found = true
			if err := add(ip); err != nil {
				return err
			}
		}
	}
	if !found {
		return errors.New("hostname has no IPv4 address")
	}
	return nil
}

func expandPrefix(item string, add func(netip.Addr) error) error {
	p, err := netip.ParsePrefix(item)
	if err != nil {
		return err
	}
	if !p.Addr().Is4() {
		return errors.New("only IPv4 is supported")
	}
	p = p.Masked()
	start := p.Addr()
	end := lastAddr(p)
	if p.Bits() <= 30 { // skip network and broadcast addresses
		start = start.Next()
		end = end.Prev()
	}
	return expandRange(start, end, add)
}

func lastAddr(p netip.Prefix) netip.Addr {
	v := u32(p.Addr()) | ^uint32(0)>>p.Bits()
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

func u32(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// parseRange recognises "a.b.c.d-e" and "a.b.c.d-w.x.y.z". ok=false means the
// item is not range-shaped (e.g. a hyphenated hostname).
func parseRange(item string) (start, end netip.Addr, ok bool, err error) {
	left, right, _ := strings.Cut(item, "-")
	start, perr := netip.ParseAddr(strings.TrimSpace(left))
	if perr != nil {
		return start, end, false, nil
	}
	right = strings.TrimSpace(right)
	if !start.Is4() {
		return start, end, true, errors.New("only IPv4 is supported")
	}
	if n, aerr := strconv.Atoi(right); aerr == nil {
		if n < 0 || n > 255 {
			return start, end, true, fmt.Errorf("octet %d out of range", n)
		}
		b := start.As4()
		b[3] = byte(n)
		end = netip.AddrFrom4(b)
	} else {
		end, err = netip.ParseAddr(right)
		if err != nil {
			return start, end, true, err
		}
		if !end.Is4() {
			return start, end, true, errors.New("only IPv4 is supported")
		}
	}
	if end.Less(start) {
		return start, end, true, errors.New("range end is before start")
	}
	return start, end, true, nil
}

func expandRange(start, end netip.Addr, add func(netip.Addr) error) error {
	if u32(end)-u32(start) >= MaxHosts {
		return fmt.Errorf("too many targets (limit %d)", MaxHosts)
	}
	for a := start; a.IsValid() && !end.Less(a); a = a.Next() {
		if err := add(a); err != nil {
			return err
		}
	}
	return nil
}

// ReadSpecs reads one spec per line, ignoring blank lines and # comments.
func ReadSpecs(r io.Reader) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out, sc.Err()
}
