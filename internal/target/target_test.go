package target

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

func equal(a, b []netip.Addr) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func noLookup(context.Context, string) ([]netip.Addr, error) {
	return nil, errors.New("lookup not expected")
}

func TestParse(t *testing.T) {
	tests := []struct {
		name  string
		specs []string
		want  []netip.Addr
	}{
		{"single ip", []string{"10.0.0.5"}, addrs("10.0.0.5")},
		{"cidr skips network and broadcast", []string{"192.168.1.0/30"}, addrs("192.168.1.1", "192.168.1.2")},
		{"cidr host bits are masked", []string{"192.168.1.77/30"}, addrs("192.168.1.77", "192.168.1.78")},
		{"slash 31 keeps both", []string{"10.0.0.0/31"}, addrs("10.0.0.0", "10.0.0.1")},
		{"slash 32", []string{"10.0.0.9/32"}, addrs("10.0.0.9")},
		{"last octet range", []string{"192.168.1.10-12"}, addrs("192.168.1.10", "192.168.1.11", "192.168.1.12")},
		{"full range across octets", []string{"10.0.0.254-10.0.1.1"}, addrs("10.0.0.254", "10.0.0.255", "10.0.1.0", "10.0.1.1")},
		{"comma list dedup and sorted", []string{"10.0.0.3,10.0.0.1", "10.0.0.3"}, addrs("10.0.0.1", "10.0.0.3")},
		{"whitespace tolerated", []string{" 10.0.0.1 , 10.0.0.2 "}, addrs("10.0.0.1", "10.0.0.2")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Parse(context.Background(), tt.specs, noLookup)
			if err != nil {
				t.Fatalf("Parse(%v) error: %v", tt.specs, err)
			}
			if !equal(got, tt.want) {
				t.Fatalf("Parse(%v) = %v, want %v", tt.specs, got, tt.want)
			}
		})
	}
}

func TestParseHostname(t *testing.T) {
	lookup := func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "printer.lan" {
			t.Fatalf("unexpected lookup %q", host)
		}
		return addrs("fe80::1", "192.168.1.50"), nil
	}
	got, err := Parse(context.Background(), []string{"printer.lan"}, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if !equal(got, addrs("192.168.1.50")) {
		t.Fatalf("got %v, want only the IPv4 address", got)
	}
}

func TestParseErrors(t *testing.T) {
	failing := func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("nxdomain") }
	tests := []struct {
		name string
		spec string
	}{
		{"ipv6 rejected", "fe80::1"},
		{"ipv6 cidr rejected", "2001:db8::/64"},
		{"reversed range", "10.0.0.9-3"},
		{"octet out of range", "10.0.0.1-300"},
		{"bad cidr", "10.0.0.0/33"},
		{"unresolvable host", "nope.invalid"},
		{"too many hosts", "10.0.0.0/8"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Parse(context.Background(), []string{tt.spec}, failing); err == nil {
				t.Fatalf("Parse(%q) expected error", tt.spec)
			}
		})
	}
}

func TestParseEmpty(t *testing.T) {
	if _, err := Parse(context.Background(), nil, noLookup); err == nil {
		t.Fatal("expected error for no targets")
	}
}

func TestReadSpecs(t *testing.T) {
	in := "# office\n10.0.0.1\n\n  10.0.0.0/30  # tail comment\nhost.lan\n"
	got, err := ReadSpecs(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.0.0.1", "10.0.0.0/30", "host.lan"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("ReadSpecs = %q, want %q", got, want)
	}
}

func BenchmarkParseSlash16(b *testing.B) {
	for i := 0; i < b.N; i++ {
		if _, err := Parse(context.Background(), []string{"10.20.0.0/16"}, noLookup); err != nil {
			b.Fatal(err)
		}
	}
}
