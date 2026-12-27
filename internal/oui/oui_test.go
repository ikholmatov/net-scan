package oui

import (
	"net"
	"strings"
	"testing"
)

func mac(t *testing.T, s string) net.HardwareAddr {
	t.Helper()
	m, err := net.ParseMAC(s)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestParseTable(t *testing.T) {
	tbl, err := parseTable(strings.NewReader("000393\tApple, Inc.\nB827EB\tRaspberry Pi Foundation\n\nbad line\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := tbl[0x000393]; got != "Apple, Inc." {
		t.Fatalf("tbl[000393] = %q", got)
	}
	if len(tbl) != 2 {
		t.Fatalf("len = %d, want 2 (malformed lines skipped)", len(tbl))
	}
}

func TestLookupEmbedded(t *testing.T) {
	tests := map[string]string{
		"b8:27:eb:12:34:56": "Raspberry Pi Foundation",
		"00:03:93:aa:bb:cc": "Apple, Inc.",
	}
	for in, want := range tests {
		if got := Lookup(mac(t, in)); got != want {
			t.Errorf("Lookup(%s) = %q, want %q", in, got, want)
		}
	}
}

func TestLookupRandomizedMAC(t *testing.T) {
	// Locally administered bit (0x02) set: phones/laptops with MAC randomisation.
	if got := Lookup(mac(t, "a6:11:22:33:44:55")); got != Randomized {
		t.Fatalf("Lookup(random) = %q, want %q", got, Randomized)
	}
}

func TestLookupUnknownAndEmpty(t *testing.T) {
	if got := Lookup(nil); got != "" {
		t.Fatalf("Lookup(nil) = %q", got)
	}
	if got := Lookup(mac(t, "00:00:01:00:00:00")); got == Randomized {
		t.Fatal("universally administered MAC must not be reported as randomized")
	}
}

func BenchmarkLookup(b *testing.B) {
	m, _ := net.ParseMAC("b8:27:eb:12:34:56")
	Lookup(m) // load table outside the timer
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Lookup(m)
	}
}
