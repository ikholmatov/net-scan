package ports

import (
	"slices"
	"testing"
)

func TestParse(t *testing.T) {
	tests := []struct {
		spec string
		want []int
	}{
		{"22", []int{22}},
		{"80,22,443", []int{22, 80, 443}},
		{"1000-1003", []int{1000, 1001, 1002, 1003}},
		{"22, 20-23 ,22", []int{20, 21, 22, 23}},
	}
	for _, tt := range tests {
		got, err := Parse(tt.spec)
		if err != nil {
			t.Fatalf("Parse(%q) error: %v", tt.spec, err)
		}
		if !slices.Equal(got, tt.want) {
			t.Fatalf("Parse(%q) = %v, want %v", tt.spec, got, tt.want)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for _, spec := range []string{"", "0", "65536", "abc", "30-20", "1-", ",,"} {
		if _, err := Parse(spec); err == nil {
			t.Errorf("Parse(%q) expected error", spec)
		}
	}
}

func TestDefaultIsSortedLANList(t *testing.T) {
	if !slices.IsSorted(Default) {
		t.Fatal("Default must be sorted")
	}
	for _, p := range []int{22, 80, 443, 445, 3389} {
		if !slices.Contains(Default, p) {
			t.Errorf("Default missing %d", p)
		}
	}
}

func TestTop(t *testing.T) {
	top3 := Top(3)
	if len(top3) != 3 {
		t.Fatalf("Top(3) len = %d", len(top3))
	}
	if !slices.IsSorted(top3) {
		t.Fatal("Top result must be sorted for scanning")
	}
	if !slices.Contains(top3, 80) {
		t.Fatalf("Top(3) = %v; 80 must be among the most common", top3)
	}
	if all := Top(1_000_000); len(all) != MaxTop {
		t.Fatalf("Top(huge) len = %d, want %d", len(all), MaxTop)
	}
	if MaxTop < 100 {
		t.Fatalf("ranking should hold at least 100 ports, has %d", MaxTop)
	}
}

func TestRankingHasNoDuplicates(t *testing.T) {
	all := Top(MaxTop)
	if len(slices.Compact(slices.Clone(all))) != len(all) {
		t.Fatal("ranking contains duplicate ports")
	}
	for _, p := range all {
		if Name(p) == "" {
			t.Errorf("ranked port %d has no service name", p)
		}
	}
}

func TestName(t *testing.T) {
	cases := map[int]string{22: "ssh", 80: "http", 445: "smb", 3389: "rdp", 65000: ""}
	for port, want := range cases {
		if got := Name(port); got != want {
			t.Errorf("Name(%d) = %q, want %q", port, got, want)
		}
	}
}

func TestLabel(t *testing.T) {
	if got := Label(22); got != "22/ssh" {
		t.Fatalf("Label(22) = %q", got)
	}
	if got := Label(65000); got != "65000" {
		t.Fatalf("Label(65000) = %q", got)
	}
}
