package main

import (
	"bytes"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"testing"
)

func runCLI(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestUsageErrors(t *testing.T) {
	cases := [][]string{
		{"-p", "0-10", "127.0.0.1"},
		{"-o", "xml", "127.0.0.1"},
		{"--method", "smoke-signals", "127.0.0.1"},
		{"fe80::1"},
		{"--no-such-flag"},
	}
	for _, args := range cases {
		code, _, stderr := runCLI(args...)
		if code != exitUsage || stderr == "" {
			t.Errorf("%v: code=%d stderr=%q, want usage error", args, code, stderr)
		}
	}
}

func TestVersion(t *testing.T) {
	code, out, _ := runCLI("--version")
	if code != 0 || !strings.HasPrefix(out, "net-scan ") {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestListIfaces(t *testing.T) {
	code, out, _ := runCLI("--list-ifaces")
	if code != 0 || !strings.Contains(out, "127.0.0.1") {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestHeadlessLoopbackScan(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: real scan of loopback")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)

	code, out, stderr := runCLI("127.0.0.1", "-o", "json", "--method", "tcp", "-p", port, "--retries", "0")
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, stderr)
	}
	var hosts []struct {
		IP     string `json:"ip"`
		Status string `json:"status"`
		Ports  []struct {
			Port int `json:"port"`
		} `json:"ports"`
	}
	if err := json.Unmarshal([]byte(out), &hosts); err != nil {
		t.Fatalf("bad json %q: %v", out, err)
	}
	if len(hosts) != 1 || hosts[0].IP != "127.0.0.1" || hosts[0].Status != "alive" ||
		len(hosts[0].Ports) != 1 || strconv.Itoa(hosts[0].Ports[0].Port) != port {
		t.Fatalf("hosts = %+v", hosts)
	}
}
