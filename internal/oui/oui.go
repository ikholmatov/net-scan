// Package oui maps MAC addresses to hardware vendors using an embedded copy of
// the IEEE MA-L registry.
package oui

//go:generate go run ./gen oui.txt.gz

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
)

// Randomized is reported for locally administered (randomised/private) MACs.
const Randomized = "(randomized MAC)"

//go:embed oui.txt.gz
var data []byte

var (
	once  sync.Once
	table map[uint32]string
)

// Lookup returns the vendor for mac, Randomized for locally administered
// addresses, or "" when unknown. The table is decoded on first use.
func Lookup(mac net.HardwareAddr) string {
	if len(mac) < 3 {
		return ""
	}
	if mac[0]&0x02 != 0 {
		return Randomized
	}
	once.Do(load)
	return table[uint32(mac[0])<<16|uint32(mac[1])<<8|uint32(mac[2])]
}

func load() {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err == nil {
		table, err = parseTable(zr)
	}
	if err != nil {
		table = map[uint32]string{}
	}
}

func parseTable(r io.Reader) (map[uint32]string, error) {
	tbl := make(map[uint32]string, 48_000)
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		prefix, name, ok := strings.Cut(sc.Text(), "\t")
		if !ok || len(prefix) != 6 {
			continue
		}
		v, err := strconv.ParseUint(prefix, 16, 32)
		if err != nil {
			continue
		}
		tbl[uint32(v)] = name
	}
	return tbl, sc.Err()
}
