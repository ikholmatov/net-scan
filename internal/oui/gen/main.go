// Command gen downloads the IEEE MA-L registry and writes a compact,
// gzipped "AABBCC\tVendor" table for embedding. Run via `go generate ./...`.
package main

import (
	"compress/gzip"
	"encoding/csv"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

const source = "https://standards-oui.ieee.org/oui/oui.csv"

func main() {
	out := "oui.txt.gz"
	if len(os.Args) > 1 {
		out = os.Args[1]
	}
	if err := run(out); err != nil {
		fmt.Fprintln(os.Stderr, "oui gen:", err)
		os.Exit(1)
	}
}

func run(out string) error {
	client := &http.Client{Timeout: 2 * time.Minute}
	req, err := http.NewRequest(http.MethodGet, source, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "net-scan-oui-gen/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", source, resp.Status)
	}

	rows, err := parse(resp.Body)
	if err != nil {
		return err
	}

	f, err := os.Create(out)
	if err != nil {
		return err
	}
	defer f.Close()
	zw, err := gzip.NewWriterLevel(f, gzip.BestCompression)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if _, err := fmt.Fprintf(zw, "%s\t%s\n", r[0], r[1]); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	fmt.Printf("wrote %d vendors to %s\n", len(rows), out)
	return nil
}

func parse(r io.Reader) ([][2]string, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	if _, err := cr.Read(); err != nil { // header
		return nil, err
	}
	seen := map[string]bool{}
	var rows [][2]string
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(rec) < 3 {
			continue
		}
		prefix := strings.ToUpper(strings.TrimSpace(rec[1]))
		name := strings.Join(strings.Fields(rec[2]), " ")
		if len(prefix) != 6 || name == "" || seen[prefix] {
			continue
		}
		seen[prefix] = true
		rows = append(rows, [2]string{prefix, name})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i][0] < rows[j][0] })
	return rows, nil
}
