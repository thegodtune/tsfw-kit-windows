package dnsguard

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// The downloaded lists, as on Linux (components/dns-guard/update.py there).
var sourceURLs = map[string]string{
	"ut1":         "https://dsi.ut-capitole.fr/blacklists/download/redirector.tar.gz",
	"doh-domains": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-onlydomains.txt",
	"bypass":      "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-vpn-proxy-bypass-onlydomains.txt",
	"doh-ips":     "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/ips/doh.txt",
}

// A download smaller than this is taken as broken and the last good copy kept.
var sourceMinimum = map[string]int{"ut1": 50000, "doh-domains": 1000, "bypass": 5000, "doh-ips": 300}

// UpdateInterval is how often the lists are refreshed.
const UpdateInterval = 24 * time.Hour

func download(url string) ([]byte, error) {
	c := &http.Client{Timeout: 2 * time.Minute}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "dns-guard")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 200<<20))
}

// ut1Domains reads redirector/domains straight from the archive.
func ut1Domains(data []byte) ([]byte, error) {
	z, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	t := tar.NewReader(z)
	for {
		h, err := t.Next()
		if err != nil {
			return nil, err
		}
		if strings.TrimPrefix(h.Name, "./") == "redirector/domains" {
			return io.ReadAll(io.LimitReader(t, 100<<20))
		}
	}
}

func lines(data []byte) []string {
	seen := map[string]bool{}
	for _, l := range strings.Split(string(data), "\n") {
		l = strings.ToLower(strings.TrimSpace(l))
		if l != "" && !strings.HasPrefix(l, "#") {
			seen[l] = true
		}
	}
	out := make([]string, 0, len(seen))
	for l := range seen {
		out = append(out, l)
	}
	sort.Strings(out)
	return out
}

func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Update downloads each list into dir/source-NAME.txt. A list that fails to
// download, or comes back suspiciously small, keeps its last good copy.
// It reports whether anything changed.
func Update(dir string, log func(string, ...any)) (bool, error) {
	changed := false
	var errs []error
	for _, name := range []string{"ut1", "doh-domains", "bypass", "doh-ips"} {
		data, err := download(sourceURLs[name])
		if err == nil && name == "ut1" {
			data, err = ut1Domains(data)
		}
		var items []string
		if err == nil {
			items = lines(data)
			if len(items) < sourceMinimum[name] {
				err = fmt.Errorf("only %d entries", len(items))
			}
		}
		if err != nil {
			log("%s: download failed (%v); using last good copy", name, err)
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		path := filepath.Join(dir, "source-"+name+".txt")
		text := []byte(strings.Join(items, "\n") + "\n")
		if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, text) {
			continue
		}
		if err := writeAtomic(path, text); err != nil {
			return changed, err
		}
		log("%s: %d entries", name, len(items))
		changed = true
	}
	return changed, errors.Join(errs...)
}
