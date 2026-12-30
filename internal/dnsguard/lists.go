// Package dnsguard is dns-guard for Windows: the machine's DNS server. It
// answers from Cloudflare Families (which blocks adult sites) and refuses the
// names on its block lists: web proxies and anonymizers (UT1's redirector
// list), encrypted-DNS servers and VPN/proxy services (HaGeZi's lists), the
// kit's own extras (cloud browsers) and the social media chosen at install.
// The same lists, and the same rules, as dns-guard on Linux.
package dnsguard

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Files under the config folder. source-*.txt are the downloaded lists (seeded
// from the kit's snapshots, refreshed daily); the rest are the kit's own.
const (
	AllowFile  = "allow.txt"
	ExtraFile  = "extra-block.txt"
	SocialFile = "social-block.txt"
)

// Sources are the downloaded lists, by the name of their file (source-NAME.txt).
var Sources = []string{"ut1", "doh-domains", "bypass"}

var domainRE = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

// readList reads one name per line, skipping blanks and comments.
func readList(path string) (map[string]bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]bool{}
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 64*1024), 1024*1024)
	for s.Scan() {
		l := strings.ToLower(strings.TrimSpace(s.Text()))
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		out[l] = true
	}
	return out, s.Err()
}

// Lists is what dns-guard blocks and what it never blocks.
type Lists struct {
	block map[string]bool
	allow map[string]bool
}

// LoadLists reads the config folder. A missing optional file is fine; a
// missing downloaded list is skipped (the kit seeds them all at install).
func LoadLists(dir string) (*Lists, error) {
	l := &Lists{block: map[string]bool{}, allow: map[string]bool{}}
	if a, err := readList(filepath.Join(dir, AllowFile)); err == nil {
		l.allow = a
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	files := []string{ExtraFile, SocialFile}
	for _, s := range Sources {
		files = append(files, "source-"+s+".txt")
	}
	for _, f := range files {
		names, err := readList(filepath.Join(dir, f))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for n := range names {
			if len(n) >= 4 && len(n) <= 253 && domainRE.MatchString(n) {
				l.block[n] = true
			}
		}
	}
	return l, nil
}

// Size is how many names are blocked (each with its subdomains).
func (l *Lists) Size() int { return len(l.block) }

// Blocked reports whether name, or a domain it's under, is blocked. An
// allowed name (or one under it) is never blocked, even under a blocked
// parent: family.cloudflare-dns.com resolves although cloudflare-dns.com is
// an encrypted-DNS provider. The most specific rule wins, as in dnsmasq.
func (l *Lists) Blocked(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for d := name; d != ""; {
		if l.allow[d] {
			return false
		}
		if l.block[d] {
			return true
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			break
		}
		d = d[i+1:]
	}
	return false
}
