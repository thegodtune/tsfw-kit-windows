package torguard

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	onionoo = "https://onionoo.torproject.org/summary?type=relay&running=true"
	// RefreshInterval: how often the relay and site lists are fetched again.
	RefreshInterval = 6 * time.Hour
)

// SiteDomains: the Tor, Tails and Whonix download sites, blocked by address
// too, so a downloader with its own DNS can't fetch Tor from them.
var SiteDomains = []string{
	"torproject.org", "www.torproject.org", "dist.torproject.org",
	"archive.torproject.org", "gitlab.torproject.org", "support.torproject.org",
	"tb-manual.torproject.org", "community.torproject.org", "forum.torproject.org",
	"blog.torproject.org", "bridges.torproject.org", "check.torproject.org",
	"aus1.torproject.org", "aus2.torproject.org", "cdn.torproject.org",
	"deb.torproject.org", "tails.net", "www.tails.net", "download.tails.net",
	"whonix.org", "www.whonix.org", "download.whonix.org", "onionshare.org",
}

// SharedDomains: never block an address these share (onionoo serves the
// relay list; tor.eff.org shares eff.org's). Those stay blocked by name.
var SharedDomains = []string{"onionoo.torproject.org", "eff.org", "www.eff.org"}

// List is a cached address list (the same JSON as on Linux).
type List struct {
	V4 []string `json:"v4"`
	V6 []string `json:"v6"`
	At float64  `json:"at"`
}

// Prefixes is the list as single-address prefixes; bad entries skipped.
func (l List) Prefixes() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range append(append([]string{}, l.V4...), l.V6...) {
		if a, err := netip.ParseAddr(s); err == nil && !a.IsUnspecified() && !a.IsPrivate() && !a.IsLoopback() {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

// ReadList reads a cached list.
func ReadList(path string) (List, error) {
	var l List
	b, err := os.ReadFile(path)
	if err != nil {
		return l, err
	}
	err = json.Unmarshal(b, &l)
	return l, err
}

func writeList(path string, l List) error {
	l.At = float64(time.Now().Unix())
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func split(set map[string]bool) List {
	var l List
	for a := range set {
		if strings.Contains(a, ":") {
			l.V6 = append(l.V6, a)
		} else {
			l.V4 = append(l.V4, a)
		}
	}
	sort.Strings(l.V4)
	sort.Strings(l.V6)
	return l
}

// ParseOnionoo reads onionoo's relay summary.
func ParseOnionoo(r io.Reader) (List, error) {
	var data struct {
		Relays []struct {
			A []string `json:"a"`
		} `json:"relays"`
	}
	if err := json.NewDecoder(r).Decode(&data); err != nil {
		return List{}, err
	}
	set := map[string]bool{}
	for _, relay := range data.Relays {
		for _, a := range relay.A {
			a = strings.Trim(a, "[]")
			if ip, err := netip.ParseAddr(a); err == nil {
				set[ip.String()] = true
			}
		}
	}
	l := split(set)
	if len(l.V4) < 1000 {
		return l, fmt.Errorf("suspiciously small relay list (%d)", len(l.V4))
	}
	return l, nil
}

// FetchRelays downloads the running relays.
func FetchRelays() (List, error) {
	c := &http.Client{Timeout: time.Minute}
	req, _ := http.NewRequest(http.MethodGet, onionoo, nil)
	req.Header.Set("User-Agent", "tor-guard")
	resp, err := c.Do(req)
	if err != nil {
		return List{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return List{}, fmt.Errorf("onionoo: HTTP %d", resp.StatusCode)
	}
	return ParseOnionoo(io.LimitReader(resp.Body, 64<<20))
}

// resolve asks Cloudflare Families directly, past the hosts file (which
// points these names at 0.0.0.0) and dns-guard.
func resolve(name string) (map[string]bool, error) {
	out := map[string]bool{}
	c := &dns.Client{Timeout: 5 * time.Second}
	for _, t := range []uint16{dns.TypeA, dns.TypeAAAA} {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(name), t)
		var r *dns.Msg
		var err error
		for _, srv := range []string{"1.1.1.3", "1.0.0.3"} {
			if r, _, err = c.Exchange(m, net.JoinHostPort(srv, "53")); err == nil {
				break
			}
		}
		if err != nil {
			return nil, err
		}
		for _, rr := range r.Answer {
			switch v := rr.(type) {
			case *dns.A:
				out[v.A.String()] = true
			case *dns.AAAA:
				out[v.AAAA.String()] = true
			}
		}
	}
	delete(out, "0.0.0.0")
	delete(out, "::")
	return out, nil
}

// FetchSites resolves the download sites, minus any address a shared
// domain uses. A failed lookup of a shared domain fails the refresh rather
// than risk blocking a shared address.
func FetchSites() (List, error) {
	ips := map[string]bool{}
	for _, d := range SiteDomains {
		if r, err := resolve(d); err == nil {
			for a := range r {
				ips[a] = true
			}
		}
	}
	if len(ips) == 0 {
		return List{}, fmt.Errorf("no site addresses resolved")
	}
	for _, d := range SharedDomains {
		r, err := resolve(d)
		if err != nil {
			return List{}, fmt.Errorf("%s: %w", d, err)
		}
		for a := range r {
			delete(ips, a)
		}
	}
	return split(ips), nil
}

// Refresh fetches both lists into dir (relays.json, sites.json), keeping
// the last good copy of any that fails. It reports whether either changed.
func Refresh(dir string, log func(string, ...any)) bool {
	changed := false
	for _, f := range []struct {
		file  string
		fetch func() (List, error)
	}{{"relays.json", FetchRelays}, {"sites.json", FetchSites}} {
		l, err := f.fetch()
		if err != nil {
			log("%s: fetch failed (%v); using the cached copy", f.file, err)
			continue
		}
		path := filepath.Join(dir, f.file)
		old, _ := ReadList(path)
		if strings.Join(old.V4, ",")+strings.Join(old.V6, ",") == strings.Join(l.V4, ",")+strings.Join(l.V6, ",") {
			continue
		}
		if err := writeList(path, l); err != nil {
			log("%s: %v", f.file, err)
			continue
		}
		log("%s: %d IPv4 and %d IPv6 addresses", f.file, len(l.V4), len(l.V6))
		changed = true
	}
	return changed
}
