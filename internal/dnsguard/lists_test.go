package dnsguard

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBlocked(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("source-ut1.txt", "proxy-site.com\nbad..name\n")
	write("source-doh-domains.txt", "cloudflare-dns.com\n")
	write(ExtraFile, "# cloud browsers\nbrowserling.com\n")
	write(AllowFile, "family.cloudflare-dns.com\n")
	l, err := LoadLists(dir)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"proxy-site.com.":            true,
		"www.Proxy-Site.com":         true,
		"notproxy-site.com":          false,
		"cloudflare-dns.com":         true,
		"mozilla.cloudflare-dns.com": true,
		"family.cloudflare-dns.com":  false, // allowed under a blocked parent
		"browserling.com":            true,
		"example.com":                false,
	} {
		if got := l.Blocked(name); got != want {
			t.Errorf("Blocked(%q) = %v, want %v", name, got, want)
		}
	}
	if l.Size() != 3 {
		t.Errorf("Size() = %d, want 3 (the malformed name skipped)", l.Size())
	}
}
