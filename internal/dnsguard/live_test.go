package dnsguard

import (
	"os"
	"testing"

	"github.com/miekg/dns"
)

// TestLive asks Families for real (DNSGUARD_LIVE=1): encrypted first, then
// plain, and a blocked name through Answer.
func TestLive(t *testing.T) {
	if os.Getenv("DNSGUARD_LIVE") == "" {
		t.Skip("set DNSGUARD_LIVE=1 to ask Cloudflare Families")
	}
	u := NewUpstream()
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	if r, err := u.ExchangeDoH(q); err != nil || len(r.Answer) == 0 {
		t.Fatalf("DoH: %v %v", err, r)
	}
	if r, err := u.ExchangePlain(q); err != nil || len(r.Answer) == 0 {
		t.Fatalf("plain: %v %v", err, r)
	}
	l := &Lists{block: map[string]bool{"proxy-site.com": true}, allow: map[string]bool{}}
	s := NewServer(l, u)
	b := new(dns.Msg)
	b.SetQuestion("www.proxy-site.com.", dns.TypeA)
	if r := s.Answer(b); r.Rcode != dns.RcodeNameError {
		t.Fatalf("blocked name answered: %v", r)
	}
	if r := s.Answer(q); r.Rcode != dns.RcodeSuccess || u.Mode() != "encrypted" {
		t.Fatalf("example.com: rcode %d, mode %q", r.Rcode, u.Mode())
	}
	if r := s.Answer(q); r.Rcode != dns.RcodeSuccess {
		t.Fatalf("cached answer: %v", r)
	}
}
