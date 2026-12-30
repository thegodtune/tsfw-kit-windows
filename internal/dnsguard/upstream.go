package dnsguard

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Cloudflare Families: the only upstream dns-guard ever uses.
var (
	FamiliesV4   = []string{"1.1.1.3", "1.0.0.3"}
	FamiliesV6   = []string{"2606:4700:4700::1113", "2606:4700:4700::1003"}
	FamiliesName = "family.cloudflare-dns.com"
	familiesURL  = "https://" + FamiliesName + "/dns-query"
)

// retryEncrypted is how long dns-guard stays on plain DNS after encrypted DNS
// failed before trying it again (Linux's dns-guard-upstream checks every 30s).
const retryEncrypted = 30 * time.Second

// Upstream asks Families over HTTPS (DoH; Cloudflare's certificate checked,
// so nothing between here and Cloudflare can change the answers), and only
// while that can't get out asks Families' plain addresses directly.
type Upstream struct {
	doh   *http.Client
	plain *dns.Client

	mu           sync.Mutex
	plainUntil   time.Time
	lastMode     string
	OnModeChange func(mode string)
}

func NewUpstream() *Upstream {
	d := &net.Dialer{Timeout: 3 * time.Second}
	// Always Families' own addresses: the name is never looked up, so the
	// connection can't be pointed anywhere else.
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		var last error
		for _, a := range FamiliesV4 {
			c, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(a, "443"))
			if err == nil {
				return c, nil
			}
			last = err
		}
		return nil, last
	}
	tr := &http.Transport{
		DialContext:         dial,
		TLSClientConfig:     &tls.Config{ServerName: FamiliesName, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        4,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 4 * time.Second,
		Proxy:               nil, // never through a proxy
	}
	return &Upstream{
		doh:   &http.Client{Transport: tr, Timeout: 5 * time.Second},
		plain: &dns.Client{Net: "udp", Timeout: 2 * time.Second},
	}
}

// Mode is "encrypted" or "plain": how the last answer was fetched.
func (u *Upstream) Mode() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.lastMode
}

func (u *Upstream) setMode(m string) {
	u.mu.Lock()
	changed := m != u.lastMode
	u.lastMode = m
	cb := u.OnModeChange
	u.mu.Unlock()
	if changed && cb != nil {
		cb(m)
	}
}

// Exchange sends q to Families and returns its answer.
func (u *Upstream) Exchange(q *dns.Msg) (*dns.Msg, error) {
	u.mu.Lock()
	tryDoH := time.Now().After(u.plainUntil)
	u.mu.Unlock()
	if tryDoH {
		r, err := u.ExchangeDoH(q)
		if err == nil {
			u.setMode("encrypted")
			return r, nil
		}
		u.mu.Lock()
		u.plainUntil = time.Now().Add(retryEncrypted)
		u.mu.Unlock()
	}
	r, err := u.ExchangePlain(q)
	if err == nil {
		u.setMode("plain")
	}
	return r, err
}

// ExchangeDoH asks Families over HTTPS (RFC 8484).
func (u *Upstream) ExchangeDoH(q *dns.Msg) (*dns.Msg, error) {
	m := q.Copy()
	m.Id = 0 // RFC 8484: 0, so answers cache well
	wire, err := m.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, familiesURL, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := u.doh.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, err
	}
	r := new(dns.Msg)
	if err := r.Unpack(body); err != nil {
		return nil, err
	}
	r.Id = q.Id
	return r, nil
}

// ExchangePlain asks Families' plain addresses (UDP, then TCP if truncated).
func (u *Upstream) ExchangePlain(q *dns.Msg) (*dns.Msg, error) {
	var last error = errors.New("no upstream")
	for _, a := range append(append([]string{}, FamiliesV4...), FamiliesV6...) {
		r, _, err := u.plain.Exchange(q, net.JoinHostPort(a, "53"))
		if err == nil && r.Truncated {
			tcp := &dns.Client{Net: "tcp", Timeout: 3 * time.Second}
			r, _, err = tcp.Exchange(q, net.JoinHostPort(a, "53"))
		}
		if err == nil && r.Rcode != dns.RcodeServerFailure {
			return r, nil
		}
		if err != nil {
			last = err
		} else {
			last = fmt.Errorf("SERVFAIL from %s", a)
		}
	}
	return nil, last
}
