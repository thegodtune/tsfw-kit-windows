package dnsguard

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// Address is where dns-guard listens; Windows' DNS is locked to it by policy.
// 127.0.0.2 rather than 127.0.0.1, as on Linux: nothing else expects it.
// AddressV6 is for the network adapters' IPv6 DNS setting, so no lookup goes
// around it over IPv6.
const (
	Address   = "127.0.0.2:53"
	AddressV6 = "[::1]:53"
)

// alwaysBlocked are refused whatever the lists say. use-application-dns.net
// is Firefox's canary: no answer tells it not to switch on its own encrypted
// DNS (its policy already forbids that; this covers a Firefox without it).
var alwaysBlocked = []string{"use-application-dns.net"}

const (
	cacheMax = 20000
	minTTL   = 30
	maxTTL   = 3600
)

type cacheEntry struct {
	msg     *dns.Msg
	stored  time.Time
	expires time.Time
}

// Server answers DNS for this machine.
type Server struct {
	lists    atomic.Pointer[Lists]
	upstream *Upstream

	mu    sync.Mutex
	cache map[string]cacheEntry

	servers []*dns.Server
	Log     func(format string, args ...any)
}

func NewServer(l *Lists, u *Upstream) *Server {
	s := &Server{upstream: u, cache: map[string]cacheEntry{}, Log: func(string, ...any) {}}
	s.SetLists(l)
	return s
}

// SetLists swaps in new lists (after a refresh) and empties the cache, so a
// newly blocked name stops resolving at once.
func (s *Server) SetLists(l *Lists) {
	for _, n := range alwaysBlocked {
		l.block[n] = true
	}
	s.lists.Store(l)
	s.mu.Lock()
	s.cache = map[string]cacheEntry{}
	s.mu.Unlock()
}

func (s *Server) Lists() *Lists { return s.lists.Load() }

// Start listens on UDP and TCP at each address. It returns once all are
// listening, or the first error.
func (s *Server) Start(addrs ...string) error {
	for _, a := range addrs {
		if err := s.start(a); err != nil {
			s.Stop()
			return err
		}
	}
	return nil
}

func (s *Server) start(addr string) error {
	errs := make(chan error, 2)
	for _, n := range []string{"udp", "tcp"} {
		started := make(chan struct{})
		srv := &dns.Server{Addr: addr, Net: n, Handler: s, NotifyStartedFunc: func() { close(started) }}
		s.servers = append(s.servers, srv)
		go func() { errs <- srv.ListenAndServe() }()
		select {
		case <-started:
		case err := <-errs:
			return fmt.Errorf("%s %s: %w", n, addr, err)
		}
	}
	return nil
}

func (s *Server) Stop() {
	for _, srv := range s.servers {
		_ = srv.Shutdown()
	}
	s.servers = nil
}

func (s *Server) ServeDNS(w dns.ResponseWriter, q *dns.Msg) {
	r := s.Answer(q)
	_ = w.WriteMsg(r)
}

// Answer is the reply to q: refused (NXDOMAIN) if blocked, else Families'
// answer, from the cache while it's fresh.
func (s *Server) Answer(q *dns.Msg) *dns.Msg {
	if len(q.Question) != 1 {
		r := new(dns.Msg)
		r.SetRcode(q, dns.RcodeFormatError)
		return r
	}
	qq := q.Question[0]
	if s.Lists().Blocked(qq.Name) {
		r := new(dns.Msg)
		r.SetRcode(q, dns.RcodeNameError)
		r.RecursionAvailable = true
		return r
	}
	key := strings.ToLower(qq.Name) + "|" + dns.TypeToString[qq.Qtype] + "|" + dns.ClassToString[qq.Qclass]
	now := time.Now()
	s.mu.Lock()
	e, ok := s.cache[key]
	s.mu.Unlock()
	if ok && now.Before(e.expires) {
		r := e.msg.Copy()
		r.Id = q.Id
		age := uint32(now.Sub(e.stored) / time.Second)
		for _, rr := range records(r) {
			if h := rr.Header(); h.Rrtype != dns.TypeOPT {
				if h.Ttl > age {
					h.Ttl -= age
				} else {
					h.Ttl = 1
				}
			}
		}
		return r
	}
	up := q.Copy()
	up.RecursionDesired = true
	r, err := s.upstream.Exchange(up)
	if err != nil {
		s.Log("upstream: %v", err)
		f := new(dns.Msg)
		f.SetRcode(q, dns.RcodeServerFailure)
		return f
	}
	r.Id = q.Id
	if r.Rcode == dns.RcodeSuccess || r.Rcode == dns.RcodeNameError {
		s.mu.Lock()
		if len(s.cache) >= cacheMax {
			s.cache = map[string]cacheEntry{}
		}
		s.cache[key] = cacheEntry{msg: r.Copy(), stored: now, expires: now.Add(time.Duration(ttlOf(r)) * time.Second)}
		s.mu.Unlock()
	}
	return r
}

// ttlOf is how long an answer may be cached: its smallest TTL, kept between
// minTTL and maxTTL.
func ttlOf(m *dns.Msg) uint32 {
	t := uint32(maxTTL)
	for _, rr := range records(m) {
		if h := rr.Header(); h.Rrtype != dns.TypeOPT && h.Ttl < t {
			t = h.Ttl
		}
	}
	if t < minTTL {
		t = minTTL
	}
	return t
}

// records is every record in m's three sections, in a new slice.
func records(m *dns.Msg) []dns.RR {
	out := make([]dns.RR, 0, len(m.Answer)+len(m.Ns)+len(m.Extra))
	return append(append(append(out, m.Answer...), m.Ns...), m.Extra...)
}
