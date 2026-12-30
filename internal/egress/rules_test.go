package egress

import (
	"net/netip"
	"testing"
)

// decide is what the rules do to a connection: the highest-weight match.
func decide(rules []Rule, to netip.Addr, port uint16, pr Proto) (permit bool, matched bool) {
	best := -1
	for i, r := range rules {
		if r.Remote.IsValid() && !r.Remote.Contains(to) {
			continue
		}
		if r.Port != 0 && r.Port != port {
			continue
		}
		if r.Proto != 0 && r.Proto != pr {
			continue
		}
		if best < 0 || r.Weight > rules[best].Weight {
			best = i
		}
	}
	if best < 0 {
		return true, false
	}
	return rules[best].Permit, true
}

func TestRules(t *testing.T) {
	doh := []netip.Prefix{netip.MustParsePrefix("1.1.1.0/24"), netip.MustParsePrefix("192.168.1.1/32"), netip.MustParsePrefix("203.0.113.7/32")}
	rules := Rules(Lists{DoH: doh, AllowDNS: []netip.Addr{netip.MustParseAddr("100.100.100.100")},
		Tor: []netip.Prefix{netip.MustParsePrefix("198.51.100.9/32")}})
	a := netip.MustParseAddr
	for _, c := range []struct {
		to     string
		port   uint16
		pr     Proto
		permit bool
	}{
		{"127.0.0.2", 53, UDP, true}, // dns-guard
		{"::1", 53, UDP, true},       // dns-guard, IPv6
		{"1.1.1.3", 53, UDP, true},   // Families
		{"1.1.1.3", 443, TCP, true},  // Families DoH, inside a blocked prefix
		{"2606:4700:4700::1113", 853, TCP, true},
		{"8.8.8.8", 53, UDP, false},        // other DNS
		{"192.168.1.1", 53, UDP, false},    // the router's DNS too
		{"9.9.9.9", 853, TCP, false},       // DoT elsewhere
		{"1.1.1.1", 443, TCP, false},       // DoH server, any port
		{"203.0.113.7", 8443, TCP, false},  // from the downloaded list
		{"192.168.1.1", 80, TCP, true},     // private addresses never DoH-blocked
		{"100.100.100.100", 53, UDP, true}, // MagicDNS where Tailscale is
		{"100.100.100.100", 853, TCP, false},
		{"93.184.216.34", 51820, UDP, false}, // WireGuard
		{"93.184.216.34", 1194, TCP, false},  // OpenVPN
		{"93.184.216.34", 88, UDP, true},     // Kerberos stays open
		{"93.184.216.34", 443, TCP, true},    // the web
		{"198.51.100.9", 9001, TCP, false},   // a Tor relay
		{"198.51.100.9", 443, TCP, false},
	} {
		got, _ := decide(rules, a(c.to), c.port, c.pr)
		if got != c.permit {
			t.Errorf("%s:%d/%d permit=%v, want %v", c.to, c.port, c.pr, got, c.permit)
		}
	}
}
