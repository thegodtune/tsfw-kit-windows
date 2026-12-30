// Package egress is egress-guard for Windows: rules in the Windows Filtering
// Platform (the engine under the Windows Firewall, which keeps enforcing
// them with the Firewall switched off) so that nothing on this machine can
// get around dns-guard:
//
//   - DNS (port 53) only to this machine (dns-guard) and Cloudflare Families
//   - DNS over TLS / QUIC (853) only to Families
//   - the known encrypted-DNS (DoH) servers unreachable on any port
//   - the common VPN protocols' ports closed
//
// The same rules as egress-guard and dns-guard's DoH block on Linux. The
// rules are persistent: they stay through reboots and with the kit's own
// services stopped; the self-check puts back any that are removed.
package egress

import (
	"bufio"
	"net/netip"
	"os"
	"sort"
	"strings"
)

// Families: the one outside DNS service allowed (dns-guard's upstream).
var Families = []netip.Addr{
	netip.MustParseAddr("1.1.1.3"), netip.MustParseAddr("1.0.0.3"),
	netip.MustParseAddr("2606:4700:4700::1113"), netip.MustParseAddr("2606:4700:4700::1003"),
}

// StaticDoH are public unfiltered DoH/DoT resolvers, blocked even before the
// downloaded list is read (Cloudflare 1.1.1.1/.2, Google, Quad9, OpenDNS,
// AdGuard, NextDNS, ControlD), as in Linux's egress-guard.nft.
var StaticDoH = []string{
	"1.1.1.1/32", "1.0.0.1/32", "1.1.1.2/32", "1.0.0.2/32", "8.8.8.8/32", "8.8.4.4/32",
	"9.9.9.9/32", "149.112.112.112/32", "208.67.222.222/32", "208.67.220.220/32",
	"94.140.14.14/32", "94.140.15.15/32", "45.90.28.0/24", "45.90.30.0/24",
	"76.76.2.0/24", "76.76.10.0/24",
	"2606:4700:4700::1111/128", "2606:4700:4700::1001/128", "2606:4700:4700::1112/128",
	"2606:4700:4700::1002/128", "2001:4860:4860::8888/128", "2001:4860:4860::8844/128",
	"2620:fe::fe/128", "2620:fe::9/128",
}

// VPN ports: WireGuard, OpenVPN, IKE/IPsec NAT-T, L2TP, PPTP and a few
// others VPN apps use. (Linux also closes UDP 88; on Windows that's
// Kerberos, which a machine in a domain needs, so it stays open.)
var (
	VPNPortsUDP = []uint16{51820, 1194, 500, 4500, 1701, 1224, 5060, 4569}
	VPNPortsTCP = []uint16{1194, 1723}
)

// Proto is a transport protocol number.
type Proto uint8

const (
	TCP Proto = 6
	UDP Proto = 17
)

// Rule is one filter: block or permit outgoing connections to Remote (any
// address when invalid) on Port (any when 0) over Proto (any when 0).
// Higher Weight is decided first; a permit above a block makes an exception.
type Rule struct {
	Name   string
	Permit bool
	Weight uint64
	Remote netip.Prefix
	Port   uint16
	Proto  Proto
}

// Weights: exceptions above the blocks they make exceptions to.
const (
	weightLoopback = 100
	weightFamilies = 90
	weightAllowDNS = 80
	weightBlock    = 10
)

// Lists are the downloaded address lists the rules are built from.
type Lists struct {
	DoH []netip.Prefix // encrypted-DNS servers (dns-guard's download)
	Tor []netip.Prefix // Tor relays and the Tor/Tails/Whonix download sites (tor-guard's)
	// AllowDNS are extra DNS servers allowed on port 53 (only Tailscale's
	// MagicDNS, on a machine that has Tailscale).
	AllowDNS []netip.Addr
}

// Rules builds the full rule set.
func Rules(l Lists) []Rule {
	doh, allowDNS := l.DoH, l.AllowDNS
	var out []Rule
	for _, p := range []string{"127.0.0.0/8", "::1/128"} {
		out = append(out, Rule{Name: "loopback", Permit: true, Weight: weightLoopback, Remote: netip.MustParsePrefix(p)})
	}
	for _, a := range Families {
		out = append(out, Rule{Name: "Cloudflare Families", Permit: true, Weight: weightFamilies, Remote: netip.PrefixFrom(a, a.BitLen())})
	}
	for _, a := range allowDNS {
		for _, pr := range []Proto{UDP, TCP} {
			out = append(out, Rule{Name: "DNS to " + a.String(), Permit: true, Weight: weightAllowDNS, Remote: netip.PrefixFrom(a, a.BitLen()), Port: 53, Proto: pr})
		}
	}
	for _, port := range []uint16{53, 853} {
		for _, pr := range []Proto{UDP, TCP} {
			out = append(out, Rule{Name: "DNS elsewhere", Weight: weightBlock, Port: port, Proto: pr})
		}
	}
	for _, p := range DoHPrefixes(doh) {
		out = append(out, Rule{Name: "encrypted-DNS server", Weight: weightBlock, Remote: p})
	}
	seen := map[netip.Prefix]bool{}
	for _, p := range l.Tor {
		p = p.Masked()
		if p.IsValid() && !seen[p] {
			seen[p] = true
			out = append(out, Rule{Name: "Tor", Weight: weightBlock, Remote: p})
		}
	}
	for _, port := range VPNPortsUDP {
		out = append(out, Rule{Name: "VPN port", Weight: weightBlock, Port: port, Proto: UDP})
	}
	for _, port := range VPNPortsTCP {
		out = append(out, Rule{Name: "VPN port", Weight: weightBlock, Port: port, Proto: TCP})
	}
	return out
}

// DoHPrefixes is the static list plus doh, without anything private or
// local, deduplicated. A prefix covering Families stays: Families' permit
// sits above it, so only the rest of the prefix is blocked.
func DoHPrefixes(doh []netip.Prefix) []netip.Prefix {
	seen := map[netip.Prefix]bool{}
	var out []netip.Prefix
	add := func(p netip.Prefix) {
		p = p.Masked()
		a := p.Addr()
		if !p.IsValid() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
			return
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, s := range StaticDoH {
		add(netip.MustParsePrefix(s))
	}
	for _, p := range doh {
		add(p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// ReadDoHList reads addresses or prefixes, one per line (dns-guard's
// source-doh-ips.txt). Lines that aren't either are skipped.
func ReadDoHList(path string) ([]netip.Prefix, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []netip.Prefix
	s := bufio.NewScanner(f)
	for s.Scan() {
		l := strings.TrimSpace(s.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if p, err := netip.ParsePrefix(l); err == nil {
			out = append(out, p)
		} else if a, err := netip.ParseAddr(l); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out, s.Err()
}
