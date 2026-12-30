//go:build windows

package egress

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// MachineDoHList is dns-guard's downloaded list of encrypted-DNS servers
// (refreshed daily). Unreadable, only the built-in ones are blocked.
func MachineDoHList() []netip.Prefix {
	p := filepath.Join(os.Getenv("ProgramData"), "tsfw-kit", "dns-guard", "source-doh-ips.txt")
	l, _ := ReadDoHList(p)
	return l
}

// MachineAllowDNS: Tailscale's MagicDNS, only on a machine that has
// Tailscale (as on Linux: not every user has it).
func MachineAllowDNS() []netip.Addr {
	m, err := mgr.Connect()
	if err != nil {
		return nil
	}
	defer m.Disconnect()
	s, err := m.OpenService("Tailscale")
	if err != nil {
		return nil
	}
	s.Close()
	return []netip.Addr{netip.MustParseAddr("100.100.100.100"), netip.MustParseAddr("fd7a:115c:a1e0::53")}
}

// The kit's provider and sublayer. Fixed IDs, so every run finds and replaces
// its own rules and never touches anyone else's.
var (
	providerID = wf.ProviderID{Data1: 0x7f5d2b10, Data2: 0x3c4e, Data3: 0x4a8e, Data4: [8]byte{0x9b, 0x61, 0x74, 0x73, 0x66, 0x77, 0x6b, 0x01}}
	sublayerID = wf.SublayerID{Data1: 0x7f5d2b10, Data2: 0x3c4e, Data3: 0x4a8e, Data4: [8]byte{0x9b, 0x61, 0x74, 0x73, 0x66, 0x77, 0x6b, 0x02}}
)

const providerName = "tsfw-kit egress-guard"

func open() (*wf.Session, error) {
	return wf.New(&wf.Options{Name: providerName, Description: "tsfw-kit: DNS only through dns-guard; encrypted DNS and VPN ports blocked"})
}

// ourRules lists the kit's rules in the engine.
func ourRules(s *wf.Session) ([]*wf.Rule, error) {
	all, err := s.Rules()
	if err != nil {
		return nil, err
	}
	var out []*wf.Rule
	for _, r := range all {
		if r.Provider == providerID {
			out = append(out, r)
		}
	}
	return out, nil
}

// removeAll deletes the kit's rules, sublayer and provider (inside tx).
func removeAll(s *wf.Session) error {
	rules, err := ourRules(s)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if err := s.DeleteRule(r.ID); err != nil {
			return fmt.Errorf("delete rule %s: %w", r.Name, err)
		}
	}
	if err := s.DeleteSublayer(sublayerID); err != nil && !notFound(err) {
		return fmt.Errorf("delete sublayer: %w", err)
	}
	if err := s.DeleteProvider(providerID); err != nil && !notFound(err) {
		return fmt.Errorf("delete provider: %w", err)
	}
	return nil
}

func notFound(err error) bool {
	// FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, FWP_E_FILTER_NOT_FOUND
	var e windows.Errno
	if errors.As(err, &e) {
		switch uint32(e) {
		case 0x80320005, 0x80320007, 0x80320003:
			return true
		}
	}
	return false
}

// MachineLists are this machine's lists: dns-guard's and tor-guard's
// downloads (seeded at install), and MagicDNS where Tailscale is.
func MachineLists() Lists {
	base := filepath.Join(os.Getenv("ProgramData"), "tsfw-kit")
	return Lists{DoH: MachineDoHList(), Tor: torList(filepath.Join(base, "tor-guard")), AllowDNS: MachineAllowDNS()}
}

func torList(dir string) []netip.Prefix {
	var out []netip.Prefix
	for _, f := range []string{"relays.json", "sites.json"} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			continue
		}
		var l struct{ V4, V6 []string }
		if json.Unmarshal(b, &l) != nil {
			continue
		}
		for _, s := range append(l.V4, l.V6...) {
			if a, err := netip.ParseAddr(s); err == nil && !a.IsPrivate() && !a.IsLoopback() && !a.IsUnspecified() {
				out = append(out, netip.PrefixFrom(a, a.BitLen()))
			}
		}
	}
	return out
}

// Apply replaces the kit's rules with Rules(l), in one transaction: there
// is never a moment without them.
func Apply(l Lists) (int, error) {
	unlock, err := lock()
	if err != nil {
		return 0, err
	}
	defer unlock()
	s, err := open()
	if err != nil {
		return 0, fmt.Errorf("open the filtering engine: %w", err)
	}
	defer s.Close()
	tx, err := s.BeginTransaction()
	if err != nil {
		return 0, err
	}
	defer tx.Abort()
	if err := removeAll(s); err != nil {
		return 0, err
	}
	// The provider carries the number of rules: committed with them, so the
	// two can never disagree, whatever interrupts an Apply.
	want := Expected(l)
	if err := s.AddProvider(&wf.Provider{ID: providerID, Name: providerName, Description: "tsfw-kit", Persistent: true, Data: []byte(fmt.Sprint(want))}); err != nil {
		return 0, fmt.Errorf("add provider: %w", err)
	}
	// The highest weight: decided before any other sublayer. A block here
	// is hard, so a permit elsewhere (a Windows Firewall rule) can't undo it.
	if err := s.AddSublayer(&wf.Sublayer{ID: sublayerID, Name: providerName, Provider: providerID, Persistent: true, Weight: 0xffff}); err != nil {
		return 0, fmt.Errorf("add sublayer: %w", err)
	}
	n := 0
	for _, r := range Rules(l) {
		for _, layer := range layersFor(r) {
			guid, err := windows.GenerateGUID()
			if err != nil {
				return 0, err
			}
			wr := &wf.Rule{
				ID:         wf.RuleID(guid),
				Name:       "tsfw-kit: " + r.Name,
				Layer:      layer,
				Sublayer:   sublayerID,
				Provider:   providerID,
				Weight:     r.Weight,
				Persistent: true,
				Action:     wf.ActionBlock,
				HardAction: !r.Permit,
			}
			if r.Permit {
				wr.Action = wf.ActionPermit
			}
			if r.Remote.IsValid() {
				wr.Conditions = append(wr.Conditions, &wf.Match{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: r.Remote})
			}
			if r.Port != 0 {
				wr.Conditions = append(wr.Conditions, &wf.Match{Field: wf.FieldIPRemotePort, Op: wf.MatchTypeEqual, Value: r.Port})
			}
			if r.Proto != 0 {
				wr.Conditions = append(wr.Conditions, &wf.Match{Field: wf.FieldIPProtocol, Op: wf.MatchTypeEqual, Value: wf.IPProto(r.Proto)})
			}
			if err := s.AddRule(wr); err != nil {
				return 0, fmt.Errorf("add rule %s %v: %w", r.Name, r.Remote, err)
			}
			n++
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

// Status is how many of the kit's rules are in the engine, and how many the
// last Apply wrote (as recorded on the kit's provider), read together.
func Status() (have, want int, err error) {
	unlock, err := lock()
	if err != nil {
		return 0, 0, err
	}
	defer unlock()
	sess, err := open()
	if err != nil {
		return 0, 0, err
	}
	defer sess.Close()
	ps, err := sess.Providers()
	if err != nil {
		return 0, 0, err
	}
	for _, p := range ps {
		if p.ID == providerID {
			fmt.Sscan(string(p.Data), &want)
		}
	}
	r, err := ourRules(sess)
	return len(r), want, err
}

// layersFor: outgoing connections (TCP connects and the first UDP packet to
// each destination), IPv4 and/or IPv6 as the address says.
func layersFor(r Rule) []wf.LayerID {
	if !r.Remote.IsValid() {
		return []wf.LayerID{wf.LayerALEAuthConnectV4, wf.LayerALEAuthConnectV6}
	}
	if r.Remote.Addr().Is4() {
		return []wf.LayerID{wf.LayerALEAuthConnectV4}
	}
	return []wf.LayerID{wf.LayerALEAuthConnectV6}
}

// Remove deletes the kit's rules (for an authorized uninstall).
func Remove() error {
	unlock, err := lock()
	if err != nil {
		return err
	}
	defer unlock()
	s, err := open()
	if err != nil {
		return err
	}
	defer s.Close()
	tx, err := s.BeginTransaction()
	if err != nil {
		return err
	}
	defer tx.Abort()
	if err := removeAll(s); err != nil {
		return err
	}
	return tx.Commit()
}

// Count is how many of the kit's rules are in the engine.
func Count() (int, error) {
	unlock, err := lock()
	if err != nil {
		return 0, err
	}
	defer unlock()
	s, err := open()
	if err != nil {
		return 0, err
	}
	defer s.Close()
	r, err := ourRules(s)
	return len(r), err
}

// Expected is how many rules Apply(l) writes.
func Expected(l Lists) int {
	n := 0
	for _, r := range Rules(l) {
		n += len(layersFor(r))
	}
	return n
}

// lock: one Apply, Remove or Count at a time across the kit's programs
// (dns-guard and tor-guard both reapply after their refreshes), so the
// record of what was applied always belongs to the last Apply to commit.
//
// A Windows mutex belongs to the thread that took it, so the goroutine stays
// on its thread until it lets go (otherwise the release fails and the mutex
// stays held as long as that thread lives).
func lock() (func(), error) {
	runtime.LockOSThread()
	name, _ := windows.UTF16PtrFromString(`Global\tsfw-kit-egress-guard`)
	// Only SYSTEM and administrators may use it. Without this, a mutex a
	// service (SYSTEM) created gets the default rights, which don't let an
	// administrator's process take it ("Access is denied").
	var sa *windows.SecurityAttributes
	if sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)(A;;GA;;;BA)"); err == nil {
		sa = &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	}
	h, err := windows.CreateMutex(sa, false, name)
	if err == windows.ERROR_ACCESS_DENIED {
		// One made by an older version: wait and release are all we need.
		h, err = windows.OpenMutex(windows.SYNCHRONIZE|0x0001 /* MUTEX_MODIFY_STATE */, false, name)
	}
	if err != nil && h == 0 {
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("lock: %w", err)
	}
	ev, err := windows.WaitForSingleObject(h, 5*60*1000)
	if err != nil || (ev != windows.WAIT_OBJECT_0 && ev != windows.WAIT_ABANDONED) {
		windows.CloseHandle(h)
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("lock: timed out")
	}
	return func() {
		_ = windows.ReleaseMutex(h)
		windows.CloseHandle(h)
		runtime.UnlockOSThread()
	}, nil
}
