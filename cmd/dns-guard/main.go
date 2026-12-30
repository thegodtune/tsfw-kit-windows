// dns-guard: this machine's DNS server (127.0.0.2), answering from Cloudflare
// Families and refusing web proxies, VPN services and encrypted-DNS servers.
//
//	dns-guard run        the service (or in the foreground, from a console)
//	dns-guard update     refresh the block lists once
//	dns-guard status     how many names are blocked, and how Families is reached
package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/windows/svc"

	"github.com/thegodtune/tsfw-kit-windows/internal/dnsguard"
	"github.com/thegodtune/tsfw-kit-windows/internal/egress"
)

const serviceName = "dns-guard"

// configDir is where the lists live: read-only to users (the installer locks
// the kit's data folder).
func configDir() string {
	return filepath.Join(os.Getenv("ProgramData"), "tsfw-kit", "dns-guard")
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: dns-guard run | update | status")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "run":
		openLog()
		isService, err := svc.IsWindowsService()
		if err != nil {
			log.Fatal(err)
		}
		if isService {
			if err := svc.Run(serviceName, &service{}); err != nil {
				log.Fatal(err)
			}
			return
		}
		stop := make(chan struct{})
		if err := serve(stop); err != nil {
			log.Fatal(err)
		}
	case "update":
		changed, err := dnsguard.Update(configDir(), func(f string, a ...any) { fmt.Printf(f+"\n", a...) })
		if err != nil {
			fmt.Println(err)
		}
		if changed {
			fmt.Println("lists changed (the service picks them up within 5 seconds)")
		}
	case "status":
		os.Exit(status())
	default:
		fmt.Fprintln(os.Stderr, "unknown command:", os.Args[1])
		os.Exit(2)
	}
}

func openLog() {
	p := filepath.Join(configDir(), "dns-guard.log")
	if fi, err := os.Stat(p); err == nil && fi.Size() > 1<<20 {
		_ = os.Rename(p, p+".old")
	}
	if f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		log.SetOutput(f)
	}
}

// serve runs dns-guard until stop is closed.
func serve(stop chan struct{}) error {
	dir := configDir()
	lists, err := dnsguard.LoadLists(dir)
	if err != nil {
		return err
	}
	up := dnsguard.NewUpstream()
	up.OnModeChange = func(m string) {
		log.Printf("upstream: Cloudflare Families, %s", map[string]string{"encrypted": "over HTTPS", "plain": "plain DNS (HTTPS isn't getting out)"}[m])
		_ = os.WriteFile(filepath.Join(dir, "upstream-mode"), []byte(m), 0o644)
	}
	s := dnsguard.NewServer(lists, up)
	s.Log = log.Printf
	// Windows may still be bringing loopback up at boot: retry for a while.
	for i := 0; ; i++ {
		if err = s.Start(dnsguard.Address, dnsguard.AddressV6); err == nil {
			break
		}
		if i == 30 {
			return err
		}
		time.Sleep(time.Second)
	}
	log.Printf("listening on %s and %s, %d names blocked", dnsguard.Address, dnsguard.AddressV6, lists.Size())
	defer s.Stop()

	// Reload when the lists change (a refresh, or the installer); refresh daily.
	stamp := listStamp(dir)
	nextUpdate := time.Now().Add(2 * time.Minute)
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return nil
		case <-tick.C:
			if time.Now().After(nextUpdate) {
				changed, err := dnsguard.Update(dir, log.Printf)
				if changed {
					// The encrypted-DNS servers' addresses may have changed.
					if n, err := egress.Apply(egress.MachineDoHList(), egress.MachineAllowDNS()); err != nil {
						log.Printf("egress-guard: %v", err)
					} else {
						log.Printf("egress-guard: %d rules", n)
					}
				}
				if err != nil {
					nextUpdate = time.Now().Add(time.Hour)
				} else {
					nextUpdate = time.Now().Add(dnsguard.UpdateInterval)
				}
			}
			if st := listStamp(dir); st != stamp {
				if l, err := dnsguard.LoadLists(dir); err == nil {
					s.SetLists(l)
					stamp = st
					log.Printf("lists reloaded: %d names blocked", l.Size())
				} else {
					log.Printf("lists: %v (keeping the ones loaded)", err)
				}
			}
		}
	}
}

// listStamp changes whenever any list file does.
func listStamp(dir string) string {
	files, _ := filepath.Glob(filepath.Join(dir, "*.txt"))
	out := ""
	for _, f := range files {
		if fi, err := os.Stat(f); err == nil {
			out += fmt.Sprintf("%s:%d:%d;", filepath.Base(f), fi.Size(), fi.ModTime().UnixNano())
		}
	}
	return out
}

type service struct{}

func (*service) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- serve(stop) }()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			// Exiting with an error makes Windows restart it (recovery actions).
			log.Printf("stopped: %v", err)
			return true, 1
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending}
				close(stop)
				<-done
				return false, 0
			}
		}
	}
}

// status asks dns-guard itself: a blocked name must be refused and a normal
// one answered.
func status() int {
	dir := configDir()
	lists, err := dnsguard.LoadLists(dir)
	if err != nil {
		fmt.Println("lists:", err)
		return 1
	}
	mode, _ := os.ReadFile(filepath.Join(dir, "upstream-mode"))
	fmt.Printf("%d names blocked; upstream: Cloudflare Families (%s)\n", lists.Size(), string(mode))
	c := &dns.Client{Timeout: 3 * time.Second}
	ask := func(name string) (int, error) {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(name), dns.TypeA)
		r, _, err := c.Exchange(m, dnsguard.Address)
		if err != nil {
			return -1, err
		}
		return r.Rcode, nil
	}
	if rc, err := ask("example.com"); err != nil || rc != dns.RcodeSuccess {
		fmt.Printf("example.com: not answered (%v, rcode %d)\n", err, rc)
		return 1
	}
	if rc, err := ask("use-application-dns.net"); err != nil || rc != dns.RcodeNameError {
		fmt.Printf("use-application-dns.net: not refused (%v, rcode %d)\n", err, rc)
		return 1
	}
	fmt.Println("answering, and refusing blocked names")
	return 0
}
