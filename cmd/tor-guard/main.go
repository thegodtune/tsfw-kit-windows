// tor-guard: keeps Tor, Tor Browser and unmanaged browsers off this machine
// (see internal/torguard).
//
//	tor-guard run          the service (or in the foreground, from a console)
//	tor-guard judge EXE    what tor-guard would do with a program
//	tor-guard refresh      fetch the relay and site lists once, and apply them
package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows/svc"

	"github.com/thegodtune/tsfw-kit-windows/internal/egress"
	"github.com/thegodtune/tsfw-kit-windows/internal/torguard"
)

const (
	serviceName  = "tor-guard"
	quickSweep   = 15 * time.Second
	fullSweep    = 10 * time.Minute
	retryRefresh = 30 * time.Minute
)

func dataDir() string { return filepath.Join(os.Getenv("ProgramData"), "tsfw-kit", "tor-guard") }

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: tor-guard run | judge EXE | refresh")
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
		serve(make(chan struct{}))
	case "judge":
		if len(os.Args) != 3 {
			os.Exit(2)
		}
		w := torguard.NewWatcher(func(string, ...any) {})
		v, why := w.Judge(os.Args[2])
		fmt.Printf("%s: %s %s\n", os.Args[2], v, why)
		if v != torguard.Allow {
			os.Exit(1)
		}
	case "refresh":
		pr := func(f string, a ...any) { fmt.Printf(f+"\n", a...) }
		torguard.Refresh(dataDir(), pr)
		n, err := egress.Apply(egress.MachineLists())
		if err != nil {
			fmt.Println("egress-guard:", err)
			os.Exit(1)
		}
		fmt.Printf("egress-guard: %d rules\n", n)
	default:
		fmt.Fprintln(os.Stderr, "unknown command:", os.Args[1])
		os.Exit(2)
	}
}

func openLog() {
	p := filepath.Join(dataDir(), "tor-guard.log")
	if fi, err := os.Stat(p); err == nil && fi.Size() > 1<<20 {
		_ = os.Rename(p, p+".old")
	}
	if f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		log.SetOutput(f)
	}
}

func serve(stop chan struct{}) {
	w := torguard.NewWatcher(log.Printf)
	log.Printf("watching processes every %v", torguard.PollInterval)
	poll := time.NewTicker(torguard.PollInterval)
	defer poll.Stop()
	nextQuick, nextFull := time.Now(), time.Now().Add(time.Minute)
	nextRefresh := time.Now().Add(time.Minute)
	nextTask := time.Now().Add(time.Minute)
	refreshing := false
	done := make(chan time.Duration, 1)
	for {
		select {
		case <-stop:
			return
		case wait := <-done:
			refreshing = false
			nextRefresh = time.Now().Add(wait)
		case <-poll.C:
			w.Scan()
			now := time.Now()
			if now.After(nextQuick) {
				w.Sweep(true)
				nextQuick = now.Add(quickSweep)
			}
			if now.After(nextFull) {
				go w.Sweep(false)
				nextFull = now.Add(fullSweep)
			}
			if now.After(nextTask) {
				go keepCheckTask()
				nextTask = now.Add(time.Minute)
			}
			if now.After(nextRefresh) && !refreshing {
				refreshing = true
				go func() {
					if torguard.Refresh(dataDir(), log.Printf) {
						if n, err := egress.Apply(egress.MachineLists()); err != nil {
							log.Printf("egress-guard: %v", err)
							done <- retryRefresh
							return
						} else {
							log.Printf("egress-guard: %d rules", n)
						}
					}
					done <- torguard.RefreshInterval
				}()
			}
		}
	}
}

type service struct{}

func (*service) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	stop := make(chan struct{})
	finished := make(chan struct{})
	go func() { serve(stop); close(finished) }()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for c := range req {
		switch c.Cmd {
		case svc.Interrogate:
			st <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			st <- svc.Status{State: svc.StopPending}
			close(stop)
			<-finished
			return false, 0
		}
	}
	return false, 0
}

// keepCheckTask puts the self-check task back if it was deleted or
// disabled. The task in turn puts tor-guard back: each guards the other.
func keepCheckTask() {
	const task = "tsfw-kit-check"
	schtasks := filepath.Join(os.Getenv("SystemRoot"), "System32", "schtasks.exe")
	out, err := exec.Command(schtasks, "/Query", "/TN", task, "/FO", "CSV", "/NH").Output()
	if err == nil && !strings.Contains(string(out), "Disabled") {
		return
	}
	if err == nil {
		if err := exec.Command(schtasks, "/Change", "/TN", task, "/ENABLE").Run(); err == nil {
			log.Printf("self-check task was disabled: enabled again")
		}
		return
	}
	xml := filepath.Join(os.Getenv("ProgramFiles"), "tsfw-kit", "tsfw-kit-check.xml")
	if b, err := exec.Command(schtasks, "/Create", "/TN", task, "/XML", xml, "/F").CombinedOutput(); err != nil {
		log.Printf("self-check task missing, and putting it back failed: %v %s", err, b)
		return
	}
	log.Printf("self-check task was missing: put back")
}
