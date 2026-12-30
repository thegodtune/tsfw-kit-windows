// nsfw-guard: keeps explicit videos off this machine, offline (see
// internal/nsfwguard).
//
//	nsfw-guard run         the service (or in the foreground, from a console)
//	nsfw-guard check FILE  the classifier's verdict on one video
//	nsfw-guard key FILE    the file's verdict-cache key (empty if it isn't a video)
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/windows/svc"

	"github.com/thegodtune/tsfw-kit-windows/internal/nsfwguard"
)

const serviceName = "nsfw-guard"

func kitDir() string  { return filepath.Join(os.Getenv("ProgramFiles"), "tsfw-kit") }
func home() string    { return filepath.Join(kitDir(), "nsfw-guard") }
func dataDir() string { return filepath.Join(os.Getenv("ProgramData"), "tsfw-kit", "nsfw-guard") }

func skip() nsfwguard.Skip {
	return nsfwguard.NewSkip(os.Getenv("SystemRoot"), kitDir(), filepath.Join(os.Getenv("ProgramData"), "tsfw-kit"))
}

func classifier(logf func(string, ...any), state func(string)) *nsfwguard.Classifier {
	c := &nsfwguard.Classifier{
		Command: []string{filepath.Join(home(), "python", "python.exe"), "-B", filepath.Join(home(), "app", "worker.py")},
		Log:     logf,
		State:   state,
	}
	if job, err := nsfwguard.NewJob(); err == nil {
		c.Prepare, c.Started = job.Prepare, job.Started
	} else {
		logf("job object: %v", err)
	}
	return c
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: nsfw-guard run | check FILE | key FILE")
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
	case "check":
		if len(os.Args) != 3 {
			os.Exit(2)
		}
		stop := make(chan struct{})
		c := classifier(func(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) }, nil)
		go c.Run(stop)
		v, err := c.Classify(os.Args[2], nsfwguard.LanePlay, 5*time.Minute)
		close(stop)
		if err != nil {
			fmt.Println("error:", err)
			os.Exit(3)
		}
		b, _ := json.Marshal(v)
		fmt.Println(string(b))
		if v.NSFW() {
			os.Exit(1)
		}
	case "key":
		if len(os.Args) != 3 {
			os.Exit(2)
		}
		k, _ := nsfwguard.Candidate(os.Args[2], true, skip())
		fmt.Println(k)
	default:
		fmt.Fprintln(os.Stderr, "unknown command:", os.Args[1])
		os.Exit(2)
	}
}

func openLog() {
	_ = os.MkdirAll(dataDir(), 0o755)
	p := filepath.Join(dataDir(), "nsfw-guard.log")
	if fi, err := os.Stat(p); err == nil && fi.Size() > 4<<20 {
		_ = os.Rename(p, p+".old")
	}
	if f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		log.SetOutput(f)
	}
}

// status.json: what the self-check reads. Since: when the classifier last
// became ready, or stopped being ready (it retries on its own, so "failed"
// and "starting" alternate while it can't start).
type status struct {
	mu         sync.Mutex
	set1       bool
	Classifier string `json:"classifier"`
	Ready      bool   `json:"ready"`
	Since      string `json:"since"`
	Time       string `json:"time"`
	Verdicts   int    `json:"verdicts"`
}

func (s *status) set(state string, verdicts int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if state != "" {
		ready := state == "ready"
		if !s.set1 || ready != s.Ready {
			s.Ready, s.Since, s.set1 = ready, time.Now().Format(time.RFC3339), true
		}
		s.Classifier = state
	}
	if verdicts >= 0 {
		s.Verdicts = verdicts
	}
	s.Time = time.Now().Format(time.RFC3339)
	b, _ := json.Marshal(s)
	p := filepath.Join(dataDir(), "status.json")
	if os.WriteFile(p+".tmp", b, 0o644) == nil {
		_ = os.Rename(p+".tmp", p)
	}
}

func serve(stop chan struct{}) {
	st := &status{}
	st.set("starting", -1)
	cls := classifier(log.Printf, func(s string) { st.set(s, -1) })
	g := nsfwguard.NewGuard(log.Printf, cls, skip(), filepath.Join(dataDir(), "verdicts.json"))
	log.Printf("nsfw-guard running, %d cached verdicts", g.Verdicts())
	go cls.Run(stop)
	g.Workers(stop)
	go (&nsfwguard.Arrivals{G: g}).Run(stop)
	go nsfwguard.ScanAll(g)
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				st.set("", g.Verdicts())
			}
		}
	}()
	defer g.ResumeAll()
	(&nsfwguard.PlayerWatch{G: g}).Run(stop)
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
