package nsfwguard

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestHelperWorker stands in for worker.py: it answers "classify" with
// nsfw = whether the path contains "bad", exits on a path containing "crash",
// and fails a check whose path contains "fail".
func TestHelperWorker(t *testing.T) {
	if os.Getenv("NSFWGUARD_HELPER") != "1" {
		return
	}
	out := json.NewEncoder(os.Stdout)
	fmt.Fprintln(os.Stderr, "loading models")
	_ = out.Encode(map[string]any{"ready": true})
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		var r struct {
			ID   int
			Op   string
			Path string
			Lane string
		}
		_ = json.Unmarshal(sc.Bytes(), &r)
		switch {
		case strings.Contains(r.Path, "crash"):
			os.Exit(1)
		case strings.Contains(r.Path, "fail"):
			_ = out.Encode(map[string]any{"id": r.ID, "error": "check failed"})
		case r.Op == "confirm":
			_ = out.Encode(map[string]any{"id": r.ID, "result": map[string]any{"confirmed": true, "evidence": map[string]any{"frames": 48, "ratio": 0.9}}})
		default:
			_ = out.Encode(map[string]any{"id": r.ID, "result": map[string]any{"nsfw": strings.Contains(r.Path, "bad"), "stage": "careful", "lane": r.Lane}})
		}
	}
	os.Exit(0)
}

func TestClassifier(t *testing.T) {
	t.Setenv("NSFWGUARD_HELPER", "1")
	var mu sync.Mutex
	var logs []string
	states := make(chan string, 100)
	c := &Classifier{
		Command: []string{os.Args[0], "-test.run=^TestHelperWorker$"},
		Log: func(f string, a ...any) {
			mu.Lock()
			logs = append(logs, fmt.Sprintf(f, a...))
			mu.Unlock()
		},
		State: func(s string) { states <- s },
	}
	stop := make(chan struct{})
	defer close(stop)
	go c.Run(stop)

	v, err := c.Classify(`C:\Users\a\ok.mp4`, LaneBackground, 30*time.Second)
	if err != nil || v.NSFW() || v["lane"] != LaneBackground {
		t.Fatalf("clean: %v %v", v, err)
	}
	if !c.Ready() {
		t.Fatal("not ready after a check")
	}
	v, err = c.Classify(`C:\Users\a\bad.mp4`, LanePlay, 30*time.Second)
	if err != nil || !v.NSFW() {
		t.Fatalf("explicit: %v %v", v, err)
	}
	ok, ev, err := c.Confirm(`C:\Users\a\bad.mp4`, LanePlay, 30*time.Second)
	if err != nil || !ok || ev["ratio"] != 0.9 {
		t.Fatalf("confirm: %v %v %v", ok, ev, err)
	}
	if _, err := c.Classify(`C:\fail.mp4`, LanePlay, 30*time.Second); err == nil {
		t.Fatal("a failed check should be an error")
	}
	// The process dies mid-check: that check fails, and the next one works
	// once it's been restarted.
	if _, err := c.Classify(`C:\crash.mp4`, LanePlay, 30*time.Second); err == nil {
		t.Fatal("a crash should be an error")
	}
	v, err = c.Classify(`C:\Users\a\after.mp4`, LanePlay, 30*time.Second)
	if err != nil || v.NSFW() {
		t.Fatalf("after restart: %v %v", v, err)
	}
	seen := map[string]bool{}
	for len(states) > 0 {
		s := <-states
		seen[strings.SplitN(s, ":", 2)[0]] = true
	}
	if !seen["starting"] || !seen["ready"] || !seen["failed"] {
		t.Errorf("states: %v", seen)
	}
}

func TestClassifierNotReady(t *testing.T) {
	c := &Classifier{Command: []string{"/nonexistent/python"}, Log: func(string, ...any) {}}
	if _, err := c.Classify("x", LanePlay, time.Second); err != ErrNotReady {
		t.Fatalf("before Run: %v", err)
	}
	stop := make(chan struct{})
	defer close(stop)
	go c.Run(stop)
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	if _, err := c.Classify("x", LanePlay, 500*time.Millisecond); err != ErrNotReady {
		t.Fatalf("missing python: %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("waited too long")
	}
}
