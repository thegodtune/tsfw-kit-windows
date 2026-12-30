package nsfwguard

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"sync"
	"time"
)

// Lanes: a video being played is checked ahead of the scans.
const (
	LanePlay       = "play"
	LaneBackground = "background"
)

// CheckTimeout: the longest one check may take (a confirm reads 48 frames).
var CheckTimeout = 20 * time.Minute

// ErrNotReady: the classifier isn't running (still loading, or failing).
var ErrNotReady = errors.New("classifier not running")

// Classifier talks to the classifier process (worker.py), restarting it
// whenever it exits.
type Classifier struct {
	Command []string
	Log     func(string, ...any)
	// Prepare is called on each new command before it starts, Started after.
	Prepare func(*exec.Cmd)
	Started func(*exec.Cmd)
	// State is called with "starting", "ready" or "failed: why".
	State func(string)

	once    sync.Once
	mu      sync.Mutex
	stdin   io.WriteCloser
	pending map[int]chan reply
	next    int
	ready   chan struct{} // closed while a process is ready
}

type reply struct {
	ID     int     `json:"id"`
	Ready  bool    `json:"ready"`
	Result Verdict `json:"result"`
	Error  string  `json:"error"`
}

func (c *Classifier) state(s string) {
	if c.State != nil {
		c.State(s)
	}
}

func (c *Classifier) init() {
	c.once.Do(func() { c.ready = make(chan struct{}) })
}

// Run keeps the classifier running until stop is closed.
func (c *Classifier) Run(stop <-chan struct{}) {
	c.init()
	backoff := time.Second
	for {
		start := time.Now()
		err := c.runOnce(stop)
		select {
		case <-stop:
			return
		default:
		}
		c.Log("classifier exited: %v", err)
		c.state(fmt.Sprintf("failed: %v", err))
		if time.Since(start) > 5*time.Minute {
			backoff = time.Second
		}
		select {
		case <-stop:
			return
		case <-time.After(backoff):
		}
		if backoff < 2*time.Minute {
			backoff *= 2
		}
	}
}

func (c *Classifier) runOnce(stop <-chan struct{}) error {
	c.state("starting")
	cmd := exec.Command(c.Command[0], c.Command[1:]...)
	if c.Prepare != nil {
		c.Prepare(cmd)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	if c.Started != nil {
		c.Started(cmd)
	}
	go func() {
		sc := bufio.NewScanner(stderr)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			c.Log("classifier: %s", sc.Text())
		}
	}()
	exited := make(chan struct{})
	go func() {
		select {
		case <-stop:
			_ = cmd.Process.Kill()
		case <-exited:
		}
	}()
	readErr := c.read(stdin, stdout)
	waitErr := cmd.Wait()
	close(exited)
	c.mu.Lock()
	c.stdin = nil
	for id, ch := range c.pending {
		close(ch)
		delete(c.pending, id)
	}
	select {
	case <-c.ready:
		c.ready = make(chan struct{})
	default:
	}
	c.mu.Unlock()
	if waitErr != nil {
		return waitErr
	}
	return readErr
}

// read hands each reply to whoever asked; it returns when the process's
// output ends.
func (c *Classifier) read(stdin io.WriteCloser, stdout io.Reader) error {
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		var r reply
		if json.Unmarshal(sc.Bytes(), &r) != nil {
			c.Log("classifier said: %s", sc.Text())
			continue
		}
		c.mu.Lock()
		if r.Ready {
			c.stdin = stdin
			c.pending = map[int]chan reply{}
			close(c.ready)
			c.mu.Unlock()
			c.Log("classifier ready")
			c.state("ready")
			continue
		}
		ch := c.pending[r.ID]
		delete(c.pending, r.ID)
		c.mu.Unlock()
		if ch != nil {
			ch <- r
		}
	}
	return sc.Err()
}

// Ready: whether the classifier can take checks now.
func (c *Classifier) Ready() bool {
	c.init()
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.ready:
		return true
	default:
		return false
	}
}

func (c *Classifier) call(op, path, lane string, wait time.Duration) (Verdict, error) {
	c.init()
	deadline := time.After(wait)
	for {
		c.mu.Lock()
		ready := c.ready
		c.mu.Unlock()
		select {
		case <-ready:
		case <-deadline:
			return nil, ErrNotReady
		}
		c.mu.Lock()
		if c.stdin == nil { // exited between the two looks
			c.mu.Unlock()
			continue
		}
		c.next++
		id := c.next
		ch := make(chan reply, 1)
		c.pending[id] = ch
		b, _ := json.Marshal(map[string]any{"id": id, "op": op, "path": path, "lane": lane})
		_, err := c.stdin.Write(append(b, '\n'))
		c.mu.Unlock()
		if err != nil {
			return nil, err
		}
		select {
		case r, ok := <-ch:
			if !ok {
				return nil, errors.New("classifier exited during the check")
			}
			if r.Error != "" {
				return nil, errors.New(r.Error)
			}
			return r.Result, nil
		case <-time.After(CheckTimeout):
			c.mu.Lock()
			delete(c.pending, id)
			c.mu.Unlock()
			return nil, errors.New("check timed out")
		}
	}
}

// Classify: the classifier's verdict on one video. It waits up to wait
// for the classifier to be running.
func (c *Classifier) Classify(path, lane string, wait time.Duration) (Verdict, error) {
	return c.call("classify", path, lane, wait)
}

// Confirm: the stricter test, used before deleting; it returns whether it
// passed, and its evidence.
func (c *Classifier) Confirm(path, lane string, wait time.Duration) (bool, Verdict, error) {
	v, err := c.call("confirm", path, lane, wait)
	if err != nil {
		return false, nil, err
	}
	ev, _ := v["evidence"].(map[string]any)
	return v.bool("confirmed"), Verdict(ev), nil
}
