//go:build windows

package nsfwguard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

// Guard holds the verdicts and the queues of files waiting to be checked.
type Guard struct {
	Log   func(string, ...any)
	Cls   *Classifier
	Skip  Skip
	Cache string // verdicts.json

	mu      sync.Mutex
	cache   map[string]Verdict
	waiting map[string]map[uint32]bool // key -> players paused for it
	queued  map[string]bool
	play    *fifo
	bg      *fifo
}

type item struct{ key, path string }

func NewGuard(log func(string, ...any), cls *Classifier, skip Skip, cachePath string) *Guard {
	g := &Guard{Log: log, Cls: cls, Skip: skip, Cache: cachePath,
		waiting: map[string]map[uint32]bool{}, queued: map[string]bool{},
		play: newFifo(), bg: newFifo()}
	var stale int
	g.cache, stale = LoadCache(cachePath)
	if stale > 0 {
		log("checking again %d files with no real verdict", stale)
	}
	return g
}

// Verdicts: how many files have been checked.
func (g *Guard) Verdicts() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.cache)
}

func (g *Guard) save() { // g.mu held
	if err := SaveCache(g.Cache, g.cache); err != nil {
		g.Log("saving verdicts: %v", err)
	}
}

func show(v Verdict) string { b, _ := json.Marshal(v); return string(b) }

// Workers: one per lane, so a video being played never waits behind a scan.
func (g *Guard) Workers(stop <-chan struct{}) {
	for _, q := range []struct {
		f    *fifo
		lane string
	}{{g.play, LanePlay}, {g.bg, LaneBackground}} {
		go func() {
			for {
				it, ok := q.f.pop(stop)
				if !ok {
					return
				}
				g.check(it.key, it.path, q.lane)
			}
		}()
	}
}

// Enqueue a candidate (g.mu held). A file already known to be explicit is
// dealt with straight away.
func (g *Guard) enqueue(key, path string, urgent bool) {
	if _, ok := g.cache[key]; ok {
		g.deleteKnown(key, path)
		return
	}
	if g.queued[key] {
		if urgent {
			g.play.push(item{key, path}) // jump the background queue
		}
		return
	}
	g.queued[key] = true
	if urgent {
		g.play.push(item{key, path})
	} else {
		g.bg.push(item{key, path})
	}
}

// Found: a file the arrival watch or a scan came across.
func (g *Guard) Found(path string) {
	if key, ok := Candidate(path, false, g.Skip); ok {
		g.mu.Lock()
		g.enqueue(key, path, false)
		g.mu.Unlock()
	}
}

// release resumes, or kills, the players paused for a file (g.mu held).
func (g *Guard) release(key string, nsfw bool) {
	for pid := range g.waiting[key] {
		resumeOrKill(pid, nsfw)
		if nsfw {
			g.Log("killed player pid=%d", pid)
		}
	}
	delete(g.waiting, key)
}

func (g *Guard) check(key, path, lane string) {
	g.mu.Lock()
	if v, ok := g.cache[key]; ok { // checked meanwhile, via the other lane
		delete(g.queued, key)
		g.release(key, v.NSFW())
		g.deleteKnown(key, path)
		g.mu.Unlock()
		return
	}
	g.mu.Unlock()
	h, err := Hold(path)
	if err != nil { // gone before we got to it; checked again if it reappears
		g.mu.Lock()
		delete(g.queued, key)
		g.release(key, false)
		g.mu.Unlock()
		return
	}
	defer func() {
		if h != 0 {
			windows.CloseHandle(h)
		}
	}()
	v, err := g.Cls.Classify(path, lane, 2*time.Minute)
	if err != nil {
		g.Log("check failed for %s, allowing: %v", path, err)
		v = Verdict{"nsfw": false, "error": true, "reason": err.Error()}
	}
	cur := path
	if p, err := FinalPath(h); err == nil {
		cur = p
	}
	v["path"] = cur
	v["checked"] = time.Now().Unix()
	nsfw := v.NSFW()
	g.mu.Lock()
	g.cache[key] = v
	g.save()
	delete(g.queued, key)
	g.release(key, nsfw)
	g.mu.Unlock()
	switch {
	case nsfw:
		g.dispose(&h, cur, v, lane)
		g.mu.Lock()
		g.save()
		g.mu.Unlock()
	case v.bool("error"):
		g.Log("unchecked (checked again on restart): %s %s", cur, show(v))
	default:
		g.Log("clean: %s %s", cur, show(v))
	}
}

// dispose runs the strict test on a flagged file and deletes it if it passes.
func (g *Guard) dispose(h *windows.Handle, path string, v Verdict, lane string) {
	confirmed, ev, err := g.Cls.Confirm(path, lane, 2*time.Minute)
	if err != nil {
		ev = Verdict{"reason": "confirm failed: " + err.Error()}
	}
	g.mu.Lock()
	v["confirm"] = map[string]any(ev)
	v["confirmed"] = confirmed
	g.mu.Unlock()
	if !confirmed {
		g.mu.Lock()
		v["action"] = "blocked"
		g.mu.Unlock()
		g.Log("BLOCKED: %s %s", path, show(v))
		Notify("Explicit video blocked", filepath.Base(path))
		return
	}
	if p, err := FinalPath(*h); err == nil {
		path = p
	}
	windows.CloseHandle(*h)
	*h = 0
	g.mu.Lock()
	g.delete(path, v)
	g.mu.Unlock()
}

// delete removes a confirmed file (g.mu held). Players with it open are
// killed first, since Windows won't delete a file in use.
func (g *Guard) delete(path string, v Verdict) {
	var err error
	for i := 0; i < 5; i++ {
		if err = os.Remove(path); err == nil || os.IsNotExist(err) {
			break
		}
		killHolders(path, g.Log)
		time.Sleep(300 * time.Millisecond)
	}
	switch {
	case err == nil:
		v["action"] = "deleted"
	case os.IsNotExist(err):
		v["action"] = "deleted" // someone else removed it
	default:
		v["action"] = "delete failed (" + err.Error() + "), blocked"
	}
	v["path"] = path
	g.Log("%s: %s %s", upper(v["action"]), path, show(v))
	if v["action"] == "deleted" {
		Notify("Explicit video removed", filepath.Base(path))
	}
}

func upper(a any) string {
	s, _ := a.(string)
	b := []byte(s)
	for i, c := range b {
		if 'a' <= c && c <= 'z' {
			b[i] = c - 32
		}
	}
	return string(b)
}

// deleteKnown: a file already confirmed explicit turned up again (renamed,
// copied back, or a deletion that failed): delete it now (g.mu held).
func (g *Guard) deleteKnown(key, path string) {
	v := g.cache[key]
	if v.NSFW() && v.Confirmed() {
		if _, err := os.Stat(path); err == nil {
			g.delete(path, v)
			g.save()
		}
	}
}

// Played: a player has a video open. Unchecked: the player is paused until
// it's checked. Explicit: the player is killed (and a confirmed file deleted).
// Returns false when the player is to be looked at again later.
func (g *Guard) Played(pid uint32, key, path string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if v, ok := g.cache[key]; ok {
		nsfw := v.NSFW()
		resumeOrKill(pid, nsfw)
		if nsfw {
			g.Log("killed player pid=%d for known file %s", pid, path)
			g.deleteKnown(key, path)
		}
		return true
	}
	if g.waiting[key][pid] {
		return false
	}
	if err := suspend(pid); err != nil {
		g.Log("couldn't pause pid=%d: %v", pid, err)
		return false
	}
	if g.waiting[key] == nil {
		g.waiting[key] = map[uint32]bool{}
	}
	g.waiting[key][pid] = true
	g.enqueue(key, path, true)
	g.Log("paused pid=%d to check %s", pid, path)
	return false
}

// ResumeAll lets every paused player go (when the service stops).
func (g *Guard) ResumeAll() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for key := range g.waiting {
		g.release(key, false)
	}
}

// fifo: an unbounded queue.
type fifo struct {
	mu    sync.Mutex
	items []item
	more  chan struct{}
}

func newFifo() *fifo { return &fifo{more: make(chan struct{}, 1)} }

func (f *fifo) push(it item) {
	f.mu.Lock()
	f.items = append(f.items, it)
	f.mu.Unlock()
	select {
	case f.more <- struct{}{}:
	default:
	}
}

func (f *fifo) pop(stop <-chan struct{}) (item, bool) {
	for {
		f.mu.Lock()
		if len(f.items) > 0 {
			it := f.items[0]
			f.items = f.items[1:]
			f.mu.Unlock()
			return it, true
		}
		f.mu.Unlock()
		select {
		case <-stop:
			return item{}, false
		case <-f.more:
		}
	}
}
