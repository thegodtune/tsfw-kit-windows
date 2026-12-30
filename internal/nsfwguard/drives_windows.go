//go:build windows

package nsfwguard

import (
	"io/fs"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// SettleTime: a file is checked this long after it was last written.
	SettleTime = 5 * time.Second
	// DriveCheck: how often to look for newly plugged-in drives.
	DriveCheck = 10 * time.Second
)

// Drives: the fixed and removable drives, as `C:\`.
func Drives() []string {
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return nil
	}
	var out []string
	for i := 0; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		p, _ := windows.UTF16PtrFromString(root)
		switch windows.GetDriveType(p) {
		case windows.DRIVE_FIXED, windows.DRIVE_REMOVABLE:
			out = append(out, root)
		}
	}
	return out
}

// Arrivals watches every drive for new and changed files, and scans each
// drive that appears after startup.
type Arrivals struct {
	G *Guard

	mu      sync.Mutex
	watched map[string]bool
	pending map[string]time.Time // path -> last write
}

func (a *Arrivals) Run(stop <-chan struct{}) {
	a.watched, a.pending = map[string]bool{}, map[string]time.Time{}
	go a.settle(stop)
	first := true
	for {
		for _, d := range Drives() {
			a.mu.Lock()
			w := a.watched[d]
			a.watched[d] = true
			a.mu.Unlock()
			if w {
				continue
			}
			go a.watch(d)
			if first {
				continue // the startup scan covers it
			}
			a.G.Log("drive %s appeared: scanning it", d)
			go Scan(a.G, d)
		}
		first = false
		select {
		case <-stop:
			return
		case <-time.After(DriveCheck):
		}
	}
}

func (a *Arrivals) watch(root string) {
	defer func() {
		a.mu.Lock()
		delete(a.watched, root)
		a.mu.Unlock()
	}()
	p, _ := windows.UTF16PtrFromString(root)
	h, err := windows.CreateFile(p, windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		a.G.Log("can't watch %s: %v", root, err)
		return
	}
	defer windows.CloseHandle(h)
	a.G.Log("watching new files on %s", root)
	buf := make([]byte, 1<<20) // large allocations are 8-byte aligned, as Windows needs
	const filter = windows.FILE_NOTIFY_CHANGE_FILE_NAME | windows.FILE_NOTIFY_CHANGE_SIZE | windows.FILE_NOTIFY_CHANGE_LAST_WRITE
	for {
		var n uint32
		if err := windows.ReadDirectoryChanges(h, &buf[0], uint32(len(buf)), true, filter, &n, nil, 0); err != nil {
			a.G.Log("stopped watching %s: %v", root, err)
			return
		}
		if n == 0 {
			continue // too many changes at once; the scans and the player check cover them
		}
		now := time.Now()
		a.mu.Lock()
		for off := uint32(0); ; {
			fi := (*windows.FileNotifyInformation)(unsafe.Pointer(&buf[off]))
			name := windows.UTF16ToString(unsafe.Slice(&fi.FileName, fi.FileNameLength/2))
			switch fi.Action {
			case windows.FILE_ACTION_ADDED, windows.FILE_ACTION_MODIFIED, windows.FILE_ACTION_RENAMED_NEW_NAME:
				path := root + name
				if !a.G.Skip.Skipped(path) {
					a.pending[path] = now
				}
			}
			if fi.NextEntryOffset == 0 {
				break
			}
			off += fi.NextEntryOffset
		}
		a.mu.Unlock()
	}
}

func (a *Arrivals) settle(stop <-chan struct{}) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-t.C:
			var ready []string
			a.mu.Lock()
			for p, at := range a.pending {
				if now.Sub(at) >= SettleTime {
					ready = append(ready, p)
					delete(a.pending, p)
				}
			}
			a.mu.Unlock()
			for _, p := range ready {
				a.G.Found(p)
			}
		}
	}
}

// Scan queues every unchecked video under top, gently (it runs alongside
// whatever the machine is doing).
func Scan(g *Guard, top string) {
	n := 0
	_ = filepath.WalkDir(top, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if g.Skip.Skipped(path + `\`) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // links and junctions: what they point to is scanned where it is
		}
		if n++; n%500 == 0 {
			time.Sleep(50 * time.Millisecond)
		}
		if info, err := d.Info(); err != nil || info.Size() < MinSize {
			return nil
		}
		g.Found(path)
		return nil
	})
	g.Log("scan of %s queued", top)
}

// ScanAll scans every drive (at startup).
func ScanAll(g *Guard) {
	for _, d := range Drives() {
		Scan(g, d)
	}
}
