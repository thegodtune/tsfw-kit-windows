//go:build windows

package torguard

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// PollInterval: how often the process list is read. A Tor started between
// two looks runs for at most this long before it's killed.
const PollInterval = 500 * time.Millisecond

// Watcher kills what Classify says must not run.
type Watcher struct {
	Log   func(string, ...any)
	self  string
	seen  map[uint32]string // pid -> image path
	mu    sync.Mutex
	cache map[string]cached // path|size|mtime -> verdict
}

type cached struct {
	v   Verdict
	why string
}

func NewWatcher(log func(string, ...any)) *Watcher {
	self, _ := os.Executable()
	return &Watcher{Log: log, self: strings.ToLower(self), seen: map[uint32]string{}, cache: map[string]cached{}}
}

// processes lists running process ids.
func processes() ([]uint32, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	var out []uint32
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		out = append(out, e.ProcessID)
	}
	return out, nil
}

func imagePath(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:n]), nil
}

// ReadVersionInfo reads an executable's version strings (empty if it has none).
func ReadVersionInfo(path string) VersionInfo {
	var v VersionInfo
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || size == 0 {
		return v
	}
	data := make([]byte, size)
	if err := windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&data[0])); err != nil {
		return v
	}
	var tr *[2]uint16
	var trLen uint32
	langs := []string{}
	if windows.VerQueryValue(unsafe.Pointer(&data[0]), `\VarFileInfo\Translation`, unsafe.Pointer(&tr), &trLen) == nil && trLen >= 4 {
		langs = append(langs, fmt.Sprintf("%04x%04x", tr[0], tr[1]))
	}
	langs = append(langs, "040904b0", "040904e4", "000004b0")
	get := func(name string) string {
		for _, l := range langs {
			var p *uint16
			var n uint32
			if windows.VerQueryValue(unsafe.Pointer(&data[0]), `\StringFileInfo\`+l+`\`+name, unsafe.Pointer(&p), &n) == nil && n > 0 {
				return windows.UTF16PtrToString(p)
			}
		}
		return ""
	}
	v.ProductName = get("ProductName")
	v.FileDescription = get("FileDescription")
	v.OriginalFilename = get("OriginalFilename")
	v.CompanyName = get("CompanyName")
	return v
}

var systemRoot = strings.ToLower(os.Getenv("SystemRoot")) + `\`

// Judge classifies one executable, once per version of the file.
func (w *Watcher) Judge(path string) (Verdict, string) {
	fi, err := os.Stat(path)
	if err != nil {
		return Allow, ""
	}
	key := fmt.Sprintf("%s|%d|%d", strings.ToLower(path), fi.Size(), fi.ModTime().UnixNano())
	w.mu.Lock()
	c, ok := w.cache[key]
	w.mu.Unlock()
	if ok {
		return c.v, c.why
	}
	var contents []byte
	// Windows' own programs are only judged by name: reading each one adds
	// nothing (a Tor put there is still caught by its name and strings when
	// it isn't Windows' own).
	if !strings.HasPrefix(strings.ToLower(path), systemRoot) && fi.Size() <= MaxScan {
		if f, err := os.Open(path); err == nil {
			contents, _ = io.ReadAll(io.LimitReader(f, MaxScan))
			f.Close()
		}
	}
	v, why := Classify(path, ReadVersionInfo(path), contents)
	w.mu.Lock()
	if len(w.cache) > 5000 {
		w.cache = map[string]cached{}
	}
	w.cache[key] = cached{v, why}
	w.mu.Unlock()
	return v, why
}

// Scan checks every process started since the last scan.
func (w *Watcher) Scan() {
	pids, err := processes()
	if err != nil {
		w.Log("process list: %v", err)
		return
	}
	alive := map[uint32]string{}
	for _, pid := range pids {
		if pid == 0 || pid == 4 {
			continue
		}
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE, false, pid)
		if err != nil {
			continue // protected (system) processes
		}
		path, err := imagePath(h)
		if err != nil || strings.ToLower(path) == w.self {
			windows.CloseHandle(h)
			continue
		}
		alive[pid] = path
		if w.seen[pid] == path {
			windows.CloseHandle(h)
			continue
		}
		if v, why := w.Judge(path); v != Allow {
			_ = windows.TerminateProcess(h, 1)
			w.Log("killed %s (pid %d): %s, %s", path, pid, v, why)
			if v == Tor {
				go w.removeTor(path)
			}
		}
		windows.CloseHandle(h)
	}
	w.seen = alive
}

// removeTor deletes a Tor program, or its whole Tor Browser folder.
func (w *Watcher) removeTor(exe string) {
	time.Sleep(time.Second) // let it exit, so its files can go
	for d := filepath.Dir(exe); len(d) > 3; d = filepath.Dir(d) {
		if TorBrowserDir(d) {
			w.remove(d, "Tor Browser")
			return
		}
		if filepath.Dir(d) == d {
			break
		}
	}
	w.remove(exe, "Tor")
}

// protected: folders never removed, whatever is in them.
func protected(p string) bool {
	p = strings.ToLower(filepath.Clean(p))
	if strings.Count(p, `\`) < 3 { // C:\Users\name and above
		return true
	}
	for _, env := range []string{"SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "USERPROFILE", "PUBLIC"} {
		if v := os.Getenv(env); v != "" && strings.EqualFold(p, filepath.Clean(v)) {
			return true
		}
	}
	return strings.HasPrefix(p, systemRoot)
}

func (w *Watcher) remove(p, what string) {
	if protected(p) {
		w.Log("not removing %s (%s): a protected folder", p, what)
		return
	}
	if err := os.RemoveAll(p); err != nil {
		w.Log("couldn't remove %s (%s): %v", p, what, err)
		return
	}
	w.Log("removed %s (%s)", p, what)
}

// profiles: each user's folder.
func profiles() []string {
	root := filepath.Join(os.Getenv("SystemDrive")+`\`, "Users")
	ents, _ := os.ReadDir(root)
	var out []string
	for _, e := range ents {
		n := strings.ToLower(e.Name())
		if e.IsDir() && n != "public" && n != "default" && n != "default user" && n != "all users" {
			out = append(out, filepath.Join(root, e.Name()))
		}
	}
	return out
}

var skipDirs = map[string]bool{"node_modules": true, ".git": true, "$recycle.bin": false}

// Sweep removes Tor Browser installers, archives and folders, and Tails and
// Whonix images, under the users' folders. quick looks only at the places
// downloads land.
func (w *Watcher) Sweep(quick bool) {
	for _, home := range profiles() {
		if quick {
			for _, d := range []string{"Downloads", "Desktop", `AppData\Local\Temp`} {
				w.sweepDir(filepath.Join(home, d), 1)
			}
			continue
		}
		w.sweepDir(home, 6)
	}
	for _, d := range []string{os.Getenv("SystemDrive") + `\`, os.Getenv("TEMP")} {
		w.sweepDir(d, 1)
	}
}

func (w *Watcher) sweepDir(dir string, depth int) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		p := filepath.Join(dir, e.Name())
		if e.Type()&os.ModeSymlink != 0 {
			continue
		}
		if e.IsDir() {
			if TorBrowserDir(p) {
				if _, err := os.Stat(filepath.Join(p, "Browser", "firefox.exe")); err == nil {
					w.remove(p, "Tor Browser")
					continue
				}
			}
			n := strings.ToLower(e.Name())
			if depth > 1 && !skipDirs[n] && n != "appdata" {
				// AppData is huge; Temp is swept on its own.
				if info, err := e.Info(); err == nil && info.Mode()&os.ModeIrregular == 0 {
					w.sweepDir(p, depth-1)
				}
			}
			continue
		}
		if SweptFile(e.Name()) {
			w.remove(p, "Tor/Tails/Whonix download")
		}
	}
}
