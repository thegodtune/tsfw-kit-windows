//go:build windows

package nsfwguard

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// PollInterval: how often the media players' open files are looked at.
const PollInterval = 300 * time.Millisecond

var (
	ntdll                    = windows.NewLazySystemDLL("ntdll.dll")
	procNtSuspendProcess     = ntdll.NewProc("NtSuspendProcess")
	procNtResumeProcess      = ntdll.NewProc("NtResumeProcess")
	procNtQuerySystemInfo    = ntdll.NewProc("NtQuerySystemInformation")
	systemExtendedHandleInfo = uintptr(64)
	statusInfoLengthMismatch = uint32(0xC0000004)
)

func withProcess(pid uint32, access uint32, f func(windows.Handle) error) error {
	h, err := windows.OpenProcess(access, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return f(h)
}

func suspend(pid uint32) error {
	return withProcess(pid, windows.PROCESS_SUSPEND_RESUME, func(h windows.Handle) error {
		if r, _, _ := procNtSuspendProcess.Call(uintptr(h)); r != 0 {
			return windows.NTStatus(r)
		}
		return nil
	})
}

func resumeOrKill(pid uint32, kill bool) {
	if kill {
		_ = withProcess(pid, windows.PROCESS_TERMINATE, func(h windows.Handle) error { return windows.TerminateProcess(h, 1) })
		return
	}
	_ = withProcess(pid, windows.PROCESS_SUSPEND_RESUME, func(h windows.Handle) error {
		procNtResumeProcess.Call(uintptr(h))
		return nil
	})
}

type proc struct {
	pid, parent uint32
	name        string // lower case
}

func processes() map[uint32]proc {
	out := map[uint32]proc{}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return out
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		out[e.ProcessID] = proc{e.ProcessID, e.ParentProcessID, strings.ToLower(windows.UTF16ToString(e.ExeFile[:]))}
	}
	return out
}

// loadsMediaLib: whether a process has a media player's library loaded.
func loadsMediaLib(pid uint32) bool {
	found := false
	_ = withProcess(pid, windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, func(h windows.Handle) error {
		mods := make([]windows.Handle, 1024)
		var need uint32
		if err := windows.EnumProcessModules(h, &mods[0], uint32(len(mods))*uint32(unsafe.Sizeof(mods[0])), &need); err != nil {
			return err
		}
		n := int(need / uint32(unsafe.Sizeof(mods[0])))
		if n > len(mods) {
			n = len(mods)
		}
		buf := make([]uint16, 260)
		for _, m := range mods[:n] {
			if windows.GetModuleBaseName(h, m, &buf[0], uint32(len(buf))) == nil && MediaLib(strings.ToLower(windows.UTF16ToString(buf))) {
				found = true
				return nil
			}
		}
		return nil
	})
	return found
}

type handleEntry struct {
	Object                uintptr
	UniqueProcessID       uintptr
	HandleValue           uintptr
	GrantedAccess         uint32
	CreatorBackTraceIndex uint16
	ObjectTypeIndex       uint16
	HandleAttributes      uint32
	Reserved              uint32
}

// handles: every open handle on the machine.
func handles() []handleEntry {
	size := uint32(4 << 20)
	for tries := 0; tries < 8; tries++ {
		buf := make([]byte, size)
		var need uint32
		r, _, _ := procNtQuerySystemInfo.Call(systemExtendedHandleInfo, uintptr(unsafe.Pointer(&buf[0])), uintptr(size), uintptr(unsafe.Pointer(&need)))
		if uint32(r) == statusInfoLengthMismatch {
			size = max(size*2, need+1<<20)
			continue
		}
		if r != 0 {
			return nil
		}
		n := *(*uintptr)(unsafe.Pointer(&buf[0]))
		first := unsafe.Pointer(&buf[2*unsafe.Sizeof(uintptr(0))])
		entries := unsafe.Slice((*handleEntry)(first), n)
		out := make([]handleEntry, n)
		copy(out, entries)
		return out
	}
	return nil
}

var (
	fileTypeOnce  sync.Once
	fileTypeIndex uint16
)

// fileType: the object type number Windows gives open files (it varies
// between versions), found from a file this process opens itself.
func fileType() uint16 {
	fileTypeOnce.Do(func() {
		f, err := os.Open(os.Args[0])
		if err != nil {
			return
		}
		defer f.Close()
		me := uintptr(os.Getpid())
		for _, e := range handles() {
			if e.UniqueProcessID == me && e.HandleValue == f.Fd() {
				fileTypeIndex = e.ObjectTypeIndex
				return
			}
		}
	})
	return fileTypeIndex
}

// openFiles: the files on disk the given processes have open.
func openFiles(pids map[uint32]bool) map[uint32][]string {
	out := map[uint32][]string{}
	ft := fileType()
	if ft == 0 {
		return out
	}
	self := windows.CurrentProcess()
	procs := map[uint32]windows.Handle{}
	defer func() {
		for _, h := range procs {
			if h != 0 {
				windows.CloseHandle(h)
			}
		}
	}()
	for _, e := range handles() {
		pid := uint32(e.UniqueProcessID)
		if e.ObjectTypeIndex != ft || !pids[pid] {
			continue
		}
		ph, ok := procs[pid]
		if !ok {
			ph, _ = windows.OpenProcess(windows.PROCESS_DUP_HANDLE, false, pid)
			procs[pid] = ph
		}
		if ph == 0 {
			continue
		}
		var dup windows.Handle
		if windows.DuplicateHandle(ph, windows.Handle(e.HandleValue), self, &dup, 0, false, windows.DUPLICATE_SAME_ACCESS) != nil {
			continue
		}
		// Only files on disk: asking a pipe for its name can hang.
		if t, _ := windows.GetFileType(dup); t == windows.FILE_TYPE_DISK {
			if p, err := FinalPath(dup); err == nil {
				out[pid] = append(out[pid], p)
			}
		}
		windows.CloseHandle(dup)
	}
	return out
}

// killHolders kills the media players that have path open.
func killHolders(path string, log func(string, ...any)) {
	all := processes()
	me := uint32(os.Getpid())
	pids := map[uint32]bool{}
	for pid, p := range all {
		if pid != 0 && pid != 4 && !Browsers[p.name] && !ours(p, all, me) {
			pids[pid] = true
		}
	}
	for pid, files := range openFiles(pids) {
		for _, f := range files {
			if strings.EqualFold(f, path) {
				resumeOrKill(pid, true)
				log("killed pid=%d (%s), which had %s open", pid, all[pid].name, path)
				break
			}
		}
	}
}

// Players watches media players: see Guard.Played.
type PlayerWatch struct {
	G       *Guard
	media   map[uint32]media // pid -> whether it's a player
	handled map[string]bool  // "pid|key" already resumed or killed
}

// media: whether a process is a player, and when its libraries were looked
// at (again every few seconds: players load their libraries after starting).
type media struct {
	player bool
	at     time.Time
}

func (w *PlayerWatch) Run(stop <-chan struct{}) {
	w.media, w.handled = map[uint32]media{}, map[string]bool{}
	t := time.NewTicker(PollInterval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			w.scan()
		}
	}
}

// ours: nsfw-guard itself and what it runs (the classifier and its ffmpeg).
func ours(p proc, all map[uint32]proc, me uint32) bool {
	for i := 0; i < 8 && p.pid != 0; i++ {
		if p.pid == me {
			return true
		}
		q, ok := all[p.parent]
		if !ok || q.pid == p.pid {
			return false
		}
		p = q
	}
	return false
}

func (w *PlayerWatch) scan() {
	all := processes()
	me := uint32(os.Getpid())
	players := map[uint32]bool{}
	for pid, p := range all {
		if pid == 0 || pid == 4 || Browsers[p.name] {
			continue
		}
		m, ok := w.media[pid]
		if !ok || (!m.player && time.Since(m.at) > 5*time.Second) {
			m = media{Players[p.name] || loadsMediaLib(pid), time.Now()}
			w.media[pid] = m
		}
		if m.player && !ours(p, all, me) {
			players[pid] = true
		}
	}
	for pid := range w.media {
		if _, ok := all[pid]; !ok {
			delete(w.media, pid)
		}
	}
	if len(players) == 0 {
		w.handled = map[string]bool{}
		return
	}
	alive := map[string]bool{}
	for pid, files := range openFiles(players) {
		seen := map[string]bool{}
		for _, path := range files {
			if seen[path] {
				continue
			}
			seen[path] = true
			key, ok := Candidate(path, true, w.G.Skip)
			if !ok {
				continue
			}
			k := key + "|" + strconv.Itoa(int(pid))
			alive[k] = true
			if w.handled[k] {
				continue
			}
			if w.G.Played(pid, key, path) {
				w.handled[k] = true
			}
		}
	}
	for k := range w.handled {
		if !alive[k] {
			delete(w.handled, k)
		}
	}
}
