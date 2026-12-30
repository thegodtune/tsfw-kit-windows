//go:build windows

package nsfwguard

import (
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wtsapi32           = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSSendMessage = wtsapi32.NewProc("WTSSendMessageW")
)

// Notify shows a message to everyone signed in (it doesn't wait for them).
func Notify(title, body string) {
	go func() {
		var sessions *windows.WTS_SESSION_INFO
		var n uint32
		if windows.WTSEnumerateSessions(0, 0, 1, &sessions, &n) != nil {
			return
		}
		defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(sessions)))
		t, _ := windows.UTF16FromString("nsfw-guard: " + title)
		b, _ := windows.UTF16FromString(body)
		for _, s := range unsafe.Slice(sessions, n) {
			if s.State != windows.WTSActive {
				continue
			}
			var resp uint32
			const mbIconWarning = 0x30
			procWTSSendMessage.Call(0, uintptr(s.SessionID),
				uintptr(unsafe.Pointer(&t[0])), uintptr(len(t)*2),
				uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)*2),
				mbIconWarning, 60, uintptr(unsafe.Pointer(&resp)), 0)
		}
	}()
}

// Job: the classifier and its ffmpeg run in a job that ends with
// nsfw-guard, so none is left behind when the service stops or crashes.
type Job struct{ h windows.Handle }

func NewJob() (*Job, error) {
	h, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(h, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return &Job{h}, nil
}

// Prepare: no console window.
func (j *Job) Prepare(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
}

// Started puts the new process in the job.
func (j *Job) Started(cmd *exec.Cmd) {
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	_ = windows.AssignProcessToJobObject(j.h, h)
}
