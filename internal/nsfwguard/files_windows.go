//go:build windows

package nsfwguard

import (
	"fmt"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// open: a file for reading, letting everyone else do anything with it.
func open(path string) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(p, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
}

// Hold opens a file so it can't be renamed, moved or deleted while it's
// checked (the check can't be dodged by renaming it halfway); everyone can
// still read it, and the classifier's ffmpeg reads it by its path. If
// another program has it open in a way that rules that out, it's opened
// normally.
func Hold(path string) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err == windows.ERROR_SHARING_VIOLATION {
		return open(path)
	}
	return h, err
}

// FinalPath: where an open file is now.
func FinalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0 /* FILE_NAME_NORMALIZED | VOLUME_NAME_DOS */)
	if err != nil {
		return "", err
	}
	if int(n) > len(buf) {
		return "", windows.ERROR_INSUFFICIENT_BUFFER
	}
	return cleanPath(windows.UTF16ToString(buf[:n])), nil
}

// cleanPath drops the \\?\ prefix Windows puts on final paths.
func cleanPath(p string) string {
	if strings.HasPrefix(p, `\\?\UNC\`) {
		return `\\` + p[8:]
	}
	return strings.TrimPrefix(p, `\\?\`)
}

// Candidate: if path is a video worth checking, its cache key: the file's
// identity (volume and file id, which renaming and moving within a drive
// keep), size and last-write time, so a changed file is checked again.
func Candidate(path string, player bool, skip Skip) (string, bool) {
	if skip.Skipped(path) {
		return "", false
	}
	h, err := open(path)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(h)
	var fi windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &fi) != nil {
		return "", false
	}
	if fi.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_DEVICE) != 0 {
		return "", false
	}
	if t, _ := windows.GetFileType(h); t != windows.FILE_TYPE_DISK {
		return "", false
	}
	size := int64(fi.FileSizeHigh)<<32 | int64(fi.FileSizeLow)
	if size < MinSize {
		return "", false
	}
	header := func() []byte {
		b := make([]byte, HeaderSize)
		var n uint32
		_ = windows.ReadFile(h, b, &n, nil)
		return b[:n]
	}
	if !IsVideo(path, player, header) {
		return "", false
	}
	mtime := time.Unix(0, fi.LastWriteTime.Nanoseconds()).UnixNano()
	return fmt.Sprintf("%x:%x%08x:%d:%d", fi.VolumeSerialNumber, fi.FileIndexHigh, fi.FileIndexLow, size, mtime), true
}
