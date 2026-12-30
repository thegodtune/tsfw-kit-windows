package nsfwguard

import (
	"bytes"
	"testing"
)

func TestVideoHeader(t *testing.T) {
	pad := func(b []byte) []byte { return append(b, make([]byte, HeaderSize)...)[:HeaderSize] }
	ts := make([]byte, HeaderSize)
	ts[0], ts[188] = 0x47, 0x47
	for _, c := range []struct {
		name string
		h    []byte
		want bool
	}{
		{"mp4", pad([]byte("\x00\x00\x00\x20ftypisom")), true},
		{"mov", pad([]byte("\x00\x00\x00\x14ftypqt  ")), true},
		{"heic photo", pad([]byte("\x00\x00\x00\x18ftypheic")), false},
		{"avif photo", pad([]byte("\x00\x00\x00\x1cftypavif")), false},
		{"mkv", pad([]byte{0x1a, 0x45, 0xdf, 0xa3}), true},
		{"avi", pad([]byte("RIFF\x00\x00\x00\x00AVI LIST")), true},
		{"wav", pad([]byte("RIFF\x00\x00\x00\x00WAVEfmt ")), false},
		{"flv", pad([]byte("FLV\x01")), true},
		{"wmv", pad([]byte{0x30, 0x26, 0xb2, 0x75, 0x8e, 0x66, 0xcf, 0x11, 0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62, 0xce, 0x6c}), true},
		{"mpeg-ps", pad([]byte{0, 0, 1, 0xba}), true},
		{"mpeg-ts", ts, true},
		{"short ts", ts[:100], false},
		{"png", pad([]byte("\x89PNG\r\n\x1a\n")), false},
		{"zip", pad([]byte("PK\x03\x04")), false},
		{"empty", nil, false},
	} {
		if got := VideoHeader(c.h); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

func TestIsVideo(t *testing.T) {
	mp4 := append([]byte("\x00\x00\x00\x20ftypisom"), bytes.Repeat([]byte{0}, 200)...)
	none := make([]byte, HeaderSize)
	read := func(b []byte) func() []byte { return func() []byte { return b } }
	for _, c := range []struct {
		path   string
		player bool
		h      []byte
		want   bool
	}{
		{`C:\Users\a\Downloads\clip.MP4`, false, none, true},
		{`C:\Users\a\Downloads\clip.mkv`, false, none, true},
		{`C:\Users\a\Downloads\renamed.txt`, false, mp4, true},
		{`C:\Users\a\Downloads\noext`, false, mp4, true},
		{`C:\Users\a\Downloads\hidden.dll`, false, mp4, false}, // scans don't read program files
		{`C:\Users\a\Downloads\hidden.dll`, true, mp4, true},   // players do
		{`C:\Users\a\code\app.ts`, false, none, false},
		{`C:\Users\a\Documents\report.pdf`, false, none, false},
		{`C:\Users\a\v.d\file`, false, none, false},
	} {
		if got := IsVideo(c.path, c.player, read(c.h)); got != c.want {
			t.Errorf("%s (player %v): got %v", c.path, c.player, got)
		}
	}
}

func TestExt(t *testing.T) {
	for p, want := range map[string]string{`C:\a\b.MP4`: ".mp4", `C:\a.d\b`: "", `b`: "", `C:\a\.mkv`: ".mkv", `x.tar.gz`: ".gz"} {
		if got := Ext(p); got != want {
			t.Errorf("Ext(%q) = %q", p, got)
		}
	}
}

func TestSkipped(t *testing.T) {
	s := NewSkip(`C:\Windows`, `C:\Program Files\tsfw-kit\`, `C:\ProgramData\tsfw-kit`, "")
	for p, want := range map[string]bool{
		`C:\Windows\System32\x.mp4`:                   true,
		`c:\windows\`:                                 true,
		`C:\WindowsApps\x.mp4`:                        false,
		`C:\Program Files\tsfw-kit\nsfw-guard\x.mp4`:  true,
		`C:\ProgramData\tsfw-kit\nsfw-guard\verdicts`: true,
		`C:\Users\a\Downloads\x.mp4`:                  false,
		`C:\Users\a\code\node_modules\x\video.mp4`:    true,
		`D:\.git\objects\x`:                           true,
		`D:\System Volume Information\x`:              true,
		`D:\Videos\x.mp4`:                             false,
		`C:\$Recycle.Bin\S-1-5-21\$R1.mp4`:            false,
	} {
		if got := s.Skipped(p); got != want {
			t.Errorf("Skipped(%q) = %v", p, got)
		}
	}
}

func TestMediaLib(t *testing.T) {
	for n, want := range map[string]bool{"avcodec-61.dll": true, "libvlc.dll": true, "libmpv-2.dll": true, "mpv-2.dll": true, "avformat-61.dll": true, "kernel32.dll": false, "mfplat.dll": false, "avcodec-61.pdb": false} {
		if got := MediaLib(n); got != want {
			t.Errorf("MediaLib(%q) = %v", n, got)
		}
	}
}
