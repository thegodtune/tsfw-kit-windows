// Package nsfwguard keeps explicit videos off this machine, fully offline.
//
// Three ways a video gets checked:
//
//  1. On arrival: every fixed and removable drive is watched (USB drives as
//     they're plugged in); a new or changed video anywhere is checked a few
//     seconds after it was last written (downloads, copies, extracted
//     archives, files moved to the Recycle Bin).
//  2. On startup: every existing video is checked once, and each newly
//     plugged-in drive is scanned when it appears.
//  3. On play: a media player (VLC, mpv, PotPlayer, MPC, Media Player, ...,
//     or any program with ffmpeg's, libvlc's or libmpv's libraries loaded)
//     that opens an unchecked video is paused until the file is checked.
//
// A video the classifier flags is blocked: any player with it open is killed
// and the signed-in user gets a message. It then gets the classifier's
// stricter confirm test: confirmed means it is permanently deleted;
// otherwise it stays, but is killed whenever played.
//
// The classifier (NudeNet, in Python, the same code as the Linux kit) runs
// as a child process; see components/nsfw-guard. Verdicts are cached by
// file identity, so each file is only checked once.
package nsfwguard

import (
	"bytes"
	"strings"
)

// MinSize: smaller files aren't checked (no real video is this small).
const MinSize = 256 * 1024

// VideoExts are checked whatever their contents. No ".ts": that's also
// TypeScript (MPEG-TS is recognized by its contents instead).
var VideoExts = map[string]bool{
	".mp4": true, ".m4v": true, ".mkv": true, ".webm": true, ".avi": true, ".mov": true,
	".wmv": true, ".flv": true, ".mpg": true, ".mpeg": true, ".m2ts": true, ".mts": true,
	".3gp": true, ".ogv": true, ".vob": true, ".f4v": true, ".asf": true,
}

// noMagic: extensions whose contents aren't looked at by the scans (a
// program's own files: reading each adds nothing). A video renamed to one of
// these is still checked when it's played.
var noMagic = map[string]bool{
	".dll": true, ".exe": true, ".sys": true, ".mui": true, ".pdb": true, ".lib": true,
	".obj": true, ".msi": true, ".cab": true, ".pyd": true, ".winmd": true, ".node": true,
}

// HeaderSize: how much of a file VideoHeader needs.
const HeaderSize = 189

// HEIC/AVIF photos share the MP4 container; they are images, not videos.
var stillBrands = [][]byte{[]byte("heic"), []byte("heix"), []byte("heim"), []byte("heis"), []byte("mif1"), []byte("msf1"), []byte("avif")}

// Ext: a path's extension, lower case ("" if none).
func Ext(path string) string {
	i := strings.LastIndexAny(path, `.\/`)
	if i < 0 || path[i] != '.' {
		return ""
	}
	return strings.ToLower(path[i:])
}

// VideoHeader: whether a file's first HeaderSize bytes are a video container's.
func VideoHeader(h []byte) bool {
	switch {
	case len(h) >= 12 && string(h[4:8]) == "ftyp": // mp4 / mov
		for _, b := range stillBrands {
			if bytes.Equal(h[8:12], b) {
				return false
			}
		}
		return true
	case len(h) >= 4 && bytes.Equal(h[:4], []byte{0x1a, 0x45, 0xdf, 0xa3}): // mkv / webm
		return true
	case len(h) >= 12 && string(h[:4]) == "RIFF" && string(h[8:12]) == "AVI ":
		return true
	case len(h) >= 3 && string(h[:3]) == "FLV":
		return true
	case len(h) >= 16 && bytes.Equal(h[:16], []byte{0x30, 0x26, 0xb2, 0x75, 0x8e, 0x66, 0xcf, 0x11, 0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62, 0xce, 0x6c}): // asf / wmv
		return true
	case len(h) >= 4 && (bytes.Equal(h[:4], []byte{0, 0, 1, 0xba}) || bytes.Equal(h[:4], []byte{0, 0, 1, 0xb3})): // mpeg-ps
		return true
	case len(h) >= HeaderSize && h[0] == 0x47 && h[188] == 0x47: // mpeg-ts
		return true
	}
	return false
}

// IsVideo: whether a file is a video, by its extension or (unless the
// extension rules it out and !player) its first bytes, read by header.
func IsVideo(path string, player bool, header func() []byte) bool {
	ext := Ext(path)
	if VideoExts[ext] {
		return true
	}
	if noMagic[ext] && !player {
		return false
	}
	return VideoHeader(header())
}

// Skip: where nsfw-guard never looks.
type Skip struct {
	Prefixes []string // lower case, ending in `\`
}

// Dependency trees: huge, and never user media.
var skipParts = []string{`\node_modules\`, `\.git\`, `\system volume information\`}

// Skipped: whether path (a file, or a folder ending in `\`) is never checked.
func (s Skip) Skipped(path string) bool {
	p := strings.ToLower(path)
	for _, pre := range s.Prefixes {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	for _, part := range skipParts {
		if strings.Contains(p, part) {
			return true
		}
	}
	return false
}

// NewSkip: Windows itself and the kit's own folders.
func NewSkip(dirs ...string) Skip {
	var s Skip
	for _, d := range dirs {
		if d = strings.TrimRight(d, `\`); d != "" {
			s.Prefixes = append(s.Prefixes, strings.ToLower(d)+`\`)
		}
	}
	return s
}

// Players: media players, by program name (lower case). Programs that load
// ffmpeg's, libvlc's or libmpv's libraries count too (MediaLibs).
var Players = map[string]bool{
	"vlc.exe": true, "mpv.exe": true, "mpvnet.exe": true, "ffplay.exe": true,
	"potplayer.exe": true, "potplayer64.exe": true, "potplayermini.exe": true, "potplayermini64.exe": true,
	"mpc-hc.exe": true, "mpc-hc64.exe": true, "mpc-be.exe": true, "mpc-be64.exe": true,
	"wmplayer.exe": true, "microsoft.media.player.exe": true, "video.ui.exe": true,
	"kmplayer.exe": true, "kmplayer64x.exe": true, "gom.exe": true, "gomplayer.exe": true,
	"smplayer.exe": true, "mplayer.exe": true, "kodi.exe": true, "5kplayer.exe": true,
	"haruna.exe": true, "mpc-qt.exe": true, "daumpotplayer.exe": true, "bsplayer.exe": true,
	"realplay.exe": true, "quicktimeplayer.exe": true, "qmplay2.exe": true, "celluloid.exe": true,
}

// MediaLibs: a program with one of these loaded is a player (lower-case
// prefixes of library names).
var MediaLibs = []string{"avcodec-", "avformat-", "libvlc.dll", "libvlccore.dll", "libmpv-", "mpv-"}

// Browsers are never paused: they keep media chunks open in their caches,
// and the kit manages them (BlockNSFW, Sieve and the DNS filter).
var Browsers = map[string]bool{
	"chrome.exe": true, "msedge.exe": true, "brave.exe": true, "firefox.exe": true, "zen.exe": true,
	"msedgewebview2.exe": true,
}

// MediaLib: whether a loaded library's name (lower case) is a media player's.
func MediaLib(name string) bool {
	for _, l := range MediaLibs {
		if strings.HasPrefix(name, l) && strings.HasSuffix(name, ".dll") {
			return true
		}
	}
	return false
}
