package torguard

import (
	"bytes"
	"strconv"
	"strings"
	"testing"
)

func TestClassify(t *testing.T) {
	sig := []byte("xx Tor can't help you if you use it wrong xx")
	for _, c := range []struct {
		path     string
		info     VersionInfo
		contents []byte
		want     Verdict
	}{
		{`C:\Users\a\Desktop\Tor Browser\Browser\TorBrowser\Tor\tor.exe`, VersionInfo{}, nil, Tor},
		{`C:\Users\a\Desktop\Tor Browser\Browser\firefox.exe`, VersionInfo{ProductName: "Firefox"}, nil, Tor},
		{`C:\Users\a\Downloads\notepad2.exe`, VersionInfo{}, sig, Tor}, // renamed tor.exe
		{`C:\Users\a\x\lyrebird.exe`, VersionInfo{}, nil, Tor},
		{`C:\Users\a\x\update.exe`, VersionInfo{ProductName: "Tor Browser"}, nil, Tor},
		{`C:\Users\a\AppData\Local\Programs\Opera\opera.exe`, VersionInfo{ProductName: "Opera Internet Browser"}, nil, UnmanagedBrowser},
		{`C:\Users\a\Downloads\calc.exe`, VersionInfo{ProductName: "Vivaldi", OriginalFilename: "vivaldi.exe"}, nil, UnmanagedBrowser}, // renamed
		{`C:\Program Files\LibreWolf\librewolf.exe`, VersionInfo{ProductName: "LibreWolf"}, nil, UnmanagedBrowser},
		{`C:\Program Files\Google\Chrome\Application\chrome.exe`, VersionInfo{ProductName: "Google Chrome"}, nil, Allow},
		{`C:\Program Files\Mozilla Firefox\firefox.exe`, VersionInfo{ProductName: "Firefox", CompanyName: "Mozilla Corporation"}, nil, Allow},
		{`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`, VersionInfo{ProductName: "Microsoft Edge"}, nil, Allow},
		{`C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`, VersionInfo{ProductName: "Microsoft Office", FileDescription: "Microsoft Word"}, nil, Allow},
		{`C:\Users\a\torrent\qbittorrent.exe`, VersionInfo{ProductName: "qBittorrent"}, nil, Allow},
		{`C:\tools\monitor.exe`, VersionInfo{FileDescription: "Operations monitor"}, nil, Allow},
	} {
		if got, why := Classify(c.path, c.info, c.contents); got != c.want {
			t.Errorf("%s (%+v): %v (%s), want %v", c.path, c.info, got, why, c.want)
		}
	}
}

func TestSweptFile(t *testing.T) {
	for name, want := range map[string]bool{
		"tor-browser-windows-x86_64-portable-14.0.exe": true,
		"torbrowser-install-win64-13.0_ALL.exe":        true,
		"tails-amd64-6.10.img":                         true,
		"Whonix-Xfce-17.ova":                           true,
		"mullvad-browser-windows-x86_64-14.0.exe":      true,
		"tortoisegit-2.15.exe":                         false,
		"report.pdf":                                   false,
	} {
		if got := SweptFile(name); got != want {
			t.Errorf("SweptFile(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestParseOnionoo(t *testing.T) {
	var b bytes.Buffer
	b.WriteString(`{"relays":[`)
	for i := 0; i < 1200; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"a":["10.0.` + strconv.Itoa(i/250) + `.` + strconv.Itoa(i%250) + `","[2001:db8::` + strconv.Itoa(i) + `]"]}`)
	}
	b.WriteString(`]}`)
	l, err := ParseOnionoo(strings.NewReader(b.String()))
	if err != nil || len(l.V4) != 1200 || len(l.V6) != 1200 {
		t.Fatalf("%v: %d v4, %d v6", err, len(l.V4), len(l.V6))
	}
}
