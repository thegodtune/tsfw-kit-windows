// Package torguard is tor-guard for Windows: it keeps Tor, Tor Browser and
// the browsers the kit can't manage off this machine.
//
//  1. Processes: every new process is checked. Tor, arti and the pluggable
//     transports are recognised by file name, by Tor Browser's folder, and
//     by strings found only inside their executables, so a renamed copy is
//     caught. Browsers the kit can't manage (Opera, Vivaldi, LibreWolf, ...)
//     are recognised by the product name in the file's version information,
//     which renaming the .exe doesn't change. Tor is killed and its files
//     deleted; an unmanaged browser is killed.
//  2. Files: Tor Browser installers and archives, and Tails and Whonix
//     images, are swept from the users' folders.
//  3. Network: every public Tor relay, and the servers of the Tor, Tails and
//     Whonix download sites, are unreachable (rules in egress-guard), from a
//     list refreshed every six hours and cached for offline boots.
//
// The same rules as tor-guard on Linux, in Windows' terms.
package torguard

import (
	"bytes"
	"path/filepath"
	"regexp"
	"strings"
)

// TorNames are the executables of Tor and its helpers (lower case, no .exe).
var TorNames = map[string]bool{
	"tor": true, "arti": true, "obfs4proxy": true, "lyrebird": true, "snowflake-client": true,
	"webtunnel-client": true, "conjure-client": true, "meek-client": true, "meek-client-torbrowser": true,
	"onionshare": true, "onionshare-cli": true, "onionshare-gui": true, "torbrowser-launcher": true,
	"tor-browser": true, "torbrowser": true,
}

// Signatures are strings found only inside these programs' executables.
var Signatures = [][]byte{
	[]byte("Tor can't help you if you use it wrong"),
	[]byte("__OwningControllerProcess"),
	[]byte("DataDirectoryGroupReadable"),
	[]byte("tor_circmgr"), []byte("tor-circmgr"), []byte("arti_client"), []byte("arti-client"),
	[]byte("tpo/anti-censorship/pluggable-transports"),
	[]byte("gitlab.com/yawning/obfs4"),
}

// MaxScan is the largest executable searched for signatures.
const MaxScan = 128 << 20

var torPathRE = regexp.MustCompile(`(?i)(tor[ _-]?browser|torbrowser|\\TorBrowser\\|onionshare)`)

// TorProducts are words in the version information of Tor's programs.
var torProducts = regexp.MustCompile(`(?i)(tor browser|torbrowser|onionshare|the tor project)`)

// UnmanagedProducts are the browsers the kit can't put its policies on,
// recognised by the product name or original file name the browser's own
// version information gives. (Chrome, Edge, Brave, Chromium, Firefox and
// Zen read the kit's policies and are left alone.)
var unmanagedProducts = regexp.MustCompile(`(?i)\b(opera|vivaldi|yandex|librewolf|waterfox|floorp|mullvad browser|pale ?moon|basilisk|seamonkey|thorium|supermium|catsxp|ungoogled|cent ?browser|maxthon|avast secure browser|avg secure browser|ccleaner browser|epic privacy browser|slimjet|ur browser|comodo dragon|srware iron|360 ?(secure|extreme|chrome)|qq ?browser|uc ?browser|sogou explorer|coc ?coc|naver whale|arc browser|wavebox|ghost browser|falkon|qutebrowser|midori|k-meleon|otter browser|ladybird)\b`)

// VersionInfo is what a Windows executable says about itself.
type VersionInfo struct {
	ProductName, FileDescription, OriginalFilename, CompanyName string
}

func (v VersionInfo) text() string {
	return strings.Join([]string{v.ProductName, v.FileDescription, v.OriginalFilename, v.CompanyName}, " | ")
}

// Verdict is what to do with a program.
type Verdict int

const (
	Allow            Verdict = iota
	Tor                      // kill, delete
	UnmanagedBrowser         // kill
)

func (v Verdict) String() string {
	return [...]string{"allowed", "Tor", "unmanaged browser"}[v]
}

// Classify decides from the executable's path, its version information and
// (if readable) its contents. contents may be nil.
func Classify(path string, info VersionInfo, contents []byte) (Verdict, string) {
	name := winBase(path)
	base := strings.ToLower(strings.TrimSuffix(name, filepath.Ext(name)))
	if TorNames[base] {
		return Tor, "named " + name
	}
	if torProducts.MatchString(info.text()) {
		return Tor, "version information: " + info.text()
	}
	// Tor Browser is a Firefox: by its folder.
	if (base == "firefox" || base == "tor") && torPathRE.MatchString(path) {
		return Tor, "Tor Browser's folder"
	}
	for _, s := range Signatures {
		if contents != nil && bytes.Contains(contents, s) {
			return Tor, "contains " + string(s)
		}
	}
	if m := unmanagedProducts.FindString(info.ProductName + " | " + info.OriginalFilename + " | " + info.FileDescription); m != "" {
		return UnmanagedBrowser, "version information says " + m
	}
	return Allow, ""
}

// Swept files: Tor Browser installers and archives, Tails and Whonix images.
var (
	archiveRE = regexp.MustCompile(`(?i)^(tor-?browser|torbrowser|tor-expert-bundle|tor-win|tor-package|onionshare|mullvad-browser)[^\\/]*\.(exe|msi|zip|7z|tar\.xz|tar\.gz|tar|xz|gz|asc)$`)
	imageRE   = regexp.MustCompile(`(?i)^(tails-(amd64|i386)[^\\/]*\.(iso|img)|whonix[^\\/]*\.(ova|qcow2|vmdk|vdi|xz|iso))$`)
)

// SweptFile reports whether a file with this name is removed on sight.
func SweptFile(name string) bool {
	return archiveRE.MatchString(name) || imageRE.MatchString(name)
}

// winBase is the last element of a Windows path (on any OS, for tests).
func winBase(p string) string {
	p = strings.TrimRight(p, `\/`)
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// TorBrowserDir reports whether dir is a Tor Browser install (its whole
// folder is removed, not only the .exe).
func TorBrowserDir(dir string) bool {
	b := strings.ToLower(winBase(dir))
	return b == "tor browser" || b == "torbrowser" || b == "tor-browser"
}
