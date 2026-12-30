# tsfw-kit for Windows

Blocks pornography on Windows at every layer: browsers, DNS, network, Tor and
files on disk. The Windows edition of [tsfw-kit](https://github.com/thegodtune/tsfw-kit)
(for Linux, and the [iPhone, iPad and Mac guide](https://github.com/thegodtune/tsfw-kit/blob/main/apple/README.md)).

It is built so that switching it off takes deliberate, slow effort: settings
are locked by policy, services restart themselves, and a self-check puts back
whatever is removed.

**Work in progress.** It's being built in phases, each tested on Windows
before the next. Until the first release, use it only to try it out.

| Phase | Layer | State |
|---|---|---|
| 1 | Browsers: ExtensionGuard keeps BlockNSFW and Sieve installed in Chrome, Edge, Brave, Firefox and Zen; private and guest windows off; browsers it can't manage blocked; browser DNS-over-HTTPS, VPN/proxy extensions and Tor sites blocked. Hosts file. AI agents' standing request. | done |
| 2 | DNS: dns-guard (Cloudflare Families plus the proxy, VPN and encrypted-DNS block lists) as a service; Windows DNS locked to it by policy | done |
| 3 | Network: the kit's own Windows filtering rules (still on with the Windows Firewall off): DNS and DNS-over-TLS only through dns-guard, known DoH servers blocked; VPN drivers refused | done |
| 4 | Tor: relays blocked, Tor programs and unmanaged browsers stopped (even renamed), Tor downloads removed | done |
| 5 | Self-check: a SYSTEM task, every 5 minutes and at startup, that repairs anything removed; tor-guard puts the task back | done |
| 6 | nsfw-guard: the same offline video classifier as on Linux (NudeNet), watching every drive, USB drives too, and pausing media players until a video is checked | done |

Each phase is tested on GitHub's Windows Server 2022 and 2025 machines on
every change.

## Install (for testing)

In PowerShell **as administrator**, from the unpacked kit:

```powershell
powershell -ExecutionPolicy Bypass -File install.ps1
```

`-Yes` asks nothing; `-Password PW` sets ExtensionGuard's uninstall password
(give it to someone you trust). Running it again repairs whatever is missing.

The installer downloads about 320 MB once, for nsfw-guard: a private Python
with NudeNet, ffmpeg and the model, each pinned by checksum
(`components/nsfw-guard/deps.json`), plus Microsoft's Visual C++ runtime if
it's missing.

## nsfw-guard

Fully offline. A new video anywhere (downloads, copies, extracted archives,
USB drives as they're plugged in) is checked a few seconds after it's
written; every existing video is checked once. A media player (VLC, mpv,
PotPlayer, MPC, Media Player, or anything using ffmpeg's, libvlc's or
libmpv's libraries) that opens an unchecked video is paused until it's
checked. An explicit video is blocked: players with it open are killed, and
the person signed in gets a message. A stricter second test decides
deletion: confirmed videos are deleted permanently, others stay but can't be
played. Renaming a video doesn't get it checked again. Every decision is in
`C:\ProgramData\tsfw-kit\nsfw-guard\nsfw-guard.log`.

## Supported

64-bit Windows 10 22H2 and Windows 11 (Home and Pro). Tested on GitHub's
Windows Server 2022 and 2025 machines.

## Not covered

- Anyone with an administrator account can, with effort, undo all of this. A
  daily account that is a standard user, with the administrator password held
  by someone you trust, makes every layer much stronger.
- The AI agents' standing request is a request, not a lock.
- nsfw-guard checks videos, not pictures, and not videos streamed in a
  browser (the browser layers handle those).

## License

MIT. `components/extension-guard` is Extension Guard, MIT licensed by its authors.
