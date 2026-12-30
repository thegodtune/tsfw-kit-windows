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
| 1 | Browsers: ExtensionGuard keeps BlockNSFW and Sieve installed in Chrome, Edge, Brave, Firefox and Zen; private and guest windows off; browsers it can't manage blocked; browser DNS-over-HTTPS, VPN/proxy extensions and Tor sites blocked. Hosts file. AI agents' standing request. | in progress |
| 2 | DNS: dns-guard (Cloudflare Families plus the proxy, VPN and encrypted-DNS block lists) as a service; Windows DNS locked to it by policy | planned |
| 3 | Network: the kit's own Windows filtering rules (still on with the Windows Firewall off): DNS and DNS-over-TLS only through dns-guard, known DoH servers blocked; VPN drivers refused | planned |
| 4 | Tor: relays blocked, Tor programs refused | planned |
| 5 | Self-check: a SYSTEM task that repairs anything removed | planned |
| 6 | nsfw-guard: the same offline video classifier, watching user folders and drives | planned |

## Install (for testing)

In PowerShell **as administrator**, from the unpacked kit:

```powershell
powershell -ExecutionPolicy Bypass -File install.ps1
```

`-Yes` asks nothing; `-Password PW` sets ExtensionGuard's uninstall password
(give it to someone you trust). Running it again repairs whatever is missing.

## Supported

64-bit Windows 10 22H2 and Windows 11 (Home and Pro). Tested on GitHub's
Windows Server 2022 and 2025 machines.

## Not covered

- Anyone with an administrator account can, with effort, undo all of this. A
  daily account that is a standard user, with the administrator password held
  by someone you trust, makes every layer much stronger.
- The AI agents' standing request is a request, not a lock.

## License

MIT. `components/extension-guard` is Extension Guard, MIT licensed by its authors.
