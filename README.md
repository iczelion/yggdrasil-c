# yggdrasil-c

![License: LGPL-3.0-or-later](https://img.shields.io/badge/license-LGPL--3.0--or--later-blue)
![Platforms: Windows XP–11, Linux, macOS, OpenWrt](https://img.shields.io/badge/platforms-Windows%20XP..11%20%7C%20Linux%20%7C%20macOS%20%7C%20OpenWrt-lightgrey)
![Language: C23](https://img.shields.io/badge/language-C23-555)

A portable, dependency-free **C implementation of the Yggdrasil network** —
wire-compatible with [yggdrasil-go](https://github.com/yggdrasil-network/yggdrasil-go)
0.5.16 (CLI, configuration files, HJSON and the admin API match the Go
reference byte-for-byte where observable) — designed to run anywhere from
**Windows XP to modern Linux, macOS and OpenWrt** with nothing but a C23
compiler and `make`.

> yggdrasil-c is an independent reimplementation written for portability
> research (including long-tail platforms the Go toolchain no longer
> supports). It is not affiliated with the upstream Yggdrasil project, but
> nodes built with it interoperate with upstream nodes on the public network.

## Highlights

- **Full node daemon** (`yggdrasil-c`): peers over TLS/TCP/UDP, multicast LAN
  discovery, Ironwood routing, encrypted sessions, TUN interface with
  **Wintun** (Windows 7+) or **TAP-Windows v9** (Windows XP/Vista) backends.
- **Control client** (`yggdrasilctl-c`) for the admin socket
  (`getPeers`, `getSelf`, `addPeer`, …) — same JSON surface as upstream.
- **Userspace gateway** (`yggstack-c`): a small project-owned IPv6/TCP/UDP
  stack with SOCKS5, so Yggdrasil connectivity is available even where no
  kernel TUN device can be installed (a gVisor-free replacement for
  yggstack). Includes DNS forwarding and TCP/UDP port relays.
- **NAT traversal extensions**: integrated STUN discovery and UDP hole
  punching (`punch://` peer URIs, `punchOffer`/`punchConnect` admin
  commands), plus vendored KCP reliable streams over UDP (`kcp://` links).
- **Windows installer**: a single WiX MSI installs on Windows XP through
  Windows 11 — Wintun side-by-side on Windows 7+, TAP-Windows 9.9.2 (last
  NDIS 5.1 release) staged by a helper on XP/Vista — and registers the
  `Yggdrasil` service with first-install config generation that never
  overwrites an existing configuration.
- **Zero runtime dependencies**: vendored crypto (TweetNaCl/Ed25519,
  Ironwood) and KCP; only libc/libm/pthreads (or the Win32 API) are linked.

## Quick start

```sh
make all   # build ./yggdrasil-c, ./yggdrasilctl-c and ./yggstack-c

# generate a configuration (JSON or HJSON)
./yggdrasil-c -genconf > yggdrasil.conf
./yggdrasil-c -json -genconf > yggdrasil.json

# run a node (add your peers under "Peers": [...] in the config first)
./yggdrasil-c -useconffile yggdrasil.conf

# inspect it from another terminal
./yggdrasilctl-c -endpoint=tcp://localhost:9001 getPeers
./yggdrasilctl-c -endpoint=tcp://localhost:9001 getSelf
```

Configuration field names, types and defaults follow upstream `NodeConfig`
exactly; see [`docs/configuration-compatibility.md`](docs/configuration-compatibility.md).

## Building

### Linux / macOS / OpenWrt

Requirements: a C23-capable compiler (recent GCC or Clang) and GNU make.

```sh
make            # release-optimized yggdrasil-c + yggstack-c into dist/
make all        # all binaries (incl. yggdrasilctl-c) and test programs in the repo root
make test       # runs the ironwood + core unit-test suites
```

Run the builds serially (plain `make`, no `-j`): the vendored ironwood
sub-build is not parallel-safe. OpenWrt packaging lives in
[`openwrt/`](openwrt).

### Windows

Use [MinGW-w64](https://www.mingw-w64.org/) (`mingw32-make`). 64-bit builds:

```bat
tools\windows\build64.bat
```

32-bit (Windows XP) builds use a clean `-m32` tree:

```sh
mingw32-make clean
mingw32-make yggdrasil-c.exe yggdrasilctl-c.exe yggstack-c.exe
```

#### MSI installer

From Git-Bash/MSYS2 or w64devkit (needs `gcc`, `curl`, `unzip` and network
access for the pinned WiX/Wintun/TAP downloads, all verified by SHA-256):

```sh
contrib/msi/build-msi.sh x86   # yggdrasil-c-0.5.16-x86.msi  (XP .. modern 32-bit)
contrib/msi/build-msi.sh x64   # yggdrasil-c-0.5.16-x64.msi  (modern 64-bit)
```

One package covers every Windows version: on Windows 7+ it places
`wintun.dll` next to the executable; on XP/Vista a deferred custom action
stages the TAP-Windows driver and creates the adapter before the service
starts. The service (`Yggdrasil`, LocalSystem, auto-start) is created on
install and removed on uninstall; the config is generated only when missing.

## Repository layout

```
ironwood/            portable Ironwood routing library (crypto, sessions, peers)
include/yggdrasil/   core headers: addressing, config/HJSON, link & session crypto
include/yggstack/    userspace IPv6/TCP/UDP stack + SOCKS5 gateway headers
src/ygg/             node core (tuntap with Wintun/TAP backends, admin, multicast, STUN, punch)
src/main.c           yggdrasil-c daemon CLI
src/yggstack/        gateway sources and yggstack-c CLI
src/ygg/yggdrasilctl.c  control client CLI
third_party/         vendored TweetNaCl, KCP and Wintun headers/DLLs (pinned)
tools/windows/       Windows helpers (service install, TAP driver staging tool)
contrib/msi/         WiX installer template + build script
tests/               unit tests and live interop harnesses (incl. Windows XP)
docs/                compatibility contracts and design notes
openwrt/             OpenWrt package feed files
```

## Documentation

- [`docs/configuration-compatibility.md`](docs/configuration-compatibility.md) — NodeConfig contract
- [`docs/admin-api-compatibility.md`](docs/admin-api-compatibility.md) — admin socket API parity notes
- [`docs/peer-transport-compatibility.md`](docs/peer-transport-compatibility.md) — link transports (TLS/UDP/KCP/punch)
- [`docs/windows-service.md`](docs/windows-service.md) — running as a Windows service
- [`docs/yggstack-bridge.md`](docs/yggstack-bridge.md) — userspace gateway design
- [`docs/go-porting-contract.md`](docs/go-porting-contract.md) — the Go-parity contract and known deviations

## Platform support

| Platform | Daemon | TUN backend | Notes |
|---|---|---|---|
| Windows 11 / 10 / 7 (x64 & x86) | ✓ | Wintun | MSI (`x64`/`x86`) or manual build |
| Windows Vista (x86) | ✓ | TAP-Windows v9 | via MSI |
| Windows XP SP2+ (x86) | ✓ | TAP-Windows v9 (9.9.2, NDIS 5.1) | via MSI; verified end-to-end |
| Linux (most archs) | ✓ | TUN (kernel) / none (`yggstack-c`) | |
| macOS | ✓ | TUN / userspace gateway | |
| OpenWrt | ✓ | userspace gateway | see `openwrt/` |

## License

yggdrasil-c is free software distributed under the **GNU Lesser General
Public License v3.0 or later**, with the same static-linking exception as
upstream yggdrasil-go — see [`LICENSE`](LICENSE).

Third-party components keep their own licenses: Wintun (MIT, see
`third_party/wintun/LICENSE.txt`), KCP (MIT), TweetNaCl (public domain
style terms in source), and TAP-Windows 9.9.2 (GPLv2, shipped only as a
redistributable driver package by the Windows installer; its license text
is included in the MSI).
