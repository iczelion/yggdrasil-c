# yggdrasil-c

A C23 port of Yggdrasil 0.5.15, targeting Windows XP and newer, Linux,
macOS, and OpenWRT. The project favors compact portable code and minimal
dependencies; platform-specific code is isolated behind OS guards.

## Project rules

- Development and Git operations happen on the DEV-PC; the sandbox is only
  a transport. Each milestone is gated by passing tests and a Git commit.
- No TUN/TAP for the current SOCKS5 gateway stage.
- The initial gateway connects yggdrasil-c nodes over plain IPv6 packets
  carried by ironwood. The later interop milestone adds yggdrasil link
  compatibility, encrypted sessions, and address/key lookup for the real
  Yggdrasil network.
- The gateway replaces yggstack's gVisor dependency with a small project-owned
  IPv6/TCP/UDP stack and virtual network interface. Windows XP is a later
  runtime target; development starts on the Win7 DEV-PC.

## Layout

```
ironwood/                 portable routing library (Milestone 2 complete)
include/yggdrasil/        Yggdrasil address and gateway APIs
src/ygg/                  address mapping and future virtual-stack modules
src/os/                   platform-specific backends (as needed)
tests/                    project-level tests
```

## Status

- [x] Ironwood Milestone 2e: peers, packet connections, socket I/O, and
      multi-node integration tests (`d4025ee`, 19,262 checks, 0 failures).
- [ ] Milestone 3: SOCKS5 gateway for yggdrasil-c peers; custom virtual
      IPv6/TCP/UDP stack; SOCKS5 CONNECT, TCP/UDP forwarding, and Yggdrasil
      `.pk.ygg` name resolution.
- [ ] Milestone 4: interoperability with yggdrasil 0.5.x peers and the real
      network (link handshake/framing, encrypted transport, key lookup).
- [ ] POSIX/OpenWRT builds and later Windows XP runtime verification.

## Build and test

On the Windows DEV-PC, using w64devkit-x86:

```
cd /d C:\yggdrasil-c
set PATH=C:\w64devkit\bin;%PATH%
mingw32-make
mingw32-make test
```

The top-level `test` target runs the Ironwood suite and project-level tests.
The `ironwood/` library can still be built and tested independently with
`mingw32-make` / `mingw32-make test` in that directory, or `make` / `make test`
on POSIX hosts.
