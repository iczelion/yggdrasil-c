# yggdrasil-c

Port of [Yggdrasil](https://github.com/yggdrasil-network/yggdrasil-go) 0.5.15
to plain C, targeting a wide OS matrix:

**Windows (XP and newer), Linux (glibc/musl), macOS, OpenWRT.**

(README is written in English on purpose: the code base and git history are
language-neutral; Russian summaries live in the agent reports.)

## Principles

1. **Minimal dependencies.** Heavy things are either compact portable
   libraries (TweetNaCl - public domain, plain C99 - already used by
   `ironwood/`) or our own implementations. No C++ runtime, no frameworks.
2. **OS abstraction in one place.** Everything system-specific lives in
   `src/os/` (random, later: threads, time, sockets) behind `_WIN32` /
   POSIX guards. Core logic stays pure C99.
3. **Build anywhere, cross-build for targets.** Windows: w64devkit
   (x86 kit targets XP by default). POSIX: plain `make` + `cc`.
   OpenWRT: cross-compile from a host - same Makefile, different CC.
4. **No TUN/TAP for now.** First stage is a daemon without a network
   interface (YggStack analog): apps talk to it over sockets/admin API.
   This drops driver dependencies - critical for XP and for OpenWRT
   routers. TUN/TAP arrives later as a separate layer.
5. **Git lives on the remote machine.** Development happens only on the
   remote box (the sandbox is a128 MB throwaway transport). Every stage
   is a separate commit so any breakage can be rolled back:
   `git revert` / `git reset --hard`.

## Layout

```
ironwood/    routing library (ed25519 addresses, PacketConn semantics)
             - port of github.com/Arceliar/ironwood
             MILESTONE 1: types, wire, crypto, bloom -166 tests green
src/os/      platform backends (random: CryptGenRandom | /dev/urandom)
(later)      platform/ (threads/time/sockets), daemon/ (YggStack analog),
             tun/ (later), tools/
```

## Status

- [x] Git 2.46.2 (last Win7 release) + Python 3.8.10 (last Win7) on
      DEV-PC; repository initialized, artifacts in .gitignore
- [x] ironwood milestone 1: `mingw32-make test` -> `checks=166 fails=0`
- [x] XP compatibility of binaries (i386, only ADVAPI32/KERNEL32/msvcrt,
      subsystem 4.0)
- [ ] ironwood milestone 2: platform layer (threads/queues), wire
      packets, router/pathfinder/peers, signed, encrypted
- [ ] POSIX build + tests (Linux/macOS), OpenWRT cross-build
- [ ] daemon without TUN (YggStack analog), run on the target XP machine

## Build ironwood (Windows, w64devkit)

```
cd /d C:\\yggdrasil-c\\ironwood
set PATH=C:\\w64devkit\\bin;%PATH%
mingw32-make && mingw32-make test
```

## Build ironwood (POSIX)

```
make && make test
```
