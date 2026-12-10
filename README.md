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
- Configuration is a compatibility contract, not a new private format:
  use the Yggdrasil 0.5.15 `NodeConfig` field names/types/defaults and accept
  JSON and HJSON. See `docs/configuration-compatibility.md` before adding CLI
  or runtime options. The C reader has no Go/C++ runtime dependency; full HJSON
  grammar conformance remains a tracked follow-up.

## Layout

```
ironwood/                 portable routing library (Milestone 2 complete)
include/yggdrasil/        address, IPv6, TCP, SOCKS5 gateway, event loop,
                          config, netif
src/ygg/                  address, IPv6/UDP, TCP, SOCKS5 gateway, event loop,
                          config
tests/                    project-level tests
src/os/                   platform-specific backends (as needed)
```

## Status

- [x] Ironwood Milestone 2e: peers, packet connections, socket I/O, and
      multi-node integration tests (`d4025ee`, 19,262 checks, 0 failures).
- [x] Milestone 3a1: Yggdrasil address/subnet derivation, partial-key
      recovery, and bloom key transform (`5951a8a`).
- [x] Milestone 3a2: strict IPv6 base-header and UDP wire helpers with
      pseudo-header checksums (`134072b`).
- [x] Milestone 3a3: static key store and validated virtual-netif routing
      for configured yggdrasil-c peers (`2dbc887`).
- [x] Milestone 3a4: TCP segment framing/checksums and standard option parsing
      (`bc1b1f4`).
- [x] Milestone 3b1: cooperative TCP client/server state machine with
      handshakes, retransmission, bounded stream buffers, and FIN/TIME_WAIT;
      tested across two virtual netifs with simulated packet loss (`9c8e4f1`).
- [x] Milestone 3c1: compact C HJSON/JSON parser, tested against common
      generated-config syntax forms and malformed input (`4937c54`).
- [x] Milestone 3c2: typed Yggdrasil 0.5.15 `NodeConfig` schema, platform
      defaults, Ed25519 inline/PKCS#8 key loading, and `PrivateKeyPath`
      precedence; see the compatibility boundary in the config guide.
- [x] Milestone 3b2a: incremental RFC 1928 SOCKS5 codec for no-auth method
      negotiation, IPv4/IPv6/domain request parsing, and IPv6 replies.
- [x] Milestone 3b2b: single-threaded `select` event loop with wrap-safe
      one-shot timers, socket readiness, and callback-safe watch mutation.
- [x] Milestone 3b2c: nonblocking host-socket SOCKS5 CONNECT gateway to IPv6
      destinations, driven by the event loop and project TCP stack; an
      integration test relays a stream across two simulated Yggdrasil endpoints.
- [ ] Milestone 3b2 follow-ups: UDP forwarding, DNS resolver, and CLI.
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
