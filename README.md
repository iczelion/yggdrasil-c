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
include/yggdrasil/        address, IPv6/UDP, TCP, SOCKS5 gateway, DNS,
                          event loop, config, netif
src/ygg/                  address, IPv6/UDP, TCP, SOCKS5 gateway, DNS,
                          event loop, config
src/main.c                CLI/runtime joining PacketConn, netif, TCP, and SOCKS5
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
- [x] Milestone 3b2d: SOCKS5 UDP ASSOCIATE over the IPv6/UDP netif, plus
      IPv6 system DNS resolution for CONNECT and UDP domain targets. The UDP
      integration test covers a request/echo/response across simulated peers.
- [x] Milestone 3b2e: CLI/runtime that joins Ironwood PacketConn, static key
      routing, the IPv6/TCP stack, event loop, and SOCKS5 server.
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

The top-level `all` target builds the `yggdrasil-c` CLI and test binaries;
`test` runs the Ironwood suite and all project-level tests. The `ironwood/`
library can still be built and tested independently with `mingw32-make` /
`mingw32-make test` in that directory, or `make` / `make test` on POSIX hosts.

## Gateway runtime

Run `yggdrasil-c.exe --help` for options. By default the SOCKS5 listener binds
to `127.0.0.1:1080`; override it with `--socks5-bind IPv4:PORT`. The node
configuration is loaded with `--config FILE` and uses the existing
Yggdrasil-style `PrivateKey`, `PrivateKeyPath`, `Peers`, `InterfacePeers`,
`Listen`, and `IfMTU` fields. If neither private-key field is set, config
initialization generates an ephemeral identity; use `PrivateKeyPath` for a
persistent node key.

For this pre-Milestone-4 C runtime, each static `Peers` or `Listen` endpoint
must carry an explicit remote identity, for example
`tcp://127.0.0.1:9002#<64-hex-public-key>`. `Peers` dials that host and uses the
suffix as the expected peer key; `Listen` binds and uses it as the expected
key of inbound peers. The suffix is a C development extension, not a standard
Yggdrasil URI. `InterfacePeers` entries are treated as ordinary outbound peers
(without per-interface binding); multicast discovery is not implemented.

The runtime resolves SOCKS5 domain names with the host's IPv6 resolver; system
DNS can block while resolving. UDP ASSOCIATE forwards IPv6 and IPv6-resolved
domain targets. SOCKS UDP fragmentation and IPv4 target datagrams are dropped.
Static configured keys provide direct routes only. The current raw-TCP
Ironwood runtime does not implement the Yggdrasil 0.5.x TLS/link transport,
peer discovery, or full network interoperability; Milestone 4 remains open.
