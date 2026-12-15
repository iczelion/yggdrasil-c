# yggdrasil-c

A C23 port of Yggdrasil 0.5.15, targeting Windows XP and newer, Linux,
macOS, and OpenWRT. The project favors compact portable code and minimal
dependencies; platform-specific code is isolated behind OS guards.

## Project rules

- Development and Git operations happen on the DEV-PC; the sandbox is only
  a transport. Each milestone is gated by passing tests and a Git commit.
- No TUN/TAP for the current SOCKS5 gateway stage.
- The initial gateway connects yggdrasil-c nodes over IPv6 packets carried by
  Ironwood. Milestone 4 incrementally adds Yggdrasil 0.5.x link and session
  compatibility; passing a link handshake alone does not establish end-to-end
  network or data-plane compatibility.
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
tests/                    project-level tests and interoperability harnesses
tools/                    standalone development helpers (not runtime components)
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
- [ ] Milestone 4: full interoperability with yggdrasil 0.5.x peers and the
      real network remains open. Signed TCP metadata, Ironwood peer wire,
      Yggdrasil Bloom key transformation, and the encrypted session/GroupPassword
      layer are implemented. Live v0.5.15 tests verify signed session init/ack,
      a NodeInfo request/response with empty and matching GroupPasswords, and
      rejection of a mismatch. A focused one-hop IPv6/UDP test verifies a 74-byte
      C session-probe packet at Go `Core.ReadFrom` and a 91-byte Go `Core.WriteTo`
      reply at the C probe. `tests/interop_socks5_tcp_yggstack.py` additionally
      verifies SOCKS5 no-auth, IPv6 CONNECT, and an exact TCP echo through the C
      runtime and encrypted one-hop peer link, using a temporary Go YggStack node
      only as the test peer. This does not establish route convergence, multi-hop
      reachability, broad 0.5.x data-plane compatibility, or Windows XP behavior.
      See `docs/peer-transport-compatibility.md` and the live interop scripts in
      `tests/`.
- [ ] POSIX/OpenWRT builds and later Windows XP runtime verification.

## Build and test

On the Windows DEV-PC, using w64devkit-x86:

```
cd /d C:\yggdrasil-c
C:\w64devkit\bin\mingw32-make.exe SHELL=C:/w64devkit/bin/sh.exe MAKE=C:/w64devkit/bin/mingw32-make.exe AR=C:/w64devkit/bin/ar.exe CC=C:/w64devkit/bin/gcc.exe
C:\w64devkit\bin\mingw32-make.exe SHELL=C:/w64devkit/bin/sh.exe MAKE=C:/w64devkit/bin/mingw32-make.exe AR=C:/w64devkit/bin/ar.exe CC=C:/w64devkit/bin/gcc.exe test
```

The top-level `all` target builds the `yggdrasil-c` CLI and test binaries;
`test` runs the Ironwood suite and all project-level tests. The `ironwood/`
library can still be built and tested independently with `mingw32-make` /
`mingw32-make test` in that directory, or `make` / `make test` on POSIX hosts.
The independent `tools/yggstack_bridge.py` helper manages a standalone YggStack
process and loopback-only TCP forwards; it is not part of the C runtime and does
not create TUN/TAP. See `docs/yggstack-bridge.md`; its mock-process tests run via
`mingw32-make yggstack-bridge-test`.

## Gateway runtime

Run `yggdrasil-c.exe --help` for options. By default the SOCKS5 listener binds
to `127.0.0.1:1080`; override it with `--socks5-bind IPv4:PORT`. The node
configuration is loaded with `--config FILE` and uses the existing
Yggdrasil-style `PrivateKey`, `PrivateKeyPath`, `Peers`, `InterfacePeers`,
`Listen`, and `IfMTU` fields. If neither private-key field is set, config
initialization generates an ephemeral identity; use `PrivateKeyPath` for a
persistent node key.

The runtime resolves SOCKS5 domain names with the host's IPv6 resolver; system
DNS can block while resolving. UDP ASSOCIATE forwards IPv6 and IPv6-resolved
domain targets. SOCKS UDP fragmentation and IPv4 target datagrams are dropped.

Peer endpoints use standard TCP URIs such as `tcp://127.0.0.1:9002`. The
C runtime accepts the upstream `key`, `priority`, `password`, and `maxbackoff`
query options, for example:

```text
tcp://peer.example:9002?key=<64-hex-public-key>&priority=10&password=<link-password>&maxbackoff=4m
```

`key` may be repeated to pin more than one remote identity. The older
`#<64-hex-public-key>` suffix remains accepted as a C-only pin extension; it is
not part of the standard Yggdrasil URI. `password` authenticates the TCP link
metadata handshake; it is distinct from `GroupPassword`. `GroupPassword` is
used by the encrypted Ironwood session layer; matching and mismatched password
behavior has been checked against yggdrasil-go 0.5.15. The live session test
also verifies a NodeInfo protocol request and its exact Go-generated response
over the encrypted session. The focused `tests/interop_session_udp_yggdrasil_go.py`
test builds a test-only Go v0.5.15 Core responder with the go-win7 SDK: Go's
`Core.ReadFrom` validates one 74-byte C IPv6/UDP packet, and Go's `Core.WriteTo`
returns a checksummed 91-byte response that the standalone C session probe
validates. The optional `tests/interop_socks5_tcp_yggstack.py` live test exercises
the C runtime itself: it starts a temporary Go YggStack test peer with a
loopback `remote-tcp` echo mapping, then checks SOCKS5 CONNECT and exact payload
return. It requires a YggStack executable (`--yggstack PATH` or `YGGSTACK_BIN`)
and does not run a persistent Go service or create TUN/TAP.
Inbound peers can
be restricted with `AllowedPublicKeys`.

`InterfacePeers` are currently started as ordinary outbound TCP peers, without
per-interface binding. Multicast discovery is not implemented. The supported
link carrier is TCP over IPv4; TLS, QUIC, WebSocket, SOCKS peer transports,
IPv6 transport, and other discovery paths remain unsupported.

The live interoperability scripts use a yggdrasil-go 0.5.15 reference binary.
`tests/interop_yggdrasil_go.py` checks signed metadata negotiation, connection
acceptance, and active peer registration in both TCP dial directions.
`tests/interop_session_yggdrasil_go.py` builds a C probe and checks encrypted
session init/ack negotiation over a real routed Ironwood link for empty and
matching `GroupPassword` values; a mismatch must not establish a session. For
successful cases, the C probe sends a valid NodeInfo request and checks the
exact Go-generated response, confirming that Go handled the encrypted request
and C decrypted the reverse payload.

`tests/interop_session_udp_yggdrasil_go.py` is a focused one-hop request/reply
test: the Go Core responder validates one 74-byte checksummed IPv6/UDP packet via
`Core.ReadFrom`, then returns a 91-byte reply via `Core.WriteTo` for C to verify.
The test supersedes an earlier receive-counter-only check. It does not use a
TUN/host UDP socket and does not establish multihop routing or general data-plane
compatibility. Full Milestone 4 remains open. See
`docs/peer-transport-compatibility.md` for the precise boundary and commands.
