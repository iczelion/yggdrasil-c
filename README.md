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
include/yggdrasil/        Yggdrasil core: address, config/HJSON, netif
                          (ipv6rwc port), link/session crypto, node API
src/ygg/                  core sources + src/main.c (yggdrasil-c CLI)
include/yggstack/         YggStack gateway: IPv6/TCP stack, event loop,
                          DNS, SOCKS5, runtime API
src/yggstack/             gateway sources + main.c (yggstack-c CLI)
yggdrasil-c               node core binary: peers, sessions, routing (no
                          SOCKS; TUN lands in a later milestone)
yggstack-c                gateway binary: core + userspace IPv6/TCP stack +
                          SOCKS5, the YggStack/gVisor-netstack replacement
tests/                    project-level tests and interoperability harnesses
tools/                    standalone development helpers (not runtime components)
```

## Status

- [x] Ironwood Milestone 2e: peers, packet connections, socket I/O, and
      multi-node integration tests (`d4025ee`, 19,262 checks, 0 failures).
- [x] Milestone 3a1: Yggdrasil address/subnet derivation, partial-key
      recovery, and bloom key transform (`5951a8a`).
- [x] Milestone 3a2: strict IPv6 base-header and UDP wire helpers with
      pseudo-header checksums (`134072b`).
- [x] Milestone 3a3: exact IPv6 host-key store and validated virtual-netif
      routing for configured yggdrasil-c peers (`2dbc887`).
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
- [x] Milestone 3b2e: CLI/runtime joining Ironwood PacketConn, IPv6/TCP,
      event loop, and SOCKS5 server.
- [x] Milestone 3b2f: C PacketConn partial-key `SendLookup`, context-aware
      `PathNotify` route learning, and bounded buffering/flush of IPv6 packets
      while the exact destination host key is unresolved.
- [ ] Milestone 4: full interoperability with yggdrasil 0.5.x peers and the
      real network remains open. Signed TCP metadata, Ironwood peer wire,
      Yggdrasil Bloom key transformation, and the encrypted session/GroupPassword
      layer are implemented. Live v0.5.15 tests verify signed session init/ack,
      a NodeInfo request/response with empty and matching GroupPasswords, and
      rejection of a mismatch. A focused one-hop IPv6/UDP test verifies a 74-byte
      C session-probe packet at Go `Core.ReadFrom` and a 91-byte Go `Core.WriteTo`
      reply at the C probe. `tests/interop_socks5_tcp_yggstack.py` additionally
      verifies SOCKS5 no-auth, IPv6 CONNECT, and an exact TCP echo through the C
      runtime and encrypted one-hop peer link. It now asserts that the destination
      was learned through partial-key lookup and `PathNotify`, using a temporary Go
      YggStack node only as the test peer. This does not establish multi-hop route
      convergence, public-network reachability, broad 0.5.x compatibility, or XP
      behavior.
      See `docs/peer-transport-compatibility.md` and the live interop scripts in
      `tests/`.
- [x] Milestone 3b3: product split per upstream architecture. `yggdrasil-c`
      is the embeddable node core (`ygg_node` API: peers, sessions, routing,
      partial-key lookups, packet I/O); `yggstack-c` embeds it and owns the
      userspace IPv6/TCP stack and the SOCKS5 gateway. SOCKS/forwards live
      only in yggstack-c. Both binaries pass the full suite and the live
      SOCKS5/TCP-echo interop runs through `yggstack-c.exe`.
- [x] Milestone 3b4: YggStack CLI features in `yggstack-c`. `-genconf`
      (HJSON) and `-genconf -json` write a generated NodeConfig with a fresh
      ephemeral key (also on `yggdrasil-c`); `-autoconf` runs with generated
      identity and defaults; `-remote-tcp P:HOST:PORT` exposes a Yggdrasil TCP
      port that relays to a host target; `-local-tcp HOST:PORT:[YGG-IPv6]:P`
      listens on the host and relays to a Yggdrasil target. The three-node
      live test `tests/interop_cnode_tcp_forward.py` echoes TCP through two
      C nodes (`yggstack-c -> yggdrasil-c -> yggstack-c`) and validates
      genconf output.
- [x] Milestone 3b5: UDP forwards and built-in DNS for `yggstack-c`.
      `-remote-udp P:HOST:PORT` and `-local-udp HOST:PORT:[YGG-IPv6]:P`
      relay datagrams through per-client Yggdrasil flows; `-nameserver
      '[YGG-IPv6]:P'` resolves SOCKS5 domains as AAAA over Yggdrasil UDP
      (async resolver, no host DNS), and `<64hex>.pk.ygg` resolves offline
      from the public key. The three-node live test
      `tests/interop_cnode_udp_forward.py` echoes UDP through two hops and
      drives both SOCKS5 resolution modes end to end. A session-layer fix
      re-stamps the INIT `seq` on every send so retransmitted INITs keep
      triggering ACK/lookup retries instead of being rejected as replays.
- [x] POSIX build layer: the full Ironwood and project test suites pass with
      GNU make and GCC on 64-bit Linux (`make test`); the platform backends are
      selected per OS and the C sources build warning-free. macOS/OpenWRT builds
      and Windows XP runtime verification remain open.

## Build and test

On the Windows DEV-PC, using w64devkit-x86:

```
cd /d C:\yggdrasil-c
C:\w64devkit\bin\mingw32-make.exe SHELL=C:/w64devkit/bin/sh.exe MAKE=C:/w64devkit/bin/mingw32-make.exe AR=C:/w64devkit/bin/ar.exe CC=C:/w64devkit/bin/gcc.exe
C:\w64devkit\bin\mingw32-make.exe SHELL=C:/w64devkit/bin/sh.exe MAKE=C:/w64devkit/bin/mingw32-make.exe AR=C:/w64devkit/bin/ar.exe CC=C:/w64devkit/bin/gcc.exe test
```

The top-level `all` target builds the `yggdrasil-c` CLI and test binaries;
`test` runs the Ironwood suite and all project-level tests. The same `make`
/ `make test` pair works on POSIX hosts (verified on 64-bit Linux with GCC);
the Makefiles pick the matching `iw_os_*`/`iw_socket_*`/`iw_random_*` backend
per OS and request POSIX declarations explicitly under strict `-std=c23`. The
`ironwood/` library can still be built and tested independently with
`mingw32-make` / `mingw32-make test` in that directory, or `make` /
`make test` on POSIX hosts.
The independent `tools/yggstack_bridge.py` helper manages a standalone YggStack
process and loopback-only TCP forwards; it is not part of the C runtime and does
not create TUN/TAP. See `docs/yggstack-bridge.md`; its mock-process tests run via
`mingw32-make yggstack-bridge-test`. The three-node C-only TCP-forward live
test runs via `mingw32-make cnode-forward-interop`
(`tests/interop_cnode_tcp_forward.py`).

## Gateway runtime

Run `yggstack-c.exe --help` for options (this is the only binary with SOCKS5;
`yggdrasil-c.exe` is the gateway-free node core). Pass `-socks IPv4:PORT`
(alias `--socks5-bind`) to bind the SOCKS5 listener and
`-useconffile FILE` (alias `--config`) to load the node configuration.
`-genconf` writes a generated NodeConfig (HJSON; add `-json` for JSON) with a
fresh ephemeral key and exits; both binaries accept it. `-autoconf` runs the
node with generated identity and defaults. `-remote-tcp P:HOST:PORT` serves
Yggdrasil TCP port P and relays every accepted connection to HOST:PORT.
`-local-tcp HOST:PORT:[YGG-IPv6]:P` listens on HOST:PORT and relays every
accepted connection to the Yggdrasil TCP target `[YGG-IPv6]:P` (target
brackets are required). `-remote-udp P:HOST:PORT` serves Yggdrasil UDP
port P and relays every datagram to HOST:PORT (the reply flow address is
learned from the first datagram per client). `-local-udp
HOST:PORT:[YGG-IPv6]:P` listens on HOST:PORT and relays datagrams to the
Yggdrasil UDP target `[YGG-IPv6]:P`; each host client gets a dedicated
Yggdrasil source port (a flow) that matches the replies. UDP payloads up
to 65507 bytes flow unfragmented at the userspace layer (1280-byte IPv6
MTU tunnels may fragment underneath). `-nameserver '[YGG-IPv6]:P'` points
the SOCKS5 domain resolver at a DNS server reachable over Yggdrasil
UDP; without it the gateway prints "DNS nameserver is not set!" and can
resolve only `*.pk.ygg`. Several `-remote-tcp`/`-local-tcp`/`-remote-udp`/
`-local-udp` options may be
combined; forwards hold a connection open and retry the Yggdrasil connect
while the route resolves (30 s bound). The node
configuration is loaded with `--config FILE` and uses the existing
Yggdrasil-style `PrivateKey`, `PrivateKeyPath`, `Peers`, `InterfacePeers`,
`Listen`, and `IfMTU` fields. If neither private-key field is set, config
initialization generates an ephemeral identity; use `PrivateKeyPath` for a
persistent node key.

SOCKS5 domain names are resolved strictly over Yggdrasil: a name of the
form `<64-hex-public-key>.pk.ygg` maps to its key-derived IPv6 address
offline, any other name is queried as AAAA through the `-nameserver`
resolver (asynchronous: lookups never block the node pump; 1 request,
1 s retransmit, 5 s timeout, 8-entry TTL cache). The host's DNS
resolver is never consulted, so hosts without a nameserver fail fast
instead of hanging. UDP ASSOCIATE forwards IPv6 and resolved domain
targets through `-remote-udp`/`-local-udp` flows. SOCKS UDP fragmentation
and IPv4 target datagrams are dropped.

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
