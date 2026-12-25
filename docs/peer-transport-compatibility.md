# Peer transport compatibility (Milestone 4)

## Implemented slice

The runtime implements the TCP/IPv4 link setup path used by yggdrasil-go
0.5.15:

- Parses standard `tcp://HOST:PORT` peer and listener endpoints.
- Exchanges the six-byte `meta` header and signed TLVs for protocol version
  0.5, Ed25519 public key, and priority. The current metadata packet is 123
  bytes (six-byte header plus a 117-byte body).
- Uses BLAKE2b-512, keyed by the optional link `password`, over the public key;
  verifies the Ed25519 signature and exact 0.5 protocol version.
- Applies optional `key` pins, inbound `AllowedPublicKeys`, local/remote
  priority, and outbound reconnect backoff.
- Hands authenticated streams to the C Ironwood peer-wire implementation.
  The peer layer uses the upstream uvarint length prefix and packet-type
  framing and exchanges Ironwood routing-control messages.
- Configures Ironwood Bloom routing with Yggdrasil's
  `SubnetForKey(key).GetKey()` transform. Without this transform, peer
  registration succeeds but Yggdrasil path lookups do not match Go's Bloom
  filters.
- Wraps the raw PacketConn with the C encrypted session layer: signed init/ack,
  NaCl box encryption, traffic key ratcheting, and the GroupPassword-derived
  authentication preimage. The runtime derives and applies the configured
  GroupPassword rather than rejecting non-empty values.
- Matches Go Core's in-band data framing: IPv6 packets carry the one-byte
  `typeSessionTraffic` value (`1`) inside the encrypted session. The C runtime
  adds this byte on transmit, strips it on receive, and reserves its MTU byte.
  Omitting this Core framing byte was the one-hop data-plane blocker even though
  peer and encrypted-session handshakes succeeded.
- On an exact IPv6-host route miss, the C runtime extracts the address's partial
  Ed25519 key and calls `iw_packetconn_send_lookup`. A context-aware `PathNotify`
  callback adds the authenticated full key to the route table; the netif then
  flushes its bounded pending IPv6 packet queue. Host addresses require an exact
  128-bit address match; sharing a `/64` alone does not select a node.

The old `tcp://HOST:PORT#<64-hex-key>` pin syntax is retained only as a C
runtime extension. It is not a standard Yggdrasil endpoint form. The `password`
URI option is link-handshake authentication, not the encrypted session's
`GroupPassword`.

## Interoperability evidence

`tests/interop_yggdrasil_go.py` starts the C node and a reference
`yggdrasil-go` 0.5.15 node on localhost, in both outbound/inbound directions.
It queries the reference node's `getPeers` admin command and requires the C
peer key to remain `up` with a nonzero Ironwood port through a 6.5-second idle
soak. This verifies TCP link metadata authentication, connection acceptance,
and peer registration in both directions.

`tests/interop_session_yggdrasil_go.py` starts a Go listener and a C session
probe. The probe connects, completes the signed metadata handshake, configures
the Yggdrasil Bloom transform, and sends a valid yggdrasil-go 0.5.15 NodeInfo
request over the encrypted session. The Go config uses a private, fixed
NodeInfo sentinel; the probe requires the exact corresponding Go-generated
NodeInfo response from the authenticated peer. This confirms Go decrypted and
handled the C request and that C decrypted a Go payload in the reverse
direction. The test checks empty `GroupPassword`, a shared non-empty password,
and rejection of a mismatched password; it also observes the Go admin API
reporting the C peer as up while the session is live. These assertions cover
that NodeInfo protocol exchange.

`tests/interop_session_udp_yggdrasil_go.py` is a focused one-hop IPv6/UDP
Core-level round trip, using a matching non-empty `GroupPassword` and a
test-only Go v0.5.15 responder built by the installed go-win7 SDK. C creates a
74-byte checksummed IPv6/UDP packet addressed between the peers' derived
Yggdrasil addresses and sends it inside Go Core's type-1 in-band data frame.
Go's `Core.ReadFrom` receives the raw 74-byte IP packet and validates both
addresses, UDP ports, payload, length, and IPv6 UDP checksum. The responder
builds a 91-byte IPv6/UDP reply and sends it through `Core.WriteTo`;
C's standalone session probe decrypts the session frame, validates the checksum
and reversed addresses/ports, and matches the exact reply payload. The harness
only reports success after the C-side reply checks pass. It does not exercise
the full C node runtime or its network interface.

This supersedes the earlier `bytes_recvd`-counter-only observation: the UDP test
proves that Go Core consumed and validated the request and that C received and
validated a reply through the encrypted one-hop peer link. It does not exercise
the full C runtime, TUN, host UDP sockets, or a host UDP application.

`tests/interop_socks5_tcp_yggstack.py` exercises the full C gateway
(`yggstack-c`; the SOCKS5 gateway is not part of the yggdrasil-c core). It starts a
temporary Go YggStack test peer with a `remote-tcp` mapping to a loopback TCP
echo server, connects the C node to that peer, negotiates SOCKS5 no-auth, issues
an IPv6 CONNECT, and verifies that the exact TCP payload returns. The C node does
not preload the peer's host route: the harness requires a partial-key lookup and
matching `PathNotify` to learn the full destination address before the buffered
packet is sent. The Go node is a test fixture only; success removes its temporary
configs (which contain generated private keys) and logs. This proves one-hop
lookup-driven C SOCKS5/TCP echo, not Windows XP forwarding, multihop routing,
public-network reachability, or broad Yggdrasil 0.5.x compatibility.

`tests/interop_cnode_tcp_forward.py` is a C-only live test with no Go process:
three C nodes (`yggstack-c -> yggdrasil-c -> yggstack-c`) where `-local-tcp` on
the first gateway relays a host TCP connection across two Yggdrasil hops to
`-remote-tcp` on the second gateway and a loopback echo server. It also
smoke-tests `yggdrasil-c -genconf` / `-genconf -json` output. This proves
multi-hop TCP forwarding between C nodes, not public-network reachability.

On Windows, build the app and run the live checks. The focused Core round trip
uses `C:\Users\Admin\tools\go-win7-1.27.5\bin\go.exe` by default;
override `GO_WIN7` if the SDK is installed elsewhere:

```text
cd /d C:\yggdrasil-c
C:\w64devkit\bin\mingw32-make.exe SHELL=C:/w64devkit/bin/sh.exe MAKE=C:/w64devkit/bin/mingw32-make.exe AR=C:/w64devkit/bin/ar.exe CC=C:/w64devkit/bin/gcc.exe yggdrasil-c.exe yggstack-c.exe session-interop-probe
python tests\interop_yggdrasil_go.py
python tests\interop_session_yggdrasil_go.py
C:\w64devkit\bin\mingw32-make.exe SHELL=C:/w64devkit/bin/sh.exe MAKE=C:/w64devkit/bin/mingw32-make.exe AR=C:/w64devkit/bin/ar.exe CC=C:/w64devkit/bin/gcc.exe session-interop-go-core-udp
python tests\interop_socks5_tcp_yggstack.py
python tests\interop_cnode_tcp_forward.py --yggstack "C:\Users\Admin\tools\yggstack-1.0.7-win7\yggstack.exe"
```

The reference-binary scripts accept `--reference PATH`; use `--keep` where
offered to retain debugging artifacts. Successful runs remove temporary configs
(which contain generated private keys). The Core UDP test's `--keep` retains its
temporary Go helper and logs; failures retain artifacts automatically.

## Remaining work / known limits

- DONE (2026-12-17): Core.ReadFrom packet delivery through a host UDP
  endpoint to an actual host application socket. `yggdrasil-c -host-udp
  HOST:PORT` binds the endpoint (one raw IPv6 packet per datagram; a
  zero-length datagram attaches the sending socket as the host application;
  host->mesh writes are validated like TUN writes, with pending-buffer
  release keyed to PathNotify). `tests/interop_xp_host_udp_echo.bat` runs
  two peered nodes plus a plain UDP-socket app on each side and echoes 30
  raw IPv6/UDP packets through the mesh (HOST-UDP-TEST-PASS 30/30). A real
  TUN device remains platform-specific future work; the endpoint is the
  portable equivalent and exercises the OS network stack end to end.
- DONE (2026-12-17): sustained route convergence and multi-hop TCP over the
  real Yggdrasil network. `tests/interop_xp_service_forward.bat` starts an
  ephemeral C node peered ONLY to public peers (no direct link to the daemon
  under test), maps `127.0.0.1:2299` to the daemon's service-forward endpoint,
  and probes the SSH banner every 30 s: 60/60 probes OK, 0 fails, first
  success 30 s after start, 30-minute soak. Multi-hop SOCKS5 across the real
  network is still unverified (covered locally by interop_cnode_udp_forward).
- DONE (2026-12-17): the requested Windows XP service-forward test at
  `[200:122f:5d33:15ac:8b84:d392:edf9:3522]:2222`. Verified end to end by the
  same harness: TCP connect + SSH service banner traverse the public mesh to
  the XP daemon's `-remote-tcp` forward into local sshd.
- Peer monitor response-deadline semantics are ported from Go
  (network/peers.go peerMonitor): non-keepalive sends arm a per-peer response
  deadline (peer_timeout_ms, default 3 s), any inbound frame clears it, real
  inbound traffic schedules a delayed keepalive reply (peer_keepalive_ms,
  default 1 s), and an expired deadline closes the conn so silent half-open
  peers are torn down. Covered by ironwood/tests/test_peer_monitor.c.
- DONE (2026-12-23): all configured link carriers (tls/unix/socks/sockstls/
  ws client+listener), IPv6 transport, multicast discovery over tls://, and
  per-interface binding (`?sintf=` / InterfacePeers, error text
  `interface "name" not found`). See "Link schemes and peering URI
  contract" above; the quic:// deviation was CLOSED 2026-12-24 (full QUIC
  v1 transport, see below).
- DONE (2026-12-23): handshake negative cases (`test_peer_handshake.c`,
  49 checks: bad preamble/length/signature/key field, wrong password,
  truncated packets, wrong major/minor version) and the URI contract suite
  (`test_peer_uri.c`, 57 checks). HJSON conformance is now fixture-tested
  against hjson-go/v4 (`test_hjson_conformance.c`, 105 checks).

## UDP forwards and DNS over Yggdrasil (Milestone 3b5)

`yggstack-c` relays datagrams and resolves SOCKS5 names strictly over
Yggdrasil, matching yggstack 1.0.7 semantics:

- `-remote-udp P:HOST:PORT` serves Yggdrasil UDP port P toward HOST:PORT.
  The remote flow address is learned from the first datagram of each
  client; replies are matched by client address and source port.
- `-local-udp HOST:PORT:[YGG-IPv6]:P` listens on the host and relays to a
  Yggdrasil UDP target. Each host client receives a dedicated Yggdrasil
  source port (41000+) so replies demultiplex exactly; the flow is
  garbage-collected after 60 s of inactivity.
- `-nameserver '[YGG-IPv6]:P'` provides AAAA resolution for SOCKS5
  domains over Yggdrasil UDP (source port 53535). Resolution is
  asynchronous (never blocks the node pump), one outstanding request per
  name, 1 s retransmit, 5 s timeout, and an 8-entry TTL cache.
- `<64-hex-public-key>.pk.ygg` resolves offline to the key-derived IPv6
  address. Host DNS is never consulted; without a nameserver only
  `*.pk.ygg` resolves and other names fail immediately.

The three-node live test `tests/interop_cnode_udp_forward.py` echoes UDP
payloads (including an 8192-byte datagram) through two hops and drives
both SOCKS5 resolution modes end to end (`make cnode-udp-forward-interop`).

A session-layer fix re-stamps the INIT `seq` field on every send.
Previously, INITs retransmitted from a session buffer carried the frozen
creation-time seq and were rejected by the receiver's `init.seq >
info->seq` gate; this silently suppressed ACK retries (and with them the
only retries of the return-path lookup), leaving one-way sessions that
never recovered. With per-send seq, each retried INIT elicits a fresh
ACK and lookup retry until the mesh converges.

`GroupPassword` now participates in the encrypted session handshake. Matching
and mismatched values are covered by the live session-interoperability probe.
The focused 74-byte request / 91-byte reply verifies one IPv6/UDP round trip
through Go Core and the encrypted C peer session. The SOCKS5 test verifies one-hop
partial-key lookup/PathNotify, buffered-packet release, and a TCP echo through a
temporary Go YggStack peer. Multi-hop SOCKS5 over the real network and
general 0.5.x edge compatibility remain unverified; TUN/host UDP delivery
(Core.ReadFrom to a host application socket), multi-hop TCP, public-network
convergence, and the Windows XP service-forward were verified on 2026-12-17.

## Link schemes and peering URI contract (2026-12-23, B7 closed)

`src/ygg/linkproto.c` + `src/ygg/node.c` implement the full Go 0.5.15/0.5.16
peering-URI scheme set. Verified by `tests/test_linkproto.c` (38 checks,
codec level) and `tests/test_peer_uri.c` (57 checks, live nodes + admin API,
Go-verbatim error texts):

Implemented carriers:

- `tcp://` (IPv4/IPv6, `[v6%zone]:PORT`), `tls://` (own TLS 1.3 stack,
  `?sni=` option; SNI defaults to the hostname when it is not an IP literal,
  like Go 0.5.16), `unix://`, `socks://` and `sockstls://` (via
  `ygg_socks5_client`), `ws://` (client and listener).
- Listeners: tcp, tls, unix, ws. Live loopbacks between two C nodes over
  `ws://` and `unix://` report `up:true` on both sides.
- Multicast discovery uses `tls://` for both its per-interface listener
  (TLS server per accepted connection) and the autodial URI, exactly like
  Go 0.5.15 multicast.

Go-verbatim contract points (asserted in test_peer_uri.c):

- addPeer errors: `unable to parse peering URI: parse "tcp://example:1:2":
  invalid port ":1:2" after host`, `...invalid character " " in host name`,
  `...missing protocol scheme`, `...invalid URL escape "%zz"`,
  `link schema unknown`, `priority value is invalid`,
  `invalid password supplied`, `max backoff duration invalid`,
  `pinned public key is invalid`.
- removePeer of a non-configured URI: `peer is not configured` (Go 0.5.15
  semantics). Duplicate addPeer is rejected; the dedupe key strips only
  the query string and keeps any fragment, exactly like Go urlForLinkInfo.
- Listener rejections in Go's own words: `SOCKS listener not supported`
  for socks/sockstls listen, `WSS listener not supported, use WS listener
  behind reverse proxy instead` for wss listen, `link schema unknown` for
  unknown schemes.

Documented deviations (deliberate, tested):

- ~~`quic://` is accepted at addPeer time but dialing fails~~ CLOSED
  2026-12-24: `quic://` now dials and listens with a full QUIC v1
  transport (RFC 9000/9001) that is wire-compatible with yggdrasil
  0.5.16 / quic-go v0.66.0. Verified live in both directions
  (C->Go and Go->C): Ironwood session up, HTTP 200 OK, stable for
  minutes. Covered by tests/test_quic.c (loopback handshake, echo up
  to 60000 bytes, key update in both directions, zero-length SCID).
  Remaining deliberate deviations inside the QUIC transport itself:
  connection migration is not performed (NEW_CONNECTION_ID frames
  are parsed and ignored; the single link never migrates), and
  PATH_CHALLENGE is accepted but not answered with PATH_RESPONSE
  (RFC 9000 8.2.2) -- neither occurs on the yggdrasil link path.
- `unix://` dial failures report `unix: invalid socket path` / a C errno
  string instead of Go's net.OpError formatting.
- `?key=` requires exactly 64 hex characters. This matches Go 0.5.16
  (ErrLinkPinnedKeyInvalid for wrong length); Go 0.5.15 accepted any
  decodable hex length. Since this port tracks 0.5.16, the strict check
  is conformance, and it is stricter than the 0.5.15 reference node.
- `#<64-hex>` URI fragments remain a C pin extension: an exact 64-hex
  fragment acts as an additional key pin. Any other fragment is accepted
  and stored verbatim, which is Go behavior (Go ignores fragments but
  keeps them in the stored URI string).
- The ws listener performs the WebSocket upgrade inline without an Origin
  allow-list unless `?origin=` options are configured.

## C-only extension: udp+kcp link (STUN + hole punching, no WebRTC)

Not present in yggdrasil-go; documented deviation, like the `#<64-hex>`
peer pin and `IfBackend`. A `kcp://` peer link (stages 2-3) runs over a
single bound UDP socket carrying, demultiplexed by first bytes:
RFC 5389 STUN (bytes [4..7] == magic cookie), `"YGP1"` punch/keepalive
packets, and KCP segments (`third_party/kcp`, skywind3000, MIT) whose
byte stream carries the ordinary yggdrasil link handshake — encryption
and authentication come from ironwood session crypto, no DTLS/SCTP.

Stage 1 (landed): `src/ygg/stun_client.c` — self-written minimal STUN
client (Binding Request/response, XOR-MAPPED preferred,
MAPPED fallback, IPv4) querying over a caller-bound socket, plus the
demultiplexer classifier in `src/ygg/udp_link.c`. Console check:
`yggdrasil-c --stun-test [--port N] [--timeout MS] [host[:port] ...]`
(hidden pre-flag intercept in `src/main.c`; Go help surface unchanged)
or `tests/test_stun.c` (`make test_ygg_stun`). Windows XP safe:
ws2_32 `select()` only, `iw_now_ms()` (GetTickCount) timing, no
`inet_pton`/`inet_ntop`. Verified: 37/37 loopback self-tests (Linux,
Win64, Win32 NTDDI 0x0501) and a live query against
stun.l.google.com.

Stage 2 (landed): original KCP (`skywind3000/kcp`, MIT) vendored under
`third_party/kcp/`; `src/ygg/udp_link.c` provides endpoints and
per-peer sessions on the demultiplexed socket (service thread,
10 ms tick, `ikcp_nodelay 1,10,2,1`, MTU 1200) exposed as `iw_conn`
byte streams. Node integration: outbound `kcp://HOST:PORT` peers and
`Listen: ["kcp://ip:port"]` listeners (kind 4); inbound links report
`kcp://<peer>`. Verified by `tests/test_kcp_link.c`
(`make test_ygg_kcp_link`, 16/16 Linux + Win64, including a 20%-loss
forwarder) and live two-daemon peering on loopback.

Stage 3 (landed): hole punching on the listener socket itself.
STUN queries run over the endpoint socket integrated with the demux
thread (`ygg_udp_stun_discover`, pending transaction id). The offer
side registers a random 16-byte token and advertises
`yggp1-<hex>` — a versioned binary payload (public key, token,
STUN-reflexive external address, local candidate) with CRC-16,
conveyed out of band. The connect side sends `PUNCH_REQ` every
250 ms to the external (and distinct local) candidates for up to
15 s, answers with `PUNCH_ACK`, and once either probe arrives dials
KCP over the same socket; established punched peers get `YGP1`
keepalive datagrams every 15 s to hold the NAT mapping. Manual
signaling via admin commands `punchOffer {stun}` and
`punchConnect {offer, timeout}` (the only admin-surface deviation;
both also appear in admin `list`, and `yggdrasilctl` passes them
through, printing the raw JSON response). The connect side pins the
link to the offer's public key and reports it outbound as
`punch://ip:port`; the offer side accepts it inbound through its
`kcp://` listener. Both operations need a running `kcp://` listener.
Auto-upgrade of an existing Yggdrasil link to a punched one is not
implemented (optional follow-up). Verified by
`tests/test_punch.c` (`make test_ygg_punch`, 32/32 Linux + Win64):
offer codec, timeout behaviour, direct loopback punching, and an
in-process NAT simulator (mapping gating, external-port rewriting,
STUN answered on the external face, idle keepalives), plus live
two-daemon punching through the admin socket (same-host hairpin
absence can make the reflexive candidate unusable locally — pass
`"stun": ""` to advertise the bound address instead).
