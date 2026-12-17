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
- Add TLS and other configured link carriers, IPv6 transport, multicast
  discovery, and actual per-interface binding for `InterfacePeers`.
- Expand handshake/URI tests and broaden HJSON conformance beyond the existing
  fixtures.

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
