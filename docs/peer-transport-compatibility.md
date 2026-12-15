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

This supersedes the earlier `bytes_recvd`-counter-only observation: the test now
proves that Go Core consumed and validated the request and that C received and
validated a reply through the encrypted one-hop peer link. It uses no TUN,
host UDP socket, or real application socket, and does not establish multihop
routing or general IPv6/data-plane compatibility. These tests therefore still
do **not** prove UDP socket delivery, broad 0.5.x compatibility, multi-hop
routing convergence, or SOCKS traffic across the real Yggdrasil network.

On Windows, build the app and run the live checks. The focused Core round trip
uses `C:\Users\Admin\tools\go-win7-1.27.5\bin\go.exe` by default;
override `GO_WIN7` if the SDK is installed elsewhere:

```text
cd /d C:\yggdrasil-c
C:\w64devkit\bin\mingw32-make.exe SHELL=C:/w64devkit/bin/sh.exe MAKE=C:/w64devkit/bin/mingw32-make.exe AR=C:/w64devkit/bin/ar.exe CC=C:/w64devkit/bin/gcc.exe yggdrasil-c.exe session-interop-probe
python tests\interop_yggdrasil_go.py
python tests\interop_session_yggdrasil_go.py
C:\w64devkit\bin\mingw32-make.exe SHELL=C:/w64devkit/bin/sh.exe MAKE=C:/w64devkit/bin/mingw32-make.exe AR=C:/w64devkit/bin/ar.exe CC=C:/w64devkit/bin/gcc.exe session-interop-go-core-udp
```

The reference-binary scripts accept `--reference PATH`; use `--keep` where
offered to retain debugging artifacts. Successful runs remove temporary configs
(which contain generated private keys). The Core UDP test's `--keep` retains its
temporary Go helper and logs; failures retain artifacts automatically.

## Remaining work / known limits

- Deliver packets consumed by `Core.ReadFrom` through a TUN/host UDP endpoint
  and exercise an actual host application socket. The focused test validates a
  Core-level request/reply only; it does not exercise the OS network stack.
- Verify sustained route convergence between real C/Go nodes; then run
  end-to-end IPv6/TCP and SOCKS5 traffic tests across the real peer link.
- Port the peer monitor's response-deadline semantics. The current C reader
  avoids an unconditional three-second receive timeout because that incorrectly
  drops healthy idle Go peers; until per-packet response deadlines are added,
  a silent half-open TCP connection may remain registered.
- Add TLS and other configured link carriers, IPv6 transport, multicast
  discovery, and actual per-interface binding for `InterfacePeers`.
- Expand handshake/URI tests and broaden HJSON conformance beyond the existing
  fixtures.

`GroupPassword` now participates in the encrypted session handshake. Matching
and mismatched values are covered by the live session-interoperability probe.
The focused 74-byte request / 91-byte reply verifies one IPv6/UDP round trip
through Go Core and the encrypted C peer session. TUN/host-socket delivery,
multihop routing, and general 0.5.x compatibility remain unverified.
