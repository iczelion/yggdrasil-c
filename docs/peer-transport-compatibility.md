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

`tests/interop_session_udp_yggdrasil_go.py` adds one deliberately narrow data
packet check with a matching non-empty `GroupPassword`: C builds a checksum-valid
74-byte IPv6/UDP packet using the peers' Yggdrasil addresses and sends it once
as encrypted session traffic. After the NodeInfo exchange has settled, the
harness records a stable Go `getSessions.bytes_recvd` baseline and requires an
exact 74-byte increase. The Go node runs with `IfName: none`; this demonstrates
arrival/decryption into the Go session receive path, not consumption by
`Core.ReadFrom`, TUN or a host UDP socket.

Together, these tests do **not** prove UDP socket delivery or a UDP reply,
bidirectional application data-plane traffic, broad IPv6 compatibility,
multi-hop routing convergence, or SOCKS traffic across the real Yggdrasil
network. They deliberately do not claim full 0.5.x interoperability.

On Windows with the v0.5.15 reference executable installed at its default
path, build the app and session probe, then run:

```text
cd /d C:\yggdrasil-c
C:\w64devkit\bin\mingw32-make.exe SHELL=C:/w64devkit/bin/sh.exe MAKE=C:/w64devkit/bin/mingw32-make.exe AR=C:/w64devkit/bin/ar.exe CC=C:/w64devkit/bin/gcc.exe yggdrasil-c.exe session-interop-probe
python tests\interop_yggdrasil_go.py
python tests\interop_session_yggdrasil_go.py
python tests\interop_session_udp_yggdrasil_go.py
```

Use `--reference PATH` for a different location, or `--keep` to retain test
logs/configs for debugging. The successful default path removes its temporary
configs, which contain generated private keys.

## Remaining work / known limits

- Verify that Go consumes IPv6 packets from `Core.ReadFrom` and delivers them
  to a TUN/host UDP endpoint, and verify a UDP response in the reverse direction.
  The current live UDP check proves only one C-to-Go packet reached the encrypted
  session receive path.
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
Beyond the single 74-byte C-to-Go UDP packet reaching the session receive path,
end-to-end encrypted IPv6/data-plane traffic remains unverified.
