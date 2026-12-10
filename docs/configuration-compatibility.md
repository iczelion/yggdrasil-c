# Configuration compatibility contract

## Acceptance requirement

The daemon's configuration file must remain compatible with the configuration
schema used by **yggdrasil-go 0.5.15**, rather than introducing renamed or
incompatible fields. Accept strict JSON and HJSON input. The generated config
from upstream `-genconf` is a required fixture: preserve upstream field
capitalization, types, and default/override behavior. Unknown fields are
ignored like Go's ordinary JSON unmarshalling; a known field with the wrong
type is an error. `PrivateKeyPath`, when present, takes precedence over
`PrivateKey`, as in upstream.

This compatibility layer is separate from feature support. During the
SOCKS5-only stage, fields such as `Listen`, `MulticastInterfaces`, `IfName`,
and `IfMTU` must still parse and be retained even where the gateway does not
yet act on them. No TUN/TAP is created in Milestone 3.

## NodeConfig fields to retain

- `PrivateKey`: hexadecimal Ed25519 private key (64 bytes, seed || public key).
- `PrivateKeyPath`: PEM/PKCS#8 Ed25519 key path; precedence over inline key.
- `Peers`: array of peer URI strings.
- `InterfacePeers`: map from interface name to peer URI arrays.
- `Listen`: array of listener URI strings.
- `AdminListen`: string (`none` disables it).
- `MulticastInterfaces`: array of `{Regex, Beacon, Listen, Port, Priority, Password}` objects.
- `AllowedPublicKeys`: array of public-key hex strings.
- `GroupPassword`: string.
- `IfName`: string; accepted for compatibility, ignored by the no-TUN gateway.
- `IfMTU`: unsigned integer; accepted for compatibility and validated.
- `LogLookups`: boolean.
- `NodeInfoPrivacy`: boolean.
- `NodeInfo`: nullable arbitrary JSON/HJSON object.

The runtime-generated TLS certificate is not a serialized `NodeConfig` field.

## Parser status

A self-contained C HJSON/JSON reader is now in-tree at
`include/yggdrasil/hjson.h` and `src/ygg/hjson.c`. It avoids a Go/C++ runtime
and third-party dependencies, and is kept behind a small replaceable API. Its
current test corpus covers generated-style unquoted Yggdrasil values, comments,
optional commas, rootless objects, arrays/objects, escaped and multiline
strings, and malformed input. It is a parser component, **not yet the complete
configuration compatibility layer**.

Before marking configuration compatibility complete, add and parse a fixture
captured from upstream `yggdrasil-go 0.5.15 -genconf`, exercise every listed
field and the Windows x86 build, validate defaults against upstream
`src/config/defaults_*.go`, and test key-path precedence and errors. A partial
parser or schema must not be described as fully compatible.
