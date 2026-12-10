# Configuration compatibility contract

## Acceptance requirement

The daemon's configuration file must remain compatible with the configuration
schema used by **yggdrasil-go 0.5.15**, rather than introducing renamed or
incompatible fields. Accept strict JSON and HJSON input. The generated config
from upstream `-genconf` is a required fixture: preserve the upstream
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

## Parser choice and acceptance tests

A C-only, dependency-light HJSON implementation is preferred over a C++ or Go
runtime. The parser choice is not final until it passes JSON plus representative
upstream HJSON fixtures (comments, unquoted keys and values, omitted/trailing
commas, arrays/objects, multiline and escaped strings), malformed-input tests,
and the Windows x86 build. A partial HJSON parser must not be described as
fully compatible. Keep the parser behind a small API so a better portable C
implementation can replace it without changing configuration consumers.

Defaults, especially platform-dependent `AdminListen`, `IfName`, `IfMTU`, and
`MulticastInterfaces`, should be checked against upstream
`src/config/defaults_*.go`. The Windows DEV-PC default set must match the
upstream Windows implementation; POSIX defaults are a later portability task.
