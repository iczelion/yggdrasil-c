# Admin API (AdminListen) — compatibility specification (yggdrasil-go 0.5.15)

Source of truth: yggdrasil-go v0.5.15 `src/admin/*.go`, `src/core/api.go`,
`src/core/nodeinfo.go`, ironwood `network/debug.go` + `encrypted/debug.go`,
captured live from `C:\Program Files\Yggdrasil\yggdrasil.exe` (probe dumps:
`probe_admin_dump.json`, `probe_admin_dump2.json`).

## 1. Transport

* `AdminListen: "none"` or `""` → admin socket disabled (no listener, daemon
  runs normally).
* `unix://<path>` → AF_UNIX stream socket (path cleanup dance, chmod 0660).
  `@`-prefixed path = abstract socket (Linux).
* `tcp://host:port` → TCP listener. Bare `host:port` (no scheme) is treated
  as tcp too. Listen failure is FATAL (Go logs and exits 1).
* One request per connection by default. `"keepalive": true` in a request
  keeps the connection open for further requests until a request without
  keepalive is answered. Each response is one pretty-printed JSON document
  followed by `\n` (Go `json.Encoder` with `SetIndent("", "  ")`).
* Per-request read deadline: 10 s. On read timeout Go emits an error
  response (`failed to decode request: ...`) and closes.
* Request size limit: 1 MiB.

## 2. Envelope

Request (one JSON object; whitespace/newlines inside the object are fine):

```json
{"request": "<command>", "arguments": {…}, "keepalive": true}
```

* `request` is matched **case-insensitively** against registered commands
  (registry keys are lowercase).
* Unknown top-level fields are silently ignored.
* `arguments` missing → treated as `{}`. `arguments: null` → also `null`
  becomes `{}` for the handler. Unknown argument fields are ignored.
* An empty object `{}` or an object without `request` → error
  `"no request specified"`.

Success response:

```json
{
  "status": "success",
  "request": { "request": "getSelf", "arguments": {} },
  "response": { … }
}
```

Error response:

```json
{
  "status": "error",
  "error": "<message>",
  "request": { "request": "bogus", "arguments": {} },
  "response": null
}
```

Envelope rules (verified live):

* `request` echo = the parsed request struct (only the three known fields).
  If the envelope itself failed to decode → echo is `{"request":""}` (zero
  struct; NO `arguments` key at all).
* `arguments` echo = the raw bytes as received; default `{}` when the field
  was absent; literal `null` when the client sent `null`; `keepalive` is
  echoed only when true (`omitempty`).
* `response` is `null` on error, the command result object on success.
* Error messages observed (exact strings):
  * `no request specified`
  * `unknown action '<lowercased name>', try 'list' for help`
  * `failed to decode request: <go json error text>` (prefix is stable; the
    parser-specific suffix may differ in C)
  * addPeer: `unable to parse peering URI: parse "<uri>": missing protocol
    scheme`, `link schema unknown`
  * removePeer: `peer is not configured`
  * getNodeInfo: `timed out waiting for response`

## 3. Command surface (v0.5.15 `list` output)

| command | fields | status in yggdrasil-c |
|---|---|---|
| `list` | — | implemented |
| `getSelf` | — | implemented |
| `getPeers` | `sort` | implemented |
| `getTree` | — | implemented (v0.5 name of getDHT) |
| `getPaths` | — | implemented |
| `getSessions` | — | implemented |
| `addPeer` | `uri`,`interface` | implemented |
| `removePeer` | `uri`,`interface` | implemented |
| `getNodeInfo` | `key` | implemented |
| `gettun` | — | implemented (`{"enabled":false}`, matches Go `IfName:none`) |
| `getmulticastinterfaces` | — | implemented (empty until multicast block) |
| `debug_remotegetself` | `key` | NOT implemented (remote-debug RPC) |
| `debug_remotegetpeers` | `key` | NOT implemented (remote-debug RPC) |
| `debug_remotegettree` | `key` | NOT implemented (remote-debug RPC) |

`list` returns `{"list": [{"command","description","fields"?}...]}` sorted by
command name, lowercase names, exact descriptions from the table below:

* addpeer: "Add a peer to the peer list" [uri, interface]
* getmulticastinterfaces: "Show which interfaces multicast is enabled on"
* getnodeinfo: "Request nodeinfo from a remote node by its public key" [key]
* getpaths: "Show established paths through this node"
* getpeers: "Show directly connected peers" [sort]
* getself: "Show details about this node"
* getsessions: "Show established traffic sessions with remote nodes"
* gettree: "Show known Tree entries"
* gettun: "Show information about the node's TUN interface"
* list: "List available commands"
* removepeer: "Remove a peer from the peer list" [uri, interface]

## 4. Response payloads

### getSelf

```json
{"build_name":"yggdrasil","build_version":"0.5.15","key":"<64 hex>",
 "address":"201:…:8fe5","routing_entries":2,"subnet":"301:…::/64"}
```

* `build_name`/`build_version`: version.BuildName/BuildVersion →
  `"yggdrasil"` / `"0.5.15"`.
* `key` = hex(ed25519 pubkey). `address` = yggdrasil IPv6 (RFC 5952
  lowercase-compressed), `subnet` = `301:…::/64`.
* `routing_entries` = len(ironwood router.infos) — number of known tree
  entries (includes self).

### getPeers

```json
{"peers":[{ "remote":"tcp://127.0.0.1:27501","up":true,"inbound":true,
 "address":"200:…:ddf7","key":"<hex>","port":1,"priority":0,"cost":1,
 "bytes_recvd":770,"bytes_sent":628,"rate_recvd":317,"rate_sent":78,
 "uptime":2.2841797 }, …]}
```

* The list covers **all configured links** (even down ones) **plus inbound
  connections**. Down link example: `{"remote":"tcp://127.0.0.1:59998",
  "up":false,"inbound":false,"key":"","port":0,"priority":0,"cost":0,
  "last_error_time":100586000,"last_error":"…"}`.
* `remote` = link URI for outbound links (the configured/dialed URI), and
  `tcp://<remote-addr>` for accepted inbound connections. Scheme lowercase.
* `up` false → `key` is `""`, `port`/`priority`/`cost` are 0, and
  `address`/`bytes_*`/`rate_*`/`uptime` are omitted (omitempty zeros).
* `key` = peer ed25519 hex, `address` = peer yggdrasil address,
  `port` = ironwood peer port (1-based), `priority` = peering priority
  (uint), `cost` = max(link lag ms, 1).
* `bytes_recvd`/`bytes_sent` = uint64 counters of the link connection
  (bytes on the wire). `rate_recvd`/`rate_sent` = current bytes/s estimate
  (0 → omitted). `uptime` = float seconds since the connection came up
  (float64 shortest-repr, e.g. `2.2841797`).
* `latency` = ironwood RTT in **nanoseconds** (int64) when known (>0),
  rounded to 0.1 ms by Go ironwood. `last_error_time` = **nanoseconds**
  since the last link error (int64). `last_error` = error text.
* Sorting (`arguments.sort`):
  * `"uptime"`: uptime asc, then key, priority, cost.
  * `"cost"`: cost asc, then key, priority, uptime.
  * default / anything else: outbound before inbound, then key, priority,
    cost, uptime (all asc).
* Go marshals `DataUnit` fields as plain uint64 numbers (the human-readable
  String() is CLI-side only).

### getTree

```json
{"tree":[{"address":"201:…","key":"<hex>","parent":"<hex>","sequence":1},…]}
```

* One entry per ironwood router info (including self; self has
  `parent == key`). Sorted by `key` ascending (hex string compare).
* `sequence` = router info seq.

### getPaths

```json
{"paths":[{"address":"201:…","key":"<hex>","path":[2,1],"sequence":3},…]}
```

* One entry per pathfinder path. `path` = list of ironwood ports.
  Sorted by `key`.

### getSessions

```json
{"sessions":[{"address":"200:…","key":"<hex>","bytes_recvd":100,
 "bytes_sent":80,"uptime":12.5},…]}
```

* One entry per encrypted session; `bytes_*` = session-layer payload
  counters, `uptime` float seconds since session start. Sorted by `key`.
  NOTE: no `omitempty` on these fields (always present).

### addPeer / removePeer

* `{"uri": "tcp://host:port", "interface": "name"}` (interface optional).
* Success → `"response": {}`.
* addPeer errors: `unable to parse peering URI: parse "://": missing
  protocol scheme` (no scheme), `link schema unknown` (unsupported scheme).
  A syntactically valid URI is accepted even if unreachable — the failure
  surfaces later as a down peer with `last_error` (Go text:
  `dial tcp host:port: <os error>`; C approximates the prefix).
* removePeer of a URI that is not configured → `peer is not configured`.
* Interface names that do not exist are accepted at add time; the link then
  fails with `last_error: interface "x" not found`.

### getNodeInfo

* `{"key": "<64 hex>"}` → request NodeInfo from the remote node over the
  encrypted session protocol; response is `{"<key hex>": <nodeinfo object>}`.
  Unknown/dead key → error `timed out waiting for response` after 6 s.
* Missing/empty key → the **local** node's info: `{"<self key hex>":
  <nodeinfo object>}`.
* NodeInfo object keys are sorted alphabetically (Go map marshal); values
  keep their JSON types (string/number/bool/nested object). `NodeInfoPrivacy`
  does NOT affect direct request/response (only tree-announced info).

### gettun / getmulticastinterfaces

* gettun → `{"enabled": false}` when no TUN (Go with `IfName: none`).
* getmulticastinterfaces → `{"multicast_interfaces": []}` when none
  configured.

## 5. Session-protocol NodeInfo (wire)

Carried in-band over encrypted sessions (same channel as IPv6 packets):

* frame type `1` = IPv6 packet (existing).
* frame type `2` = protocol packet: subtype `1` = NodeInfo request (no
  body), subtype `2` = NodeInfo response (body = compact JSON of the
  NodeInfo object, Go `json.Marshal` of the config map: object keys sorted,
  compact separators, UTF-8 preserved, standard Go string escaping).

Every node must answer `{2,1}` requests with `{2,2}+<json>`. The admin
`getNodeInfo` command issues `{2,1}` to the target key and waits 6 s.

## 6. yggdrasil-c implementation notes

* `include/yggdrasil/admin.h` + `src/ygg/admin.c`: TCP/UNIX admin server,
  compact JSON writer + JSON value reader (one value per request, balanced
  object scan, 1 MiB cap), 2-space indent output, keepalive loop.
* Node additions: session-protocol pump thread (answers NodeInfo, routes
  responses to pending requests), link registry with per-connection byte
  counters/rates/uptime/last_error, runtime `ygg_node_add_peer` /
  `ygg_node_remove_peer`, debug snapshots (tree/paths/sessions) from
  ironwood via new `iw_debug_*` accessors.
* `yggdrasil-c` and `yggstack-c` CLIs start the admin server whenever
  `AdminListen` is not `none`/empty.
* Unknown/failed admin listen on startup = fatal (matches Go).
