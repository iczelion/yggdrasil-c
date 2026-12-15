# Standalone YggStack bridge

`tools/yggstack_bridge.py` is a small lifecycle wrapper around the external
`yggstack` executable. It is a development/access utility; it is not linked
into `yggdrasil-c` and does not provide a Yggdrasil transport backend for the
C runtime. Run it on a supported bridge host (for example Linux or the Win7
DEV-PC), not on Windows XP. It creates no TUN/TAP device. Windows XP's OpenTAP
work remains a later, separate milestone after XP is reachable through this
bridge.

## Configuration

Start from `tools/yggstack-bridge.example.json`. The JSON spec contains:

- `command`: the executable or an argv prefix (for example an absolute
  path to `yggstack.exe`). If omitted, `YGGSTACK` or `yggstack` on `PATH` is
  used.
- `config`: path to an existing, persistent YggStack/Yggdrasil config. Relative
  paths are resolved from the spec file. The wrapper does not generate, rotate,
  or modify node identities or peers.
- `socks`: optional local SOCKS5 endpoint; defaults to `127.0.0.1:1080`. Set it
  to `null` to disable the SOCKS listener.
- `nameserver`: optional IP endpoint passed through to YggStack.
- `forwards`: TCP forwards with a loopback `listen` endpoint and a Yggdrasil
  IPv6 `target` in `[address]:port` form. Non-loopback listeners are rejected
  so the forwarded service is not accidentally exposed to the LAN.
- `startup_timeout`: local startup deadline in seconds (1 to 120).

The example target `2001:db8::1` is reserved for documentation. Replace it with
the XP host's real Yggdrasil IPv6 address and the TCP service port you intend to
reach. This first wrapper only forwards TCP; it does not handle UDP or TUN.

Keep the YggStack config (including its private key) outside the repository and
protect it as a credential. Use a persistent identity for the bridge; the
wrapper stores only process metadata and logs in its state directory. By
default, state is placed under the user's local application-data/state folder.

## Commands

From the repository root:

```text
python tools/yggstack_bridge.py start --spec tools/yggstack-bridge.example.json
python tools/yggstack_bridge.py status --spec tools/yggstack-bridge.example.json
python tools/yggstack_bridge.py probe --spec tools/yggstack-bridge.example.json --listen 127.0.0.1:22022
python tools/yggstack_bridge.py stop --spec tools/yggstack-bridge.example.json
```

`start` waits for the child process and, if enabled, a local SOCKS5 no-auth
handshake. This proves that the local listener started, not that Yggdrasil peers
have converged or that XP is reachable. `probe` deliberately opens a TCP
connection through a declared local forward; it is the check to run once the XP
address/service is configured. A TCP connect is not an SSH/application-layer
handshake.

The wrapper uses argument arrays (`shell=False`), a PID file guarded by a
cross-process lock, a log file, and executable-path checks before stopping a
process. `stop` will refuse to kill a PID that no longer identifies the recorded
YggStack executable.

## Tests

The unit tests run the wrapper against a local fake YggStack process; they do
not require a Yggdrasil connection or the real YggStack binary:

```text
python -m unittest discover -s tests -p test_yggstack_bridge.py -v
```

or on Windows DEV-PC, `mingw32-make yggstack-bridge-test`.
