# yggdrasil-c for OpenWrt

OpenWrt packaging for **yggdrasil-c** (the C implementation of Yggdrasil),
modelled on the existing OpenWrt packages for yggdrasil-go:

| Package | Based on | Contents |
|---|---|---|
| `yggdrasil-c` (`yggdrasil-c/Makefile`) | `openwrt/packages` `net/yggdrasil` | `yggdrasil-c` + `yggdrasilctl-c` in `/usr/sbin`, netifd proto handler `/lib/netifd/proto/yggdrasilc.sh` |
| `luci-proto-yggdrasilc` (`luci-proto-yggdrasilc/Makefile`) | `luci` `protocols/luci-proto-yggdrasil` | LuCI protocol form for `proto yggdrasilc` network interfaces + rpcd backend (`luci.yggdrasilc`) |

Design notes (deviations from the Go packages, kept minimal):

- The netifd protocol is named **`yggdrasilc`** (UCI section types
  `yggdrasilc_<iface>_peer` / `yggdrasilc_<iface>_interface`, runtime dir
  `/tmp/yggdrasilc`) so both implementations can coexist on one device.
- There is **no yggdrasil-jumper tab/integration**: no C counterpart exists.
- The daemon binary is started as `yggdrasil-c --config <file>` (the Go
  proto used `-useconffile`; yggdrasil-c accepts that alias too).
- `yggdrasil-c -address` / `-subnet` print the node address / its /7 subnet
  from the generated config - the same helper role the Go binary plays in
  its proto script.
- On Linux the daemon's TUN layer is a TAP device (`/dev/net/tun`,
  `TUNSETIFF`) with the same Ethernet-frame semantics as TAP-Windows;
  interface addressing is left to netifd (the proto handler registers the
  address and /7 prefix), the daemon only brings the link up.

## Building with the OpenWrt SDK

`openwrt/` is a package feed (two packages). Add it to an SDK checkout:

```
echo "src-link yggdrasil_c /path/to/yggdrasil-c/openwrt" >> feeds.conf
./scripts/feeds update -a && ./scripts/feeds install -a
make defconfig
make package/yggdrasil-c/compile V=s YG_SOURCE_DIR=/path/to/yggdrasil-c
make package/luci-proto-yggdrasilc/compile V=s
```

The `yggdrasil-c` package copies the source tree from `YG_SOURCE_DIR`
(default: the repo root relative to the package dir) in `Build/Prepare`
and cross-compiles with the SDK toolchain (`-std=gnu17`, POSIX feature
macros); no network source download is needed.

## Using it

Create a network interface with protocol **Yggdrasil Network (C)** in LuCI
(Network -> Interfaces), or by hand in `/etc/config/network`:

```
config interface 'ygg'
	option proto 'yggdrasilc'
	option private_key 'auto'
	option public_key '<generated>'

config yggdrasilc_ygg_peer
	option address 'tcp://<peer.host>:<port>'

config yggdrasilc_ygg_interface
	list interface 'eth0'
	option beacon '1'
	option listen '1'
```

`ifup ygg` then generates `/tmp/yggdrasilc/ygg.conf` from UCI, starts the
daemon under netifd supervision and registers the node IPv6 address and
its /7 prefix on the interface. Logs go to syslog (`logread`).

## Development VM

Verified end to end against a real OpenWrt 24.10.8 x86_64 image in QEMU
(TCG): SDK-built ipks installed in the guest, `ifup` from UCI brings the
interface and tunnel up, peers connect and `ping6` over the tunnel works;
rpcd (`generateKeyPair`/`getPeers`) and the LuCI protocol JS are served.
Note: when testing locally, trim `+kmod-tun` / `+luci-base` from the
Makefiles' `DEPENDS` in the test copy only (the test ipks are built that
way to keep the SDK build light); the shipped Makefiles keep the full
dependencies.
