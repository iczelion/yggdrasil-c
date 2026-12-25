/* yggdrasil-c: Wintun (wintun.net, WireGuard LLC) layer-3 TUN backend for the
 * node TUN interface on Windows 7 and later.
 *
 * Reference behavior: yggdrasil-go 0.5.16 src/tun/tun_windows.go —
 *   wgtun.CreateTUNWithRequestedGUID(ifname, &{8f59971a-7872-4aa6-b2eb-
 *   061fc4e9d0a7}, mtu) → wintun.CreateAdapter(name, "WireGuard", guid) +
 *   WintunStartSession(adapter, 0x800000); IPv6 address assigned with
 *   prefix /7 (covers both 200::/8 addresses and 300::/8 subnets);
 *   interface MTU set through the NetIO API (NLMTU, metric 0, DAD off,
 *   router discovery disabled); MTU clamped to [1280, 65535].
 *
 * wintun.dll is loaded dynamically from the application directory, so the
 * binary still runs on Windows XP (where this backend reports unavailable
 * and the node falls back to the TAP-Windows backend). On non-Windows
 * platforms the device functions return "not supported"; the pure helpers
 * work everywhere. */
#ifndef YGGDRASIL_WINTUN_H
#define YGGDRASIL_WINTUN_H

#include <stddef.h>
#include <stdint.h>

typedef struct ygg_wintun ygg_wintun;

/* Non-zero when wintun.dll can be loaded and its entry points resolved on
 * this system (Windows 7+ with the DLL next to the executable), else 0. */
int ygg_wintun_available(void);

/* Create (or reuse) the Wintun adapter named ifname (UTF-8), start the
 * session and configure the yggdrasil IPv6 address (address/prefix_len)
 * plus the interface MTU. mtu 0 selects the yggdrasil Windows default
 * (65535); the effective value is clamped to [1280, 65535]. On Windows the
 * NetworkList network profiles of previous runs ("Yggdrasil N", the known
 * wintun/Windows 7 numbering bug) are removed before the adapter is created
 * and the network category of the fresh "Yggdrasil" profile is restored —
 * a deliberate deviation from yggdrasil-go (which leaves them behind and
 * re-asks for the network location on every start). Returns 0 on success;
 * on failure returns -1 and stores a description in errbuf (may be NULL). */
int ygg_wintun_open(ygg_wintun **out, const char *ifname,
                    const uint8_t address[16], unsigned prefix_len,
                    uint64_t mtu, char *errbuf, size_t errcap);

/* End the session and close the adapter. When the adapter was created by
 * ygg_wintun_open it is removed again (WintunCloseAdapter semantics, same
 * as Go yggdrasil); when it was reused, the assigned address is removed
 * first. Frees the device. */
void ygg_wintun_close(ygg_wintun *t);

/* Read one layer-3 IPv6 packet: 0 = packet stored, 1 = nothing pending,
 * -1 = device error or closed. Non-blocking. */
int ygg_wintun_read(ygg_wintun *t, uint8_t *packet, size_t capacity,
                    size_t *length);

/* Write one layer-3 IPv6 packet into the operating system. Returns 0 on
 * success. */
int ygg_wintun_write(ygg_wintun *t, const uint8_t *packet, size_t length);

/* Interface name as requested ("Yggdrasil" by default) and the effective
 * MTU. */
const char *ygg_wintun_os_name(const ygg_wintun *t);
uint16_t ygg_wintun_mtu(const ygg_wintun *t);

/* ---- pure helpers (unit-testable on every platform) ---- */

/* Normalize a configured IfName: "" and "auto" become the platform default
 * "Yggdrasil" (Go 0.5.16 DefaultIfName on Windows); "none" and "dummy"
 * disable the TUN (Go parity). Returns 1 when the TUN should be opened
 * with the name copied to out, 0 when the TUN is disabled, -1 on error. */
int ygg_wintun_normalize_ifname(const char *in, char *out, size_t cap);

/* Clamp a requested interface MTU to the yggdrasil Windows range
 * [1280, 65535]; 0 selects the default 65535 (Go 0.5.16:
 * DefaultIfMTU = MaximumIfMTU = 65535). */
uint32_t ygg_wintun_clamp_mtu(uint64_t requested);

/* Format "address/prefix" for the TUN configuration, e.g.
 * "201:5c3a:ebd2:16ba:6e8f:8136:f594:88e6/7". Returns 0 on success. */
int ygg_wintun_format_address(const uint8_t address[16], unsigned prefix_len,
                              char *out, size_t cap);

/* The fixed adapter GUID yggdrasil-go 0.5.16 requests on Windows:
 * {8f59971a-7872-4aa6-b2eb-061fc4e9d0a7} (mixed-endian Windows layout). */
void ygg_wintun_requested_guid(uint8_t out[16]);

/* Non-zero when profile_name is a NetworkList network profile name that
 * Windows generated for an adapter named ifname: the exact name, or the
 * duplicate forms "Name 2" / "Name  18" (spaces + digits) and "Name (8)".
 * Case-insensitive; pure helper (used by the NLA profile hygiene on
 * Windows, unit-tested on every platform). */
int ygg_wintun_profile_name_matches(const char *ifname,
                                    const char *profile_name);

#endif /* YGGDRASIL_WINTUN_H */
