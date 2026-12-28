/* yggdrasil-c: TAP-Windows (OpenVPN NDIS5) backend for the node TUN interface.
 * Opens the first TAP-Win32 adapter, exchanges Ethernet frames, and applies
 * the IPv6 address / route configuration through netsh so that the operating
 * system owns the node's yggdrasil address (classic yggdrasil TUN behavior). */
#ifndef YGGDRASIL_TUNTAP_H
#define YGGDRASIL_TUNTAP_H

#include <stddef.h>
#include <stdint.h>

typedef struct ygg_tuntap ygg_tuntap;

/* Open the first TAP-Windows adapter and set the media status to connected.
 * preferred_name, when non-empty, renames the OS connection (e.g. to
 * "Yggdrasil"); on rename failure the existing name is kept. mtu 0 keeps the
 * driver default. Returns 0 on success; on failure returns -1 and stores a
 * description in errbuf (may be NULL). The adapter device is NOT owned: it
 * stays installed in the system after ygg_tuntap_close. */
int ygg_tuntap_open(ygg_tuntap **out, const char *preferred_name, uint16_t mtu,
                    char *errbuf, size_t errcap);

/* Create the TAP-Windows adapter and open it (the daemon lifecycle, matching
 * yggdrasil-go 0.5.16 where wintun creates the adapter at startup and
 * removes it at shutdown):
 *  - a stale TAP-Windows adapter whose connection name is exactly
 *    preferred_name is removed first (left over from a previous run);
 *  - a fresh TAP-Windows adapter is created through SetupAPI (the OpenVPN
 *    tapctl sequence) and its driver installed from the driver already on
 *    the system; no driver files are shipped;
 *  - the adapter is renamed to preferred_name and opened.
 * The device is owned by this handle: ygg_tuntap_close closes it AND removes
 * the adapter from the system again. Returns 0 on success; on failure
 * returns -1 and stores a description in errbuf (may be NULL). */
int ygg_tuntap_create(ygg_tuntap **out, const char *preferred_name,
                      uint16_t mtu, char *errbuf, size_t errcap);

/* Disconnect the media, close the handle and free the device. When the
 * device was created (or adopted) by ygg_tuntap_create the TAP-Windows
 * adapter is also removed from the system. */
void ygg_tuntap_close(ygg_tuntap *t);

/* Read one Ethernet frame: 0 = frame stored, 1 = nothing pending,
 * -1 = device error or closed. Non-blocking. */
int ygg_tuntap_read(ygg_tuntap *t, uint8_t *frame, size_t capacity,
                    size_t *length);

/* Write one Ethernet frame into the operating system. Returns 0 on success. */
int ygg_tuntap_write(ygg_tuntap *t, const uint8_t *frame, size_t length);

int ygg_tuntap_mac(const ygg_tuntap *t, uint8_t mac_out[6]);
uint16_t ygg_tuntap_mtu(const ygg_tuntap *t);
const char *ygg_tuntap_os_name(const ygg_tuntap *t);

/* Configure the yggdrasil IPv6 address on the adapter and add the
 * 200::/7 route plus the node's 300::/64 subnet route via it. The Linux
 * backend mirrors Go's tun_linux.setupAddress (netlink AddrAdd addr/7,
 * LinkSetMTU, LinkSetUp); on failure errbuf receives the Go-style staged
 * message (e.g. "failed to add address to link: operation not permitted")
 * and may be left empty by backends without detail. 0 on success. */
int ygg_tuntap_configure(ygg_tuntap *t, const uint8_t address[16],
                         const uint8_t subnet[8], char *errbuf,
                         size_t errcap);
/* Remove the address and the 200::/7 route again (best effort). */
void ygg_tuntap_deconfigure(ygg_tuntap *t, const uint8_t address[16]);

/* ---- pure Ethernet helpers (unit-testable) ---- */

/* Wrap one IPv6 packet into an Ethernet II frame (ethertype 0x86DD). */
int ygg_tuntap_wrap_ethernet(uint8_t *out, size_t capacity,
                             const uint8_t dst_mac[6],
                             const uint8_t src_mac[6],
                             const uint8_t *payload, size_t payload_length,
                             size_t *written);

/* Unwrap an Ethernet II frame: returns 0 with the ethertype and the payload
 * offset set, or -1 for short frames / non-Ethernet II traffic. */
int ygg_tuntap_unwrap_ethernet(const uint8_t *frame, size_t frame_length,
                               uint16_t *ethertype, size_t *payload_offset);

#endif /* YGGDRASIL_TUNTAP_H */
