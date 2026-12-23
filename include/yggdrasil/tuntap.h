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
 * description in errbuf (may be NULL). */
int ygg_tuntap_open(ygg_tuntap **out, const char *preferred_name, uint16_t mtu,
                    char *errbuf, size_t errcap);

/* Disconnect the media, close the handle and free the device. */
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

/* Configure the yggdrasil IPv6 address (prefix 64) on the adapter and add the
 * 200::/7 route plus the node's 300::/64 subnet route via it. Best-effort
 * netsh calls; 0 when the address itself was added successfully. */
int ygg_tuntap_configure(ygg_tuntap *t, const uint8_t address[16],
                         const uint8_t subnet[8]);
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
