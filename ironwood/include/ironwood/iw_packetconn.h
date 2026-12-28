/* ironwood-c: PacketConn (network/packetconn.go): the net.PacketConn-like
 * user API on top of core+router+peers. iw_packetconn starts with iw_core
 * (container idiom), so core.pconn back-pointers are just casts. */
#ifndef IRONWOOD_IW_PACKETCONN_H
#define IRONWOOD_IW_PACKETCONN_H

#include <stdint.h>
#include <stddef.h>
#include "ironwood/iw_types.h"
#include "ironwood/iw_core.h"
#include "ironwood/iw_conn.h"

typedef struct iw_packetconn iw_packetconn;

/* NewPacketConn: defaults + crypto + router + peers + maintenance
 * thread (tick + keepalives). secret = ed25519 private key (64 bytes). */
iw_packetconn *iw_packetconn_create(const uint8_t *secret);
/* As above, but use a fully initialized iw_config before starting the router.
 * Pass NULL for defaults; otherwise start from iw_config_defaults() and apply
 * the desired callbacks/options before passing the config. */
iw_packetconn *iw_packetconn_create_with_config(const uint8_t *secret,
                                                 const iw_config *config);
void iw_packetconn_free(iw_packetconn *pc);

/* Blocks while the conn is in use (Go HandleConn). On return the conn is
 * closed and destroyed. */
int iw_packetconn_handle_conn(iw_packetconn *pc, const iw_pubkey *key,
                              iw_conn *conn, uint8_t prio);

/* timeout_ms = 0 blocks until a packet arrives. Returns n >= 0 or
 * IW_ERR_CLOSED / IW_ERR_TIMEOUT. */
int iw_packetconn_read_from(iw_packetconn *pc, uint8_t *buf, size_t len,
                            iw_pubkey *from_out);
/* Persistent deadlines (IW-03; Go net.PacketConn SetDeadline family).
 * abs_ms is an absolute iw_now_ms() timestamp; 0 clears. The read
 * deadline additionally bounds read_from_ex (already-queued data is
 * still delivered first, as in Go's select). Setters always return 0
 * (Go nil). SetWriteDeadline is a no-op in Go and mirrored here. */
int iw_packetconn_set_deadline(iw_packetconn *pc, uint64_t abs_ms);
int iw_packetconn_set_read_deadline(iw_packetconn *pc, uint64_t abs_ms);
int iw_packetconn_set_write_deadline(iw_packetconn *pc, uint64_t abs_ms);
/* Go PrivateKey() (IW-04): 64-byte ed25519 seed||pubkey. */
const iw_privkey *iw_packetconn_private_key(const iw_packetconn *pc);

int iw_packetconn_read_from_ex(iw_packetconn *pc, uint8_t *buf, size_t len,
                               iw_pubkey *from_out, uint64_t timeout_ms);
int iw_packetconn_write_to(iw_packetconn *pc, const uint8_t *buf, size_t len,
                           const iw_pubkey *dest);
/* Trigger a path lookup for a full or partial public key without sending data.
 * The pathfinder may throttle repeated requests. Returns 0 on acceptance, or
 * an IW_ERR_* value. */
int iw_packetconn_send_lookup(iw_packetconn *pc, const iw_pubkey *partial_key);

/* IW-04: Go's SendLookup returns nothing; the C port returns 0 on
 * acceptance or an IW_ERR_* code (e.g. throttled) — intentional extra
 * information, callers in Go rely on the router-side throttle only. */

int iw_packetconn_close(iw_packetconn *pc);   /* first call: 0, then CLOSED */
int iw_packetconn_is_closed(const iw_packetconn *pc);
const iw_pubkey *iw_packetconn_local_addr(const iw_packetconn *pc);
uint64_t iw_packetconn_mtu(const iw_packetconn *pc);
iw_core *iw_packetconn_core(iw_packetconn *pc);

#endif /* IRONWOOD_IW_PACKETCONN_H */
