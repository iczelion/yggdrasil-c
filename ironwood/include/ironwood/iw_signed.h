/* ironwood-c: signed PacketConn (signed/packetconn.go): a
 * types.PacketConn wrapper that signs every message with the local
 * Ed25519 key over (recipient||msg) and verifies incoming packets
 * against (own||msg) with the sender's key. Packets that fail
 * verification (or are shorter than a signature) are silently
 * dropped on read. Optional in yggdrasil itself (porting contract
 * 1.4 / milestone A12); ported for ironwood parity. */
#ifndef IRONWOOD_IW_SIGNED_H
#define IRONWOOD_IW_SIGNED_H

#include <stdint.h>
#include <stddef.h>
#include "ironwood/iw_config.h"
#include "ironwood/iw_crypto.h"
#include "ironwood/iw_packetconn.h"
#include "ironwood/iw_types.h"

typedef struct iw_signed_packetconn iw_signed_packetconn;

/* Go signed.NewPacketConn(secret, options...): creates the
 * underlying network PacketConn from the 64-byte Ed25519 secret and
 * wraps it. config may be NULL for defaults. */
iw_signed_packetconn *iw_signed_packetconn_create(const uint8_t *secret,
                                                  const iw_config *config);
/* Wrap an existing PacketConn; takes ownership (freeing the wrapper
 * frees the underlying conn). crypto supplies the signing keypair;
 * its public key must match the PacketConn's local address. */
iw_signed_packetconn *iw_signed_packetconn_wrap(iw_packetconn *pc,
                                                const iw_crypto *crypto);
void iw_signed_packetconn_free(iw_signed_packetconn *spc);

/* Blocks (timeout_ms = 0 in _ex) until a packet verifies; invalid
 * packets are skipped internally, like Go. dest buffer must hold
 * at least len bytes; the verified message (<= len-64) is copied
 * and its length returned (IW_ERR_* on failure). */
int iw_signed_packetconn_read_from(iw_signed_packetconn *spc, uint8_t *buf,
                                   size_t len, iw_pubkey *from_out);
/* Persistent deadlines + PrivateKey (IW-03/04; see iw_packetconn.h). */
int iw_signed_packetconn_set_deadline(iw_signed_packetconn *spc, uint64_t abs_ms);
int iw_signed_packetconn_set_read_deadline(iw_signed_packetconn *spc, uint64_t abs_ms);
int iw_signed_packetconn_set_write_deadline(iw_signed_packetconn *spc, uint64_t abs_ms);
const iw_privkey *iw_signed_packetconn_private_key(const iw_signed_packetconn *spc);

int iw_signed_packetconn_read_from_ex(iw_signed_packetconn *spc, uint8_t *buf,
                                      size_t len, iw_pubkey *from_out,
                                      uint64_t timeout_ms);
/* dest == NULL -> IW_ERR_BAD_ADDRESS (Go types.ErrBadAddress).
 * On success returns the payload length written (overhead removed,
 * clamped at 0), like Go. */
int iw_signed_packetconn_write_to(iw_signed_packetconn *spc,
                                  const uint8_t *buf, size_t len,
                                  const iw_pubkey *dest);
int iw_signed_packetconn_close(iw_signed_packetconn *spc);
const iw_pubkey *iw_signed_packetconn_local_addr(iw_signed_packetconn *spc);
/* Underlying MTU minus the 64-byte signature (Go MTU()). */
uint64_t iw_signed_packetconn_mtu(iw_signed_packetconn *spc);
iw_packetconn *iw_signed_packetconn_underlying(iw_signed_packetconn *spc);

#endif /* IRONWOOD_IW_SIGNED_H */
