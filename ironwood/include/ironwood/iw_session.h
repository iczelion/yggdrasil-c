/* Encrypted end-to-end session layer (Ironwood encrypted/). */
#ifndef IRONWOOD_IW_SESSION_H
#define IRONWOOD_IW_SESSION_H
#include <stddef.h>
#include <stdint.h>
#include "ironwood/iw_packetconn.h"
#include "ironwood/iw_types.h"
#define IW_SESSION_GROUP_AUTH_SIZE 32u
typedef struct iw_sessionconn iw_sessionconn;
/* Wrap an existing raw network PacketConn. network remains owned by caller.
 * group_auth is the 32-byte SHA-256 preimage digest from ironwood/encrypted;
 * pass NULL/0 for the default unauthenticated group.
 * IW-04: Go's NewPacketConnWithPassword takes the password itself and
 * hashes it here; this port takes the finished digest (identical
 * value -- SHA-256 of "ironwood/encrypted\0" || password -- split
 * API). */
iw_sessionconn *iw_sessionconn_create(iw_packetconn *network,
                                       const uint8_t *identity_secret,
                                       const uint8_t *group_auth,
                                       size_t group_auth_length);
void iw_sessionconn_close(iw_sessionconn *sessions);
void iw_sessionconn_free(iw_sessionconn *sessions);
int iw_sessionconn_is_closed(const iw_sessionconn *sessions);
/* True after a signed init/ack has established an encrypted session with peer. */
int iw_sessionconn_peer_ready(const iw_sessionconn *sessions,
                              const iw_pubkey *peer);
int iw_sessionconn_read_from_ex(iw_sessionconn *sessions, uint8_t *buf,
                                size_t len, iw_pubkey *from_out,
                                uint64_t timeout_ms);
int iw_sessionconn_read_from(iw_sessionconn *sessions, uint8_t *buf,
                             size_t len, iw_pubkey *from_out);
/* Persistent deadlines + PrivateKey (IW-03/04; see iw_packetconn.h).
 * The read deadline bounds both read_from_ex calls and delivery of
 * the recorded pump error ordering: queued data, then closed, then
 * the recorded error, then deadline/timeout. */
int iw_sessionconn_set_deadline(iw_sessionconn *sessions, uint64_t abs_ms);
int iw_sessionconn_set_read_deadline(iw_sessionconn *sessions, uint64_t abs_ms);
int iw_sessionconn_set_write_deadline(iw_sessionconn *sessions, uint64_t abs_ms);
const iw_privkey *iw_sessionconn_private_key(const iw_sessionconn *sessions);

int iw_sessionconn_write_to(iw_sessionconn *sessions, const uint8_t *buf,
                            size_t len, const iw_pubkey *dest);
uint64_t iw_sessionconn_mtu(const iw_sessionconn *sessions);
const iw_pubkey *iw_sessionconn_local_addr(const iw_sessionconn *sessions);
#endif /* IRONWOOD_IW_SESSION_H */
