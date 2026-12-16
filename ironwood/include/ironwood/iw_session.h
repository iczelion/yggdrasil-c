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
 * pass NULL/0 for the default unauthenticated group. */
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
int iw_sessionconn_write_to(iw_sessionconn *sessions, const uint8_t *buf,
                            size_t len, const iw_pubkey *dest);
uint64_t iw_sessionconn_mtu(const iw_sessionconn *sessions);
const iw_pubkey *iw_sessionconn_local_addr(const iw_sessionconn *sessions);
#endif /* IRONWOOD_IW_SESSION_H */
