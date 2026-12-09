/* ironwood-c: core (network/core.go). config+crypto at init; router/
 * peers wiring at start (iw_packetconn_create calls both). The core lock
 * replaces Go's per-actor inboxes for cross-subsystem calls. */
#ifndef IRONWOOD_IW_CORE_H
#define IRONWOOD_IW_CORE_H

#include <stdint.h>
#include "ironwood/iw_config.h"
#include "ironwood/iw_crypto.h"

struct iw_router;
struct iw_peers;
struct iw_packetconn;
struct iw_mutex;

typedef struct iw_core {
    iw_config config;
    iw_crypto crypto;
    struct iw_router *router;
    struct iw_peers *peers;
    struct iw_packetconn *pconn;   /* container: iw_packetconn starts with core */
    struct iw_mutex *lock;         /* serializes router/peers/pconn state */
} iw_core;

/* Port of core.init: defaults + crypto.init(secret64).
 * Returns 0 or IW_ERR_BAD_KEY. */
int iw_core_init(iw_core *c, const uint8_t *secret);

/* Start subsystems: core lock + router + peers. Returns 0 or -1. */
int iw_core_start(iw_core *c);

/* Destroy subsystems (router must be shut down by the owner first). */
void iw_core_stop(iw_core *c);

#endif /* IRONWOOD_IW_CORE_H */
