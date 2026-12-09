/* ironwood-c: core skeleton (network/core.go). Router/peers/pconn join
 * as they are ported; init = config defaults + crypto (subsystems are
 * not started yet, so tweaking config right after init is safe). */
#ifndef IRONWOOD_IW_CORE_H
#define IRONWOOD_IW_CORE_H

#include <stdint.h>
#include "ironwood/iw_config.h"
#include "ironwood/iw_crypto.h"

typedef struct iw_core {
    iw_config config;
    iw_crypto crypto;
    /* router, peers, pconn - added with their ports */
} iw_core;

/* Port of core.init: defaults + crypto.init(secret64).
 * Returns0 or IW_ERR_BAD_KEY. */
int iw_core_init(iw_core *c, const uint8_t *secret);

#endif /* IRONWOOD_IW_CORE_H */
