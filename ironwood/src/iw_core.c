/* ironwood-c: core init (network/core.go). */
#include "ironwood/iw_core.h"

int iw_core_init(iw_core *c, const uint8_t *secret)
{
    iw_config_defaults(&c->config);
    return iw_crypto_init(&c->crypto, secret);
}
