/* ironwood-c: core init/start/stop (network/core.go). */
#include "ironwood/iw_core.h"
#include "ironwood/iw_router.h"
#include "ironwood/iw_peers.h"
#include "ironwood/iw_platform.h"

int iw_core_init(iw_core *c, const uint8_t *secret)
{
    iw_config_defaults(&c->config);
    return iw_crypto_init(&c->crypto, secret);
}

int iw_core_start(iw_core *c)
{
    c->lock = iw_mutex_create();
    c->router = iw_router_create(&c->config, &c->crypto, iw_now_ms());
    c->peers = iw_peers_create(c);
    if (!c->lock || !c->router || !c->peers)
        return -1;
    return 0;
}

void iw_core_stop(iw_core *c)
{
    if (c->router) { iw_router_destroy(c->router); c->router = NULL; }
    if (c->peers)  { iw_peers_free(c->peers);      c->peers = NULL; }
    if (c->lock)   { iw_mutex_destroy(c->lock);    c->lock = NULL; }
}
