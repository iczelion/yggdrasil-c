/* ironwood-c: config defaults (network/config.go configDefaults). */
#include "ironwood/iw_config.h"
#include <stddef.h>

void iw_config_defaults(iw_config *c)
{
    c->router_refresh_ms = 4ull * 60ull * 1000ull;
    c->router_timeout_ms = 5ull * 60ull * 1000ull;
    c->peer_keepalive_ms = 1000ull;
    c->peer_timeout_ms = 3000ull;
    c->peer_max_message_size = 1048576ull;  /* defaultMaxMessageSize */
    c->bloom_transform = NULL;              /* NULL = identity */
    c->path_notify = NULL;                  /* NULL = no-op */
    c->path_notify_context = NULL;
    c->path_timeout_ms = 60ull * 1000ull;
    c->path_throttle_ms = 1000ull;
}
