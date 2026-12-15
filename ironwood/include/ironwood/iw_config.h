/* ironwood-c: network config, ported from network/config.go.
 * Durations are milliseconds (Go used time.Duration). Callbacks may be NULL:
 * bloom_transform NULL = identity, path_notify NULL = no-op. The optional
 * path_notify_context is passed as the first argument to path_notify. */
#ifndef IRONWOOD_IW_CONFIG_H
#define IRONWOOD_IW_CONFIG_H

#include <stdint.h>

typedef struct iw_config {
    uint64_t router_refresh_ms;         /* default4min */
    uint64_t router_timeout_ms;         /* default5min */
    uint64_t peer_keepalive_ms;         /* default1s */
    uint64_t peer_timeout_ms;           /* default3s */
    uint64_t peer_max_message_size;     /* default1MiB */
    void (*bloom_transform)(const uint8_t *in, uint8_t *out);
    void (*path_notify)(void *context, const uint8_t *key);
    void *path_notify_context;
    uint64_t path_timeout_ms;           /* default1min */
    uint64_t path_throttle_ms;          /* default1s */
} iw_config;

void iw_config_defaults(iw_config *c);

#endif /* IRONWOOD_IW_CONFIG_H */
