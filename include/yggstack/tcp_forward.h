/* yggstack-c: YggStack-style TCP port forwards over the project IPv6/TCP stack.
 * remote-tcp exposes a Yggdrasil TCP port that relays to a host TCP target;
 * local-tcp listens on a host TCP port and relays to a Yggdrasil TCP target. */
#ifndef YGGSTACK_TCP_FORWARD_H
#define YGGSTACK_TCP_FORWARD_H

#include <stddef.h>
#include <stdint.h>

#include "yggstack/event_loop.h"
#include "yggstack/tcp_stack.h"

typedef struct ygg_tcp_forward_mgr ygg_tcp_forward_mgr;

/* Driver log lines ("Failed to connect...", TODO cycle 10): level is
 * YGG_TCP_FORWARD_LOG_ERROR or YGG_TCP_FORWARD_LOG_DEBUG. */
#define YGG_TCP_FORWARD_LOG_ERROR 0
#define YGG_TCP_FORWARD_LOG_DEBUG 1
typedef void (*ygg_tcp_forward_log_fn)(void *context, int level,
                                       const char *message);
void ygg_tcp_forward_set_logger(ygg_tcp_forward_mgr *mgr,
                                ygg_tcp_forward_log_fn fn, void *context);

/* Ports keep Go's int fidelity (YS-25): listener and Ygg-dial ports
 * wrap to uint16 like gonet, the host-dial target port is
 * range-checked by net.DialTCP/DialUDP. The remote host target may
 * be IPv6 (YS-24); host_ipv4_host_order is then unused. */
typedef struct ygg_tcp_forward_spec {
    int remote;                      /* 1 = remote-tcp, 0 = local-tcp */
    uint32_t listen_ipv4_host_order; /* local-tcp: host listener address */
    int listen_port;                 /* local-tcp: host listener port (0 = ephemeral) */
    uint32_t host_ipv4_host_order;   /* remote-tcp: IPv4 host target address */
    uint8_t host_is_ipv6;            /* remote-tcp: host target is IPv6 */
    uint8_t host_ipv6[16];           /* remote-tcp: IPv6 host target address */
    int host_port;                   /* remote-tcp: host target port */
    uint8_t ygg_target[16];          /* local-tcp: Yggdrasil target address */
    int ygg_port;                    /* remote-tcp: listen port / local-tcp: target port */
} ygg_tcp_forward_spec;

#define YGG_TCP_FORWARD_MAX 64u
#define YGG_TCP_FORWARD_MAX_BRIDGES 128u

ygg_tcp_forward_mgr *ygg_tcp_forward_create(ygg_event_loop *loop,
                                            ygg_tcp_stack *stack);
/* Register one forward; call before ygg_tcp_forward_start. Returns 1 on ok. */
int ygg_tcp_forward_add(ygg_tcp_forward_mgr *mgr,
                        const ygg_tcp_forward_spec *spec);
int ygg_tcp_forward_start(ygg_tcp_forward_mgr *mgr); /* 1 on ok */
/* Start a single registered forward; os_error_out (when non-NULL) receives
 * the host errno on bind/listen failure. 1 on ok. */
int ygg_tcp_forward_start_one(ygg_tcp_forward_mgr *mgr, size_t index,
                              int *os_error_out);
size_t ygg_tcp_forward_count(const ygg_tcp_forward_mgr *mgr);
size_t ygg_tcp_forward_local_count(const ygg_tcp_forward_mgr *mgr);
/* Bound host port of the ordinal-th local-tcp entry (0 when out of range). */
uint16_t ygg_tcp_forward_local_bound_port(const ygg_tcp_forward_mgr *mgr,
                                          size_t ordinal);
uint16_t ygg_tcp_forward_local_port(const ygg_tcp_forward_mgr *mgr,
                                    size_t index);
void ygg_tcp_forward_destroy(ygg_tcp_forward_mgr *mgr);

#endif /* YGGSTACK_TCP_FORWARD_H */
