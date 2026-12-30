/* yggstack-c: YggStack-style UDP port forwards over the project IPv6/UDP
 * stack. remote-udp exposes a Yggdrasil UDP port that relays to a host UDP
 * target; local-udp listens on a host UDP port and relays to a Yggdrasil
 * target. Per-client flows live until a write failure deletes them
 * (Go sync.Map sessions have no idle expiry, YS-05). */
#ifndef YGGSTACK_UDP_FORWARD_H
#define YGGSTACK_UDP_FORWARD_H

#include <stddef.h>
#include <stdint.h>

#include "yggdrasil/ip6.h"
#include "yggdrasil/netif.h"
#include "yggstack/event_loop.h"

typedef struct ygg_udp_forward_mgr ygg_udp_forward_mgr;

/* Driver log lines (TODO cycle 10): level is
 * YGG_UDP_FORWARD_LOG_ERROR or YGG_UDP_FORWARD_LOG_DEBUG. */
#define YGG_UDP_FORWARD_LOG_ERROR 0
#define YGG_UDP_FORWARD_LOG_DEBUG 1
typedef void (*ygg_udp_forward_log_fn)(void *context, int level,
                                       const char *message);
void ygg_udp_forward_set_logger(ygg_udp_forward_mgr *mgr,
                                ygg_udp_forward_log_fn fn, void *context);

/* Ports keep Go's int fidelity (YS-25); see tcp_forward.h. */
typedef struct ygg_udp_forward_spec {
    int remote;                      /* 1 = remote-udp, 0 = local-udp */
    uint32_t listen_ipv4_host_order; /* local-udp: host listener address */
    int listen_port;                 /* local-udp: host listener port (0 = ephemeral) */
    uint32_t host_ipv4_host_order;   /* remote-udp: IPv4 host target address */
    uint8_t host_is_ipv6;            /* remote-udp: host target is IPv6 */
    uint8_t host_ipv6[16];           /* remote-udp: IPv6 host target address */
    int host_port;                   /* remote-udp: host target port */
    uint8_t ygg_target[16];          /* local-udp: Yggdrasil target address */
    int ygg_port;                    /* remote-udp: listen port / local-udp: target port */
} ygg_udp_forward_spec;

#define YGG_UDP_FORWARD_MAX 64u
#define YGG_UDP_FORWARD_MAX_FLOWS 256u

ygg_udp_forward_mgr *ygg_udp_forward_create(ygg_event_loop *loop,
                                            ygg_netif *netif);
int ygg_udp_forward_add(ygg_udp_forward_mgr *mgr,
                        const ygg_udp_forward_spec *spec);
int ygg_udp_forward_start(ygg_udp_forward_mgr *mgr);
/* Start a single registered forward; os_error_out (when non-NULL) receives
 * the host errno on bind failure. 1 on ok. */
int ygg_udp_forward_start_one(ygg_udp_forward_mgr *mgr, size_t index,
                              int *os_error_out);
/* Feed one received UDP datagram; returns 1 when the forward manager
 * consumed it (matched an entry or a live flow). */
int ygg_udp_forward_input(ygg_udp_forward_mgr *mgr,
                          const ygg_ip6_view *packet,
                          const ygg_udp_view *udp);
size_t ygg_udp_forward_count(const ygg_udp_forward_mgr *mgr);
size_t ygg_udp_forward_local_count(const ygg_udp_forward_mgr *mgr);
/* Bound host port of the ordinal-th local-udp entry (0 when out of range). */
uint16_t ygg_udp_forward_local_bound_port(const ygg_udp_forward_mgr *mgr,
                                          size_t ordinal);
uint16_t ygg_udp_forward_local_port(const ygg_udp_forward_mgr *mgr,
                                    size_t index);
void ygg_udp_forward_destroy(ygg_udp_forward_mgr *mgr);

#endif /* YGGSTACK_UDP_FORWARD_H */
