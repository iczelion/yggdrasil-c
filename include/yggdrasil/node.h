/* yggdrasil-c: embeddable Yggdrasil node core (port of yggdrasil-go core.Core).
 * The node owns the peer transport, encrypted sessions, route table, and
 * partial-key lookups. Consumers (yggstack-c, a future TUN endpoint) exchange
 * raw IPv6 packets and receive full-key PathNotify callbacks. */
#ifndef YGGDRASIL_NODE_H
#define YGGDRASIL_NODE_H

#include <stddef.h>
#include <stdint.h>

#include "yggdrasil/config.h"
#include "ironwood/iw_types.h"

typedef struct ygg_node ygg_node;

typedef enum ygg_node_result {
    YGG_NODE_OK = 0,
    YGG_NODE_ERR_ARGUMENT = -1,
    YGG_NODE_ERR_CONFIG = -2,
    YGG_NODE_ERR_NOMEM = -3,
    YGG_NODE_ERR_RUNTIME = -4,
    YGG_NODE_ERR_LIMIT = -5,
    /* 0.5.16: AddPeer on an already-configured peer kicks the existing
     * link and reports "peer is already configured". */
    YGG_NODE_ERR_EXISTS = -6
} ygg_node_result;

typedef struct ygg_node_error {
    char field[96];
    char message[192];
} ygg_node_error;

/* Called when a full key is learned through partial-key lookup.
 * newly_added is 1 only the first time the key is registered. */
typedef void (*ygg_node_path_notify_fn)(void *context, const uint8_t key[32],
                                        int newly_added);

/* Peering URI schemes (Go contract Я-2.2.3). */
typedef enum ygg_link_scheme {
    YGG_LINK_TCP = 0,
    YGG_LINK_TLS,
    YGG_LINK_UNIX,
    YGG_LINK_SOCKS,
    YGG_LINK_SOCKSTLS,
    YGG_LINK_WS,
    YGG_LINK_WSS,
    YGG_LINK_QUIC,
    YGG_LINK_KCP    /* C-only extension: udp+kcp hole-punched link
                     * (no Go counterpart; see udp_link.h) */
} ygg_link_scheme;

/* config is borrowed and must stay valid until ygg_node_destroy. */
ygg_node_result ygg_node_create(const ygg_config *config, ygg_node **node_out,
                                ygg_node_error *error);
void ygg_node_set_path_notify(ygg_node *node, ygg_node_path_notify_fn fn,
                              void *context);

ygg_node_result ygg_node_start(ygg_node *node, ygg_node_error *error);
void ygg_node_request_stop(ygg_node *node); /* async-signal-safe */
int ygg_node_stopping(const ygg_node *node);
ygg_node_result ygg_node_stop(ygg_node *node); /* idempotent */
void ygg_node_destroy(ygg_node *node);

/* LogLookups (Go admin/options.go logLookups): last path lookup per
 * source key, recorded via the Ironwood debug lookup logger. */
typedef struct ygg_lookup_info {
    uint8_t key[32];
    uint64_t path[16];
    size_t path_len;
    int64_t time_unix;
} ygg_lookup_info;

int ygg_node_log_lookups(const ygg_node *node);
/* Snapshot recorded lookups into out[0..cap); returns the number
 * copied, or the stored total when out is NULL. Records older than
 * 24h are pruned from storage but still included in this snapshot
 * (Go handler parity). */
size_t ygg_node_lookup_infos(ygg_node *node, ygg_lookup_info *out,
                             size_t cap);

const iw_pubkey *ygg_node_public_key(const ygg_node *node);
const uint8_t *ygg_node_address(const ygg_node *node);
const uint8_t *ygg_node_subnet(const ygg_node *node);
uint32_t ygg_node_mtu(const ygg_node *node);
/* Session MTU without the IfMTU cap: yggstack-go's NIC uses core.MTU(),
 * which never applies the TUN IfMTU. The daemon TUN path uses
 * ygg_node_mtu() above instead. */
uint32_t ygg_node_core_mtu(const ygg_node *node);

/* Route contract matches ygg_netif_route_fn: 1 found (peer_key_out set),
 * 0 no route, -1 ambiguous, 2 partial-key lookup started (buffer the packet),
 * -2 or lower error. */
int ygg_node_route(ygg_node *node, const uint8_t destination[16],
                   uint8_t peer_key_out[32]);

/* Raw IPv6 packet I/O over the encrypted session layer (Go Core.WriteTo /
 * ReadFrom equivalents). send returns 0 on acceptance. read returns the
 * packet length, 0 on timeout, -1 when closed, -2 on error. */
int ygg_node_send_packet(ygg_node *node, const uint8_t *packet, size_t length,
                         const uint8_t dest_key[32]);

/* ---- TUN/TAP interface (OpenVPN TAP-Windows backend) ---- */

/* True when the node's TUN/TAP interface is up and the operating system owns
 * the yggdrasil address. */
int ygg_node_tun_active(const ygg_node *node);
/* Copies the adapter OS name into name and the interface MTU into mtu (either
 * may be NULL). Returns 0 when the TUN is active, -1 otherwise. */
int ygg_node_tun_info(const ygg_node *node, char *name, size_t namecap,
                      uint32_t *mtu);
/* Drain Ethernet frames the operating system sent into the TAP device:
 * answers NDP solicitations (proxy for 200::/7 and the node's 300::/64
 * subnet) and forwards yggdrasil packets into the overlay. Returns the number
 * of frames handled; call this regularly from the run loop. */
int ygg_node_tun_pump(ygg_node *node);
/* Choose who receives TCP/UDP addressed to the node's own yggdrasil
 * address when the TUN is up: 0 (default) keeps such packets for the local
 * gateway (yggstack service-forward), 1 delivers them into the TUN so the
 * operating system owns the address completely — the Go yggdrasil 0.5.16
 * behavior used by yggdrasil-c. */
void ygg_node_set_tun_local_delivery(ygg_node *node, int enabled);
/* Startup log sink (Go core listener messages). level is one of the
 * YGG_NODE_LOG_* values; deferred messages are listener-started lines
 * the Go core emits from goroutines after core.New returns, so the
 * front end queues them until after its own "Your ..." lines. */
enum {
    YGG_NODE_LOG_ALWAYS = 0, /* logger.Printf level: always printed */
    YGG_NODE_LOG_ERROR,
    YGG_NODE_LOG_WARN,
    YGG_NODE_LOG_INFO,
    YGG_NODE_LOG_DEBUG
};
typedef void (*ygg_node_log_fn)(void *context, int level, int deferred,
                                const char *message);
void ygg_node_set_log_fn(ygg_node *node, ygg_node_log_fn fn, void *context);
/* Formatted log line through the node log callback (Go logger parity for
 * satellite modules such as multicast). */
void ygg_node_logf(ygg_node *node, int level, const char *fmt, ...);
/* Defer the TUN start out of ygg_node_start (daemon main starts it at
 * the Go-equivalent point via ygg_node_start_tun and treats failure as
 * fatal, like tun.New in yggdrasil-go's main). */
void ygg_node_set_tun_deferred(ygg_node *node, int deferred);
ygg_node_result ygg_node_start_tun(ygg_node *node, ygg_node_error *error);

/* Disable the TUN/TAP interface entirely (call before ygg_node_start).
 * Mirrors yggstack-go, which never creates a TUN module at all: the
 * userland stack must work in environments where no TUN interface can
 * exist (e.g. Termux on Android). The IfName config value is then
 * ignored, exactly like yggstack-go ignores it. */
void ygg_node_set_tun_disabled(ygg_node *node, int disabled);
int ygg_node_read_packet(ygg_node *node, uint8_t *packet, size_t capacity,
                         uint8_t from_key_out[32], uint64_t timeout_ms);

/* ---- admin/state access (Admin API) ---- */

struct iw_packetconn;
struct iw_sessionconn;
struct iw_conn;
struct iw_packetconn *ygg_node_packetconn(ygg_node *node);
struct iw_sessionconn *ygg_node_sessions(ygg_node *node);

/* Configured NodeInfo serialized as compact JSON with sorted object keys
 * (Go map marshal). Returns the length written (excluding NUL) or -1.
 * A null/absent NodeInfo serializes as "null", matching Go. */
int ygg_node_nodeinfo_local(ygg_node *node, char *buf, size_t cap);

/* Request NodeInfo from a remote node over the session protocol (admin
 * getNodeInfo). 0 = ok (buf holds the raw response payload), 1 = timeout,
 * -1 = error. */
int ygg_node_nodeinfo_request(ygg_node *node, const uint8_t key[32],
                              char *buf, size_t cap, uint64_t timeout_ms);

/* Hand an accepted TCP connection to the node (link handshake + Ironwood
 * session). Used by dynamic listeners such as multicast discovery.
 * priority/password configure the link like a ListenLocal URI. Returns 1
 * when a peer worker owns the connection, 0 when rejected (the callee has
 * already closed the connection). */
int ygg_node_accept_conn(ygg_node *node, struct iw_conn *connection,
                         uint8_t priority, const uint8_t *password,
                         size_t password_length, int use_tls);

/* Runtime peer management (admin addPeer/removePeer). uri is the peering
 * URI text ("tcp://HOST:PORT[?options]", also "[v6addr%zone]:PORT").
 * error.message receives protocol diagnostics on failure. */
ygg_node_result ygg_node_add_peer(ygg_node *node, const char *uri,
                                  const char *sintf, ygg_node_error *error);
/* Go CallPeer equivalent: ephemeral peer (multicast discovery); the
 * entry is deleted after the first failed dial or disconnect. */
ygg_node_result ygg_node_add_peer_ephemeral(ygg_node *node, const char *uri,
                                            const char *sintf,
                                            ygg_node_error *error);
ygg_node_result ygg_node_remove_peer(ygg_node *node, const char *uri,
                                     const char *sintf, ygg_node_error *error);

/* ---- udp+kcp hole punching (stage 3, C-only extension) ----
 * Manual signaling over the first running kcp:// listener: punch_offer
 * discovers the reflexive address via STUN on the listener socket and
 * returns an offer string to hand to the peer out of band;
 * punch_connect probes the offered addresses (PUNCH_REQ every 250 ms
 * for up to timeout_ms, default 15 s), then dials KCP over the same
 * socket and registers an outbound "punch://..." link whose peer key
 * is pinned to the offer's public key. */
ygg_node_result ygg_node_punch_offer(ygg_node *node,
                                     const char *stun_hostport,
                                     char *offer_out, size_t offer_cap,
                                     ygg_node_error *error);
ygg_node_result ygg_node_punch_connect(ygg_node *node, const char *offer,
                                       uint32_t timeout_ms, char *remote_out,
                                       size_t remote_cap, char *key_hex_out,
                                       size_t key_cap,
                                       ygg_node_error *error);

/* Link registry snapshot for getPeers: one entry per configured/added
 * outbound link (up or down) plus live inbound connections. The conn token
 * merges with ironwood peer info (iw_debug_peer.conn). */
typedef struct ygg_link_info {
    char uri[256];
    char interface_name[64];
    int inbound;
    int up;
    uint64_t up_since_ms;
    uint64_t up_since_ns;
    const void *conn;
    char last_error[512];
    uint64_t last_error_ms; /* 0 = no error */
} ygg_link_info;

void ygg_node_enum_links(ygg_node *node,
                         void (*fn)(void *ctx, const ygg_link_info *info),
                         void *ctx);

/* Bound port of the configured listener at `index` (0 when that listener
 * is not running or is a unix:// listener). C-runtime helper. */
uint16_t ygg_node_listener_port(const ygg_node *node, size_t index);

/* Remote debug protocol behind the admin debug_remoteGetSelf/Peers/Tree
 * commands (Go core/proto.go). kind: 1 = getSelf, 2 = getPeers, 3 = getTree.
 * On success the raw response payload (Go wire format: JSON for getSelf,
 * concatenated 32-byte keys for getPeers/getTree) is copied into buf and
 * *len_out set. Returns 0 ok, 1 timeout, -1 error. */
int ygg_node_debug_request(ygg_node *node, const uint8_t key[32], int kind,
                           uint8_t *buf, size_t cap, size_t *len_out,
                           uint64_t timeout_ms);

/* 0.5.16 (SetPeersCallback): invoked with the current count of connected
 * peers (link handshake completed, ironwood session registered) whenever
 * it changes, and immediately with the current count when installed. */
typedef void (*ygg_node_peers_callback_fn)(void *context, int peers);
void ygg_node_set_peers_callback(ygg_node *node,
                                 ygg_node_peers_callback_fn fn, void *context);

#endif /* YGGDRASIL_NODE_H */
