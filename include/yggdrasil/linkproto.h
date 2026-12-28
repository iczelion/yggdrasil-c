/* yggdrasil-c: additional link transports of the Go contract (gap 5) —
 * ws:// and wss:// (WebSocket, RFC 6455, subprotocol "ygg-ws"),
 * socks:// and sockstls:// (SOCKS5 client dialer, RFC 1928/1929),
 * unix:// (AF_UNIX domain sockets) — plus per-interface source-address
 * binding used by InterfacePeers / admin addPeer "interface" (Go
 * linkTCP.dialerFor semantics).
 *
 * Reference: yggdrasil-go v0.5.16 src/core/link_{ws,wss,socks,unix,tcp}.go.
 * See docs/link-compatibility.md for the conformance notes. */
#ifndef YGGDRASIL_LINKPROTO_H
#define YGGDRASIL_LINKPROTO_H

#include <stddef.h>
#include <stdint.h>
#include "ironwood/iw_conn.h"
#include "yggdrasil/tls13.h"

/* ---- WebSocket link transport (ws://, wss://) ---- */

/* Client side: run the HTTP/1.1 Upgrade handshake over `raw` and wrap
 * the connection in WebSocket binary framing (one binary message per
 * write; reads span message boundaries; ping/pong handled internally).
 * Takes ownership of `raw` on success; closes it on failure.
 * `host_header` goes into the Host header (Go sends the URI hostname,
 * not the resolved address); `request_target` is "path[?query]"
 * (NULL or "" → "/"). Returns 0 ok, -1 error. */
int ygg_ws_client(iw_conn *raw, const char *host_header,
                  const char *request_target, iw_conn **out);

/* ygg_ws_client variant that reports failures with Go
 * coder/websocket / net/http style error texts ("failed to
 * WebSocket dial: ...") into errbuf when provided. is_tls
 * selects https:// in transport-error URLs. */
int ygg_ws_client_ex(iw_conn *raw, const char *host_header,
                     const char *request_target, int is_tls,
                     iw_conn **out, char *errbuf, size_t errcap);

/* Remote address of a connection produced by ygg_ws_client() /
 * ygg_ws_listener_accept() — unwraps to the underlying TCP stream so
 * inbound peer URIs can be built like Go's ws://HOST:PORT. 0 ok. */
/* Last WS frame-read failure kind (coder/websocket error staging for
 * F-32 handshake error texts). 0 = none. */
enum {
    YGG_WS_FAIL_NONE = 0,
    YGG_WS_FAIL_HDR_EOF = 1,     /* EOF before/at frame header */
    YGG_WS_FAIL_HDR_TIMEOUT = 2,
    YGG_WS_FAIL_HDR_ERR = 3,
    YGG_WS_FAIL_PAY_EOF0 = 4,    /* EOF with 0 payload bytes read */
    YGG_WS_FAIL_PAY_EOFP = 5,    /* EOF mid-payload */
    YGG_WS_FAIL_PAY_TIMEOUT = 6,
    YGG_WS_FAIL_PAY_ERR = 7
};
int ygg_ws_conn_fail_kind(iw_conn *c, int *errno_out);
int ygg_ws_conn_peer_addr6(iw_conn *c, int *is_v6, uint8_t addr16[16],
                           uint32_t *scope_id, uint16_t *port);
int ygg_ws_conn_local_addr6(iw_conn *c, int *is_v6, uint8_t addr16[16],
                            uint32_t *scope_id, uint16_t *port);

typedef struct ygg_ws_listener ygg_ws_listener;

/* Server side (Go linkWS.listen): plain TCP listen + HTTP upgrade
 * service. /health and /healthz answer 200 "OK"; every other path is
 * upgraded when the client offers the "ygg-ws" subprotocol. `origins`
 * carries ?origin= query values (host patterns, "*" allows any origin;
 * absent Origin headers are always accepted). */
int ygg_ws_listen(uint32_t ipv4_host_order, uint16_t port,
                  const char *const *origins, size_t origin_count,
                  ygg_ws_listener **out);
int ygg_ws_listen6(const uint8_t addr16[16], uint32_t scope_id, uint16_t port,
                   const char *const *origins, size_t origin_count,
                   ygg_ws_listener **out);
/* Next upgraded connection: 1 = got conn, 0 = timeout, -1 = closed. */
int ygg_ws_listener_accept(ygg_ws_listener *l, iw_conn **out,
                           uint64_t timeout_ms);
uint16_t ygg_ws_listener_port(const ygg_ws_listener *l);
void ygg_ws_listener_close(ygg_ws_listener *l);

/* ---- SOCKS5 client dialer (socks://, sockstls://) ---- */

/* Runs the SOCKS5 handshake (RFC 1928, optional RFC 1929 username and
 * password auth) over the already connected proxy stream `raw`, then
 * issues CONNECT to `target` ("HOST:PORT", "IP:PORT", "[V6]:PORT" or
 * "DOMAIN:PORT"). On success *out is `raw` positioned at the tunnelled
 * byte stream (ownership transfers); on failure `raw` is closed and
 * destroyed and -1 returned. */
int ygg_socks5_client(iw_conn *raw, const char *user, const char *pass,
                      const char *target, char *err, size_t errcap);

/* ---- UNIX domain sockets (unix://) ---- */

/* POSIX: real AF_UNIX stream sockets. Windows: -1 with *err set to the
 * platform message — Windows XP has no AF_UNIX support (Go's own
 * unix:// links are equally unavailable there). */
int ygg_unix_connect(const char *path, iw_conn **out, char *err, size_t errcap);

typedef struct ygg_unix_listener ygg_unix_listener;

int ygg_unix_listen(const char *path, ygg_unix_listener **out,
                    char *err, size_t errcap);
/* 1 = got conn, 0 = timeout, -1 = closed. */
int ygg_unix_listener_accept(ygg_unix_listener *l, iw_conn **out,
                             uint64_t timeout_ms);
void ygg_unix_listener_close(ygg_unix_listener *l);

/* ---- per-interface source binding (sintf → InterfacePeers) ---- */

/* Resolve `sintf` (interface name or numeric index) and select the
 * source address Go's linkTCP.dialerFor would bind for a destination of
 * the given family (4 or 6), network-order address and link-local
 * class. src_addr16_out receives the network-order source address
 * (family 4: first 4 bytes); *scope_out receives the interface index
 * (IPv6 zone) to use for link-local destinations. Returns 0 on success;
 * -1 with a Go-compatible message in err:
 *   "interface \"X\" not found", "interface \"X\" is not up",
 *   "no suitable source address found on interface \"X\"". */
int ygg_sintf_source(const char *sintf, int dst_family,
                     const uint8_t dst_addr16[16], int dst_is_linklocal,
                     uint8_t src_addr16_out[16], int *src_family_out,
                     uint32_t *scope_out, char *err, size_t errcap);

/* Interface name-or-index → interface index (0 when not found). */
uint32_t ygg_sintf_index(const char *sintf);

#endif /* YGGDRASIL_LINKPROTO_H */
