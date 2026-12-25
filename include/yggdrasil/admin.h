/* Admin API server: yggdrasilctl 0.5.15 wire protocol over TCP/UNIX.
 * See docs/admin-api-compatibility.md for the normative spec. */
#ifndef YGGDRASIL_ADMIN_H
#define YGGDRASIL_ADMIN_H

#include <stddef.h>

#include "yggdrasil/node.h"

typedef struct ygg_admin_server ygg_admin_server;

/* Extended start (Go admin.New semantics): returns 0 on success, 2 on
 * success with a pending warning line in errbuf (chmod failure), -1 on
 * failure with errbuf holding the complete Go log line to emit at error
 * level. kind_out: 1 = TCP, 2 = UNIX; bound_out receives the bound
 * address ("127.0.0.1:9001", "[::]:9001", or the unix path). */
int ygg_admin_server_start_ex(ygg_node *node, const char *admin_listen,
                              ygg_admin_server **server_out,
                              char *errbuf, size_t errcap, int *kind_out,
                              char *bound_out, size_t boundcap);

/* Start the admin socket from the AdminListen setting ("tcp://HOST:PORT",
 * bare "HOST:PORT", "unix://PATH" on POSIX, "none"/"" disables).
 * Returns 0 on success (*server_out NULL when disabled), -1 when the
 * listener cannot start (fatal in Go: the daemon exits). */
int ygg_admin_server_start(ygg_node *node, const char *admin_listen,
                           ygg_admin_server **server_out);

/* Stop the listener and join connection workers. Idempotent. */
void ygg_admin_server_stop(ygg_admin_server *server);

/* Actual TCP port the server bound (0 for unix or disabled). */
unsigned ygg_admin_server_port(const ygg_admin_server *server);

#endif /* YGGDRASIL_ADMIN_H */
