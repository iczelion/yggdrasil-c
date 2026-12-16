/* Admin API server: yggdrasilctl 0.5.15 wire protocol over TCP/UNIX.
 * See docs/admin-api-compatibility.md for the normative spec. */
#ifndef YGGDRASIL_ADMIN_H
#define YGGDRASIL_ADMIN_H

#include "yggdrasil/node.h"

typedef struct ygg_admin_server ygg_admin_server;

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
