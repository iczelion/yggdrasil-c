/* Admin API server: yggdrasilctl 0.5.15 wire protocol.
 * Normative behavior: docs/admin-api-compatibility.md (captured from
 * yggdrasil-go v0.5.15 source and live reference-daemon probes). */
#include "yggdrasil/admin.h"
#include "yggdrasil/json.h"
#include "yggdrasil/addr.h"
#include "yggdrasil/hjson.h"
#include "yggdrasil/multicast.h"
#include "ironwood/iw_conn.h"
#include "ironwood/iw_core.h"
#include "ironwood/iw_debug.h"
#include "ironwood/iw_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#ifndef _WIN32
#include <signal.h>
#endif

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <errno.h>
#include <sys/stat.h>
#endif

#define ADMIN_MAX_REQUEST (1024u * 1024u)
#define ADMIN_READ_DEADLINE_MS 10000u
#define ADMIN_NODEINFO_TIMEOUT_MS 6000u

typedef struct admin_conn admin_conn;

struct ygg_admin_server {
    ygg_node *node;
    iw_tcp_listener *tcp;
    int unix_fd;
    char unix_path[256];
    uint32_t tcp_ip;
    unsigned tcp_port;
    iw_thread *accept_thread;
    volatile int stopping;
    iw_mutex *lock;
    admin_conn *conns;
};

struct admin_conn {
    admin_conn *next;
    ygg_admin_server *srv;
    iw_conn *conn;
    iw_thread *thread;
};

/* ---- small helpers ---- */

static void key_hex(const uint8_t key[32], char out[65])
{
    static const char digits[] = "0123456789abcdef";
    int i;
    for (i = 0; i < 32; i++) {
        out[2 * i] = digits[(key[i] >> 4) & 15];
        out[2 * i + 1] = digits[key[i] & 15];
    }
    out[64] = '\0';
}

static int parse_key_hex(const char *text, uint8_t key[32])
{
    int i;
    if (text == NULL || strlen(text) != 64)
        return 0;
    for (i = 0; i < 32; i++) {
        unsigned hi, lo;
        char a = text[2 * i], b = text[2 * i + 1];
        if (a >= '0' && a <= '9')
            hi = (unsigned)(a - '0');
        else if (a >= 'a' && a <= 'f')
            hi = (unsigned)(a - 'a' + 10);
        else if (a >= 'A' && a <= 'F')
            hi = (unsigned)(a - 'A' + 10);
        else
            return 0;
        if (b >= '0' && b <= '9')
            lo = (unsigned)(b - '0');
        else if (b >= 'a' && b <= 'f')
            lo = (unsigned)(b - 'a' + 10);
        else if (b >= 'A' && b <= 'F')
            lo = (unsigned)(b - 'A' + 10);
        else
            return 0;
        key[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static void addr_text(const uint8_t key[32], char out[46])
{
    uint8_t addr[YGG_ADDR_SIZE];
    ygg_addr_for_key(key, addr);
    ygg_addr_format(addr, out);
}

static void self_subnet_text(const ygg_node *node, char out[64])
{
    char ip[46];
    uint8_t full[16];
    memset(full, 0, sizeof full);
    memcpy(full, ygg_node_subnet(node), 8);
    ygg_addr_format(full, ip);
    snprintf(out, 64, "%s/64", ip);
}

/* ---- data snapshots ---- */

typedef struct peer_snap {
    const void *conn;
    uint8_t key[32];
    uint64_t port, priority, cost, latency_ns;
    uint64_t rx_bytes, tx_bytes, rate_rx, rate_tx;
} peer_snap;

typedef struct peer_snaps {
    peer_snap *items;
    size_t count, cap;
} peer_snaps;

static void peer_snap_add(void *ctx, const iw_debug_peer *ent)
{
    peer_snaps *s = (peer_snaps *)ctx;
    peer_snap *p;
    if (s->count == s->cap) {
        size_t ncap = s->cap ? s->cap * 2 : 8;
        peer_snap *items = (peer_snap *)realloc(s->items, ncap * sizeof *items);
        if (items == NULL)
            return;
        s->items = items;
        s->cap = ncap;
    }
    p = &s->items[s->count++];
    memset(p, 0, sizeof *p);
    p->conn = ent->conn;
    memcpy(p->key, ent->key.b, 32);
    p->port = ent->port;
    p->priority = ent->prio;
    p->cost = ent->cost;
    p->latency_ns = ent->latency_ns;
    p->rx_bytes = ent->rx_bytes;
    p->tx_bytes = ent->tx_bytes;
    p->rate_rx = ent->rate_rx;
    p->rate_tx = ent->rate_tx;
}

static const peer_snap *peer_snap_find(const peer_snaps *s, const void *conn)
{
    size_t i;
    if (conn == NULL)
        return NULL;
    for (i = 0; i < s->count; i++)
        if (s->items[i].conn == conn)
            return &s->items[i];
    return NULL;
}

/* ---- getPeers composition ---- */

typedef struct peer_entry {
    ygg_link_info link;
    const peer_snap *peer;
    char key_hex[65];
    int inbound;
    uint64_t priority, cost, uptime_ms;
} peer_entry;

static int cmp_default(const void *a, const void *b)
{
    /* The qsort array holds peer_entry POINTERS: dereference both levels. */
    const peer_entry *x = *(const peer_entry *const *)a;
    const peer_entry *y = *(const peer_entry *const *)b;
    if (!x->inbound && y->inbound)
        return -1;
    if (x->inbound && !y->inbound)
        return 1;
    {
        int d = strcmp(x->key_hex, y->key_hex);
        if (d != 0)
            return d;
    }
    if (x->priority != y->priority)
        return x->priority < y->priority ? -1 : 1;
    if (x->cost != y->cost)
        return x->cost < y->cost ? -1 : 1;
    if (x->uptime_ms != y->uptime_ms)
        return x->uptime_ms < y->uptime_ms ? -1 : 1;
    return 0;
}

static int cmp_uptime(const void *a, const void *b)
{
    const peer_entry *x = *(const peer_entry *const *)a;
    const peer_entry *y = *(const peer_entry *const *)b;
    if (x->uptime_ms != y->uptime_ms)
        return x->uptime_ms < y->uptime_ms ? -1 : 1;
    return cmp_default(a, b);
}

static int cmp_cost(const void *a, const void *b)
{
    const peer_entry *x = *(const peer_entry *const *)a;
    const peer_entry *y = *(const peer_entry *const *)b;
    if (x->cost != y->cost)
        return x->cost < y->cost ? -1 : 1;
    return cmp_default(a, b);
}

/* growable entry list helpers */
typedef struct entry_list {
    peer_entry **items;
    size_t count, cap;
} entry_list;

static void entry_list_add(entry_list *list, peer_entry *e)
{
    if (list->count == list->cap) {
        size_t ncap = list->cap ? list->cap * 2 : 8;
        peer_entry **items =
            (peer_entry **)realloc(list->items, ncap * sizeof *items);
        if (items == NULL) {
            free(e);
            return;
        }
        list->items = items;
        list->cap = ncap;
    }
    list->items[list->count++] = e;
}

static void entry_list_free(entry_list *list)
{
    size_t i;
    for (i = 0; i < list->count; i++)
        free(list->items[i]);
    free(list->items);
    list->items = NULL;
    list->count = list->cap = 0;
}

static void entry_collect(void *ctx, const ygg_link_info *info)
{
    peer_entry *e = (peer_entry *)calloc(1, sizeof *e);
    if (e == NULL)
        return;
    e->link = *info;
    e->inbound = info->inbound;
    entry_list_add((entry_list *)ctx, e);
}

/* ---- commands ---- */

typedef struct admin_cmd {
    const char *name;
    const char *description;
    const char *fields; /* comma-separated, NULL = none */
    int (*fn)(ygg_admin_server *srv, const ygg_json_val *args,
              ygg_json_writer *res, char *err, size_t errcap);
} admin_cmd;

static const char *arg_string(const ygg_json_val *args, const char *name,
                              char *out, size_t cap)
{
    ygg_json_val v;
    if (args == NULL || !ygg_json_object_find(args, name, &v))
        return NULL;
    if (v.type != YGG_JSON_STRING)
        return NULL;
    if (!ygg_json_string_decode(&v, out, cap))
        return NULL;
    return out;
}

static int cmd_get_self(ygg_admin_server *srv, const ygg_json_val *args,
                        ygg_json_writer *res, char *err, size_t errcap)
{
    const iw_pubkey *self_key;
    char hex[65], addr[46], subnet[64];
    uint64_t routing_entries = 0;
    (void)args;
    (void)err;
    (void)errcap;
    self_key = ygg_node_public_key(srv->node);
    key_hex(self_key->b, hex);
    ygg_addr_format(ygg_node_address(srv->node), addr);
    self_subnet_text(srv->node, subnet);
    iw_debug_get_self((iw_core *)ygg_node_packetconn(srv->node), NULL,
                      &routing_entries);
    ygg_json_obj_begin(res);
    ygg_json_kv_str(res, "build_name", "yggdrasil");
    ygg_json_kv_str(res, "build_version", "0.5.16");
    ygg_json_kv_str(res, "key", hex);
    ygg_json_kv_str(res, "address", addr);
    ygg_json_kv_uint(res, "routing_entries", routing_entries);
    ygg_json_kv_str(res, "subnet", subnet);
    ygg_json_obj_end(res);
    return 0;
}

static void write_peer_entry(ygg_json_writer *res, const peer_entry *e,
                             uint64_t now_ms)
{
    char addr[46];
    const peer_snap *p = e->peer;
    /* 0.5.16: a peer is reported up only once the link handshake has
     * completed AND the ironwood layer has registered the session (the
     * debug snapshot for this conn exists). */
    int up = (e->link.up && p != NULL);
    ygg_json_obj_begin(res);
    if (e->link.uri[0] != '\0')
        ygg_json_kv_str(res, "remote", e->link.uri);
    ygg_json_kv_bool(res, "up", up);
    ygg_json_kv_bool(res, "inbound", e->link.inbound);
    if (p != NULL) {
        addr_text(p->key, addr);
        ygg_json_kv_str(res, "address", addr);
        ygg_json_kv_str(res, "key", e->key_hex);
    } else {
        ygg_json_kv_str(res, "key", "");
    }
    ygg_json_kv_uint(res, "port", p != NULL ? p->port : 0);
    ygg_json_kv_uint(res, "priority", p != NULL ? p->priority : 0);
    ygg_json_kv_uint(res, "cost", p != NULL ? p->cost : 0);
    if (e->link.up) {
        if (p != NULL) {
            ygg_json_kv_uint(res, "bytes_recvd", p->rx_bytes);
            ygg_json_kv_uint(res, "bytes_sent", p->tx_bytes);
            if (p->rate_rx != 0)
                ygg_json_kv_uint(res, "rate_recvd", p->rate_rx);
            if (p->rate_tx != 0)
                ygg_json_kv_uint(res, "rate_sent", p->rate_tx);
        }
        ygg_json_key(res, "uptime");
        ygg_json_secs_ms(res, now_ms - e->link.up_since_ms);
    }
    if (p != NULL && p->latency_ns != 0)
        ygg_json_kv_uint(res, "latency", p->latency_ns);
    if (e->link.last_error[0] != '\0') {
        ygg_json_kv_uint(res, "last_error_time",
                         (now_ms - e->link.last_error_ms) * 1000000u);
        ygg_json_kv_str(res, "last_error", e->link.last_error);
    }
    ygg_json_obj_end(res);
}

static int cmd_get_peers(ygg_admin_server *srv, const ygg_json_val *args,
                         ygg_json_writer *res, char *err, size_t errcap)
{
    peer_snaps peers = {0};
    entry_list entries = {0};
    char sort[32];
    size_t i;
    uint64_t now_ms = iw_now_ms();
    int (*cmp)(const void *, const void *) = cmp_default;
    (void)err;
    (void)errcap;
    if (arg_string(args, "sort", sort, sizeof sort) != NULL) {
        if (strcmp(sort, "uptime") == 0)
            cmp = cmp_uptime;
        else if (strcmp(sort, "cost") == 0)
            cmp = cmp_cost;
    }
    iw_debug_enum_peers((iw_core *)ygg_node_packetconn(srv->node), peer_snap_add,
                      &peers);
    ygg_node_enum_links(srv->node, entry_collect, &entries);
    for (i = 0; i < entries.count; i++) {
        peer_entry *e = entries.items[i];
        e->peer = peer_snap_find(&peers, e->link.conn);
        if (e->peer != NULL) {
            key_hex(e->peer->key, e->key_hex);
            e->priority = e->peer->priority;
            e->cost = e->peer->cost;
        }
        if (e->link.up)
            e->uptime_ms = now_ms - e->link.up_since_ms;
    }
    if (entries.count > 1)
        qsort(entries.items, entries.count, sizeof *entries.items, cmp);
    ygg_json_obj_begin(res);
    ygg_json_key(res, "peers");
    ygg_json_arr_begin(res);
    for (i = 0; i < entries.count; i++) {
        write_peer_entry(res, entries.items[i], now_ms);
    }
    ygg_json_arr_end(res);
    ygg_json_obj_end(res);
    entry_list_free(&entries);
    free(peers.items);
    return 0;
}

/* tree/paths/sessions sorted by key hex */

typedef struct tree_row {
    char key_hex[65];
    uint8_t key[32], parent[32];
    uint64_t seq;
} tree_row;

static int cmp_key_hex(const void *a, const void *b)
{
    return strcmp(((const tree_row *)a)->key_hex,
                  ((const tree_row *)b)->key_hex);
}

typedef struct row_list {
    void *items;
    size_t count, cap, size;
} row_list;

static void *row_list_push(row_list *list, size_t size)
{
    if (list->count == list->cap) {
        size_t ncap = list->cap ? list->cap * 2 : 8;
        void *items = realloc(list->items, ncap * size);
        if (items == NULL)
            return NULL;
        list->items = items;
        list->cap = ncap;
    }
    list->size = size;
    return (char *)list->items + (list->count++) * size;
}

static void tree_collect(void *ctx, const iw_debug_tree_ent *ent)
{
    row_list *list = (row_list *)ctx;
    tree_row *row = (tree_row *)row_list_push(list, sizeof *row);
    if (row == NULL)
        return;
    memset(row, 0, sizeof *row);
    memcpy(row->key, ent->key.b, 32);
    memcpy(row->parent, ent->parent.b, 32);
    key_hex(ent->key.b, row->key_hex);
    row->seq = ent->seq;
}

static int cmd_get_tree(ygg_admin_server *srv, const ygg_json_val *args,
                        ygg_json_writer *res, char *err, size_t errcap)
{
    row_list list = {0};
    size_t i;
    (void)args;
    (void)err;
    (void)errcap;
    iw_debug_enum_tree((iw_core *)ygg_node_packetconn(srv->node), tree_collect,
                     &list);
    if (list.count > 1)
        qsort(list.items, list.count, sizeof(tree_row), cmp_key_hex);
    ygg_json_obj_begin(res);
    ygg_json_key(res, "tree");
    ygg_json_arr_begin(res);
    for (i = 0; i < list.count; i++) {
        tree_row *row = &((tree_row *)list.items)[i];
        char addr[46], parent[65];
        addr_text(row->key, addr);
        key_hex(row->parent, parent);
        ygg_json_obj_begin(res);
        ygg_json_kv_str(res, "address", addr);
        ygg_json_kv_str(res, "key", row->key_hex);
        ygg_json_kv_str(res, "parent", parent);
        ygg_json_kv_uint(res, "sequence", row->seq);
        ygg_json_obj_end(res);
    }
    ygg_json_arr_end(res);
    ygg_json_obj_end(res);
    free(list.items);
    return 0;
}

typedef struct path_row {
    char key_hex[65];
    uint8_t key[32];
    uint64_t ports[16];
    size_t nports;
    uint64_t seq;
} path_row;

static void path_collect(void *ctx, const iw_debug_path_ent *ent)
{
    row_list *list = (row_list *)ctx;
    path_row *row = (path_row *)row_list_push(list, sizeof *row);
    size_t i;
    if (row == NULL)
        return;
    memset(row, 0, sizeof *row);
    memcpy(row->key, ent->key.b, 32);
    key_hex(ent->key.b, row->key_hex);
    row->nports = ent->nports < 16 ? ent->nports : 16;
    for (i = 0; i < row->nports; i++)
        row->ports[i] = ent->ports[i];
    row->seq = ent->seq;
}

static int cmd_get_paths(ygg_admin_server *srv, const ygg_json_val *args,
                         ygg_json_writer *res, char *err, size_t errcap)
{
    row_list list = {0};
    size_t i;
    (void)args;
    (void)err;
    (void)errcap;
    iw_debug_enum_paths((iw_core *)ygg_node_packetconn(srv->node), path_collect,
                      &list);
    if (list.count > 1)
        qsort(list.items, list.count, sizeof(path_row), cmp_key_hex);
    ygg_json_obj_begin(res);
    ygg_json_key(res, "paths");
    ygg_json_arr_begin(res);
    for (i = 0; i < list.count; i++) {
        path_row *row = &((path_row *)list.items)[i];
        char addr[46];
        size_t k;
        addr_text(row->key, addr);
        ygg_json_obj_begin(res);
        ygg_json_kv_str(res, "address", addr);
        ygg_json_kv_str(res, "key", row->key_hex);
        ygg_json_key(res, "path");
        ygg_json_arr_begin(res);
        for (k = 0; k < row->nports; k++)
            ygg_json_uint(res, row->ports[k]);
        ygg_json_arr_end(res);
        ygg_json_kv_uint(res, "sequence", row->seq);
        ygg_json_obj_end(res);
    }
    ygg_json_arr_end(res);
    ygg_json_obj_end(res);
    free(list.items);
    return 0;
}

typedef struct sess_row {
    char key_hex[65];
    uint8_t key[32];
    uint64_t rx, tx, uptime_ms;
} sess_row;

static void sess_collect(void *ctx, const iw_debug_session_ent *ent)
{
    row_list *list = (row_list *)ctx;
    sess_row *row = (sess_row *)row_list_push(list, sizeof *row);
    if (row == NULL)
        return;
    memset(row, 0, sizeof *row);
    memcpy(row->key, ent->key.b, 32);
    key_hex(ent->key.b, row->key_hex);
    row->rx = ent->rx_bytes;
    row->tx = ent->tx_bytes;
    row->uptime_ms = ent->uptime_ms;
}

static int cmd_get_sessions(ygg_admin_server *srv, const ygg_json_val *args,
                            ygg_json_writer *res, char *err, size_t errcap)
{
    row_list list = {0};
    size_t i;
    (void)args;
    (void)err;
    (void)errcap;
    iw_debug_enum_sessions(ygg_node_sessions(srv->node), sess_collect, &list);
    if (list.count > 1)
        qsort(list.items, list.count, sizeof(sess_row), cmp_key_hex);
    ygg_json_obj_begin(res);
    ygg_json_key(res, "sessions");
    ygg_json_arr_begin(res);
    for (i = 0; i < list.count; i++) {
        sess_row *row = &((sess_row *)list.items)[i];
        char addr[46];
        addr_text(row->key, addr);
        ygg_json_obj_begin(res);
        ygg_json_kv_str(res, "address", addr);
        ygg_json_kv_str(res, "key", row->key_hex);
        ygg_json_kv_uint(res, "bytes_recvd", row->rx);
        ygg_json_kv_uint(res, "bytes_sent", row->tx);
        ygg_json_key(res, "uptime");
        ygg_json_secs_ms(res, row->uptime_ms);
        ygg_json_obj_end(res);
    }
    ygg_json_arr_end(res);
    ygg_json_obj_end(res);
    free(list.items);
    return 0;
}

/* addPeer / removePeer */

/* addPeer/removePeer error contract (live-probed yggdrasil-go 0.5.15):
 *   url.Parse failure  -> "unable to parse peering URI: parse \"
 *                         <uri>\": <net/url error>"
 *   unknown scheme     -> "link schema unknown"          (addPeer only)
 *   bad ?key=          -> "pinned public key is invalid" (addPeer only)
 *   duplicate          -> "peer is already configured"
 *   unknown peer       -> "peer is not configured"
 * ygg_node_add_peer/remove_peer produce these texts (Go-compatible). */

static int cmd_add_peer(ygg_admin_server *srv, const ygg_json_val *args,
                        ygg_json_writer *res, char *err, size_t errcap)
{
    char uri[512], sintf[64];
    ygg_node_error nerr;
    if (arg_string(args, "uri", uri, sizeof uri) == NULL)
        uri[0] = '\0';
    memset(&nerr, 0, sizeof nerr);
    if (ygg_node_add_peer(srv->node, uri,
                          arg_string(args, "interface", sintf, sizeof sintf),
                          &nerr) != YGG_NODE_OK) {
        snprintf(err, errcap, "%s", nerr.message);
        return -1;
    }
    ygg_json_obj_begin(res);
    ygg_json_obj_end(res);
    return 0;
}

static int cmd_remove_peer(ygg_admin_server *srv, const ygg_json_val *args,
                           ygg_json_writer *res, char *err, size_t errcap)
{
    char uri[512], sintf[64];
    ygg_node_error nerr;
    if (arg_string(args, "uri", uri, sizeof uri) == NULL)
        uri[0] = '\0';
    memset(&nerr, 0, sizeof nerr);
    if (ygg_node_remove_peer(srv->node, uri,
                             arg_string(args, "interface", sintf, sizeof sintf),
                             &nerr) != YGG_NODE_OK) {
        snprintf(err, errcap, "%s", nerr.message);
        return -1;
    }
    ygg_json_obj_begin(res);
    ygg_json_obj_end(res);
    return 0;
}

/* getNodeInfo */

static int write_nodeinfo_body(ygg_json_writer *res, const char *body,
                               size_t len)
{
    ygg_hjson_value *dom = NULL;
    ygg_hjson_error herr;
    int rc;
    if (!ygg_hjson_parse(body, len, &dom, &herr) || dom == NULL)
        return -1;
    rc = ygg_hjson_to_json(dom, res);
    ygg_hjson_free(dom);
    return rc;
}

static int cmd_get_nodeinfo(ygg_admin_server *srv, const ygg_json_val *args,
                            ygg_json_writer *res, char *err, size_t errcap)
{
    char keyhex[80];
    char body[65536];
    int rc;
    const char *key_arg = arg_string(args, "key", keyhex, sizeof keyhex);
    if (key_arg != NULL && keyhex[0] != '\0') {
        uint8_t key[32];
        if (!parse_key_hex(keyhex, key)) {
            snprintf(err, errcap, "key is not valid hex");
            return -1;
        }
        rc = ygg_node_nodeinfo_request(srv->node, key, body, sizeof body,
                                       ADMIN_NODEINFO_TIMEOUT_MS);
        if (rc == 1) {
            snprintf(err, errcap, "timed out waiting for response");
            return -1;
        }
        if (rc != 0) {
            snprintf(err, errcap, "could not request nodeinfo");
            return -1;
        }
    } else {
        const iw_pubkey *self_key = ygg_node_public_key(srv->node);
        key_hex(self_key->b, keyhex);
        rc = ygg_node_nodeinfo_local(srv->node, body, sizeof body);
        if (rc < 0) {
            snprintf(err, errcap, "could not read nodeinfo");
            return -1;
        }
    }
    ygg_json_obj_begin(res);
    ygg_json_key(res, keyhex);
    if (write_nodeinfo_body(res, body, strlen(body)) != 0) {
        ygg_json_null(res);
    }
    ygg_json_obj_end(res);
    return 0;
}

/* debug_remoteGetSelf/Peers/Tree (Go core/proto.go admin handlers).
 * Request: {"key": "<64 hex>"}. Response: {"<ipv6>": <msg>}.
 * Error texts reproduce Go encoding/hex and the proto handler verbatim. */

/* Go hex.DecodeString error text. Returns 0 on success. */
static int go_hex_decode_key(const char *text, uint8_t key[32], char *err,
                             size_t errcap)
{
    size_t len, i;
    if (text == NULL)
        text = "";
    len = strlen(text);
    if (len % 2 != 0) {
        snprintf(err, errcap, "encoding/hex: odd length hex string");
        return -1;
    }
    for (i = 0; i < len; i++) {
        char c = text[i];
        int ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                 (c >= 'A' && c <= 'F');
        if (!ok) {
            unsigned char u = (unsigned char)c;
            if (u >= 0x20 && u < 0x7F && c != '\'' && c != '\\')
                snprintf(err, errcap,
                         "encoding/hex: invalid byte: U+%04X '%c'", u, c);
            else
                snprintf(err, errcap,
                         "encoding/hex: invalid byte: U+%04X '\\x%02x'", u, u);
            return -1;
        }
    }
    if (len != 64) {
        snprintf(err, errcap, "invalid public key length");
        return -1;
    }
    (void)parse_key_hex(text, key);
    return 0;
}

static int cmd_debug_remote(ygg_admin_server *srv, const ygg_json_val *args,
                            ygg_json_writer *res, char *err, size_t errcap,
                            int kind)
{
    char keyhex[128];
    uint8_t key[32];
    uint8_t body[65536];
    size_t body_len = 0;
    char addr[46];
    int rc;
    const char *key_arg = arg_string(args, "key", keyhex, sizeof keyhex);
    keyhex[sizeof keyhex - 1] = '\0';
    if (go_hex_decode_key(key_arg != NULL ? keyhex : "", key, err,
                          errcap) != 0)
        return -1;
    rc = ygg_node_debug_request(srv->node, key, kind, body, sizeof body,
                                &body_len, ADMIN_NODEINFO_TIMEOUT_MS);
    if (rc == 1) {
        snprintf(err, errcap, "timeout");
        return -1;
    }
    if (rc != 0) {
        snprintf(err, errcap, "could not send debug request");
        return -1;
    }
    addr_text(key, addr);
    ygg_json_obj_begin(res);
    ygg_json_key(res, addr);
    if (kind == 1) {
        /* getSelf: the raw JSON object from the wire */
        if (write_nodeinfo_body(res, (const char *)body, body_len) != 0)
            ygg_json_null(res);
    } else {
        /* getPeers/getTree: {"keys": ["hex", ...]} */
        size_t i;
        ygg_json_obj_begin(res);
        ygg_json_key(res, "keys");
        ygg_json_arr_begin(res);
        for (i = 0; i + 32 <= body_len; i += 32) {
            char hex[65];
            key_hex(body + i, hex);
            ygg_json_strn(res, hex, 64);
        }
        ygg_json_arr_end(res);
        ygg_json_obj_end(res);
    }
    ygg_json_obj_end(res);
    return 0;
}

static int cmd_debug_remote_getself(ygg_admin_server *srv,
                                    const ygg_json_val *args,
                                    ygg_json_writer *res, char *err,
                                    size_t errcap)
{
    return cmd_debug_remote(srv, args, res, err, errcap, 1);
}

static int cmd_debug_remote_getpeers(ygg_admin_server *srv,
                                     const ygg_json_val *args,
                                     ygg_json_writer *res, char *err,
                                     size_t errcap)
{
    return cmd_debug_remote(srv, args, res, err, errcap, 2);
}

static int cmd_debug_remote_gettree(ygg_admin_server *srv,
                                    const ygg_json_val *args,
                                    ygg_json_writer *res, char *err,
                                    size_t errcap)
{
    return cmd_debug_remote(srv, args, res, err, errcap, 3);
}

static int cmd_get_tun(ygg_admin_server *srv, const ygg_json_val *args,
                       ygg_json_writer *res, char *err, size_t errcap)
{
    char name[64];
    uint32_t mtu = 0;
    (void)args;
    (void)err;
    (void)errcap;
    ygg_json_obj_begin(res);
    if (srv->node != NULL &&
        ygg_node_tun_info(srv->node, name, sizeof name, &mtu) == 0) {
        ygg_json_kv_bool(res, "enabled", 1);
        ygg_json_kv_str(res, "name", name);
        ygg_json_kv_uint(res, "mtu", (unsigned long)mtu);
    } else {
        ygg_json_kv_bool(res, "enabled", 0);
    }
    ygg_json_obj_end(res);
    return 0;
}

static int cmd_get_multicast(ygg_admin_server *srv, const ygg_json_val *args,
                             ygg_json_writer *res, char *err, size_t errcap)
{
    /* Go multicast.admin: [{name, address, beacon, listen, password}]
     * sorted by name; address is the listener addr or "-". */
    ygg_multicast_ifstate states[32];
    size_t count, i;
    (void)srv;
    (void)args;
    (void)err;
    (void)errcap;
    count = ygg_multicast_snapshot(ygg_multicast_active(), states,
                                   sizeof states / sizeof states[0]);
    ygg_json_obj_begin(res);
    ygg_json_key(res, "multicast_interfaces");
    ygg_json_arr_begin(res);
    for (i = 0; i < count; i++) {
        ygg_json_obj_begin(res);
        ygg_json_kv_str(res, "name", states[i].name);
        ygg_json_kv_str(res, "address", states[i].address);
        ygg_json_kv_bool(res, "beacon", states[i].beacon);
        ygg_json_kv_bool(res, "listen", states[i].listen);
        ygg_json_kv_bool(res, "password", states[i].password);
        ygg_json_obj_end(res);
    }
    ygg_json_arr_end(res);
    ygg_json_obj_end(res);
    return 0;
}

static int cmd_list(ygg_admin_server *srv, const ygg_json_val *args,
                    ygg_json_writer *res, char *err, size_t errcap);

static const admin_cmd admin_commands[] = {
    {"addpeer", "Add a peer to the peer list", "uri,interface", cmd_add_peer},
    {"debug_remotegetpeers", "Debug use only", "key",
     cmd_debug_remote_getpeers},
    {"debug_remotegetself", "Debug use only", "key",
     cmd_debug_remote_getself},
    {"debug_remotegettree", "Debug use only", "key",
     cmd_debug_remote_gettree},
    {"getmulticastinterfaces",
     "Show which interfaces multicast is enabled on", NULL, cmd_get_multicast},
    {"getnodeinfo", "Request nodeinfo from a remote node by its public key",
     "key", cmd_get_nodeinfo},
    {"getpaths", "Show established paths through this node", NULL,
     cmd_get_paths},
    {"getpeers", "Show directly connected peers", "sort", cmd_get_peers},
    {"getself", "Show details about this node", NULL, cmd_get_self},
    {"getsessions", "Show established traffic sessions with remote nodes",
     NULL, cmd_get_sessions},
    {"gettree", "Show known Tree entries", NULL, cmd_get_tree},
    {"gettun", "Show information about the node's TUN interface", NULL,
     cmd_get_tun},
    {"list", "List available commands", NULL, cmd_list},
    {"removepeer", "Remove a peer from the peer list", "uri,interface",
     cmd_remove_peer},
};

#define ADMIN_COMMAND_COUNT \
    (sizeof admin_commands / sizeof admin_commands[0])

static int cmd_list(ygg_admin_server *srv, const ygg_json_val *args,
                    ygg_json_writer *res, char *err, size_t errcap)
{
    size_t i;
    (void)srv;
    (void)args;
    (void)err;
    (void)errcap;
    ygg_json_obj_begin(res);
    ygg_json_key(res, "list");
    ygg_json_arr_begin(res);
    for (i = 0; i < ADMIN_COMMAND_COUNT; i++) {
        const admin_cmd *c = &admin_commands[i];
        ygg_json_obj_begin(res);
        ygg_json_kv_str(res, "command", c->name);
        ygg_json_kv_str(res, "description", c->description);
        if (c->fields != NULL) {
            const char *p = c->fields;
            ygg_json_key(res, "fields");
            ygg_json_arr_begin(res);
            while (*p != '\0') {
                const char *comma = strchr(p, ',');
                size_t n = comma != NULL ? (size_t)(comma - p) : strlen(p);
                ygg_json_strn(res, p, n);
                p += n;
                if (*p == ',')
                    p++;
            }
            ygg_json_arr_end(res);
        }
        ygg_json_obj_end(res);
    }
    ygg_json_arr_end(res);
    ygg_json_obj_end(res);
    return 0;
}

/* ---- envelope ---- */

static const admin_cmd *find_command(const char *name)
{
    size_t i;
    char lower[64];
    size_t n = strlen(name);
    if (n >= sizeof lower)
        return NULL;
    for (i = 0; i < n; i++)
        lower[i] = (char)tolower((unsigned char)name[i]);
    lower[n] = '\0';
    for (i = 0; i < ADMIN_COMMAND_COUNT; i++)
        if (strcmp(admin_commands[i].name, lower) == 0)
            return &admin_commands[i];
    return NULL;
}

static void write_envelope(ygg_json_writer *w, const char *status,
                           const char *error_text, int have_request,
                           const char *req_name, const ygg_json_val *args,
                           int keepalive, const ygg_json_val *result)
{
    ygg_json_obj_begin(w);
    ygg_json_kv_str(w, "status", status);
    if (error_text != NULL)
        ygg_json_kv_str(w, "error", error_text);
    ygg_json_key(w, "request");
    if (have_request) {
        /* echo of the parsed request struct (known fields only); Go always
         * echoes arguments after a successful envelope decode ({} default). */
        ygg_json_obj_begin(w);
        ygg_json_kv_str(w, "request", req_name != NULL ? req_name : "");
        ygg_json_key(w, "arguments");
        ygg_json_echo(w, args);
        if (keepalive)
            ygg_json_kv_bool(w, "keepalive", 1);
        ygg_json_obj_end(w);
    } else {
        /* zero struct after a failed decode */
        ygg_json_obj_begin(w);
        ygg_json_kv_str(w, "request", "");
        ygg_json_obj_end(w);
    }
    ygg_json_key(w, "response");
    if (result != NULL)
        ygg_json_echo(w, result);
    else if (strcmp(status, "success") == 0) {
        ygg_json_obj_begin(w);
        ygg_json_obj_end(w);
    } else {
        ygg_json_null(w);
    }
    ygg_json_obj_end(w);
    ygg_json_writer_raw(w, "\n", 1);
}

static void handle_one_request(ygg_admin_server *srv, const char *text,
                               size_t len, ygg_json_writer *out)
{
    ygg_json_val env;
    size_t consumed = 0;
    char scan_err[160];
    char name[256];
    ygg_json_val args_val;
    ygg_json_val args_handler;
    int keepalive = 0;
    const admin_cmd *cmd;
    char cmd_err[256];
    ygg_json_writer result;
    int rc;

    if (!ygg_json_scan(text, len, &env, &consumed, scan_err, sizeof scan_err)) {
        char msg[256];
        snprintf(msg, sizeof msg, "failed to decode request: %s", scan_err);
        write_envelope(out, "error", msg, 0, NULL, NULL, 0, NULL);
        return;
    }
    /* Go echoes arguments whenever the envelope decoded ({} default). */
    {
        static const char empty[] = "{}";
        size_t used = 0;
        char scan_err2[32];
        if (!ygg_json_scan(empty, 2, &args_val, &used, scan_err2,
                           sizeof scan_err2))
            args_val.type = YGG_JSON_NULL;
    }
    if (env.type == YGG_JSON_NULL) {
        write_envelope(out, "error", "no request specified", 1, "",
                       &args_val, 0, NULL);
        return;
    }
    if (env.type != YGG_JSON_OBJECT) {
        char msg[256];
        const char *kind = env.type == YGG_JSON_STRING ? "string" :
                           env.type == YGG_JSON_NUMBER ? "number" :
                           env.type == YGG_JSON_BOOL ? "bool" : "array";
        snprintf(msg, sizeof msg,
                 "failed to decode request: json: cannot unmarshal %s into "
                 "Go value of type admin.AdminSocketRequest",
                 kind);
        write_envelope(out, "error", msg, 0, NULL, NULL, 0, NULL);
        return;
    }
    {
        ygg_json_val v;
        name[0] = '\0';
        if (ygg_json_object_find(&env, "request", &v) &&
            v.type == YGG_JSON_STRING)
            (void)ygg_json_string_decode(&v, name, sizeof name);
        if (ygg_json_object_find(&env, "arguments", &v))
            args_val = v; /* raw echo (literal null stays null) */
        if (ygg_json_object_find(&env, "keepalive", &v) &&
            v.type == YGG_JSON_BOOL)
            keepalive = v.boolean;
    }
    if (name[0] == '\0') {
        write_envelope(out, "error", "no request specified", 1, name,
                       &args_val, keepalive, NULL);
        return;
    }
    cmd = find_command(name);
    if (cmd == NULL) {
        char msg[256], lower[64];
        size_t i, n = strlen(name);
        for (i = 0; i < n && i < sizeof lower - 1; i++)
            lower[i] = (char)tolower((unsigned char)name[i]);
        lower[i < sizeof lower - 1 ? i : sizeof lower - 1] = '\0';
        snprintf(msg, sizeof msg, "unknown action '%s', try 'list' for help",
                 lower);
        write_envelope(out, "error", msg, 1, name, &args_val, keepalive,
                       NULL);
        return;
    }
    /* handler arguments: absent or null -> {} (echo keeps the original) */
    if (ygg_json_is_null(&args_val)) {
        static const char empty[] = "{}";
        size_t used = 0;
        char scan_err2[32];
        (void)ygg_json_scan(empty, 2, &args_handler, &used, scan_err2,
                            sizeof scan_err2);
    } else {
        args_handler = args_val;
    }
    ygg_json_writer_init(&result, 1);
    cmd_err[0] = '\0';
    rc = cmd->fn(srv, &args_handler, &result, cmd_err, sizeof cmd_err);
    if (rc == 0 && !result.err) {
        ygg_json_val result_val;
        size_t used = 0;
        char scan_err2[32];
        if (ygg_json_scan(result.buf ? result.buf : "{}", result.len,
                          &result_val, &used, scan_err2, sizeof scan_err2)) {
            write_envelope(out, "success", NULL, 1, name, &args_val,
                           keepalive, &result_val);
        } else {
            write_envelope(out, "error", "internal marshal error", 1, name,
                           &args_val, keepalive, NULL);
        }
    } else {
        if (cmd_err[0] == '\0')
            snprintf(cmd_err, sizeof cmd_err, "internal error");
        write_envelope(out, "error", cmd_err, 1, name, &args_val, keepalive,
                       NULL);
    }
    ygg_json_writer_free(&result);
}

/* ---- connection service ---- */

static int conn_read_value(iw_conn *conn, char *buf, size_t cap, size_t *used,
                           ygg_json_val *val, size_t *consumed)
{
    char scan_err[160];
    for (;;) {
        int n;
        if (ygg_json_scan(buf, *used, val, consumed, scan_err,
                          sizeof scan_err))
            return 1;
        if (strcmp(scan_err, "unexpected end of JSON input") != 0)
            return -2; /* malformed: caller re-scans for the message */
        if (*used >= cap)
            return -3; /* oversized */
        conn->ops->set_recv_timeout(conn, ADMIN_READ_DEADLINE_MS);
        n = conn->ops->read(conn, buf + *used, cap - *used);
        if (n == 0)
            return -1; /* EOF mid-value */
        if (n < 0)
            return -1; /* timeout / reset */
        *used += (size_t)n;
    }
}

static void conn_send(iw_conn *conn, const ygg_json_writer *w)
{
    if (w->buf != NULL && w->len != 0)
        (void)conn->ops->write(conn, w->buf, w->len);
}

static void *conn_worker(void *argument)
{
    admin_conn *ac = (admin_conn *)argument;
    ygg_admin_server *srv = ac->srv;
    iw_conn *conn = ac->conn;
    char *buf;
    size_t used = 0;
    buf = (char *)malloc(ADMIN_MAX_REQUEST + 1u);
    if (buf == NULL)
        goto done;
    for (;;) {
        ygg_json_val env;
        size_t consumed = 0;
        ygg_json_writer out;
        int rc;
        rc = conn_read_value(conn, buf, ADMIN_MAX_REQUEST, &used, &env,
                             &consumed);
        ygg_json_writer_init(&out, 1);
        if (rc == -3) {
            write_envelope(&out, "error",
                           "failed to decode request: request too large",
                           0, NULL, NULL, 0, NULL);
            conn_send(conn, &out);
            ygg_json_writer_free(&out);
            break;
        }
        if (rc == -1) {
            /* EOF or read failure */
            if (used > 0) {
                write_envelope(&out, "error",
                               "failed to decode request: unexpected EOF",
                               0, NULL, NULL, 0, NULL);
                conn_send(conn, &out);
            }
            ygg_json_writer_free(&out);
            break;
        }
        handle_one_request(srv, buf, used, &out);
        conn_send(conn, &out);
        ygg_json_writer_free(&out);
        if (rc == -2) {
            /* malformed request: Go closes after the error response */
            break;
        }
        /* consume the request text; stop unless keepalive was requested */
        {
            int keepalive = 0;
            ygg_json_val v;
            if (env.type == YGG_JSON_OBJECT &&
                ygg_json_object_find(&env, "keepalive", &v) &&
                v.type == YGG_JSON_BOOL)
                keepalive = v.boolean;
            memmove(buf, buf + consumed, used - consumed);
            used -= consumed;
            if (!keepalive)
                break;
        }
    }
    free(buf);
done:
    conn->ops->close(conn);
    /* unlink + join bookkeeping */
    iw_mutex_lock(srv->lock);
    {
        admin_conn **it;
        for (it = &srv->conns; *it != NULL; it = &(*it)->next) {
            if (*it == ac) {
                *it = ac->next;
                break;
            }
        }
    }
    iw_mutex_unlock(srv->lock);
    conn->ops->destroy(conn);
    free(ac);
    return NULL;
}

/* ---- accept loops ---- */

static void server_register_conn(ygg_admin_server *srv, iw_conn *conn)
{
    admin_conn *ac = (admin_conn *)calloc(1, sizeof *ac);
    if (ac == NULL) {
        conn->ops->close(conn);
        conn->ops->destroy(conn);
        return;
    }
    ac->srv = srv;
    ac->conn = conn;
    iw_mutex_lock(srv->lock);
    ac->next = srv->conns;
    srv->conns = ac;
    iw_mutex_unlock(srv->lock);
    ac->thread = iw_thread_create(conn_worker, ac);
    if (ac->thread == NULL) {
        iw_mutex_lock(srv->lock);
        {
            admin_conn **it;
            for (it = &srv->conns; *it != NULL; it = &(*it)->next) {
                if (*it == ac) {
                    *it = ac->next;
                    break;
                }
            }
        }
        iw_mutex_unlock(srv->lock);
        conn->ops->close(conn);
        conn->ops->destroy(conn);
        free(ac);
    }
}

static void *accept_worker(void *argument)
{
    ygg_admin_server *srv = (ygg_admin_server *)argument;
    while (!srv->stopping) {
        iw_conn *conn = NULL;
        if (srv->tcp != NULL) {
            if (iw_tcp_accept(srv->tcp, &conn) != 0) {
                if (srv->stopping)
                    break;
                iw_sleep_ms(50);
                continue;
            }
            server_register_conn(srv, conn);
        } else {
#ifndef _WIN32
            struct sockaddr_un addr;
            socklen_t alen = (socklen_t)sizeof addr;
            int fd = accept(srv->unix_fd, (struct sockaddr *)&addr, &alen);
            if (fd < 0) {
                if (srv->stopping)
                    break;
                iw_sleep_ms(50);
                continue;
            }
            if (iw_socket_wrap_fd(fd, &conn) != 0) {
                close(fd);
                continue;
            }
            server_register_conn(srv, conn);
#endif
        }
    }
    return NULL;
}

/* ---- listener setup ---- */

static int parse_host_token(const char *host, uint32_t *ip_out)
{
    if (host[0] == '\0' || strcmp(host, "0.0.0.0") == 0) {
        *ip_out = 0;
        return 1;
    }
    if (strcmp(host, "localhost") == 0) {
        *ip_out = 0x7f000001u;
        return 1;
    }
    {
        unsigned a, b, c, d;
        char extra;
        if (sscanf(host, "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) == 4 &&
            a < 256 && b < 256 && c < 256 && d < 256) {
            *ip_out = (a << 24) | (b << 16) | (c << 8) | d;
            return 1;
        }
    }
    return 0;
}

static int parse_admin_listen(const char *text, char *host, size_t hostcap,
                              unsigned *port, char *unix_path,
                              size_t unixcap, int *is_unix)
{
    const char *p;
    *is_unix = 0;
    if (strncasecmp(text, "unix://", 7) == 0) {
        *is_unix = 1;
        snprintf(unix_path, unixcap, "%s", text + 7);
        return 1;
    }
    if (strncasecmp(text, "tcp://", 6) == 0)
        text += 6;
    p = strrchr(text, ':');
    if (p == NULL)
        return 0;
    {
        char tail[32];
        size_t host_len = (size_t)(p - text);
        char *end = NULL;
        unsigned long value;
        if (host_len >= hostcap || strlen(p + 1) >= sizeof tail)
            return 0;
        memcpy(host, text, host_len);
        host[host_len] = '\0';
        snprintf(tail, sizeof tail, "%s", p + 1);
        value = strtoul(tail, &end, 10);
        if (end == tail || *end != '\0' || value > 65535ul)
            return 0;
        *port = (unsigned)value;
    }
    return 1;
}

int ygg_admin_server_start(ygg_node *node, const char *admin_listen,
                           ygg_admin_server **server_out)
{
    ygg_admin_server *srv;
    char host[256], unix_path[256];
    unsigned port = 0;
    int is_unix = 0;
    uint32_t ip = 0;
    if (server_out == NULL)
        return -1;
    *server_out = NULL;
    if (node == NULL || admin_listen == NULL)
        return -1;
    if (admin_listen[0] == '\0' || strcmp(admin_listen, "none") == 0)
        return 0; /* disabled */
    if (!parse_admin_listen(admin_listen, host, sizeof host, &port,
                            unix_path, sizeof unix_path, &is_unix)) {
        fprintf(stderr, "Admin socket failed to listen: invalid AdminListen\n");
        return -1;
    }
    srv = (ygg_admin_server *)calloc(1, sizeof *srv);
    if (srv == NULL)
        return -1;
#ifndef _WIN32
    /* POSIX: admin replies to a client that already disconnected must
     * fail with EPIPE, not kill the daemon (Go runtime behaviour). */
    signal(SIGPIPE, SIG_IGN);
#endif
    srv->node = node;
    srv->unix_fd = -1;
    srv->lock = iw_mutex_create();
    if (srv->lock == NULL) {
        free(srv);
        return -1;
    }
    if (is_unix) {
#ifdef _WIN32
        fprintf(stderr, "Admin socket failed to listen: unix sockets are "
                        "not supported on this platform\n");
        iw_mutex_destroy(srv->lock);
        free(srv);
        return -1;
#else
        struct sockaddr_un addr;
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0 || strlen(unix_path) >= sizeof addr.sun_path) {
            fprintf(stderr, "Admin socket failed to listen: %s\n", unix_path);
            if (fd >= 0)
                close(fd);
            iw_mutex_destroy(srv->lock);
            free(srv);
            return -1;
        }
        memset(&addr, 0, sizeof addr);
        addr.sun_family = AF_UNIX;
        snprintf(addr.sun_path, sizeof addr.sun_path, "%s", unix_path);
        unlink(unix_path);
        if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0 ||
            listen(fd, 8) != 0) {
            fprintf(stderr, "Admin socket failed to listen: %s\n", unix_path);
            close(fd);
            iw_mutex_destroy(srv->lock);
            free(srv);
            return -1;
        }
        (void)chmod(unix_path, 0660);
        srv->unix_fd = fd;
        snprintf(srv->unix_path, sizeof srv->unix_path, "%s", unix_path);
        fprintf(stdout, "UNIX admin socket listening on %s\n", unix_path);
#endif
    } else {
        if (!parse_host_token(host, &ip)) {
            fprintf(stderr, "Admin socket failed to listen: %s\n", host);
            iw_mutex_destroy(srv->lock);
            free(srv);
            return -1;
        }
        if (iw_tcp_listen(ip, (uint16_t)port, &srv->tcp) != 0) {
            fprintf(stderr, "Admin socket failed to listen: %s\n",
                    admin_listen);
            iw_mutex_destroy(srv->lock);
            free(srv);
            return -1;
        }
        srv->tcp_ip = ip;
        srv->tcp_port = iw_tcp_listener_port(srv->tcp);
        fprintf(stdout, "TCP admin socket listening on %s\n", admin_listen);
    }
    srv->accept_thread = iw_thread_create(accept_worker, srv);
    if (srv->accept_thread == NULL) {
        if (srv->tcp != NULL)
            iw_tcp_listener_close(srv->tcp);
#ifndef _WIN32
        if (srv->unix_fd >= 0) {
            close(srv->unix_fd);
            unlink(srv->unix_path);
        }
#endif
        iw_mutex_destroy(srv->lock);
        free(srv);
        return -1;
    }
    *server_out = srv;
    return 0;
}

unsigned ygg_admin_server_port(const ygg_admin_server *srv)
{
    if (srv == NULL || srv->tcp == NULL)
        return 0;
    return iw_tcp_listener_port(srv->tcp);
}

/* A blocked accept() is not interrupted by close() on Linux; deliver one
   throwaway connection so accept_worker observes the stopping flag. */
static void wake_accept(ygg_admin_server *srv)
{
    iw_conn *wake = NULL;
    uint32_t ip = srv->tcp_ip;
    if (srv->tcp != NULL && srv->tcp_port != 0) {
        if (ip == 0)
            ip = 0x7f000001u;
        if (iw_tcp_connect(ip, (uint16_t)srv->tcp_port, &wake) == 0 &&
            wake != NULL)
            wake->ops->close(wake);
    }
#ifndef _WIN32
    if (srv->unix_fd >= 0) {
        struct sockaddr_un addr;
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd >= 0) {
            memset(&addr, 0, sizeof addr);
            addr.sun_family = AF_UNIX;
            {size_t pl = strlen(srv->unix_path);
            if (pl >= sizeof addr.sun_path)
                pl = sizeof addr.sun_path - 1;
            memcpy(addr.sun_path, srv->unix_path, pl);
            addr.sun_path[pl] = 0;}
            (void)connect(fd, (struct sockaddr *)&addr, sizeof addr);
            close(fd);
        }
    }
#endif
}

void ygg_admin_server_stop(ygg_admin_server *srv)
{
    if (srv == NULL)
        return;
    srv->stopping = 1;
    fprintf(stderr, "stop: admin stop begin\n");
    (void)fflush(stderr);
    wake_accept(srv);
    if (srv->tcp != NULL)
        iw_tcp_listener_close(srv->tcp);
#ifndef _WIN32
    if (srv->unix_fd >= 0) {
        close(srv->unix_fd);
        srv->unix_fd = -1;
        unlink(srv->unix_path);
    }
#endif
    if (srv->accept_thread != NULL) {
        iw_thread_join(srv->accept_thread);
        srv->accept_thread = NULL;
    }
    fprintf(stderr, "stop: admin accept joined\n");
    (void)fflush(stderr);
    /* close and join active connections */
    for (;;) {
        admin_conn *ac;
        iw_thread *t;
        iw_mutex_lock(srv->lock);
        ac = srv->conns;
        if (ac != NULL) {
            ac->conn->ops->close(ac->conn);
            t = ac->thread;
        } else {
            t = NULL;
        }
        iw_mutex_unlock(srv->lock);
        if (ac == NULL)
            break;
        if (t != NULL) {
            iw_thread_join(t); /* conn_worker unlinks and frees ac */
        } else {
            iw_sleep_ms(10);
        }
    }
    fprintf(stderr, "stop: admin conns done\n");
    (void)fflush(stderr);
    iw_mutex_destroy(srv->lock);
    free(srv);
}
