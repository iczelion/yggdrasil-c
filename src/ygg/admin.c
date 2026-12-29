/* Admin API server: yggdrasilctl 0.5.16 wire protocol.
 * Normative behavior: docs/admin-api-compatibility.md (captured from
 * yggdrasil-go v0.5.16 source and live reference-daemon probes). */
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
#include <errno.h>
#ifndef _WIN32
#include <signal.h>
#endif

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/time.h>
#include <sys/un.h>
#include <poll.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <errno.h>
#include <sys/stat.h>
#include <fcntl.h>
#endif

#define ADMIN_MAX_REQUEST (1024u * 1024u)
#define ADMIN_READ_DEADLINE_MS 10000u
#define ADMIN_NODEINFO_TIMEOUT_MS 6000u

typedef struct admin_conn admin_conn;
typedef struct admin_cmd admin_cmd;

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
    /* Dynamic handler registry (B4): sorted by lowercase name,
     * seeded with the builtins at start, extended at runtime via
     * ygg_admin_server_add_handler (Go admin.AddHandler parity). */
    admin_cmd *handlers;
    size_t handler_count;
    size_t handler_cap;
    iw_mutex *handlers_lock; /* guards handlers[] */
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
    uint64_t priority, cost, uptime_ns;
} peer_entry;

static int cmp_uptime_trunc(const peer_entry *x, const peer_entry *y);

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
    return cmp_uptime_trunc(x, y);
}

/* Go sortBy*: int(a.Uptime - b.Uptime) truncates the float64 seconds
 * difference toward zero before deciding. */
static int cmp_uptime_trunc(const peer_entry *x, const peer_entry *y)
{
    return (int)(((int64_t)x->uptime_ns - (int64_t)y->uptime_ns) /
                 1000000000ll);
}

static int cmp_uptime(const void *a, const void *b)
{
    const peer_entry *x = *(const peer_entry *const *)a;
    const peer_entry *y = *(const peer_entry *const *)b;
    int d = cmp_uptime_trunc(x, y);
    if (d != 0)
        return d;
    d = strcmp(x->key_hex, y->key_hex);
    if (d != 0)
        return d;
    if (x->priority != y->priority)
        return x->priority < y->priority ? -1 : 1;
    if (x->cost != y->cost)
        return x->cost < y->cost ? -1 : 1;
    return 0;
}

static int cmp_cost(const void *a, const void *b)
{
    const peer_entry *x = *(const peer_entry *const *)a;
    const peer_entry *y = *(const peer_entry *const *)b;
    int d;
    if (x->cost != y->cost)
        return x->cost < y->cost ? -1 : 1;
    d = strcmp(x->key_hex, y->key_hex);
    if (d != 0)
        return d;
    if (x->priority != y->priority)
        return x->priority < y->priority ? -1 : 1;
    return cmp_uptime_trunc(x, y);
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

struct admin_cmd {
    char *name;             /* lowercase registry key */
    char *description;
    char *fields;           /* comma-separated, NULL = none */
    int (*fn)(ygg_admin_server *srv, const ygg_json_val *args,
              ygg_json_writer *res, char *err, size_t errcap);
    ygg_admin_handler_fn custom_fn; /* dynamic handlers (fn == NULL) */
    void *custom_ctx;
    int owned; /* free the three strings on server teardown */
};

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

/* Heap variant for unbounded-length arguments (peer URIs): fixed
 * scratch buffers turned over-long values into "" here, surfacing as
 * bogus downstream parse errors. Decoded length is never greater
 * than the raw span length. Caller frees. */
static char *arg_string_dyn(const ygg_json_val *args, const char *name)
{
    ygg_json_val v;
    char *out;
    if (args == NULL || !ygg_json_object_find(args, name, &v))
        return NULL;
    if (v.type != YGG_JSON_STRING)
        return NULL;
    out = (char *)malloc(v.length + 1);
    if (out == NULL)
        return NULL;
    if (!ygg_json_string_decode(&v, out, v.length + 1)) {
        free(out);
        return NULL;
    }
    return out;
}

/* Go encoding/json kind names for UnmarshalTypeError texts. */
static const char *json_kind_name(int type)
{
    switch (type) {
    case YGG_JSON_STRING: return "string";
    case YGG_JSON_NUMBER: return "number";
    case YGG_JSON_BOOL: return "bool";
    case YGG_JSON_OBJECT: return "object";
    case YGG_JSON_ARRAY: return "array";
    default: return "null";
    }
}

/* Reproduce Go handler json.Unmarshal typed-field errors for
 * string fields: members are examined in document order and the
 * first mismatch wins (encoding/json saves the first error;
 * duplicate keys are each examined). Unknown fields and JSON
 * null are accepted, exactly like Go. Returns -1 with err set. */
static int args_check_typed(const ygg_json_val *args,
                            const char *const *names,
                            const char *const *struct_fields,
                            size_t count, char *err, size_t errcap)
{
    size_t idx = 0, i;
    ygg_json_member m;
    if (args == NULL || args->type != YGG_JSON_OBJECT)
        return 0;
    while (ygg_json_object_member(args, idx++, &m)) {
        char keybuf[64];
        if (!ygg_json_string_decode(&m.key, keybuf, sizeof keybuf))
            continue;
        for (i = 0; i < count; i++) {
            if (strcmp(keybuf, names[i]) == 0 &&
                m.value.type != YGG_JSON_STRING &&
                m.value.type != YGG_JSON_NULL) {
                snprintf(err, errcap,
                         "json: cannot unmarshal %s into Go struct "
                         "field %s of type string",
                         json_kind_name(m.value.type), struct_fields[i]);
                return -1;
            }
        }
    }
    return 0;
}

/* Go request struct type per builtin command (for the
 * 'cannot unmarshal <kind> into Go value of type ...' error when
 * arguments is not an object). NULL: handler never unmarshals
 * (list, lookups, C-only extensions). */
static const char *go_request_type(const char *name)
{
    if (strcmp(name, "getself") == 0) return "admin.GetSelfRequest";
    if (strcmp(name, "getpeers") == 0) return "admin.GetPeersRequest";
    if (strcmp(name, "gettree") == 0) return "admin.GetTreeRequest";
    if (strcmp(name, "getpaths") == 0) return "admin.GetPathsRequest";
    if (strcmp(name, "getsessions") == 0) return "admin.GetSessionsRequest";
    if (strcmp(name, "addpeer") == 0) return "admin.AddPeerRequest";
    if (strcmp(name, "removepeer") == 0) return "admin.RemovePeerRequest";
    if (strcmp(name, "gettun") == 0) return "tun.GetTUNRequest";
    if (strcmp(name, "getmulticastinterfaces") == 0)
        return "multicast.GetMulticastInterfacesRequest";
    if (strcmp(name, "getnodeinfo") == 0) return "core.GetNodeInfoRequest";
    if (strcmp(name, "debug_remotegetself") == 0)
        return "core.DebugGetSelfRequest";
    if (strcmp(name, "debug_remotegetpeers") == 0)
        return "core.DebugGetPeersRequest";
    if (strcmp(name, "debug_remotegettree") == 0)
        return "core.DebugGetTreeRequest";
    return NULL;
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
                             uint64_t now_ms, uint64_t now_ns)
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
    if (e->link.up || e->link.conn != NULL) {
        {
            /* Go reports linkConn byte counters (all conn bytes incl.
             * handshake); fall back to session counters when the conn
             * has none counted. */
            uint64_t crx = 0, ctx = 0;
            if (e->link.conn != NULL)
                iw_conn_counters(e->link.conn, &crx, &ctx);
            if (crx != 0)
                ygg_json_kv_uint(res, "bytes_recvd", crx);
            else if (p != NULL && p->rx_bytes != 0)
                ygg_json_kv_uint(res, "bytes_recvd", p->rx_bytes);
            if (ctx != 0)
                ygg_json_kv_uint(res, "bytes_sent", ctx);
            else if (p != NULL && p->tx_bytes != 0)
                ygg_json_kv_uint(res, "bytes_sent", p->tx_bytes);
            if (p != NULL) {
                if (p->rate_rx != 0)
                    ygg_json_kv_uint(res, "rate_recvd", p->rate_rx);
                if (p->rate_tx != 0)
                    ygg_json_kv_uint(res, "rate_sent", p->rate_tx);
            }
        }
    }
    if ((e->link.up || e->link.inbound) &&
        now_ns > e->link.up_since_ns) {
        ygg_json_key(res, "uptime");
        ygg_json_secs_ns(res, now_ns - e->link.up_since_ns);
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
    uint64_t now_ns = iw_now_ns();
    int (*cmp)(const void *, const void *) = cmp_default;
    {
        static const char *const names[] = {"sort"};
        static const char *const fields[] = {"GetPeersRequest.sort"};
        if (args_check_typed(args, names, fields, 1, err, errcap) != 0)
            return -1;
    }
    if (arg_string(args, "sort", sort, sizeof sort) != NULL) {
        char *sp;
        for (sp = sort; *sp != '\0'; sp++)
            *sp = (char)tolower((unsigned char)*sp);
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
        if (e->link.up || (e->link.inbound && e->link.up_since_ns != 0))
            e->uptime_ns = now_ns - e->link.up_since_ns;
    }
    if (entries.count > 1)
        qsort(entries.items, entries.count, sizeof *entries.items, cmp);
    ygg_json_obj_begin(res);
    ygg_json_key(res, "peers");
    ygg_json_arr_begin(res);
    for (i = 0; i < entries.count; i++) {
        write_peer_entry(res, entries.items[i], now_ms, now_ns);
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
    uint64_t rx, tx, uptime_ns;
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
    row->uptime_ns = ent->uptime_ns;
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
        ygg_json_secs_ns(res, row->uptime_ns);
        ygg_json_obj_end(res);
    }
    ygg_json_arr_end(res);
    ygg_json_obj_end(res);
    free(list.items);
    return 0;
}

/* addPeer / removePeer */

/* addPeer/removePeer error contract (live-probed yggdrasil-go 0.5.16):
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
    char sintf[64];
    char *uri;
    ygg_node_error nerr;
    {
        static const char *const names[] = {"uri", "interface"};
        static const char *const fields[] = {"AddPeerRequest.uri",
                                             "AddPeerRequest.interface"};
        if (args_check_typed(args, names, fields, 2, err, errcap) != 0)
            return -1;
    }
    uri = arg_string_dyn(args, "uri");
    memset(&nerr, 0, sizeof nerr);
    if (ygg_node_add_peer(srv->node, uri != NULL ? uri : "",
                          arg_string(args, "interface", sintf, sizeof sintf),
                          &nerr) != YGG_NODE_OK) {
        snprintf(err, errcap, "%s", nerr.message);
        free(uri);
        return -1;
    }
    free(uri);
    ygg_json_obj_begin(res);
    ygg_json_obj_end(res);
    return 0;
}

static int cmd_remove_peer(ygg_admin_server *srv, const ygg_json_val *args,
                           ygg_json_writer *res, char *err, size_t errcap)
{
    char sintf[64];
    char *uri;
    ygg_node_error nerr;
    {
        static const char *const names[] = {"uri", "interface"};
        static const char *const fields[] = {"RemovePeerRequest.uri",
                                             "RemovePeerRequest.interface"};
        if (args_check_typed(args, names, fields, 2, err, errcap) != 0)
            return -1;
    }
    uri = arg_string_dyn(args, "uri");
    memset(&nerr, 0, sizeof nerr);
    if (ygg_node_remove_peer(srv->node, uri != NULL ? uri : "",
                             arg_string(args, "interface", sintf, sizeof sintf),
                             &nerr) != YGG_NODE_OK) {
        snprintf(err, errcap, "%s", nerr.message);
        free(uri);
        return -1;
    }
    free(uri);
    ygg_json_obj_begin(res);
    ygg_json_obj_end(res);
    return 0;
}

/* punchOffer / punchConnect: udp+kcp hole punching (stage 3, C-only
 * extension; no Go counterpart — these two commands are the only
 * admin-surface deviation). Manual signaling: punchOffer returns an
 * offer string to convey to the peer out of band; punchConnect takes
 * that string, probes the offered addresses from this node's kcp://
 * listener socket (PUNCH_REQ every 250 ms, default 15 s budget) and,
 * once the path is open, dials KCP over the same socket. */

static uint32_t arg_timeout_ms(const ygg_json_val *args)
{
    ygg_json_val v;
    char buf[40];
    size_t n;
    double sec;
    if (args == NULL || !ygg_json_object_find(args, "timeout", &v))
        return 15000u;
    if (v.type == YGG_JSON_NUMBER) {
        n = v.length < sizeof buf - 1 ? v.length : sizeof buf - 1;
        memcpy(buf, v.start, n);
        buf[n] = '\0';
    } else if (v.type == YGG_JSON_STRING) {
        if (!ygg_json_string_decode(&v, buf, sizeof buf))
            return 15000u;
    } else {
        return 15000u;
    }
    sec = strtod(buf, NULL);
    if (sec <= 0.0)
        return 15000u;
    if (sec > 120.0)
        sec = 120.0;
    return (uint32_t)(sec * 1000.0);
}

static int cmd_punch_offer(ygg_admin_server *srv, const ygg_json_val *args,
                           ygg_json_writer *res, char *err, size_t errcap)
{
    char offer[512];
    char stunbuf[256];
    char hex[65];
    char addr[46];
    ygg_node_error nerr;
    const iw_pubkey *self_key;
    const char *stun_arg = arg_string(args, "stun", stunbuf, sizeof stunbuf);
    const char *stun = stun_arg != NULL ? stunbuf : "stun.l.google.com:19302";

    memset(&nerr, 0, sizeof nerr);
    if (ygg_node_punch_offer(srv->node, stun, offer, sizeof offer,
                             &nerr) != YGG_NODE_OK) {
        snprintf(err, errcap, "%s", nerr.message);
        return -1;
    }
    self_key = ygg_node_public_key(srv->node);
    key_hex(self_key->b, hex);
    addr_text(self_key->b, addr);
    ygg_json_obj_begin(res);
    ygg_json_kv_str(res, "offer", offer);
    ygg_json_kv_str(res, "key", hex);
    ygg_json_kv_str(res, "address", addr);
    ygg_json_obj_end(res);
    return 0;
}

static int cmd_punch_connect(ygg_admin_server *srv, const ygg_json_val *args,
                             ygg_json_writer *res, char *err, size_t errcap)
{
    char offer[512];
    char remote[256];
    char peer_hex[80];
    ygg_node_error nerr;

    if (arg_string(args, "offer", offer, sizeof offer) == NULL ||
        offer[0] == '\0') {
        snprintf(err, errcap, "punchConnect: missing offer");
        return -1;
    }
    memset(&nerr, 0, sizeof nerr);
    if (ygg_node_punch_connect(srv->node, offer, arg_timeout_ms(args),
                               remote, sizeof remote, peer_hex,
                               sizeof peer_hex, &nerr) != YGG_NODE_OK) {
        snprintf(err, errcap, "%s", nerr.message);
        return -1;
    }
    ygg_json_obj_begin(res);
    ygg_json_kv_str(res, "remote", remote);
    ygg_json_kv_str(res, "key", peer_hex);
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

static int go_hex_decode_key(const char *text, uint8_t key[32], char *err,
                             size_t errcap);

static int cmd_get_nodeinfo(ygg_admin_server *srv, const ygg_json_val *args,
                            ygg_json_writer *res, char *err, size_t errcap)
{
    char keyhex[8192];
    char selfhex[65];
    char body[65536];
    int rc;
    const char *key_arg;
    const iw_pubkey *self_key = ygg_node_public_key(srv->node);
    {
        static const char *const names[] = {"key"};
        static const char *const fields[] = {"GetNodeInfoRequest.key"};
        if (args_check_typed(args, names, fields, 1, err, errcap) != 0)
            return -1;
    }
    key_hex(self_key->b, selfhex);
    key_arg = arg_string(args, "key", keyhex, sizeof keyhex);
    /* Go core/nodeinfo.go: local iff key is "" or exactly the
     * node's own lowercase hex (string compare); anything else
    * goes through hex decoding and a remote request, with the
    * reply keyed by the lowercase re-encoding of the key. */
    if (key_arg != NULL && keyhex[0] != '\0' &&
        strcmp(keyhex, selfhex) != 0) {
        uint8_t key[32];
        char hexerr[160];
        if (go_hex_decode_key(keyhex, key, hexerr, sizeof hexerr) != 0) {
            if (strncmp(hexerr, "encoding/hex", 12) == 0)
                snprintf(err, errcap,
                         "failed to decode public key: %s", hexerr);
            else
                snprintf(err, errcap, "%s", hexerr);
            return -1;
        }
        if (memcmp(key, self_key->b, sizeof key) == 0) {
            /* Go (cold daemon): a wire request to our own
             * key is never answered; the handler blocks
             * for the full timeout. The C session layer
             * loops back locally, so emulate the observed
             * timeout here. */
            iw_sleep_ms(ADMIN_NODEINFO_TIMEOUT_MS);
            snprintf(err, errcap, "timed out waiting for response");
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
        key_hex(key, keyhex);
    } else {
        snprintf(keyhex, sizeof keyhex, "%s", selfhex);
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
    char keyhex[8192];
    uint8_t key[32];
    uint8_t body[65536];
    size_t body_len = 0;
    char addr[46];
    int rc;
    {
        static const char *const names[] = {"key"};
        const char *fields[] = {kind == 1 ? "DebugGetSelfRequest.key" :
                                kind == 2 ? "DebugGetPeersRequest.key" :
                                            "DebugGetTreeRequest.key"};
        if (args_check_typed(args, names, fields, 1, err, errcap) != 0)
            return -1;
    }
    const char *key_arg = arg_string(args, "key", keyhex, sizeof keyhex);
    keyhex[sizeof keyhex - 1] = '\0';
    if (go_hex_decode_key(key_arg != NULL ? keyhex : "", key, err,
                          errcap) != 0)
        return -1;
    if (memcmp(key, ygg_node_public_key(srv->node)->b,
               sizeof key) == 0) {
        /* Go (cold daemon): wire requests to our own key
         * time out (see cmd_get_nodeinfo); emulate. */
        iw_sleep_ms(ADMIN_NODEINFO_TIMEOUT_MS);
        snprintf(err, errcap, "timeout");
        return -1;
    }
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

/* lookups (Go admin/options.go logLookups; registered only when
 * Node.LogLookups is set -- see ygg_admin_server_start_ex). */
static int cmd_lookups(ygg_admin_server *srv, const ygg_json_val *args,
                       ygg_json_writer *res, char *err, size_t errcap)
{
    ygg_lookup_info *infos = NULL;
    size_t count = 0, i;
    (void)args;
    (void)err;
    (void)errcap;
    count = ygg_node_lookup_infos(srv->node, NULL, 0);
    if (count > 0)
        infos = (ygg_lookup_info *)malloc(count * sizeof *infos);
    if (infos != NULL)
        count = ygg_node_lookup_infos(srv->node, infos, count);
    else
        count = 0;
    ygg_json_obj_begin(res);
    ygg_json_key(res, "infos");
    ygg_json_arr_begin(res);
    for (i = 0; i < count; i++) {
        char addr[46], keyhex[65];
        size_t j;
        addr_text(infos[i].key, addr);
        key_hex(infos[i].key, keyhex);
        ygg_json_obj_begin(res);
        ygg_json_kv_str(res, "addr", addr);
        ygg_json_kv_str(res, "key", keyhex);
        ygg_json_key(res, "path");
        ygg_json_arr_begin(res);
        for (j = 0; j < infos[i].path_len; j++)
            ygg_json_uint(res, infos[i].path[j]);
        ygg_json_arr_end(res);
        ygg_json_key(res, "time");
        ygg_json_int(res, infos[i].time_unix);
        ygg_json_obj_end(res);
    }
    ygg_json_arr_end(res);
    ygg_json_obj_end(res);
    free(infos);
    return 0;
}

static int cmd_lookups_ext(void *ctx, ygg_admin_server *srv,
                           const ygg_json_val *args,
                           ygg_json_writer *res, char *err, size_t errcap)
{
    (void)ctx;
    return cmd_lookups(srv, args, res, err, errcap);
}

/* Builtin handlers, seeded into every server's registry at start
 * (Go: admin.New + SetupAdminHandlers + core.SetAdmin). Sorted by
 * name, like Go's list output. */
static const admin_cmd admin_builtins[] = {
    {"addpeer", "Add a peer to the peer list", "uri,interface", cmd_add_peer, NULL, NULL, 0},
    {"debug_remotegetpeers", "Debug use only", "key",
     cmd_debug_remote_getpeers, NULL, NULL, 0},
    {"debug_remotegetself", "Debug use only", "key",
     cmd_debug_remote_getself, NULL, NULL, 0},
    {"debug_remotegettree", "Debug use only", "key",
     cmd_debug_remote_gettree, NULL, NULL, 0},
    {"getmulticastinterfaces",
     "Show which interfaces multicast is enabled on", NULL, cmd_get_multicast, NULL, NULL, 0},
    {"getnodeinfo", "Request nodeinfo from a remote node by its public key",
     "key", cmd_get_nodeinfo, NULL, NULL, 0},
    {"getpaths", "Show established paths through this node", NULL,
     cmd_get_paths, NULL, NULL, 0},
    {"getpeers", "Show directly connected peers", "sort", cmd_get_peers, NULL, NULL, 0},
    {"getself", "Show details about this node", NULL, cmd_get_self, NULL, NULL, 0},
    {"getsessions", "Show established traffic sessions with remote nodes",
     NULL, cmd_get_sessions, NULL, NULL, 0},
    {"gettree", "Show known Tree entries", NULL, cmd_get_tree, NULL, NULL, 0},
    {"gettun", "Show information about the node's TUN interface", NULL,
     cmd_get_tun, NULL, NULL, 0},
    {"list", "List available commands", NULL, cmd_list, NULL, NULL, 0},
    {"punchoffer",
     "Create a udp+kcp hole-punch offer string (C extension)", "stun",
     cmd_punch_offer, NULL, NULL, 0},
    {"punchconnect",
     "Connect to a udp+kcp hole-punch offer string (C extension)",
     "offer,timeout", cmd_punch_connect, NULL, NULL, 0},
    {"removepeer", "Remove a peer from the peer list", "uri,interface",
     cmd_remove_peer, NULL, NULL, 0},
};

#define ADMIN_BUILTIN_COUNT \
    (sizeof admin_builtins / sizeof admin_builtins[0])

static int cmd_list(ygg_admin_server *srv, const ygg_json_val *args,
                    ygg_json_writer *res, char *err, size_t errcap)
{
    admin_cmd *snap = NULL;
    size_t i, count = 0;
    (void)args;
    (void)err;
    (void)errcap;
    /* Snapshot under the registry lock (Go: sorted map walk). On
     * allocation failure the list degrades to empty. */
    iw_mutex_lock(srv->handlers_lock);
    count = srv->handler_count;
    if (count > 0) {
        snap = (admin_cmd *)malloc(count * sizeof *snap);
        if (snap != NULL)
            memcpy(snap, srv->handlers, count * sizeof *snap);
    }
    iw_mutex_unlock(srv->handlers_lock);
    ygg_json_obj_begin(res);
    ygg_json_key(res, "list");
    ygg_json_arr_begin(res);
    for (i = 0; snap != NULL && i < count; i++) {
        const admin_cmd *c = &snap[i];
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
    free(snap);
    ygg_json_arr_end(res);
    ygg_json_obj_end(res);
    return 0;
}

/* ---- envelope ---- */

/* Case-insensitive registry lookup (Go: handlers[strings.ToLower]).
 * Copies the entry out under the lock; the caller dispatches
 * without holding it. Entries are immutable once inserted and are
 * freed only at server stop (after all workers joined). */
static int find_command(ygg_admin_server *srv, const char *name,
                        admin_cmd *out)
{
    size_t i;
    char lower[64];
    size_t n = strlen(name);
    int found = 0;
    if (n >= sizeof lower)
        return 0;
    for (i = 0; i < n; i++)
        lower[i] = (char)tolower((unsigned char)name[i]);
    lower[n] = '\0';
    iw_mutex_lock(srv->handlers_lock);
    for (i = 0; i < srv->handler_count; i++) {
        if (strcmp(srv->handlers[i].name, lower) == 0) {
            *out = srv->handlers[i];
            found = 1;
            break;
        }
    }
    iw_mutex_unlock(srv->handlers_lock);
    return found;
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
    admin_cmd cmd = {0};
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
        /* Go: json.Unmarshal into AdminSocketRequest failed; the
         * handler reports the bare text (detail discarded). */
        write_envelope(out, "error", "failed to unmarshal request", 0,
                       NULL, NULL, 0, NULL);
        return;
    }
    {
        /* Envelope fields in document order (Go unmarshal: a
         * mistyped request/keepalive anywhere fails the whole
         * envelope with 'failed to unmarshal request'; JSON null
         * is a no-op). Duplicates: last valid value wins. */
        size_t midx = 0;
        ygg_json_member m;
        int bad_env = 0;
        name[0] = '\0';
        while (ygg_json_object_member(&env, midx++, &m)) {
            char kbuf[32];
            if (!ygg_json_string_decode(&m.key, kbuf, sizeof kbuf))
                continue;
            if (strcmp(kbuf, "request") == 0) {
                if (m.value.type == YGG_JSON_STRING) {
                    name[0] = '\0';
                    (void)ygg_json_string_decode(&m.value, name,
                                                 sizeof name);
                } else if (m.value.type != YGG_JSON_NULL)
                    bad_env = 1;
            } else if (strcmp(kbuf, "arguments") == 0) {
                args_val = m.value; /* raw echo (null stays null) */
            } else if (strcmp(kbuf, "keepalive") == 0) {
                if (m.value.type == YGG_JSON_BOOL)
                    keepalive = m.value.boolean;
                else if (m.value.type != YGG_JSON_NULL)
                    bad_env = 1;
            }
        }
        if (bad_env) {
            write_envelope(out, "error", "failed to unmarshal request",
                           0, NULL, NULL, 0, NULL);
            return;
        }
    }
    if (name[0] == '\0') {
        write_envelope(out, "error", "no request specified", 1, name,
                       &args_val, keepalive, NULL);
        return;
    }
    if (!find_command(srv, name, &cmd)) {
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
    /* Go handlers json.Unmarshal(arguments, &req): a non-object
     * arguments value fails with this text before handler logic. */
    if (cmd.custom_fn == NULL) {
        const char *gt = go_request_type(cmd.name);
        if (gt != NULL && args_handler.type != YGG_JSON_OBJECT) {
            char msg[256];
            snprintf(msg, sizeof msg,
                     "json: cannot unmarshal %s into Go value of type %s",
                     json_kind_name(args_handler.type), gt);
            write_envelope(out, "error", msg, 1, name, &args_val,
                           keepalive, NULL);
            return;
        }
    }
    ygg_json_writer_init(&result, 1);
    cmd_err[0] = '\0';
    if (cmd.custom_fn != NULL)
        rc = cmd.custom_fn(cmd.custom_ctx, srv, &args_handler, &result,
                           cmd_err, sizeof cmd_err);
    else
        rc = cmd.fn(srv, &args_handler, &result, cmd_err, sizeof cmd_err);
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
            int r = iw_tcp_accept_timeout(srv->tcp, &conn, 200);
            if (r == 0)
                continue; /* timeout — re-check stopping */
            if (r < 0) {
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
            struct pollfd pfd;
            int fd;
            pfd.fd = srv->unix_fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            if (poll(&pfd, 1, 200) <= 0)
                continue; /* timeout/error — re-check stopping */
            fd = accept(srv->unix_fd, (struct sockaddr *)&addr, &alen);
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

/* ---- Go admin.New listen semantics (admin.go) ---- */

static void admin_go_errno(int e, char *buf, size_t cap)
{
    const char *s = NULL;
    switch (e) {
    case EACCES: s = "permission denied"; break;
    case EPERM: s = "operation not permitted"; break;
    case EADDRINUSE: s = "address already in use"; break;
    case EADDRNOTAVAIL: s = "cannot assign requested address"; break;
    case EINVAL: s = "invalid argument"; break;
    case ENOENT: s = "no such file or directory"; break;
    case EISDIR: s = "is a directory"; break;
    case ENOTDIR: s = "not a directory"; break;
    case EMFILE: s = "too many open files"; break;
    case ENFILE: s = "too many open files in system"; break;
    case ENAMETOOLONG: s = "file name too long"; break;
    case EAFNOSUPPORT: s = "address family not supported by protocol"; break;
    default: break;
    }
    if (s == NULL) {
        char tmp[128];
        const char *e2 = strerror(e != 0 ? e : EINVAL);
        size_t i;
        for (i = 0; i + 1 < sizeof tmp && e2[i] != '\0'; i++)
            tmp[i] = (char)tolower((unsigned char)e2[i]);
        tmp[i] = '\0';
        snprintf(buf, cap, "%s", tmp);
        return;
    }
    snprintf(buf, cap, "%s", s);
}

static int admin_capture_error(void)
{
#ifdef _WIN32
    int wsa = WSAGetLastError();
    switch (wsa) {
    case WSAEACCES: return EACCES;
    case WSAEADDRINUSE: return EADDRINUSE;
    case WSAEADDRNOTAVAIL: return EADDRNOTAVAIL;
    case WSAEINVAL: return EINVAL;
    case WSAEAFNOSUPPORT: return EAFNOSUPPORT;
    case WSAEMFILE: return EMFILE;
#ifdef WSAENFILE
    case WSAENFILE: return ENFILE;
#endif
    default: return errno;
    }
#else
    return errno;
#endif
}

/* Percent-decode like Go url.URL.Path; -1 on bad escape / control char. */
static int admin_url_unescape(const char *in, size_t len, char *out,
                              size_t cap)
{
    size_t i, o = 0;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c < 0x20 || c == 0x7F)
            return -1;
        if (c == '%') {
            int hi, lo;
            if (i + 2 >= len)
                return -1;
            hi = (in[i + 1] >= '0' && in[i + 1] <= '9') ? in[i + 1] - '0' :
                 (in[i + 1] >= 'a' && in[i + 1] <= 'f') ? in[i + 1] - 'a' + 10 :
                 (in[i + 1] >= 'A' && in[i + 1] <= 'F') ? in[i + 1] - 'A' + 10 : -1;
            lo = (in[i + 2] >= '0' && in[i + 2] <= '9') ? in[i + 2] - '0' :
                 (in[i + 2] >= 'a' && in[i + 2] <= 'f') ? in[i + 2] - 'a' + 10 :
                 (in[i + 2] >= 'A' && in[i + 2] <= 'F') ? in[i + 2] - 'A' + 10 : -1;
            if (hi < 0 || lo < 0)
                return -1;
            if (o + 1 >= cap)
                return -1;
            out[o++] = (char)((hi << 4) | lo);
            i += 2;
        } else {
            if (o + 1 >= cap)
                return -1;
            out[o++] = (char)c;
        }
    }
    if (cap > 0)
        out[o] = '\0';
    return 0;
}

/* Go net.SplitHostPort + net.Listen("tcp", addr) error surface.
 * Returns 0 on success (srv->tcp bound), -1 with errbuf = the
 * "listen tcp ..." error text. */
static int admin_listen_tcp(ygg_admin_server *srv, const char *addr,
                            char *errbuf, size_t errcap, char *bound,
                            size_t boundcap)
{
    char host[300];
    char porttext[128];
    int bracketed = 0;
    int host_empty;
    unsigned port;
    uint32_t ip4 = 0;
    uint8_t ip6[16];
    int family = 4;
    int lrc;
    if (addr[0] == '[') {
        const char *cb = strchr(addr, ']');
        size_t hlen;
        if (cb == NULL) {
            snprintf(errbuf, errcap,
                     "listen tcp: address %s: missing ']' in address", addr);
            return -1;
        }
        if (cb[1] == '\0') {
            snprintf(errbuf, errcap,
                     "listen tcp: address %s: missing port in address", addr);
            return -1;
        }
        if (cb[1] != ':') {
            snprintf(errbuf, errcap,
                     "listen tcp: address %s: too many colons in address",
                     addr);
            return -1;
        }
        bracketed = 1;
        hlen = (size_t)(cb - (addr + 1));
        if (hlen >= sizeof host) {
            snprintf(errbuf, errcap, "listen tcp: lookup %.*s: no such host",
                     (int)hlen, addr + 1);
            return -1;
        }
        memcpy(host, addr + 1, hlen);
        host[hlen] = '\0';
        snprintf(porttext, sizeof porttext, "%s", cb + 2);
    } else {
        const char *colon = strchr(addr, ':');
        size_t hlen;
        if (colon == NULL) {
            snprintf(errbuf, errcap,
                     "listen tcp: address %s: missing port in address", addr);
            return -1;
        }
        if (strchr(colon + 1, ':') != NULL) {
            snprintf(errbuf, errcap,
                     "listen tcp: address %s: too many colons in address",
                     addr);
            return -1;
        }
        hlen = (size_t)(colon - addr);
        if (hlen >= sizeof host)
            hlen = sizeof host - 1;
        memcpy(host, addr, hlen);
        host[hlen] = '\0';
        snprintf(porttext, sizeof porttext, "%s", colon + 1);
    }
    host_empty = (host[0] == '\0');
    /* port: numeric (range-checked), empty (0), or service name */
    if (porttext[0] == '\0') {
        port = 0;
    } else {
        const char *q;
        int numeric = 1;
        for (q = porttext; *q != '\0'; q++)
            if (!isdigit((unsigned char)*q))
                numeric = 0;
        if (numeric) {
            unsigned long v = strtoul(porttext, NULL, 10);
            if (v > 65535ul) {
                snprintf(errbuf, errcap,
                         "listen tcp: address %s: invalid port", porttext);
                return -1;
            }
            port = (unsigned)v;
        } else {
            struct servent *se = getservbyname(porttext, "tcp");
            if (se == NULL) {
                snprintf(errbuf, errcap,
                         "listen tcp: lookup tcp/%s: unknown port", porttext);
                return -1;
            }
            port = (unsigned)ntohs((uint16_t)se->s_port);
        }
    }
    /* host resolution */
    if (bracketed) {
        char *pct = strchr(host, '%');
        if (pct != NULL)
            *pct = '\0'; /* zone ignored (scope 0), like iw_tcp_listen6 */
        if (ygg_addr_parse(host, ip6)) {
            family = 6;
        } else if (parse_host_token(host, &ip4)) {
            family = 4;
        } else {
            snprintf(errbuf, errcap, "listen tcp: lookup %s: no such host",
                     host);
            return -1;
        }
    } else if (!host_empty) {
        if (!parse_host_token(host, &ip4)) {
            struct addrinfo hints;
            struct addrinfo *results = NULL;
            struct addrinfo *item;
            int grc;
            memset(&hints, 0, sizeof hints);
            hints.ai_family = AF_INET;
            hints.ai_socktype = SOCK_STREAM;
            grc = getaddrinfo(host, NULL, &hints, &results);
            if (grc != 0 || results == NULL) {
                const char *reason = "no such host";
#if !defined(_WIN32)
                if (grc == EAI_AGAIN || grc == EAI_FAIL)
                    reason = "server misbehaving";
#endif
                snprintf(errbuf, errcap, "listen tcp: lookup %s: %s", host,
                         reason);
                if (results != NULL)
                    freeaddrinfo(results);
                return -1;
            }
            for (item = results; item != NULL; item = item->ai_next) {
                if (item->ai_family == AF_INET && item->ai_addr != NULL) {
                    const struct sockaddr_in *sa =
                        (const struct sockaddr_in *)item->ai_addr;
                    ip4 = ntohl(sa->sin_addr.s_addr);
                    break;
                }
            }
            freeaddrinfo(results);
        }
    }
    if (family == 6)
        lrc = iw_tcp_listen6(ip6, 0, (uint16_t)port, &srv->tcp);
    else
        lrc = iw_tcp_listen(ip4, (uint16_t)port, &srv->tcp);
    if (lrc != 0) {
        char ebuf[128];
        char iptext[64];
        int oe = admin_capture_error();
        admin_go_errno(oe, ebuf, sizeof ebuf);
        if (family == 6) {
            char ip[46];
            ygg_addr_format(ip6, ip);
            snprintf(iptext, sizeof iptext, "[%s]", ip);
        } else {
            snprintf(iptext, sizeof iptext, "%u.%u.%u.%u",
                     (unsigned)(ip4 >> 24), (unsigned)(ip4 >> 16) & 0xffu,
                     (unsigned)(ip4 >> 8) & 0xffu,
                     (unsigned)ip4 & 0xffu);
        }
        snprintf(errbuf, errcap, "listen tcp %s:%u: bind: %s", iptext, port,
                 ebuf);
        return -1;
    }
    srv->tcp_ip = ip4;
    srv->tcp_port = iw_tcp_listener_port(srv->tcp);
    if (family == 6) {
        char ip[46];
        ygg_addr_format(ip6, ip);
        snprintf(bound, boundcap, "[%s]:%u", ip, srv->tcp_port);
    } else if (host_empty) {
        snprintf(bound, boundcap, "[::]:%u", srv->tcp_port);
    } else {
        snprintf(bound, boundcap, "%u.%u.%u.%u:%u",
                 (unsigned)(ip4 >> 24), (unsigned)(ip4 >> 16) & 0xffu,
                 (unsigned)(ip4 >> 8) & 0xffu, (unsigned)ip4 & 0xffu,
                 srv->tcp_port);
    }
    return 0;
}

#ifndef _WIN32
/* Go admin unix cleanup: stat -> DialTimeout(2s) probe -> Remove stale.
 * Returns 0 ready to bind, -1 with errbuf = full Go log line otherwise. */
static int admin_unix_prepare(const char *path, char *errbuf, size_t errcap)
{
    struct stat st;
    int fd;
    struct sockaddr_un addr;
    int in_use = 0;
    if (stat(path, &st) != 0)
        return 0;
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd >= 0 && strlen(path) < sizeof addr.sun_path) {
        int flags = fcntl(fd, F_GETFL, 0);
        int cr;
        memset(&addr, 0, sizeof addr);
        addr.sun_family = AF_UNIX;
        snprintf(addr.sun_path, sizeof addr.sun_path, "%s", path);
        if (flags >= 0)
            (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        cr = connect(fd, (struct sockaddr *)&addr, sizeof addr);
        if (cr == 0) {
            in_use = 1;
        } else if (errno == EINPROGRESS) {
            fd_set wfds;
            struct timeval tv;
            int sr;
            FD_ZERO(&wfds);
            FD_SET(fd, &wfds);
            tv.tv_sec = 2;
            tv.tv_usec = 0;
            sr = select(fd + 1, NULL, &wfds, NULL, &tv);
            if (sr > 0) {
                int soerr = 0;
                socklen_t slen = sizeof soerr;
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0)
                    in_use = (soerr == 0);
            } else {
                in_use = 1; /* dial timeout: Go counts it as in use */
            }
        }
        close(fd);
    }
    if (in_use) {
        snprintf(errbuf, errcap,
                 "Admin socket %s already exists and is in use by another "
                 "process",
                 path);
        return -1;
    }
    if (unlink(path) != 0) {
        char ebuf[128];
        int oe = errno;
        admin_go_errno(oe, ebuf, sizeof ebuf);
        snprintf(errbuf, errcap,
                 "Admin socket %s already exists and was not cleaned up: "
                 "remove %s: %s",
                 path, path, ebuf);
        return -1;
    }
    return 0;
}
#endif

/* ---- dynamic handler registry (B4) ---- */

static char *admin_xstrdup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *copy = (char *)malloc(n);
    if (copy != NULL)
        memcpy(copy, s, n);
    return copy;
}

static int registry_seed_builtins(ygg_admin_server *srv)
{
    srv->handlers = (admin_cmd *)malloc(ADMIN_BUILTIN_COUNT *
                                        sizeof *srv->handlers);
    if (srv->handlers == NULL)
        return -1;
    memcpy(srv->handlers, admin_builtins,
           ADMIN_BUILTIN_COUNT * sizeof *srv->handlers);
    srv->handler_count = ADMIN_BUILTIN_COUNT;
    srv->handler_cap = ADMIN_BUILTIN_COUNT;
    return 0;
}

/* Free registry storage; safe on a partially initialized server. */
static void registry_release(ygg_admin_server *srv)
{
    size_t i;
    if (srv == NULL)
        return;
    for (i = 0; i < srv->handler_count; i++) {
        if (srv->handlers[i].owned) {
            free(srv->handlers[i].name);
            free(srv->handlers[i].description);
            free(srv->handlers[i].fields);
        }
    }
    free(srv->handlers);
    srv->handlers = NULL;
    srv->handler_count = 0;
    srv->handler_cap = 0;
    if (srv->handlers_lock != NULL) {
        iw_mutex_destroy(srv->handlers_lock);
        srv->handlers_lock = NULL;
    }
}

/* Go admin.AddHandler: keyed by lowercase name; a duplicate is an
 * error ("handler already exists"). The entry is inserted keeping
 * the registry sorted by name so `list` matches Go's sorted output.
 * (ASCII lowercasing, like find_command; Go folds Unicode, which
 * cannot occur in the handler names used in practice.) */
int ygg_admin_server_add_handler(ygg_admin_server *srv, const char *name,
                                 const char *description,
                                 const char *fields_csv,
                                 ygg_admin_handler_fn fn, void *context,
                                 char *err, size_t errcap)
{
    char lower[64];
    char *name_copy, *desc_copy, *fields_copy = NULL;
    size_t i, n, pos;
    if (err != NULL && errcap > 0)
        err[0] = '\0';
    if (srv == NULL || srv->handlers_lock == NULL || name == NULL ||
        name[0] == '\0' || fn == NULL) {
        if (err != NULL)
            snprintf(err, errcap, "invalid handler registration");
        return -2;
    }
    n = strlen(name);
    if (n >= sizeof lower) {
        if (err != NULL)
            snprintf(err, errcap, "invalid handler registration");
        return -2;
    }
    for (i = 0; i < n; i++)
        lower[i] = (char)tolower((unsigned char)name[i]);
    lower[n] = '\0';
    iw_mutex_lock(srv->handlers_lock);
    pos = 0;
    while (pos < srv->handler_count &&
           strcmp(srv->handlers[pos].name, lower) < 0)
        pos++;
    if (pos < srv->handler_count &&
        strcmp(srv->handlers[pos].name, lower) == 0) {
        iw_mutex_unlock(srv->handlers_lock);
        if (err != NULL)
            snprintf(err, errcap, "handler already exists"); /* Go verbatim */
        return -1;
    }
    if (srv->handler_count == srv->handler_cap) {
        size_t ncap = srv->handler_cap != 0 ? srv->handler_cap * 2 : 16;
        admin_cmd *grown =
            (admin_cmd *)realloc(srv->handlers, ncap * sizeof *grown);
        if (grown == NULL) {
            iw_mutex_unlock(srv->handlers_lock);
            if (err != NULL)
                snprintf(err, errcap, "invalid handler registration");
            return -2;
        }
        srv->handlers = grown;
        srv->handler_cap = ncap;
    }
    name_copy = admin_xstrdup(lower);
    desc_copy = admin_xstrdup(description != NULL ? description : "");
    if (fields_csv != NULL)
        fields_copy = admin_xstrdup(fields_csv);
    if (name_copy == NULL || desc_copy == NULL ||
        (fields_csv != NULL && fields_copy == NULL)) {
        free(name_copy);
        free(desc_copy);
        free(fields_copy);
        iw_mutex_unlock(srv->handlers_lock);
        if (err != NULL)
            snprintf(err, errcap, "invalid handler registration");
        return -2;
    }
    memmove(&srv->handlers[pos + 1], &srv->handlers[pos],
            (srv->handler_count - pos) * sizeof *srv->handlers);
    srv->handlers[pos].name = name_copy;
    srv->handlers[pos].description = desc_copy;
    srv->handlers[pos].fields = fields_copy;
    srv->handlers[pos].fn = NULL;
    srv->handlers[pos].custom_fn = fn;
    srv->handlers[pos].custom_ctx = context;
    srv->handlers[pos].owned = 1;
    srv->handler_count++;
    iw_mutex_unlock(srv->handlers_lock);
    return 0;
}

int ygg_admin_server_start_ex(ygg_node *node, const char *admin_listen,
                              ygg_admin_server **server_out,
                              char *errbuf, size_t errcap, int *kind_out,
                              char *bound_out, size_t boundcap)
{
    ygg_admin_server *srv;
    char scheme[32];
    char host[320];
    char path[320];
    const char *addr;
    int is_unix = 0;
    char listen_err[512];
    if (errbuf != NULL && errcap > 0)
        errbuf[0] = '\0';
    if (kind_out != NULL)
        *kind_out = 0;
    if (bound_out != NULL && boundcap > 0)
        bound_out[0] = '\0';
    if (server_out == NULL)
        return -1;
    *server_out = NULL;
    if (node == NULL || admin_listen == NULL) {
        if (errbuf != NULL)
            snprintf(errbuf, errcap,
                     "Admin socket failed to listen: invalid AdminListen");
        return -1;
    }
    if (admin_listen[0] == '\0' || strcmp(admin_listen, "none") == 0)
        return 0; /* disabled */
    srv = (ygg_admin_server *)calloc(1, sizeof *srv);
    if (srv == NULL)
        return -1;
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif
    srv->node = node;
    srv->unix_fd = -1;
    srv->lock = iw_mutex_create();
    if (srv->lock == NULL) {
        registry_release(srv); free(srv);
        return -1;
    }
    srv->handlers_lock = iw_mutex_create();
    if (srv->handlers_lock == NULL || registry_seed_builtins(srv) != 0) {
        registry_release(srv);
        iw_mutex_destroy(srv->lock);
        free(srv);
        return -1;
    }
    if (ygg_node_log_lookups(node)) {
        /* Go: AddHandler error ignored in logLookups(). */
        char reg_err[64];
        (void)ygg_admin_server_add_handler(
            srv, "lookups",
            "Dump a record of lookups received in the past hour",
            NULL, cmd_lookups_ext, NULL, reg_err, sizeof reg_err);
    }
    /* Go: url.Parse; on error Listen("tcp", whole string). */
    scheme[0] = '\0';
    host[0] = '\0';
    path[0] = '\0';
    addr = admin_listen;
    {
        const char *s = admin_listen;
        size_t i = 0;
        int have_scheme = 0;
        if (isalpha((unsigned char)s[0])) {
            size_t j = 0;
            while (s[j] != '\0' && s[j] != ':' && s[j] != '/' &&
                   s[j] != '?' && s[j] != '#') {
                unsigned char c = (unsigned char)s[j];
                if (!isalnum(c) && c != '+' && c != '-' && c != '.')
                    break;
                j++;
            }
            if (s[j] == ':' && j > 0 && j < sizeof scheme) {
                have_scheme = 1;
                for (i = 0; i < j; i++)
                    scheme[i] = (char)tolower((unsigned char)s[i]);
                scheme[j] = '\0';
                addr = s + j + 1;
            }
        }
        if (have_scheme) {
            int parse_ok = 1;
            const char *p = addr;
            const char *auth_end;
            const char *pend;
            if (p[0] == '/' && p[1] == '/') {
                const char *at = NULL;
                const char *q;
                auth_end = p + 2;
                while (*auth_end != '\0' && *auth_end != '/' &&
                       *auth_end != '?' && *auth_end != '#')
                    auth_end++;
                for (q = p + 2; q < auth_end; q++)
                    if (*q == '@')
                        at = q;
                if (at != NULL)
                    p = at + 1;
                else
                    p = p + 2;
                if ((size_t)(auth_end - p) >= sizeof host)
                    parse_ok = 0;
                else {
                    memcpy(host, p, (size_t)(auth_end - p));
                    host[auth_end - p] = '\0';
                }
                pend = auth_end;
            } else {
                pend = p;
            }
            if (parse_ok) {
                const char *path_start = pend;
                const char *path_end = pend;
                while (*path_end != '\0' && *path_end != '?' &&
                       *path_end != '#')
                    path_end++;
                if (!(path_start[0] == '/' && path_start[1] == '/')) {
                    if (admin_url_unescape(path_start,
                                           (size_t)(path_end - path_start),
                                           path, sizeof path) != 0)
                        parse_ok = 0;
                } else {
                    if (admin_url_unescape(path_start,
                                           (size_t)(path_end - path_start),
                                           path, sizeof path) != 0)
                        parse_ok = 0;
                }
            }
            if (!parse_ok) {
                /* Go: url.Parse error -> Listen("tcp", listenaddr) */
                scheme[0] = '\0';
                host[0] = '\0';
                path[0] = '\0';
                addr = admin_listen;
            }
        }
    }
    listen_err[0] = '\0';
    if (strcmp(scheme, "unix") == 0) {
        is_unix = 1;
#ifdef _WIN32
        (void)srv;
        (void)listen_err;
        if (errbuf != NULL)
            snprintf(errbuf, errcap,
                     "Admin socket failed to listen: unix sockets are not "
                     "supported on this platform");
        iw_mutex_destroy(srv->lock);
        registry_release(srv); free(srv);
        return -1;
#else
        {
            char prep_err[512];
            struct sockaddr_un saddr;
            int fd;
            prep_err[0] = '\0';
            if (admin_unix_prepare(path, prep_err, sizeof prep_err) != 0) {
                if (errbuf != NULL)
                    snprintf(errbuf, errcap, "%s", prep_err);
                iw_mutex_destroy(srv->lock);
                registry_release(srv); free(srv);
                return -1;
            }
            fd = socket(AF_UNIX, SOCK_STREAM, 0);
            if (fd < 0 || strlen(path) >= sizeof saddr.sun_path) {
                char ebuf[128];
                int oe = admin_capture_error();
                admin_go_errno(oe, ebuf, sizeof ebuf);
                if (errbuf != NULL)
                    snprintf(errbuf, errcap,
                             "Admin socket failed to listen: listen unix "
                             "%s: bind: %s",
                             path, ebuf);
                if (fd >= 0)
                    close(fd);
                iw_mutex_destroy(srv->lock);
                registry_release(srv); free(srv);
                return -1;
            }
            memset(&saddr, 0, sizeof saddr);
            saddr.sun_family = AF_UNIX;
            snprintf(saddr.sun_path, sizeof saddr.sun_path, "%s", path);
            if (bind(fd, (struct sockaddr *)&saddr, sizeof saddr) != 0 ||
                listen(fd, 8) != 0) {
                char ebuf[128];
                int oe = admin_capture_error();
                admin_go_errno(oe, ebuf, sizeof ebuf);
                if (errbuf != NULL)
                    snprintf(errbuf, errcap,
                             "Admin socket failed to listen: listen unix "
                             "%s: bind: %s",
                             path, ebuf);
                close(fd);
                iw_mutex_destroy(srv->lock);
                registry_release(srv); free(srv);
                return -1;
            }
            srv->unix_fd = fd;
            snprintf(srv->unix_path, sizeof srv->unix_path, "%s", path);
            if (kind_out != NULL)
                *kind_out = 2;
            if (bound_out != NULL)
                snprintf(bound_out, boundcap, "%s", path);
            if (path[0] != '@' && chmod(path, 0660) != 0) {
                if (errbuf != NULL)
                    snprintf(errbuf, errcap,
                             "WARNING: %s may have unsafe permissions!", path);
                srv->accept_thread = iw_thread_create(accept_worker, srv);
                if (srv->accept_thread == NULL) {
                    close(srv->unix_fd);
                    unlink(srv->unix_path);
                    iw_mutex_destroy(srv->lock);
                    registry_release(srv); free(srv);
                    return -1;
                }
                *server_out = srv;
                return 2; /* success with pending warning line */
            }
        }
#endif
    } else {
        const char *tcp_addr;
        char boundbuf[160];
        boundbuf[0] = '\0';
        if (strcmp(scheme, "tcp") == 0)
            tcp_addr = host;
        else
            tcp_addr = admin_listen;
        if (admin_listen_tcp(srv, tcp_addr, listen_err, sizeof listen_err,
                             boundbuf, sizeof boundbuf) != 0) {
            if (errbuf != NULL)
                snprintf(errbuf, errcap,
                         "Admin socket failed to listen: %s", listen_err);
            if (srv->tcp != NULL)
                iw_tcp_listener_close(srv->tcp);
            iw_mutex_destroy(srv->lock);
            registry_release(srv); free(srv);
            return -1;
        }
        if (kind_out != NULL)
            *kind_out = 1;
        if (bound_out != NULL)
            snprintf(bound_out, boundcap, "%s", boundbuf);
    }
    (void)is_unix;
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
        registry_release(srv); free(srv);
        if (errbuf != NULL)
            snprintf(errbuf, errcap,
                     "Admin socket failed to listen: could not start accept "
                     "thread");
        return -1;
    }
    *server_out = srv;
    return 0;
}

int ygg_admin_server_start(ygg_node *node, const char *admin_listen,
                           ygg_admin_server **server_out)
{
    char errbuf[640];
    int rc = ygg_admin_server_start_ex(node, admin_listen, server_out, errbuf,
                                       sizeof errbuf, NULL, NULL, 0);
    if (rc == 0)
        return 0;
    if (rc == 2)
        return 0;
    return -1;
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
    registry_release(srv);
    iw_mutex_destroy(srv->lock);
    free(srv);
}
