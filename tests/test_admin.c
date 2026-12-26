/* Admin API tests: JSON utilities (Go-compatible), admin server battery
 * against a live node (yggdrasilctl 0.5.16 shapes), and a two-node NodeInfo
 * round trip over the encrypted session protocol. */
#include "yggdrasil/admin.h"
#include "yggdrasil/json.h"
#include "yggdrasil/config.h"
#include "yggdrasil/node.h"
#include "yggdrasil/addr.h"
#include "ironwood/iw_conn.h"
#include "ironwood/iw_crypto.h"
#include "ironwood/iw_types.h"
#include "ironwood/iw_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks = 0;
static int failures = 0;

static void ok(int cond, const char *what)
{
    checks++;
    if (!cond) {
        failures++;
        fprintf(stderr, "FAIL: %s\n", what);
    }
}

/* ---- JSON unit tests ---- */

static void test_json_scanner(void)
{
    ygg_json_val v;
    size_t used = 0;
    char err[160];

    ok(ygg_json_scan("{\"a\":1,\"b\":[true,null,\"x\"]}", 27, &v, &used, err,
                     sizeof err) &&
           v.type == YGG_JSON_OBJECT && used == 27,
       "scan object");
    ok(ygg_json_scan("{broken", 7, &v, &used, err, sizeof err) == 0 &&
           strcmp(err, "invalid character 'b' looking for beginning of "
                       "object key string") == 0,
       "malformed error text matches Go");
    ok(ygg_json_scan("{\"a\":", 5, &v, &used, err, sizeof err) == 0 &&
           strcmp(err, "unexpected end of JSON input") == 0,
       "truncated detection");
    ok(ygg_json_scan("{\"a\" 1}", 7, &v, &used, err, sizeof err) == 0 &&
           strcmp(err, "invalid character '1' after object key") == 0,
       "missing colon error text");
    ok(ygg_json_scan("[1,}]", 5, &v, &used, err, sizeof err) == 0 &&
           strcmp(err, "invalid character '}' looking for beginning of "
                       "value") == 0,
       "array element error text");
    {
        static const char multi[] = "{\"a\":1}\n{\"b\":2}";
        ok(ygg_json_scan(multi, sizeof multi - 1, &v, &used, err,
                         sizeof err) &&
               used == 7,
           "one value per scan");
    }
    {
        char out[64];
        ygg_json_val s;
        size_t u;
        ok(ygg_json_scan("\"a\\u0062\\n\\u00e9\"", 17, &s, &u, err,
                         sizeof err) &&
               ygg_json_string_decode(&s, out, sizeof out) &&
               strcmp(out, "ab\n\xc3\xa9") == 0,
           "string decode escapes");
    }
}

static void test_json_writer(void)
{
    ygg_json_writer w;
    ygg_json_writer_init(&w, 1);
    ygg_json_obj_begin(&w);
    ygg_json_kv_str(&w, "status", "success");
    ygg_json_key(&w, "response");
    ygg_json_obj_begin(&w);
    ygg_json_obj_end(&w);
    ygg_json_obj_end(&w);
    ok(w.buf != NULL &&
           strcmp(w.buf,
                  "{\n"
                  "  \"status\": \"success\",\n"
                  "  \"response\": {}\n"
                  "}") == 0,
       "pretty writer matches Go encoder layout");
    ygg_json_writer_free(&w);

    ygg_json_writer_init(&w, 1);
    ygg_json_str(&w, "a<b>&c");
    ok(strcmp(w.buf, "\"a\\u003cb\\u003e\\u0026c\"") == 0,
       "Go string escaping (<,>,&)");
    ygg_json_writer_free(&w);

    ygg_json_writer_init(&w, 0);
    ygg_json_secs_ms(&w, 2284);
    ok(strcmp(w.buf, "2.284") == 0, "seconds formatting (fraction)");
    ygg_json_writer_free(&w);
    ygg_json_writer_init(&w, 0);
    ygg_json_secs_ms(&w, 2000);
    ok(strcmp(w.buf, "2") == 0, "seconds formatting (whole)");
    ygg_json_writer_free(&w);
}

static void test_json_dom(void)
{
    ygg_hjson_value *dom = NULL;
    ygg_hjson_error herr;
    ygg_json_writer w;
    const char *text = "{\"b\":true,\"a\":{\"z\":[1,2],\"y\":\"x\\u003cy\"},"
                       "\"n\":42}";
    ok(ygg_hjson_parse(text, strlen(text), &dom, &herr) != 0 && dom != NULL,
       "dom parse");
    ygg_json_writer_init(&w, 0);
    ok(ygg_hjson_to_json(dom, &w) == 0 &&
           strcmp(w.buf, "{\"a\":{\"y\":\"x\\u003cy\",\"z\":[1,2]},"
                         "\"b\":true,\"n\":42}") == 0,
       "dom serialize sorted keys compact");
    ygg_json_writer_free(&w);
    ygg_hjson_free(dom);
}

static void test_json_echo(void)
{
    ygg_json_val v;
    size_t used = 0;
    char err[64];
    ygg_json_writer w;
    const char *text = "{\"uri\":\"tcp://127.0.0.1:1\",\"n\":1e3}";
    ok(ygg_json_scan(text, strlen(text), &v, &used, err, sizeof err),
       "echo source scan");
    ygg_json_writer_init(&w, 1);
    ygg_json_obj_begin(&w);
    ygg_json_key(&w, "arguments");
    ygg_json_echo(&w, &v);
    ygg_json_obj_end(&w);
    ok(w.buf != NULL &&
           strstr(w.buf, "\"n\": 1e3") != NULL &&
           strstr(w.buf, "\"uri\": \"tcp://127.0.0.1:1\"") != NULL,
       "echo preserves literal spans, re-indents");
    ygg_json_writer_free(&w);
}

/* ---- live admin battery ---- */

static void key_to_hex64(const uint8_t key[64], char out[129])
{
    static const char digits[] = "0123456789abcdef";
    int i;
    for (i = 0; i < 64; i++) {
        out[2 * i] = digits[(key[i] >> 4) & 15];
        out[2 * i + 1] = digits[key[i] & 15];
    }
    out[128] = '\0';
}

static void key32_to_hex64(const uint8_t key[32], char out[65])
{
    static const char digits[] = "0123456789abcdef";
    int i;
    for (i = 0; i < 32; i++) {
        out[2 * i] = digits[(key[i] >> 4) & 15];
        out[2 * i + 1] = digits[key[i] & 15];
    }
    out[64] = '\0';
}

static int make_config(const char *seed_text, unsigned listen_port,
                       const char *peers_json, const char *nodeinfo_json,
                       char *out, size_t cap)
{
    iw_crypto crypto;
    uint8_t seed[32];
    char privhex[129];
    memset(seed, 0, sizeof seed);
    snprintf((char *)seed, sizeof seed, "%s", seed_text);
    if (iw_crypto_from_seed(&crypto, seed) != 0)
        return 0;
    key_to_hex64(crypto.privateKey.b, privhex);
    snprintf(out, cap,
             "{\n"
             "  \"PrivateKey\": \"%s\",\n"
             "  \"Peers\": %s,\n"
             "  \"InterfacePeers\": {},\n"
             "  \"Listen\": [\"tcp://127.0.0.1:%u\"],\n"
             "  \"MulticastInterfaces\": [],\n"
             "  \"AllowedPublicKeys\": [],\n"
             "  \"GroupPassword\": \"\",\n"
             "  \"NodeInfo\": %s,\n"
             "  \"NodeInfoPrivacy\": true,\n"
             "  \"AdminListen\": \"tcp://127.0.0.1:0\",\n"
             "  \"IfName\": \"none\",\n"
             "  \"IfMTU\": 65535\n"
             "}\n",
             privhex, peers_json, listen_port, nodeinfo_json);
    return 1;
}

/* Raw admin client over one TCP connection. Returns malloc'd response text
 * up to EOF (non-keepalive) or exactly one value (keepalive=0 expects close). */
static char *admin_query(unsigned port, const char *request_text, size_t *len_out)
{
    iw_conn *conn = NULL;
    char *buf = (char *)malloc(65536);
    size_t used = 0;
    size_t rlen = strlen(request_text);
    if (buf == NULL)
        return NULL;
    if (iw_tcp_connect(0x7f000001u, (uint16_t)port, &conn) != 0) {
        free(buf);
        return NULL;
    }
    if (conn->ops->write(conn, request_text, rlen) != (int)rlen) {
        conn->ops->destroy(conn);
        free(buf);
        return NULL;
    }
    conn->ops->set_recv_timeout(conn, 10000);
    for (;;) {
        int n = conn->ops->read(conn, buf + used, 65535 - used);
        if (n <= 0)
            break;
        used += (size_t)n;
    }
    conn->ops->destroy(conn);
    buf[used] = '\0';
    if (len_out != NULL)
        *len_out = used;
    return buf;
}

/* Extract a string field from the response envelope. */
static int resp_string(const char *text, const char *path1, const char *path2,
                       char *out, size_t cap)
{
    ygg_json_val v, cur;
    size_t used = 0;
    char err[64];
    if (!ygg_json_scan(text, strlen(text), &v, &used, err, sizeof err))
        return 0;
    if (!ygg_json_object_find(&v, path1, &cur))
        return 0;
    if (path2 != NULL) {
        if (!ygg_json_object_find(&cur, path2, &cur))
            return 0;
    }
    if (cur.type != YGG_JSON_STRING)
        return 0;
    return ygg_json_string_decode(&cur, out, cap);
}

static int resp_status(const char *text, char *out, size_t cap)
{
    return resp_string(text, "status", NULL, out, cap);
}

/* Assert helper: response text contains a substring. */
static int resp_has(const char *text, const char *needle)
{
    return text != NULL && strstr(text, needle) != NULL;
}

struct node_bundle {
    ygg_config config;
    ygg_node *node;
    ygg_admin_server *admin;
    unsigned admin_port;
    char self_key_hex[65];
};

static int node_bundle_up(struct node_bundle *b, const char *seed_text,
                          unsigned listen_port, const char *peers_json,
                          const char *nodeinfo_json)
{
    char text[4096];
    ygg_node_error nerr;
    memset(b, 0, sizeof *b);
    if (!make_config(seed_text, listen_port, peers_json, nodeinfo_json, text,
                     sizeof text))
        return 0;
    ygg_config_init(&b->config);
    {
        ygg_config_error cerr;
        if (!ygg_config_parse_text(text, strlen(text), &b->config, &cerr)) {
            fprintf(stderr, "config parse failed: %s\n", cerr.message);
            return 0;
        }
    }
    if (ygg_node_create(&b->config, &b->node, &nerr) != YGG_NODE_OK) {
        fprintf(stderr, "node create failed: %s\n", nerr.message);
        return 0;
    }
    if (ygg_node_start(b->node, &nerr) != YGG_NODE_OK) {
        fprintf(stderr, "node start failed: %s\n", nerr.message);
        return 0;
    }
    if (ygg_admin_server_start(b->node, b->config.admin_listen,
                               &b->admin) != 0) {
        fprintf(stderr, "admin start failed\n");
        return 0;
    }
    b->admin_port = ygg_admin_server_port(b->admin);
    key32_to_hex64(ygg_node_public_key(b->node)->b, b->self_key_hex);
    return 1;
}

static void node_bundle_down(struct node_bundle *b)
{
    ygg_admin_server_stop(b->admin);
    b->admin = NULL;
    if (b->node != NULL) {
        ygg_node_destroy(b->node);
        b->node = NULL;
    }
    ygg_config_free(&b->config);
}

static void test_admin_battery(void)
{
    struct node_bundle a, b;
    unsigned a_port = 0;
    char peers_json[64];
    char *resp;
    char status[32], field[256];
    size_t rlen;

    ok(node_bundle_up(&a, "admin-test-node-a", 0, "[]",
                      "{\"name\":\"alpha\",\"num\":42,"
                      "\"nested\":{\"x\":1},\"s\":\"h\\u00e9llo\"}"),
       "node A up with admin");
    /* Ephemeral listen ports (0): fixed ports collide when two
     * test_admin processes run concurrently (SO_REUSEADDR steals
     * the listener on POSIX). Wire B to A's bound port instead. */
    a_port = ygg_node_listener_port(a.node, 0);

    /* list: exact command set + descriptions */
    resp = admin_query(a.admin_port,
                       "{\"request\":\"list\",\"arguments\":{}}\n", &rlen);
    ok(resp != NULL && resp_status(resp, status, sizeof status) &&
           strcmp(status, "success") == 0,
       "list success");
    ok(resp_has(resp, "\"command\": \"addpeer\"") &&
           resp_has(resp, "\"command\": \"getmulticastinterfaces\"") &&
           resp_has(resp, "\"command\": \"getnodeinfo\"") &&
           resp_has(resp, "\"command\": \"getpaths\"") &&
           resp_has(resp, "\"command\": \"getpeers\"") &&
           resp_has(resp, "\"command\": \"getself\"") &&
           resp_has(resp, "\"command\": \"getsessions\"") &&
           resp_has(resp, "\"command\": \"gettree\"") &&
           resp_has(resp, "\"command\": \"gettun\"") &&
           resp_has(resp, "\"command\": \"list\"") &&
           resp_has(resp, "\"command\": \"removepeer\""),
       "list covers the yggdrasilctl 0.5.16 surface");
    ok(resp_has(resp, "\"description\": \"Show details about this node\"") &&
           resp_has(resp, "\"fields\": [\n          \"sort\"\n        ]"),
       "list descriptions and fields match Go");
    free(resp);

    /* getSelf */
    resp = admin_query(a.admin_port,
                       "{\"request\":\"getSelf\",\"arguments\":{}}\n", &rlen);
    ok(resp != NULL && resp_has(resp, "\"build_name\": \"yggdrasil\"") &&
           resp_has(resp, "\"build_version\": \"0.5.16\""),
       "getSelf build fields");
    {
        char want[80];
        snprintf(want, sizeof want, "\"key\": \"%s\"", a.self_key_hex);
        ok(resp_has(resp, want), "getSelf key");
    }
    ok(resp_has(resp, "\"routing_entries\": 1") &&
           resp_has(resp, "\"subnet\": \"") &&
           resp_has(resp, "/64\""),
       "getSelf routing/subnet");
    ok(resp_has(resp, "\"request\": {\n    \"request\": \"getSelf\",\n"
                      "    \"arguments\": {}\n  }"),
       "request echo shape");
    free(resp);

    /* getTree: self entry with parent == self */
    resp = admin_query(a.admin_port,
                       "{\"request\":\"getTree\",\"arguments\":{}}\n", &rlen);
    ok(resp != NULL && resp_has(resp, "\"tree\": [") &&
           resp_has(resp, "\"sequence\": 1"),
       "getTree self entry");
    {
        char want[160];
        snprintf(want, sizeof want, "\"parent\": \"%s\"", a.self_key_hex);
        ok(resp_has(resp, want), "getTree self parent");
    }
    free(resp);

    /* getPaths / getSessions / gettun / getmulticastinterfaces */
    resp = admin_query(a.admin_port,
                       "{\"request\":\"getPaths\",\"arguments\":{}}\n", &rlen);
    ok(resp != NULL && resp_has(resp, "\"paths\": []"), "getPaths empty");
    free(resp);
    resp = admin_query(a.admin_port,
                       "{\"request\":\"getSessions\",\"arguments\":{}}\n",
                       &rlen);
    ok(resp != NULL && resp_has(resp, "\"sessions\": []"), "getSessions empty");
    free(resp);
    resp = admin_query(a.admin_port,
                       "{\"request\":\"gettun\",\"arguments\":{}}\n", &rlen);
    ok(resp != NULL && resp_has(resp, "\"enabled\": false"), "gettun disabled");
    free(resp);
    resp = admin_query(a.admin_port,
                       "{\"request\":\"getmulticastinterfaces\","
                       "\"arguments\":{}}\n",
                       &rlen);
    ok(resp != NULL && resp_has(resp, "\"multicast_interfaces\": []"),
       "getmulticastinterfaces empty");
    free(resp);

    /* getPeers on an idle node */
    resp = admin_query(a.admin_port,
                       "{\"request\":\"getPeers\",\"arguments\":{}}\n", &rlen);
    ok(resp != NULL && resp_has(resp, "\"peers\": []"), "getPeers empty");
    free(resp);

    /* addPeer: success + down link + last_error, then removePeer */
    resp = admin_query(a.admin_port,
                       "{\"request\":\"addPeer\",\"arguments\":"
                       "{\"uri\":\"tcp://127.0.0.1:1\"}}\n",
                       &rlen);
    ok(resp != NULL && resp_status(resp, status, sizeof status) &&
           strcmp(status, "success") == 0 &&
           resp_has(resp, "\"response\": {}"),
       "addPeer success");
    free(resp);
    {
        int seen_down = 0;
        int tries;
        for (tries = 0; tries < 20 && !seen_down; tries++) {
            iw_sleep_ms(200);
            resp = admin_query(a.admin_port,
                               "{\"request\":\"getPeers\",\"arguments\":{}}\n",
                               &rlen);
            seen_down = resp != NULL &&
                        resp_has(resp, "\"remote\": \"tcp://127.0.0.1:1\"") &&
                        resp_has(resp, "\"up\": false") &&
                        resp_has(resp, "\"last_error\": \"dial tcp "
                                        "127.0.0.1:1:");
            free(resp);
        }
        ok(seen_down, "addPeer link visible with dial error");
    }
    resp = admin_query(a.admin_port,
                       "{\"request\":\"removePeer\",\"arguments\":"
                       "{\"uri\":\"tcp://127.0.0.1:1\"}}\n",
                       &rlen);
    ok(resp != NULL && resp_status(resp, status, sizeof status) &&
           strcmp(status, "success") == 0,
       "removePeer success");
    free(resp);
    resp = admin_query(a.admin_port,
                       "{\"request\":\"getPeers\",\"arguments\":{}}\n", &rlen);
    ok(resp != NULL && !resp_has(resp, "tcp://127.0.0.1:1"),
       "removed peer gone");
    free(resp);

    /* removePeer of an unconfigured URI */
    resp = admin_query(a.admin_port,
                       "{\"request\":\"removePeer\",\"arguments\":"
                       "{\"uri\":\"tcp://127.0.0.1:2\"}}\n",
                       &rlen);
    ok(resp != NULL &&
           resp_has(resp, "\"error\": \"peer is not configured\"") &&
           resp_has(resp, "\"response\": null"),
       "removePeer unknown error");
    free(resp);

    /* addPeer scheme errors */
    resp = admin_query(a.admin_port,
                       "{\"request\":\"addPeer\",\"arguments\":"
                       "{\"uri\":\"://\"}}\n",
                       &rlen);
    ok(resp != NULL &&
           resp_has(resp, "unable to parse peering URI") &&
           resp_has(resp, "missing protocol scheme"),
       "addPeer missing scheme error");
    free(resp);
    resp = admin_query(a.admin_port,
                       "{\"request\":\"addPeer\",\"arguments\":"
                       "{\"uri\":\"bogus://x\"}}\n",
                       &rlen);
    ok(resp != NULL &&
           resp_has(resp, "\"error\": \"link schema unknown\""),
       "addPeer unknown scheme error");
    free(resp);

    /* error envelope shapes */
    resp = admin_query(a.admin_port, "{\"request\":\"bogus\",\"arguments\":{}}\n",
                       &rlen);
    ok(resp != NULL &&
           resp_has(resp, "\"status\": \"error\"") &&
           resp_has(resp, "\"error\": \"unknown action 'bogus', try 'list' "
                          "for help\"") &&
           resp_has(resp, "\"request\": {\n    \"request\": \"bogus\",\n"
                          "    \"arguments\": {}\n  },\n  \"response\": null"),
       "unknown command envelope");
    free(resp);
    resp = admin_query(a.admin_port, "{}\n", &rlen);
    ok(resp != NULL &&
           resp_has(resp, "\"error\": \"no request specified\"") &&
           resp_has(resp, "\"request\": \"\",\n    \"arguments\": {}"),
       "empty object envelope");
    free(resp);
    resp = admin_query(a.admin_port, "{broken\n", &rlen);
    ok(resp != NULL &&
           resp_has(resp, "\"error\": \"failed to decode request: invalid "
                          "character 'b' looking for beginning of object key "
                          "string\"") &&
           resp_has(resp, "\"request\": {\n    \"request\": \"\"\n  }"),
       "malformed envelope (zero request echo)");
    free(resp);

    /* case-insensitive command + arguments null echo */
    resp = admin_query(a.admin_port,
                       "{\"request\":\"GETSELF\",\"arguments\":null}\n", &rlen);
    ok(resp != NULL && resp_status(resp, status, sizeof status) &&
           strcmp(status, "success") == 0 &&
           resp_has(resp, "\"request\": \"GETSELF\"") &&
           resp_has(resp, "\"arguments\": null"),
       "case-insensitive command + null arguments echo");
    free(resp);

    /* missing arguments -> {} echo */
    resp = admin_query(a.admin_port, "{\"request\":\"getSelf\"}\n", &rlen);
    ok(resp != NULL && resp_has(resp, "\"arguments\": {}"),
       "missing arguments echo default");
    free(resp);

    /* getNodeInfo local */
    resp = admin_query(a.admin_port,
                       "{\"request\":\"getNodeInfo\",\"arguments\":{}}\n",
                       &rlen);
    {
        char want[96];
        snprintf(want, sizeof want, "\"%s\": {", a.self_key_hex);
        ok(resp != NULL && resp_status(resp, status, sizeof status) &&
               strcmp(status, "success") == 0 && resp_has(resp, want),
           "getNodeInfo local key");
    }
    ok(resp_has(resp, "\"name\": \"alpha\"") &&
           resp_has(resp, "\"num\": 42") &&
           resp_has(resp, "\"nested\": {\n        \"x\": 1") &&
           resp_has(resp, "\"s\": \"h\u00E9llo\""),
       "getNodeInfo local body (sorted keys, Go escaping)");
    free(resp);

    /* keepalive: two requests on one connection */
    {
        iw_conn *conn = NULL;
        char buf[8192];
        size_t used = 0;
        int okpipe;
        if (iw_tcp_connect(0x7f000001u, (uint16_t)a.admin_port, &conn) == 0) {
            const char *req =
                "{\"request\":\"getSelf\",\"arguments\":{},"
                "\"keepalive\":true}\n"
                "{\"request\":\"gettun\",\"arguments\":{}}\n";
            conn->ops->write(conn, req, strlen(req));
            conn->ops->set_recv_timeout(conn, 10000);
            for (;;) {
                int n = conn->ops->read(conn, buf + used,
                                        sizeof buf - 1 - used);
                if (n <= 0)
                    break;
                used += (size_t)n;
            }
            buf[used] = '\0';
            conn->ops->destroy(conn);
            okpipe = resp_has(buf, "\"request\": \"getSelf\"") &&
                     resp_has(buf, "\"keepalive\": true") &&
                     resp_has(buf, "\"request\": \"gettun\"") &&
                     resp_has(buf, "\"enabled\": false");
            ok(okpipe, "keepalive multi-request");
        } else {
            ok(0, "keepalive multi-request connect");
        }
    }

    /* ---- two-node NodeInfo round trip ---- */
    snprintf(peers_json, sizeof peers_json, "[\"tcp://127.0.0.1:%u\"]", a_port);
    ok(node_bundle_up(&b, "admin-test-node-b", 0, peers_json,
                      "{\"name\":\"beta\",\"flag\":true,\"num\":42}"),
       "node B up peered to A");
    {
        int linked = 0;
        int tries;
        for (tries = 0; tries < 50 && !linked; tries++) {
            iw_sleep_ms(200);
            resp = admin_query(a.admin_port,
                               "{\"request\":\"getPeers\",\"arguments\":{}}\n",
                               &rlen);
            linked = resp != NULL && resp_has(resp, "\"up\": true");
            free(resp);
        }
        ok(linked, "A-B peering up");
    }
    /* getPeers now shows the up peer with key/address/port/cost */
    resp = admin_query(a.admin_port,
                       "{\"request\":\"getPeers\",\"arguments\":{}}\n", &rlen);
    {
        char want[80];
        snprintf(want, sizeof want, "\"key\": \"%s\"", b.self_key_hex);
        ok(resp != NULL && resp_has(resp, "\"up\": true") &&
               resp_has(resp, want) && resp_has(resp, "\"address\": \"200:") &&
               resp_has(resp, "\"port\": 1") &&
               resp_has(resp, "\"cost\": ") &&
               resp_has(resp, "\"bytes_recvd\":") &&
               resp_has(resp, "\"uptime\":"),
           "getPeers up entry fields");
    }
    free(resp);
    /* remote NodeInfo request: A -> B over the session protocol */
    {
        char req[512];
        char want[96];
        snprintf(req, sizeof req,
                 "{\"request\":\"getNodeInfo\",\"arguments\":{\"key\":\"%s\"}}\n",
                 b.self_key_hex);
        resp = admin_query(a.admin_port, req, &rlen);
        snprintf(want, sizeof want, "\"%s\": {", b.self_key_hex);
        ok(resp != NULL && resp_status(resp, status, sizeof status) &&
               strcmp(status, "success") == 0 && resp_has(resp, want),
           "getNodeInfo remote key");
        ok(resp_has(resp, "\"flag\": true") &&
               resp_has(resp, "\"num\": 42"),
           "getNodeInfo remote body");
        free(resp);
    }
    /* remote timeout */
    resp = admin_query(a.admin_port,
                       "{\"request\":\"getNodeInfo\",\"arguments\":"
                       "{\"key\":\"00000000000000000000000000000000"
                       "00000000000000000000000000000000\"}}\n",
                       &rlen);
    ok(resp != NULL &&
           resp_has(resp, "\"error\": \"timed out waiting for response\""),
       "getNodeInfo timeout error");
    free(resp);

    (void)field;
    node_bundle_down(&b);
    node_bundle_down(&a);
}

/* ---- B4: dynamic handler registration (Go admin.AddHandler) ---- */

struct echo_ctx {
    int calls;
};

static int echo_handler(void *context, ygg_admin_server *srv,
                        const ygg_json_val *args, ygg_json_writer *res,
                        char *err, size_t errcap)
{
    struct echo_ctx *e = (struct echo_ctx *)context;
    ygg_json_val v;
    (void)srv;
    (void)err;
    (void)errcap;
    e->calls++;
    ygg_json_obj_begin(res);
    if (args != NULL && ygg_json_object_find(args, "value", &v)) {
        ygg_json_key(res, "value");
        ygg_json_echo(res, &v);
    }
    ygg_json_key(res, "calls");
    ygg_json_int(res, e->calls);
    ygg_json_obj_end(res);
    return 0;
}

static int err_handler(void *context, ygg_admin_server *srv,
                       const ygg_json_val *args, ygg_json_writer *res,
                       char *err, size_t errcap)
{
    (void)context;
    (void)srv;
    (void)args;
    (void)res;
    if (err != NULL && errcap > 0)
        snprintf(err, errcap, "boom");
    return -1;
}

static void test_dynamic_handlers(void)
{
    struct node_bundle a;
    struct echo_ctx ectx;
    char err[128];
    char *resp;
    char status[32];
    size_t rlen;
    memset(&ectx, 0, sizeof ectx);

    ok(node_bundle_up(&a, "admin-dyn-node", 0, "[]", "null"),
       "dyn node up with admin");

    ok(ygg_admin_server_add_handler(a.admin, "echoTest",
                                    "Echo test handler", "value",
                                    echo_handler, &ectx,
                                    err, sizeof err) == 0,
       "add_handler custom ok");
    err[0] = '\0';
    ok(ygg_admin_server_add_handler(a.admin, "ECHOTEST", "dup", NULL,
                                    echo_handler, &ectx,
                                    err, sizeof err) == -1 &&
           strcmp(err, "handler already exists") == 0,
       "add_handler duplicate (case-insensitive) rejected Go-verbatim");
    err[0] = '\0';
    ok(ygg_admin_server_add_handler(a.admin, "getSelf", "dup", NULL,
                                    echo_handler, &ectx,
                                    err, sizeof err) == -1 &&
           strcmp(err, "handler already exists") == 0,
       "add_handler duplicate builtin rejected");
    ok(ygg_admin_server_add_handler(a.admin, "badfn", "x", NULL,
                                    NULL, NULL, err, sizeof err) == -2,
       "add_handler NULL fn rejected");
    ok(ygg_admin_server_add_handler(a.admin, NULL, "x", NULL,
                                    echo_handler, &ectx,
                                    err, sizeof err) == -2,
       "add_handler NULL name rejected");
    ok(ygg_admin_server_add_handler(a.admin, "echoerr", "Error handler",
                                    NULL, err_handler, NULL,
                                    err, sizeof err) == 0,
       "add_handler error handler ok");

    resp = admin_query(a.admin_port,
                       "{\"request\":\"echoTest\",\"arguments\":{\"value\":7}}\n",
                       &rlen);
    ok(resp != NULL && resp_status(resp, status, sizeof status) &&
           strcmp(status, "success") == 0 &&
           resp_has(resp, "\"value\": 7") && resp_has(resp, "\"calls\": 1"),
       "dynamic handler dispatch + ctx");
    free(resp);

    resp = admin_query(a.admin_port,
                       "{\"request\":\"ECHOTEST\",\"arguments\":{}}\n",
                       &rlen);
    ok(resp != NULL && resp_has(resp, "\"calls\": 2"),
       "dynamic handler case-insensitive dispatch");
    free(resp);

    resp = admin_query(a.admin_port,
                       "{\"request\":\"echoerr\",\"arguments\":{}}\n",
                       &rlen);
    ok(resp != NULL && resp_has(resp, "\"error\": \"boom\""),
       "dynamic handler error envelope");
    free(resp);

    /* list: custom entries present, sorted by command (Go parity) */
    resp = admin_query(a.admin_port,
                       "{\"request\":\"list\",\"arguments\":{}}\n", &rlen);
    {
        const char *p_echo = resp != NULL ?
            strstr(resp, "\"command\": \"echotest\"") : NULL;
        const char *p_err = resp != NULL ?
            strstr(resp, "\"command\": \"echoerr\"") : NULL;
        const char *p_prev = resp != NULL ?
            strstr(resp, "\"command\": \"debug_remotegettree\"") : NULL;
        const char *p_next = resp != NULL ?
            strstr(resp, "\"command\": \"getmulticastinterfaces\"") : NULL;
        ok(p_echo != NULL && p_err != NULL && p_prev != NULL &&
               p_next != NULL && p_prev < p_err && p_err < p_echo &&
               p_echo < p_next &&
               resp_has(resp, "\"description\": \"Echo test handler\"") &&
               resp_has(resp, "\"value\""),
           "list shows dynamic handlers sorted");
    }
    free(resp);

    node_bundle_down(&a);
}

int main(void)
{
    iw_tcp_init();
    test_json_scanner();
    test_json_writer();
    test_json_dom();
    test_json_echo();
    test_admin_battery();
    test_dynamic_handlers();
    printf("test_admin: %d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
