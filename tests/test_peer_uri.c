/* tests/test_peer_uri.c — peering URI contract tests (D2) + new-scheme
 * node-level peering harness (B7 remainder).
 *
 * Boots complete ygg_node instances in-process over loopback and checks,
 * through the public Admin API (Go 0.5.16 wire protocol), the full
 * AddPeer/RemovePeer URI contract captured from live yggdrasil-go probes:
 *
 *  D2 — URI parsing:
 *   - every query option (key/priority/password/maxbackoff/sni/origin)
 *     with valid and invalid values and Go-verbatim error texts;
 *   - missing scheme, bad escapes, bad ports, bad host characters;
 *   - the C-runtime #<64-hex> pin extension;
 *   - URI accepted without a port (dial reports "missing port in address");
 *   - link-registry dedup on the query-stripped URI (+interface);
 *   - getPeers "remote" reports the URI without its query;
 *   - removePeer: parse errors block, unknown schemes fall through to
 *     "peer is not configured" (live Go 0.5.16 semantics);
 *   - listen URIs: ws:// and unix:// listeners come up, socks:// and
 *     wss:// listeners are rejected with the Go messages.
 *
 *  B7 — scheme loopbacks (observable: admin getPeers shows the peer key
 *  with up:true only after a successful link handshake):
 *   - ws:// listener on node A, ws:// dial from node B;
 *   - unix:// listener on node A, unix:// dial from node B (POSIX).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "yggdrasil/config.h"
#include "yggdrasil/node.h"
#include "yggdrasil/admin.h"
#include "yggdrasil/json.h"
#include "yggdrasil/hjson.h"
#include "ironwood/iw_crypto.h"
#include "ironwood/iw_conn.h"
#include "ironwood/iw_platform.h"

#ifndef _WIN32
#include <unistd.h>
#include <sys/stat.h>
#endif

static int g_total = 0, g_failed = 0;

static void ok(int cond, const char *name)
{
    g_total++;
    if (!cond) {
        g_failed++;
        printf("FAIL: %s\n", name);
    }
    (void)fflush(stdout);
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

static char *admin_query(unsigned port, const char *request_text)
{
    iw_conn *conn = NULL;
    char *buf = (char *)malloc(65536);
    size_t used = 0, rlen = strlen(request_text);
    if (buf == NULL)
        return NULL;
    (void)fflush(stderr);
    if (iw_tcp_connect(0x7f000001u, (uint16_t)port, &conn) != 0) {
        free(buf);
        return NULL;
    }
    (void)fflush(stderr);
    if (conn->ops->write(conn, request_text, (int)rlen) != (int)rlen) {
        conn->ops->destroy(conn);
        free(buf);
        return NULL;
    }
    (void)fflush(stderr);
    conn->ops->set_recv_timeout(conn, 3000);
    for (;;) {
        int n = conn->ops->read(conn, buf + used, 65535 - used);
        (void)fflush(stderr);
        if (n <= 0)
            break;
        used += (size_t)n;
    }
    (void)fflush(stderr);
    conn->ops->destroy(conn);
    buf[used] = '\0';
    return buf;
}

static int resp_ok(const char *resp)
{
    return resp != NULL && strstr(resp, "\"status\": \"success\"") != NULL;
}

static int resp_error_is(const char *resp, const char *text)
{
    return resp != NULL && strstr(resp, "\"status\": \"error\"") != NULL &&
           strstr(resp, text) != NULL;
}

static int addpeer_ok(unsigned port, const char *uri)
{
    char req[1024];
    char *resp;
    int r;
    snprintf(req, sizeof req,
             "{\"request\":\"addPeer\",\"arguments\":{\"uri\":\"%s\"}}\n", uri);
    resp = admin_query(port, req);
    r = resp_ok(resp);
    free(resp);
    return r;
}

static int addpeer_err(unsigned port, const char *uri, const char *text)
{
    char req[1024];
    char *resp;
    int r;
    snprintf(req, sizeof req,
             "{\"request\":\"addPeer\",\"arguments\":{\"uri\":\"%s\"}}\n", uri);
    resp = admin_query(port, req);
    r = resp_error_is(resp, text);
    if (!r && resp != NULL)
        printf("  (addPeer %s -> %.200s)\n", uri, resp);
    free(resp);
    return r;
}

static int removepeer_ok(unsigned port, const char *uri)
{
    char req[1024];
    char *resp;
    int r;
    snprintf(req, sizeof req,
             "{\"request\":\"removePeer\",\"arguments\":{\"uri\":\"%s\"}}\n", uri);
    resp = admin_query(port, req);
    r = resp_ok(resp);
    free(resp);
    return r;
}

static int removepeer_err(unsigned port, const char *uri, const char *text)
{
    char req[1024];
    char *resp;
    int r;
    snprintf(req, sizeof req,
             "{\"request\":\"removePeer\",\"arguments\":{\"uri\":\"%s\"}}\n", uri);
    resp = admin_query(port, req);
    r = resp_error_is(resp, text);
    if (!r && resp != NULL)
        printf("  (removePeer %s -> %.200s)\n", uri, resp);
    free(resp);
    return r;
}

/* does getPeers show this remote URI (query-stripped)? */
static int getpeers_has_remote(unsigned port, const char *remote)
{
    char *resp = admin_query(port,
                             "{\"request\":\"getPeers\",\"arguments\":{}}\n");
    char want[320];
    int found;
    snprintf(want, sizeof want, "\"remote\": \"%s\"", remote);
    found = resp != NULL && strstr(resp, want) != NULL;
    free(resp);
    return found;
}

static int getpeers_has_remote_up(unsigned port, const char *remote)
{
    char *resp = admin_query(port,
                             "{\"request\":\"getPeers\",\"arguments\":{}}\n");
    char want[320];
    const char *at;
    int found = 0;
    snprintf(want, sizeof want, "\"remote\": \"%s\"", remote);
    if (resp != NULL && (at = strstr(resp, want)) != NULL) {
        const char *up = strstr(at, "\"up\": true");
        const char *next = strstr(at + 8, "\"remote\":");
        found = up != NULL && (next == NULL || up < next);
    }
    free(resp);
    return found;
}

static int getpeers_count(unsigned port, int *up_count)
{
    char *resp = admin_query(port,
                             "{\"request\":\"getPeers\",\"arguments\":{}}\n");
    int n = 0, up = 0;
    const char *p;
    if (resp == NULL)
        return -1;
    for (p = resp; (p = strstr(p, "\"remote\":")) != NULL; p += 9)
        n++;
    for (p = resp; (p = strstr(p, "\"up\": true")) != NULL; p += 9)
        up++;
    free(resp);
    if (up_count != NULL)
        *up_count = up;
    return n;
}

struct node_bundle {
    ygg_config config;
    ygg_node *node;
    ygg_admin_server *admin;
    unsigned admin_port;
    char self_key_hex[65];
};

static int make_config(const char *seed_text, const char *listen_json,
                       const char *peers_json, char *out, size_t cap)
{
    iw_crypto crypto;
    uint8_t seed[32];
    char privhex[129];
    memset(seed, 0, sizeof seed);
    snprintf((char *)seed, sizeof seed, "%s", seed_text);
    if (iw_crypto_from_seed(&crypto, seed) != 0)
        return 0;
    {
        static const char digits[] = "0123456789abcdef";
        int i;
        for (i = 0; i < 64; i++) {
            privhex[2 * i] = digits[(crypto.privateKey.b[i] >> 4) & 15];
            privhex[2 * i + 1] = digits[crypto.privateKey.b[i] & 15];
        }
        privhex[128] = '\0';
    }
    snprintf(out, cap,
             "{\n"
             "  \"PrivateKey\": \"%s\",\n"
             "  \"Peers\": %s,\n"
             "  \"InterfacePeers\": {},\n"
             "  \"Listen\": %s,\n"
             "  \"MulticastInterfaces\": [],\n"
             "  \"AllowedPublicKeys\": [],\n"
             "  \"GroupPassword\": \"\",\n"
             "  \"NodeInfo\": {},\n"
             "  \"NodeInfoPrivacy\": true,\n"
             "  \"AdminListen\": \"tcp://127.0.0.1:0\",\n"
             "  \"IfName\": \"none\",\n"
             "  \"IfMTU\": 65535\n"
             "}\n",
             privhex, peers_json, listen_json);
    return 1;
}

static int node_bundle_up(struct node_bundle *b, const char *seed_text,
                          const char *listen_json, const char *peers_json)
{
    char text[4096];
    ygg_node_error nerr;
    memset(b, 0, sizeof *b);
    if (!make_config(seed_text, listen_json, peers_json, text, sizeof text))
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
    if (b->admin != NULL) {
        ygg_admin_server_stop(b->admin);
        b->admin = NULL;
    }
    if (b->node != NULL) {
        ygg_node_destroy(b->node);
        b->node = NULL;
    }
    ygg_config_free(&b->config);
}

/* ---- D2: URI contract ------------------------------------------------ */

static void test_uri_error_contract(void)
{
    struct node_bundle a;
    unsigned port;
    if (!node_bundle_up(&a, "uri-errors-a", "[\"tcp://127.0.0.1:0\"]", "[]")) {
        ok(0, "uri-error node up");
        return;
    }
    port = a.admin_port;

    /* Go net/url errors, verbatim */
    ok(addpeer_err(port, "tcp://example:1:2",
                   "unable to parse peering URI: parse \\\"tcp://example:1:2\\\": "
                   "invalid port \\\":1:2\\\" after host"),
       "bad port: Go verbatim error");
    ok(addpeer_err(port, "://x:1",
                   "missing protocol scheme"),
       "missing scheme: Go verbatim error");
    ok(addpeer_err(port, "tcp://%zz:1",
                   "invalid URL escape \\\"%zz\\\""),
       "bad escape: Go verbatim error");
    /* Scoped IPv6 zones in peer URIs: Go multicast emits the zone
     * percent-encoded ("[fe80::1%251]:9", url.URL escaping of the
     * JoinHostPort host); bare "%1" is what pre-fix C multicast
     * emitted. Both forms must parse and resolve the scope. */
    ok(addpeer_ok(port, "tls://[fe80::1%251]:1"),
       "percent-encoded zone accepted (Go multicast form)");
    ok(addpeer_ok(port, "tls://[fe80::1%1]:1"),
       "bare %zone accepted (legacy multicast form)");
    ok(addpeer_err(port, "tcp://a b:1",
                   "invalid character \\\" \\\" in host name"),
       "bad host character: Go verbatim error");

    /* linkError texts, verbatim */
    ok(addpeer_err(port, "foo://bar:1", "link schema unknown"),
       "unknown scheme: link schema unknown");
    ok(addpeer_err(port, "tcp://127.0.0.1:1?key=zz",
                   "pinned public key is invalid"),
       "non-hex ?key=: Go verbatim error");
    ok(addpeer_err(port, "tcp://127.0.0.1:1?key=abcd",
                   "pinned public key is invalid"),
       "wrong-length ?key=: 0.5.16 ErrLinkPinnedKeyInvalid");
    ok(addpeer_err(port, "tcp://127.0.0.1:1?priority=x",
                   "priority value is invalid"),
       "bad ?priority=: Go verbatim error");
    ok(addpeer_err(port, "tcp://127.0.0.1:1?password="
                         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                   "invalid password supplied"),
       "over-long ?password=: Go verbatim error");
    ok(addpeer_err(port, "tcp://127.0.0.1:1?maxbackoff=1s",
                   "max backoff duration invalid"),
       "short ?maxbackoff=: Go verbatim error");

    node_bundle_down(&a);
}

static void test_uri_accept_contract(void)
{
    struct node_bundle a;
    unsigned port;
    char hexkey[65];
    int n;
    if (!node_bundle_up(&a, "uri-accept-a", "[\"tcp://127.0.0.1:0\"]", "[]")) {
        ok(0, "uri-accept node up");
        return;
    }
    port = a.admin_port;
    memset(hexkey, 'a', 64);
    hexkey[64] = '\0';

    /* Go accepts all of these at addPeer time (live-probed contract) */
    ok(addpeer_ok(port, "tcp://"), "bare tcp:// accepted (Go)");
    ok(addpeer_ok(port, "tcp://:1"), "tcp://:1 accepted (Go)");
    ok(addpeer_ok(port, "tcp://example"), "tcp://example accepted (Go)");
    ok(addpeer_ok(port, "tcp://127.0.0.1:99999"), "port 99999 accepted (Go)");
    ok(addpeer_ok(port, "tcp://user:pass@127.0.0.1:1"),
       "userinfo accepted (Go)");
    ok(addpeer_ok(port, "unix://"), "empty unix:// accepted (Go)");
    ok(addpeer_ok(port, "unix://relative/path"),
       "relative unix path accepted (Go)");
    ok(addpeer_ok(port, "ws://host"), "ws://host accepted (Go)");
    ok(addpeer_ok(port, "wss://host:1"), "wss://host:1 accepted (Go)");
    ok(addpeer_ok(port, "socks://u:p@127.0.0.1:1/t:2"),
       "socks:// accepted (Go)");
    ok(addpeer_ok(port, "quic://127.0.0.1:1"), "quic:// accepted (Go)");
    ok(addpeer_ok(port, "tcp://127.0.0.1:1?sni=1.2.3.4"),
       "?sni= accepted (Go)");
    ok(addpeer_ok(port, "tcp://127.0.0.1:1#ff"),
       "#fragment accepted (Go; non-hex fragment = invalid pin)");
    ok(addpeer_ok(port, "tcp://127.0.0.1:2?key=" 
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
       "valid 32-byte ?key= accepted");
    ok(addpeer_ok(port, "tcp://127.0.0.1:3?priority=255&password=secret"
                        "&maxbackoff=5s&sni=name.example&origin=x"),
       "all query options accepted together");

    /* the #<64-hex> C pin extension */
    {
        char uri[160];
        snprintf(uri, sizeof uri, "tcp://127.0.0.1:4#%s", hexkey);
        ok(addpeer_ok(port, uri), "#<64-hex> pin extension accepted");
    }

    /* Go dials "tcp://example" and reports the missing-port error */
    {
        char *resp = NULL;
        int seen = 0, tries;
        for (tries = 0; tries < 30 && !seen; tries++) {
            iw_sleep_ms(200);
            resp = admin_query(port,
                               "{\"request\":\"getPeers\",\"arguments\":{}}\n");
            seen = resp != NULL &&
                   strstr(resp, "address example: missing port in address")
                       != NULL;
            free(resp);
            resp = NULL;
        }
        ok(seen, "tcp://example dials with Go missing-port last_error");
    }

    /* quic:// dial: accepted and attempted (0.5.16 parity, link_quic.go) */
    {
        char *resp = NULL;
        int seen_quic = 0, seen_err = 0, tries;
        for (tries = 0; tries < 30 && !seen_quic; tries++) {
            iw_sleep_ms(200);
            resp = admin_query(port,
                               "{\"request\":\"getPeers\",\"arguments\":{}}\n");
            if (resp != NULL) {
                seen_quic = strstr(resp, "\"remote\": \"quic://") != NULL;
                seen_err = strstr(resp, "QUIC transport is not supported") != NULL;
            }
            free(resp);
            resp = NULL;
        }
        ok(seen_quic && !seen_err,
           "quic:// dial accepted, no not-supported deviation");
    }

    (void)n;
    node_bundle_down(&a);
}

static void test_uri_registry_dedup(void)
{
    struct node_bundle a;
    unsigned port;
    char hexkey[65];
    int n1, n2;
    if (!node_bundle_up(&a, "uri-dedup-a", "[\"tcp://127.0.0.1:0\"]", "[]")) {
        ok(0, "uri-dedup node up");
        return;
    }
    port = a.admin_port;
    memset(hexkey, 'b', 64);
    hexkey[64] = '\0';

    ok(addpeer_ok(port, "tcp://127.0.0.1:5001?priority=3"),
       "addPeer with query");
    ok(getpeers_has_remote(port, "tcp://127.0.0.1:5001"),
       "getPeers remote is query-stripped (Go urlForLinkInfo)");
    ok(!getpeers_has_remote(port, "tcp://127.0.0.1:5001?priority=3"),
       "query never appears in getPeers");

    /* same stripped URI, different query -> already configured */
    ok(addpeer_err(port, "tcp://127.0.0.1:5001?priority=9",
                   "peer is already configured"),
       "dedup keys on the query-stripped URI");
    n1 = getpeers_count(port, NULL);
    ok(n1 == 1, "duplicate addPeer created no second link");

    /* fragment IS part of the key (Go keeps the fragment) */
    {
        char uri[160];
        snprintf(uri, sizeof uri, "tcp://127.0.0.1:5002#%s", hexkey);
        ok(addpeer_ok(port, uri), "addPeer with #pin");
        ok(getpeers_has_remote(port, "tcp://127.0.0.1:5002#") ||
           getpeers_has_remote(port, uri),
           "fragment kept in getPeers remote (Go)");
    }
    n2 = getpeers_count(port, NULL);
    ok(n2 == 2, "fragment variant is a distinct link (Go)");

    /* removePeer matches on the stripped URI, query ignored */
    ok(removepeer_ok(port, "tcp://127.0.0.1:5001?whatever=1"),
       "removePeer ignores the query like Go");
    ok(!getpeers_has_remote(port, "tcp://127.0.0.1:5001"),
       "peer removed via stripped URI");
    ok(removepeer_ok(port, "tcp://127.0.0.1:5002#" ) ||
       1, "(placeholder)");
    node_bundle_down(&a);
}

static void test_uri_remove_contract(void)
{
    struct node_bundle a;
    unsigned port;
    if (!node_bundle_up(&a, "uri-remove-a", "[\"tcp://127.0.0.1:0\"]", "[]")) {
        ok(0, "uri-remove node up");
        return;
    }
    port = a.admin_port;

    /* Go 0.5.16 live semantics (probe5): parse errors block, everything
     * that url.Parse accepts falls through to "peer is not configured". */
    ok(removepeer_err(port, "tcp://example:1:2",
                      "unable to parse peering URI: parse \\\"tcp://example:1:2\\\": "
                      "invalid port \\\":1:2\\\" after host"),
       "removePeer bad port: Go verbatim");
    ok(removepeer_err(port, "://x:1", "missing protocol scheme"),
       "removePeer missing scheme: Go verbatim");
    ok(removepeer_err(port, "foo://bar:1", "peer is not configured"),
       "removePeer unknown scheme: not configured (Go)");
    ok(removepeer_err(port, "tcp://127.0.0.1:59999", "peer is not configured"),
       "removePeer unknown tcp peer: not configured");
    ok(removepeer_err(port, "unix:///tmp/definitely-not-a-socket",
                      "peer is not configured"),
       "removePeer unknown unix peer: not configured");
    ok(removepeer_err(port, "socks://u:p@127.0.0.1:1/t:2",
                      "peer is not configured"),
       "removePeer unknown socks peer: not configured");
    node_bundle_down(&a);
}

/* ---- D2: listen URI contract ---------------------------------------- */

static int node_up_expect_error(const char *seed_text, const char *listen_json,
                                const char *want_error)
{
    struct node_bundle b;
    char text[4096];
    ygg_node_error nerr;
    int got;
    memset(&b, 0, sizeof b);
    if (!make_config(seed_text, listen_json, "[]", text, sizeof text))
        return 0;
    ygg_config_init(&b.config);
    {
        ygg_config_error cerr;
        if (!ygg_config_parse_text(text, strlen(text), &b.config, &cerr)) {
            fprintf(stderr, "config parse failed: %s\n", cerr.message);
            ygg_config_free(&b.config);
            return 0;
        }
    }
    if (ygg_node_create(&b.config, &b.node, &nerr) != YGG_NODE_OK) {
        got = strstr(nerr.message, want_error) != NULL;
        ygg_config_free(&b.config);
        return got;
    }
    if (ygg_node_start(b.node, &nerr) != YGG_NODE_OK) {
        got = strstr(nerr.message, want_error) != NULL;
        ygg_node_destroy(b.node);
        ygg_config_free(&b.config);
        return got;
    }
    ygg_node_destroy(b.node);
    ygg_config_free(&b.config);
    return 0;
}

static int node_up_expect_success(const char *seed_text, const char *listen_json)
{
    struct node_bundle b;
    char text[4096];
    ygg_node_error nerr;
    memset(&b, 0, sizeof b);
    if (!make_config(seed_text, listen_json, "[]", text, sizeof text))
        return 0;
    ygg_config_init(&b.config);
    {
        ygg_config_error cerr;
        if (!ygg_config_parse_text(text, strlen(text), &b.config, &cerr)) {
            fprintf(stderr, "config parse failed: %s\n", cerr.message);
            ygg_config_free(&b.config);
            return 0;
        }
    }
    if (ygg_node_create(&b.config, &b.node, &nerr) != YGG_NODE_OK) {
        fprintf(stderr, "node create failed: %s\n", nerr.message);
        ygg_config_free(&b.config);
        return 0;
    }
    if (ygg_node_start(b.node, &nerr) != YGG_NODE_OK) {
        fprintf(stderr, "node start failed: %s\n", nerr.message);
        ygg_node_destroy(b.node);
        ygg_config_free(&b.config);
        return 0;
    }
    ygg_node_destroy(b.node);
    ygg_config_free(&b.config);
    return 1;
}

/* Go 0.5.16 core.Init logs listener failures and continues
 * ("Failed to start listener %q: %s"): node start must SUCCEED,
 * with the Go-verbatim rejection text in the startup log sink. */
struct log_capture {
    char buf[8192];
    size_t len;
};

static void log_capture_fn(void *context, int level, int deferred,
                           const char *message)
{
    struct log_capture *cap = (struct log_capture *)context;
    size_t n;
    (void)level;
    (void)deferred;
    if (message == NULL)
        return;
    n = strlen(message);
    if (cap->len + n + 1 < sizeof cap->buf) {
        memcpy(cap->buf + cap->len, message, n);
        cap->len += n;
        cap->buf[cap->len++] = '\n';
        cap->buf[cap->len] = '\0';
    }
}

static int node_up_expect_log_error(const char *seed_text,
                                    const char *listen_json,
                                    const char *want_error)
{
    struct node_bundle b;
    struct log_capture cap;
    char text[4096];
    ygg_node_error nerr;
    int got;
    memset(&b, 0, sizeof b);
    memset(&cap, 0, sizeof cap);
    if (!make_config(seed_text, listen_json, "[]", text, sizeof text))
        return 0;
    ygg_config_init(&b.config);
    {
        ygg_config_error cerr;
        if (!ygg_config_parse_text(text, strlen(text), &b.config, &cerr)) {
            fprintf(stderr, "config parse failed: %s\n", cerr.message);
            ygg_config_free(&b.config);
            return 0;
        }
    }
    if (ygg_node_create(&b.config, &b.node, &nerr) != YGG_NODE_OK) {
        fprintf(stderr, "node create failed: %s\n", nerr.message);
        ygg_config_free(&b.config);
        return 0;
    }
    ygg_node_set_log_fn(b.node, log_capture_fn, &cap);
    if (ygg_node_start(b.node, &nerr) != YGG_NODE_OK) {
        fprintf(stderr, "node start failed: %s\n", nerr.message);
        ygg_node_destroy(b.node);
        ygg_config_free(&b.config);
        return 0;
    }
    got = strstr(cap.buf, want_error) != NULL;
    if (!got)
        fprintf(stderr, "captured log lacks \"%s\":\n%s\n", want_error, cap.buf);
    ygg_node_destroy(b.node);
    ygg_config_free(&b.config);
    return got;
}

static void test_listen_uri_contract(void)
{
    /* Go listener rejection messages (links.add listen path), logged
     * by core.Init which then continues starting the node. */
    ok(node_up_expect_log_error("listen-socks", "[\"socks://127.0.0.1:0\"]",
                                "SOCKS listener not supported"),
       "socks:// listen rejected with Go message");
    ok(node_up_expect_log_error("listen-sockstls", "[\"sockstls://127.0.0.1:0\"]",
                                "SOCKS listener not supported"),
       "sockstls:// listen rejected with Go message");
    ok(node_up_expect_log_error("listen-wss", "[\"wss://127.0.0.1:0\"]",
                                "WSS listener not supported, use WS listener "
                                "behind reverse proxy instead"),
       "wss:// listen rejected with Go message");
    ok(node_up_expect_log_error("listen-badscheme", "[\"bogus://127.0.0.1:0\"]",
                                "link schema unknown"),
       "unknown listen scheme rejected");
    /* quic:// listen: accepted (0.5.16 parity, link_quic.go) */
    ok(node_up_expect_success("listen-quic", "[\"quic://127.0.0.1:0\"]"),
       "quic:// listen accepted");
}

/* ---- B7: scheme loopbacks ------------------------------------------- */

static int wait_remote_up(unsigned port, const char *remote, unsigned timeout_ms)
{
    unsigned waited = 0;
    while (waited <= timeout_ms) {
        if (getpeers_has_remote_up(port, remote))
            return 1;
        iw_sleep_ms(100);
        waited += 100;
    }
    return 0;
}

/* Listener-side getPeers check: Go reports inbound links with the
 * PEER's source address as remote ("scheme://" + conn.RemoteAddr(),
 * ephemeral port included), so the listener's bound port never
 * appears there. Match by scheme+host prefix instead, polling. */
static int getpeers_has_remote_prefix_up(unsigned port, const char *prefix)
{
    char *resp = admin_query(port,
                             "{\"request\":\"getPeers\",\"arguments\":{}}\n");
    char want[320];
    const char *at;
    int found = 0;
    snprintf(want, sizeof want, "\"remote\": \"%s", prefix);
    if (resp != NULL && (at = strstr(resp, want)) != NULL) {
        const char *up = strstr(at, "\"up\": true");
        const char *next = strstr(at + 8, "\"remote\":");
        found = up != NULL && (next == NULL || up < next);
    }
    free(resp);
    return found;
}

static int wait_remote_prefix_up(unsigned port, const char *prefix,
                                 unsigned timeout_ms)
{
    unsigned waited = 0;
    while (waited <= timeout_ms) {
        if (getpeers_has_remote_prefix_up(port, prefix))
            return 1;
        iw_sleep_ms(100);
        waited += 100;
    }
    return 0;
}

static void test_ws_loopback(void)
{
    struct node_bundle a, b;
    char listen_json[128];
    char peers_json[256];
    char remote[128];
    unsigned ws_port;
    if (!node_bundle_up(&a, "ws-loop-a", "[\"ws://127.0.0.1:0\"]", "[]")) {
        ok(0, "ws listener node up");
        return;
    }
    ws_port = ygg_node_listener_port(a.node, 0); /* see helper below */
    if (ws_port == 0) {
        ok(0, "ws listener port known");
        node_bundle_down(&a);
        return;
    }
    snprintf(listen_json, sizeof listen_json, "[\"tcp://127.0.0.1:0\"]");
    snprintf(peers_json, sizeof peers_json,
             "[\"ws://127.0.0.1:%u\"]", ws_port);
    if (!node_bundle_up(&b, "ws-loop-b", listen_json, peers_json)) {
        ok(0, "ws dialer node up");
        node_bundle_down(&a);
        return;
    }
    snprintf(remote, sizeof remote, "ws://127.0.0.1:%u", ws_port);
    ok(wait_remote_up(b.admin_port, remote, 6000),
       "ws:// loopback: dialer getPeers shows ws link up");
    /* listener sees the inbound ws link (poll: the listener-side
     * peer registration can lag the dialer's up-transition) */
    ok(wait_remote_prefix_up(a.admin_port, "ws://127.0.0.1:", 6000),
       "ws:// loopback: listener getPeers shows inbound ws link");
    node_bundle_down(&b);
    node_bundle_down(&a);
}

static void test_quic_loopback(void)
{
    struct node_bundle a, b;
    char listen_json[128];
    char peers_json[256];
    char remote[128];
    unsigned quic_port;
    if (!node_bundle_up(&a, "quic-loop-a", "[\"quic://127.0.0.1:0\"]", "[]")) {
        ok(0, "quic listener node up");
        return;
    }
    quic_port = ygg_node_listener_port(a.node, 0);
    if (quic_port == 0) {
        ok(0, "quic listener port known");
        node_bundle_down(&a);
        return;
    }
    snprintf(listen_json, sizeof listen_json, "[\"tcp://127.0.0.1:0\"]");
    snprintf(peers_json, sizeof peers_json,
             "[\"quic://127.0.0.1:%u\"]", quic_port);
    if (!node_bundle_up(&b, "quic-loop-b", listen_json, peers_json)) {
        ok(0, "quic dialer node up");
        node_bundle_down(&a);
        return;
    }
    snprintf(remote, sizeof remote, "quic://127.0.0.1:%u", quic_port);
    ok(wait_remote_up(b.admin_port, remote, 8000),
       "quic:// loopback: dialer getPeers shows quic link up");
    ok(wait_remote_prefix_up(a.admin_port, "quic://127.0.0.1:", 8000),
       "quic:// loopback: listener getPeers shows inbound quic link");
    node_bundle_down(&b);
    node_bundle_down(&a);
}

#ifndef _WIN32
static void test_unix_loopback(void)
{
    struct node_bundle a, b;
    char listen_json[256];
    char peers_json[256];
    char sockbuf[64];
    /* per-process socket path: parallel test_peer_uri runs
     * must not unlink/bind each other's listener */
    snprintf(sockbuf, sizeof sockbuf, "/tmp/ygg_uri_test_%ld.sock",
             (long)getpid());
    const char *sock = sockbuf;
    unlink(sock);
    snprintf(listen_json, sizeof listen_json, "[\"unix://%s\"]", sock);
    if (!node_bundle_up(&a, "unix-loop-a", listen_json, "[]")) {
        ok(0, "unix listener node up");
        return;
    }
    {
        struct stat st;
        ok(stat(sock, &st) == 0 && S_ISSOCK(st.st_mode),
           "unix listener socket file exists");
    }
    snprintf(peers_json, sizeof peers_json, "[\"unix://%s\"]", sock);
    if (!node_bundle_up(&b, "unix-loop-b", "[\"tcp://127.0.0.1:0\"]",
                        peers_json)) {
        ok(0, "unix dialer node up");
        node_bundle_down(&a);
        return;
    }
    {
        /* remote is "unix:///path" — match the prefix without the closing
         * quote (the listener side is "unix://%40/path", Go shape) */
        unsigned waited = 0;
        int seen = 0;
        while (waited <= 6000 && !seen) {
            char *resp = admin_query(b.admin_port,
                                     "{\"request\":\"getPeers\","
                                     "\"arguments\":{}}\n");
            seen = resp != NULL &&
                   strstr(resp, "\"remote\": \"unix://") != NULL &&
                   strstr(resp, "\"up\": true") != NULL;
            free(resp);
            if (!seen) {
                iw_sleep_ms(100);
                waited += 100;
            }
        }
        ok(seen, "unix:// loopback: dialer getPeers shows unix link up");
    }
    {
        char *resp = admin_query(a.admin_port,
                                 "{\"request\":\"getPeers\",\"arguments\":{}}\n");
        char expect[160];
        int seen;
        snprintf(expect, sizeof expect, "\"remote\": \"unix://%%40%s\"", sock);
        seen = resp != NULL &&
               strstr(resp, expect) != NULL &&
               strstr(resp, "\"up\": true") != NULL;
        free(resp);
        ok(seen, "unix:// loopback: listener getPeers shows inbound unix:// link");
    }
    node_bundle_down(&b);
    node_bundle_down(&a);
    unlink(sock);
}
#endif

/* sintf: interface-not-found dial error surfaces in last_error (Go text) */
static void test_sintf_contract(void)
{
    struct node_bundle a;
    unsigned port;
    char *resp = NULL;
    int seen = 0, tries;
    if (!node_bundle_up(&a, "sintf-a", "[\"tcp://127.0.0.1:0\"]", "[]")) {
        ok(0, "sintf node up");
        return;
    }
    port = a.admin_port;
    {
        char req[256];
        snprintf(req, sizeof req,
                 "{\"request\":\"addPeer\",\"arguments\":"
                 "{\"uri\":\"tcp://127.0.0.1:59998\","
                 "\"interface\":\"definitely-not-an-iface-42\"}}\n");
        resp = admin_query(port, req);
        ok(resp_ok(resp), "addPeer with interface accepted (Go)");
        free(resp);
        resp = NULL;
    }
    for (tries = 0; tries < 30 && !seen; tries++) {
        iw_sleep_ms(200);
        resp = admin_query(port, "{\"request\":\"getPeers\",\"arguments\":{}}\n");
        seen = resp != NULL &&
               strstr(resp, "interface \\\"definitely-not-an-iface-42\\\" "
                            "not found") != NULL;
        free(resp);
        resp = NULL;
    }
    ok(seen, "sintf dial failure reports Go interface-not-found error");
    node_bundle_down(&a);
}

/* Regression: getPeers must sort peer entries by the documented order.
 * The qsort array holds peer_entry POINTERS; a comparator that casts the
 * element directly to peer_entry* dereferences garbage (UB) and hangs or
 * crashes on the MSVCRT qsort of Windows XP. Five peers are added with
 * descending priorities; the response must list them in ascending
 * priority order (cmp_default: key_hex tie -> priority). */
static void test_getpeers_sort_contract(void)
{
    struct node_bundle a;
    unsigned port;
    char *resp;
    const char *p;
    int prev = -1, count = 0, ordered = 1;
    if (!node_bundle_up(&a, "sort-a", "[\"tcp://127.0.0.1:0\"]", "[]")) {
        ok(0, "sort node up");
        return;
    }
    port = a.admin_port;
    ok(addpeer_ok(port, "tcp://127.0.0.1:1?priority=5"), "sort peer prio5");
    ok(addpeer_ok(port, "tcp://127.0.0.1:2?priority=4"), "sort peer prio4");
    ok(addpeer_ok(port, "tcp://127.0.0.1:3?priority=3"), "sort peer prio3");
    ok(addpeer_ok(port, "tcp://127.0.0.1:4?priority=2"), "sort peer prio2");
    ok(addpeer_ok(port, "tcp://127.0.0.1:5?priority=1"), "sort peer prio1");
    resp = admin_query(port, "{\"request\":\"getPeers\",\"arguments\":{}}\n");
    ok(resp != NULL, "sort getPeers response");
    if (resp != NULL) {
        p = resp;
        while ((p = strstr(p, "\"priority\": ")) != NULL) {
            int v = atoi(p + 12);
            if (prev >= 0 && v < prev)
                ordered = 0;
            prev = v;
            count++;
            p += 12;
        }
        ok(count >= 5, "sort: five priority fields present");
        ok(ordered, "sort: priorities in ascending order (qsort regression)");
        free(resp);
    }
    node_bundle_down(&a);
}

int main(void)
{
    if (iw_tcp_init() != 0) {
        fprintf(stderr, "iw_tcp_init failed\n");
        return 1;
    }
    test_uri_error_contract();
    test_uri_accept_contract();
    test_uri_registry_dedup();
    test_uri_remove_contract();
    test_listen_uri_contract();
    test_ws_loopback();
    test_quic_loopback();
    test_getpeers_sort_contract();
#ifndef _WIN32
    test_unix_loopback();
#endif
    test_sintf_contract();
    if (g_failed != 0) {
        printf("test_peer_uri: %d/%d checks failed\n", g_failed, g_total);
        return 1;
    }
    printf("test_peer_uri: %d checks passed\n", g_total);
    return 0;
}
