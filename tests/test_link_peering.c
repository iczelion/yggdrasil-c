/* tests/test_link_peering.c — node-level peering loopback harness (B7).
 *
 * Boots two complete ygg_node instances in-process over 127.0.0.1 and
 * asserts the link handshake completes and registers the peer key for
 * every peering scheme:
 *   1. tcp://   — the documented C deviation (raw TCP + link handshake).
 *   2. tls://   — the Go scheme, served by our own TLS 1.3 engine
 *                 (ed25519 cert, x25519 key share, ?sni= support).
 *   3. scheme guard — a tcp:// dialer against a tls:// listener must
 *                 NOT complete the link handshake.
 * The observable is the admin getPeers registry: the peer key appears
 * there only after a successful link handshake (link_set_up / accept
 * registration), so key presence == link established.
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

static int make_config(const char *seed_text, const char *listen_scheme,
                       unsigned listen_port, const char *peers_json,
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
             "  \"Listen\": [\"%s://127.0.0.1:%u\"],\n"
             "  \"MulticastInterfaces\": [],\n"
             "  \"AllowedPublicKeys\": [],\n"
             "  \"GroupPassword\": \"\",\n"
             "  \"NodeInfo\": {},\n"
             "  \"NodeInfoPrivacy\": true,\n"
             "  \"AdminListen\": \"tcp://127.0.0.1:0\",\n"
             "  \"IfName\": \"none\",\n"
             "  \"IfMTU\": 65535\n"
             "}\n",
             privhex, peers_json, listen_scheme, listen_port);
    return 1;
}

static char *admin_query(unsigned port, const char *request_text)
{
    iw_conn *conn = NULL;
    char *buf = (char *)malloc(65536);
    size_t used = 0, rlen = strlen(request_text);
    if (buf == NULL)
        return NULL;
    if (iw_tcp_connect(0x7f000001u, (uint16_t)port, &conn) != 0) {
        free(buf);
        return NULL;
    }
    if (conn->ops->write(conn, request_text, (int)rlen) != (int)rlen) {
        conn->ops->destroy(conn);
        free(buf);
        return NULL;
    }
    conn->ops->set_recv_timeout(conn, 3000);
    for (;;) {
        int n = conn->ops->read(conn, buf + used, 65535 - used);
        if (n <= 0)
            break;
        used += (size_t)n;
    }
    conn->ops->destroy(conn);
    buf[used] = '\0';
    return buf;
}

static int getpeers_up_with_key(unsigned port, const char *key_hex)
{
    char want[96];
    char *resp = admin_query(port,
        "{\"request\":\"getPeers\",\"arguments\":{}}\n");
    int found;
    snprintf(want, sizeof want, "\"key\": \"%s\"", key_hex);
    /* Each harness node has exactly one link entry, so key + up in the
     * same response unambiguously means that link is established. */
    found = resp != NULL && strstr(resp, want) != NULL &&
            strstr(resp, "\"up\": true") != NULL;
    free(resp);
    return found;
}

static int getpeers_any_up(unsigned port)
{
    char *resp = admin_query(port,
        "{\"request\":\"getPeers\",\"arguments\":{}}\n");
    int found = resp != NULL && strstr(resp, "\"up\": true") != NULL;
    free(resp);
    return found;
}

struct node_bundle {
    ygg_config config;
    ygg_node *node;
    ygg_admin_server *admin;
    unsigned admin_port;
    char self_key_hex[65];
};

static int node_bundle_up(struct node_bundle *b, const char *seed_text,
                          const char *listen_scheme, unsigned listen_port,
                          const char *peers_json)
{
    char text[4096];
    ygg_node_error nerr;
    memset(b, 0, sizeof *b);
    if (!make_config(seed_text, listen_scheme, listen_port, peers_json,
                     text, sizeof text))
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

static int wait_for_peer_key(unsigned port, const char *key_hex,
                             unsigned timeout_ms)
{
    unsigned waited = 0;
    while (waited <= timeout_ms) {
        if (getpeers_up_with_key(port, key_hex))
            return 1;
        iw_sleep_ms(100);
        waited += 100;
    }
    return 0;
}

static int wait_for_any_up(unsigned port, unsigned timeout_ms)
{
    unsigned waited = 0;
    while (waited <= timeout_ms) {
        if (getpeers_any_up(port))
            return 1;
        iw_sleep_ms(100);
        waited += 100;
    }
    return 0;
}

static void run_scheme_case(const char *label, const char *scheme,
                            unsigned port, const char *dialer_extra_query)
{
    struct node_bundle a, b;
    char peers[512];
    char name[128];
    char key_a[65];
    snprintf(peers, sizeof peers,
             "[\"%s://127.0.0.1:%u?key=%%s%s\"]",
             scheme, port, dialer_extra_query);
    /* fill in A's pin after A is up */
    if (!node_bundle_up(&a, "peering-loopback-a", scheme, port, "[]")) {
        ok(0, "listener node up");
        return;
    }
    {
        char filled[512];
        snprintf(filled, sizeof filled, peers, a.self_key_hex);
        if (!node_bundle_up(&b, "peering-loopback-b", "tcp", 0, filled)) {
            ok(0, "dialer node up");
            node_bundle_down(&a);
            return;
        }
    }
    snprintf(name, sizeof name, "%s link up: dialer getPeers shows listener key",
             label);
    ok(wait_for_peer_key(b.admin_port, a.self_key_hex, 6000), name);
    snprintf(name, sizeof name, "%s link up: listener getPeers shows dialer key",
             label);
    ok(wait_for_peer_key(a.admin_port, b.self_key_hex, 6000), name);
    node_bundle_down(&b);
    node_bundle_down(&a);
    (void)key_a;
}

static void test_tcp_loopback(void)
{
    run_scheme_case("tcp", "tcp", 47321, "");
}

static void test_tls_loopback(void)
{
    run_scheme_case("tls", "tls", 47322, "&sni=loopback.test");
}

static void test_scheme_guard(void)
{
    struct node_bundle a, b;
    char peers[512];
    if (!node_bundle_up(&a, "peering-guard-a", "tls", 47323, "[]")) {
        ok(0, "guard listener node up");
        return;
    }
    snprintf(peers, sizeof peers,
             "[\"tcp://127.0.0.1:47323?key=%s\"]", a.self_key_hex);
    if (!node_bundle_up(&b, "peering-guard-b", "tcp", 0, peers)) {
        ok(0, "guard dialer node up");
        node_bundle_down(&a);
        return;
    }
    /* tcp:// into a tls:// listener must never complete the handshake. */
    ok(!wait_for_any_up(b.admin_port, 2500),
       "scheme guard: tcp dial into tls listener stays down");
    node_bundle_down(&b);
    node_bundle_down(&a);
}

/* ---- 0.5.16 behaviour tests ---- */

static int admin_addpeer(unsigned port, const char *uri)
{
    char req[1024];
    char *resp;
    int ok;
    snprintf(req, sizeof req,
             "{\"request\":\"addPeer\",\"arguments\":{\"uri\":\"%s\"}}\n",
             uri);
    resp = admin_query(port, req);
    ok = resp != NULL && strstr(resp, "\"status\": \"error\"") == NULL;
    free(resp);
    return ok;
}

static int admin_addpeer_error(unsigned port, const char *uri,
                               const char *want_substring)
{
    char req[1024];
    char *resp;
    int found;
    snprintf(req, sizeof req,
             "{\"request\":\"addPeer\",\"arguments\":{\"uri\":\"%s\"}}\n",
             uri);
    resp = admin_query(port, req);
    found = resp != NULL && strstr(resp, "\"status\": \"error\"") != NULL &&
            strstr(resp, want_substring) != NULL;
    if (!found && resp != NULL)
        fprintf(stderr, "addPeer(%s) response: %s\n", uri, resp);
    free(resp);
    return found;
}

static int admin_removepeer(unsigned port, const char *uri)
{
    char req[1024];
    char *resp;
    int ok;
    snprintf(req, sizeof req,
             "{\"request\":\"removePeer\",\"arguments\":{\"uri\":\"%s\"}}\n",
             uri);
    resp = admin_query(port, req);
    ok = resp != NULL && strstr(resp, "\"status\": \"error\"") == NULL;
    free(resp);
    return ok;
}

/* 0.5.16 (a4dcd44): pinned keys must be exactly 32 bytes; a wrong-length
 * ?key= is rejected instead of creating a dead link entry. */
static void test_bad_pin_rejected(void)
{
    struct node_bundle a;
    if (!node_bundle_up(&a, "pin-guard-a", "tcp", 47324, "[]")) {
        ok(0, "pin-guard node up");
        return;
    }
    ok(admin_addpeer_error(a.admin_port,
                           "tcp://127.0.0.1:47399?key=abcd",
                           "pinned public key is invalid"),
       "wrong-length ?key= pin rejected with Go error text");
    ok(admin_addpeer_error(a.admin_port,
                           "tcp://127.0.0.1:47399?key=zz",
                           "pinned public key is invalid"),
       "non-hex ?key= pin rejected with Go error text");
    ok(admin_addpeer(a.admin_port, "tcp://127.0.0.1:47325"),
       "plain addPeer still accepted");
    node_bundle_down(&a);
}

/* 0.5.16: adding an already-configured peer kicks the existing link and
 * reports "peer is already configured". */
static void test_duplicate_add_peer(void)
{
    struct node_bundle a;
    if (!node_bundle_up(&a, "dup-add-a", "tcp", 47326, "[]")) {
        ok(0, "dup-add node up");
        return;
    }
    ok(admin_addpeer(a.admin_port, "tcp://127.0.0.1:47327"),
       "first addPeer accepted");
    ok(admin_addpeer_error(a.admin_port, "tcp://127.0.0.1:47327",
                           "already configured"),
       "duplicate addPeer reports 'peer is already configured'");
    node_bundle_down(&a);
}

/* 0.5.16: SetPeersCallback — immediate report on install, 0 -> 1 -> 0
 * as a peer connects and disconnects. */
static int g_cb_calls = 0;
static int g_cb_last = -1;
static void peers_cb(void *ctx, int peers)
{
    (void)ctx;
    g_cb_calls++;
    g_cb_last = peers;
}

static void test_peers_callback(void)
{
    struct node_bundle a, b;
    char peers[512];
    char filled[512];
    if (!node_bundle_up(&a, "cb-a", "tcp", 47328, "[]")) {
        ok(0, "callback listener node up");
        return;
    }
    g_cb_calls = 0;
    g_cb_last = -1;
    ygg_node_set_peers_callback(a.node, peers_cb, NULL);
    ok(g_cb_calls == 1 && g_cb_last == 0,
       "SetPeersCallback reports current count (0) immediately");
    if (!node_bundle_up(&b, "cb-b", "tcp", 0, "[]")) {
        ok(0, "callback dialer node up");
        node_bundle_down(&a);
        return;
    }
    snprintf(peers, sizeof peers, "[\"tcp://127.0.0.1:47328?key=%s\"]",
             a.self_key_hex);
    snprintf(filled, sizeof filled, "%s", peers);
    /* add the peer at runtime so the count change is observed */
    ok(admin_addpeer(b.admin_port, "tcp://127.0.0.1:47328"),
       "callback: dialer adds listener peer");
    {
        unsigned waited = 0;
        while (waited < 6000 && g_cb_last != 1) {
            iw_sleep_ms(100);
            waited += 100;
        }
    }
    ok(g_cb_last == 1, "peers callback fires with 1 when peer connects");
    node_bundle_down(&b);
    {
        unsigned waited = 0;
        while (waited < 6000 && g_cb_last != 0) {
            iw_sleep_ms(100);
            waited += 100;
        }
    }
    ok(g_cb_last == 0, "peers callback fires with 0 when peer disconnects");
    node_bundle_down(&a);
}

/* 0.5.16: removePeer only removes configured (persistent) peers; an
 * incoming connection reports "peer is not configured". */
static void test_remove_semantics(void)
{
    struct node_bundle a, b;
    char req[1024];
    char *resp;
    char inbound_uri[256];
    size_t i;
    if (!node_bundle_up(&a, "rm-a", "tcp", 47329, "[]")) {
        ok(0, "remove-semantics listener node up");
        return;
    }
    if (!node_bundle_up(&b, "rm-b", "tcp", 0, "[]")) {
        ok(0, "remove-semantics dialer node up");
        node_bundle_down(&a);
        return;
    }
    ok(admin_addpeer(b.admin_port, "tcp://127.0.0.1:47329"),
       "remove-semantics: dialer adds listener");
    ok(wait_for_peer_key(b.admin_port, a.self_key_hex, 6000),
       "remove-semantics: link established");
    /* find A's inbound entry uri in A's getPeers */
    inbound_uri[0] = '\0';
    resp = admin_query(a.admin_port,
                       "{\"request\":\"getPeers\",\"arguments\":{}}\n");
    if (resp != NULL) {
        const char *p = strstr(resp, "\"inbound\": true");
        if (p != NULL) {
            const char *u = strstr(resp, "\"remote\": \"");
            if (u != NULL) {
                u += strlen("\"remote\": \"");
                i = 0;
                while (*u != '\0' && *u != '\"' && i < sizeof inbound_uri - 1)
                    inbound_uri[i++] = *u++;
                inbound_uri[i] = '\0';
            }
        }
        free(resp);
    }
    ok(inbound_uri[0] != '\0', "inbound connection visible in getPeers");
    if (inbound_uri[0] != '\0') {
        snprintf(req, sizeof req,
                 "{\"request\":\"removePeer\",\"arguments\":{\"uri\":\"%s\"}}\n",
                 inbound_uri);
        resp = admin_query(a.admin_port, req);
        ok(resp != NULL && strstr(resp, "not configured") != NULL,
           "removePeer on incoming connection -> 'peer is not configured'");
        free(resp);
    }
    ok(admin_removepeer(b.admin_port, "tcp://127.0.0.1:47329"),
       "removePeer on configured peer succeeds");
    node_bundle_down(&b);
    node_bundle_down(&a);
}

int main(void)
{
    if (iw_tcp_init() != 0) {
        fprintf(stderr, "iw_tcp_init failed\n");
        return 1;
    }
    test_tcp_loopback();
    test_tls_loopback();
    test_scheme_guard();
    test_bad_pin_rejected();
    test_duplicate_add_peer();
    test_peers_callback();
    test_remove_semantics();
    if (g_failed != 0) {
        printf("test_link_peering: %d/%d checks failed\n", g_failed, g_total);
        return 1;
    }
    printf("test_link_peering: %d checks passed\n", g_total);
    return 0;
}
