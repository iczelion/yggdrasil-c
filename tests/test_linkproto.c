/* tests/test_linkproto.c — unit tests for the additional link transports
 * (gap 5): WebSocket client/server framing, SOCKS5 client handshake,
 * AF_UNIX sockets and per-interface source binding helpers. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#endif

#include "yggdrasil/linkproto.h"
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

static int conn_write_all(iw_conn *c, const void *buf, size_t len)
{
    return c->ops->write(c, buf, len) == (int)len ? 0 : -1;
}

/* Background accept helper: the client side of a WebSocket upgrade blocks
 * until the server completes the HTTP exchange, so the listener accept
 * must run concurrently. */
typedef struct ws_accept_ctx {
    ygg_ws_listener *l;
    iw_conn *server;
    int rc;
} ws_accept_ctx;

#ifdef _WIN32
static DWORD WINAPI ws_accept_thread(LPVOID arg)
#else
static void *ws_accept_thread(void *arg)
#endif
{
    ws_accept_ctx *ctx = (ws_accept_ctx *)arg;
    int waited;
    ctx->rc = 0;
    for (waited = 0; waited < 60; waited++) {
        int rc = ygg_ws_listener_accept(ctx->l, &ctx->server, 100);
        if (rc == 1) {
            ctx->rc = 1;
            break;
        }
        if (rc < 0)
            break;
    }
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

/* Read until needle appears or timeout/EOF; result NUL-terminated. */
static int conn_read_until(iw_conn *c, const char *needle, char *buf,
                           size_t cap, uint64_t timeout_ms)
{
    size_t used = 0;
    c->ops->set_recv_timeout(c, timeout_ms);
    for (;;) {
        int n;
        if (used + 1 >= cap)
            return 0;
        n = c->ops->read(c, buf + used, cap - used - 1);
        if (n <= 0)
            return 0;
        used += (size_t)n;
        buf[used] = '\0';
        if (strstr(buf, needle) != NULL)
            return 1;
    }
}

/* ---- WebSocket loopback: client ↔ our own listener ---- */

static void test_ws_loopback(void)
{
    ygg_ws_listener *l = NULL;
    iw_conn *client_raw = NULL, *client = NULL, *server = NULL;
    uint16_t port;
    char buf[512];
    int rc;
    const char *origins[1] = {"example.com"};
    ws_accept_ctx actx;
#ifdef _WIN32
    HANDLE th = NULL;
#else
    iw_thread *th = NULL;
#endif

    ok(ygg_ws_listen(0x7f000001u, 0, origins, 1, &l) == 0 && l != NULL,
       "ws listen on 127.0.0.1:0");
    if (l == NULL)
        return;
    port = ygg_ws_listener_port(l);
    ok(port != 0, "ws listener reports its port");

    memset(&actx, 0, sizeof actx);
    actx.l = l;
#ifdef _WIN32
    th = CreateThread(NULL, 0, ws_accept_thread, &actx, 0, NULL);
#else
    th = iw_thread_create(ws_accept_thread, &actx);
#endif
    ok(iw_tcp_connect(0x7f000001u, port, &client_raw) == 0,
       "ws raw tcp connect");
    if (client_raw == NULL) {
        ygg_ws_listener_close(l);
        return;
    }
    rc = ygg_ws_client(client_raw, "127.0.0.1", "/peer?x=1", &client);
    ok(rc == 0 && client != NULL, "ws client upgrade handshake");
#ifdef _WIN32
    if (th != NULL) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
#else
    if (th != NULL)
        iw_thread_join(th);
#endif
    server = actx.server;
    ok(actx.rc == 1 && server != NULL, "ws listener accept upgraded conn");
    if (client == NULL) {
        if (server != NULL)
            server->ops->destroy(server);
        ygg_ws_listener_close(l);
        return;
    }
    if (server != NULL) {
        /* client → server (masked binary frames) */
        ok(conn_write_all(client, "hello-ygg", 9) == 0, "ws client write");
        ok(conn_read_until(server, "hello-ygg", buf, sizeof buf, 3000),
           "ws server reads client message");
        /* server → client (unmasked) */
        ok(conn_write_all(server, "ygg-reply", 9) == 0, "ws server write");
        ok(conn_read_until(client, "ygg-reply", buf, sizeof buf, 3000),
           "ws client reads server message");
        /* large payload → extended length framing */
        {
            uint8_t big[70000];
            memset(big, 'A', sizeof big);
            big[0] = 'B';
            big[sizeof big - 1] = 'C';
            ok(conn_write_all(client, big, sizeof big) == 0,
               "ws client writes 70000-byte payload");
            {
                size_t got = 0;
                server->ops->set_recv_timeout(server, 3000);
                while (got < sizeof big) {
                    int n = server->ops->read(server, buf,
                                              sizeof buf < sizeof big - got ?
                                                  sizeof buf : sizeof big - got);
                    if (n <= 0)
                        break;
                    got += (size_t)n;
                }
                ok(got == sizeof big, "ws server reassembles 70000 bytes");
            }
        }
        /* peer address unwraps to the TCP remote */
        {
            int is_v6 = 0;
            uint8_t addr16[16];
            uint32_t scope = 0;
            uint16_t rport = 0;
            rc = ygg_ws_conn_peer_addr6(server, &is_v6, addr16, &scope, &rport);
            ok(rc == 0 && is_v6 == 0 && addr16[0] == 127 && addr16[1] == 0 &&
               addr16[2] == 0 && addr16[3] == 1,
               "ws conn peer addr is the TCP remote");
        }
        server->ops->destroy(server);
    }
    client->ops->destroy(client);
    ygg_ws_listener_close(l);
}

/* One raw-HTTP exchange against the listener: pump the accept loop in a
 * background thread while the client sends `request` and reads the reply. */
static void ws_raw_exchange(ygg_ws_listener *l, uint16_t port,
                            const char *request, char *reply, size_t replycap,
                            const char *name, const char *expect)
{
    ws_accept_ctx actx;
    iw_conn *c = NULL;
#ifdef _WIN32
    HANDLE th = NULL;
#else
    iw_thread *th = NULL;
#endif
    memset(&actx, 0, sizeof actx);
    actx.l = l;
#ifdef _WIN32
    th = CreateThread(NULL, 0, ws_accept_thread, &actx, 0, NULL);
#else
    th = iw_thread_create(ws_accept_thread, &actx);
#endif
    reply[0] = '\0';
    if (iw_tcp_connect(0x7f000001u, port, &c) == 0 && c != NULL) {
        (void)conn_write_all(c, request, strlen(request));
        (void)conn_read_until(c, "\r\n\r\n", reply, replycap, 3000);
        c->ops->destroy(c);
    }
#ifdef _WIN32
    if (th != NULL) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
#else
    if (th != NULL)
        iw_thread_join(th);
#endif
    if (actx.server != NULL)
        actx.server->ops->destroy(actx.server);
    ok(strstr(reply, expect) != NULL, name);
}

static void test_ws_health_and_rejections(void)
{
    ygg_ws_listener *l = NULL;
    uint16_t port;
    char buf[512];
    const char *origins[1] = {"example.com"};

    ok(ygg_ws_listen(0x7f000001u, 0, origins, 1, &l) == 0 && l != NULL,
       "ws listen (health/rejection cases)");
    if (l == NULL)
        return;
    port = ygg_ws_listener_port(l);

    /* /health answers 200 OK without upgrading */
    ws_raw_exchange(l, port,
                    "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                    buf, sizeof buf, "ws /health returns 200 OK", "200 OK");

    /* upgrade request without the ygg-ws subprotocol → 403 */
    ws_raw_exchange(l, port,
                    "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    "Sec-WebSocket-Version: 13\r\n\r\n",
                    buf, sizeof buf,
                    "ws upgrade without ygg-ws subprotocol is rejected (403)",
                    "403 Forbidden");

    /* upgrade request with a disallowed Origin → 403 */
    ws_raw_exchange(l, port,
                    "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    "Origin: http://evil.invalid\r\n"
                    "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    "Sec-WebSocket-Version: 13\r\n"
                    "Sec-WebSocket-Protocol: ygg-ws\r\n\r\n",
                    buf, sizeof buf,
                    "ws upgrade with disallowed Origin is rejected (403)",
                    "403 Forbidden");

    /* upgrade request with an allowed Origin → 101 (RFC accept key) */
    ws_raw_exchange(l, port,
                    "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    "Origin: http://example.com\r\n"
                    "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    "Sec-WebSocket-Version: 13\r\n"
                    "Sec-WebSocket-Protocol: ygg-ws\r\n\r\n",
                    buf, sizeof buf,
                    "ws upgrade with allowed Origin succeeds (101, RFC accept key)",
                    "101 Switching Protocols");
    ok(strstr(buf, "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") != NULL &&
       strstr(buf, "Sec-WebSocket-Protocol: ygg-ws") != NULL,
       "ws server sends RFC 6455 accept key and ygg-ws protocol");

    ygg_ws_listener_close(l);
}

/* ---- SOCKS5 client against an in-test fake proxy ---- */

typedef struct fake_socks_ctx {
    int listen_fd;
    uint16_t port;
    int got_userauth;
} fake_socks_ctx;

static int fake_socks_listen(fake_socks_ctx *ctx, uint16_t *port_out)
{
#ifdef _WIN32
    SOCKET fd;
#else
    int fd;
#endif
    struct sockaddr_in a;
    socklen_t alen;
    memset(ctx, 0, sizeof *ctx);
    fd = socket(AF_INET, SOCK_STREAM, 0);
#ifdef _WIN32
    if (fd == INVALID_SOCKET)
        return -1;
#else
    if (fd < 0)
        return -1;
#endif
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(0x7f000001u);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0 ||
        listen(fd, 4) != 0)
        return -1;
    alen = (socklen_t)sizeof a;
    getsockname(fd, (struct sockaddr *)&a, &alen);
    ctx->listen_fd = (int)fd;
    ctx->port = ntohs(a.sin_port);
    *port_out = ctx->port;
    return 0;
}

/* Minimal SOCKS5 server: no-auth, accepts CONNECT, replies success and
 * then echoes bytes until EOF. When expect_userauth is set, it demands
 * username/password (method 2) and accepts user "u" pass "p". */
static int fake_socks_serve(fake_socks_ctx *ctx, int expect_userauth)
{
    uint8_t buf[600];
#ifdef _WIN32
    SOCKET s = accept((SOCKET)ctx->listen_fd, NULL, NULL);
    if (s == INVALID_SOCKET)
        return -1;
#else
    int s = accept(ctx->listen_fd, NULL, NULL);
    if (s < 0)
        return -1;
#endif
    {
#ifdef _WIN32
        int n = recv(s, (char *)buf, sizeof buf, 0);
#else
        ssize_t n = read(s, buf, sizeof buf);
#endif
        if (n < 3 || buf[0] != 5)
            return -1;
        if (expect_userauth) {
            uint8_t rep[2] = {5, 2};
#ifdef _WIN32
            send(s, (const char *)rep, 2, 0);
            n = recv(s, (char *)buf, sizeof buf, 0);
#else
            write(s, rep, 2);
            n = read(s, buf, sizeof buf);
#endif
            if (n < 2 || buf[0] != 1)
                return -1;
            {
                size_t ulen = buf[1];
                size_t plen = buf[2 + ulen];
                if (ulen != 1 || buf[2] != 'u' || plen != 1 || buf[3 + ulen] != 'p')
                    return -1;
                ctx->got_userauth = 1;
            }
            {
                uint8_t okrep[2] = {1, 0};
#ifdef _WIN32
                send(s, (const char *)okrep, 2, 0);
#else
                write(s, okrep, 2);
#endif
            }
        } else {
            uint8_t rep[2] = {5, 0};
#ifdef _WIN32
            send(s, (const char *)rep, 2, 0);
#else
            write(s, rep, 2);
#endif
        }
    }
    {
#ifdef _WIN32
        int n = recv(s, (char *)buf, sizeof buf, 0);
#else
        ssize_t n = read(s, buf, sizeof buf);
#endif
        if (n < 10 || buf[0] != 5 || buf[1] != 1)
            return -1;
        /* success reply: VER REP RSV ATYP=1 BND.ADDR(4) BND.PORT(2) */
        {
            uint8_t rep[10] = {5, 0, 0, 1, 127, 0, 0, 1, 0x1F, 0x90};
#ifdef _WIN32
            send(s, (const char *)rep, sizeof rep, 0);
#else
            write(s, rep, sizeof rep);
#endif
        }
    }
    /* echo loop */
    for (;;) {
#ifdef _WIN32
        int n = recv(s, (char *)buf, sizeof buf, 0);
#else
        ssize_t n = read(s, buf, sizeof buf);
#endif
        if (n <= 0)
            break;
#ifdef _WIN32
        send(s, (const char *)buf, n, 0);
#else
        write(s, buf, (size_t)n);
#endif
    }
#ifdef _WIN32
    closesocket(s);
#else
    close(s);
#endif
    return 0;
}

#ifdef _WIN32
typedef struct fake_socks_ctx *fake_socks_arg;
static DWORD WINAPI fake_socks_thread(LPVOID arg)
#else
static void *fake_socks_thread(void *arg)
#endif
{
    fake_socks_ctx *ctx = (fake_socks_ctx *)arg;
    (void)fake_socks_serve(ctx, ctx->got_userauth);
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

static void test_socks5_client(void)
{
    fake_socks_ctx ctx;
    uint16_t port = 0;
    iw_conn *raw = NULL, *tunneled = NULL;
    char err[256];
    char target[64];
    char buf[256];
    int rc;
#ifdef _WIN32
    HANDLE th = NULL;
#else
    iw_thread *th = NULL;
#endif

    ok(fake_socks_listen(&ctx, &port) == 0, "fake socks5 proxy listens");
    if (port == 0)
        return;

    /* no-auth happy path */
#ifdef _WIN32
    th = CreateThread(NULL, 0, fake_socks_thread, &ctx, 0, NULL);
#else
    th = iw_thread_create(fake_socks_thread, &ctx);
#endif
    ok(iw_tcp_connect(0x7f000001u, port, &raw) == 0, "connect to fake proxy");
    snprintf(target, sizeof target, "127.0.0.1:%u", 4242u);
    rc = ygg_socks5_client(raw, NULL, NULL, target, err, sizeof err);
    ok(rc == 0, "socks5 client handshake (no auth)");
    if (rc == 0) {
        tunneled = raw;
        ok(conn_write_all(tunneled, "tunneled-data",
                          sizeof("tunneled-data") - 1) == 0,
           "socks5 tunneled write");
        ok(conn_read_until(tunneled, "tunneled-data", buf, sizeof buf, 3000),
           "socks5 tunneled echo (proxy forwards bytes)");
        tunneled->ops->destroy(tunneled);
    }
#ifdef _WIN32
    if (th != NULL) {
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
    }
#else
    if (th != NULL)
        iw_thread_join(th);
#endif

    /* user/pass happy path */
    ctx.got_userauth = 1; /* request user/pass mode */
#ifdef _WIN32
    th = CreateThread(NULL, 0, fake_socks_thread, &ctx, 0, NULL);
#else
    th = iw_thread_create(fake_socks_thread, &ctx);
#endif
    raw = NULL;
    ok(iw_tcp_connect(0x7f000001u, port, &raw) == 0, "connect to fake proxy 2");
    rc = ygg_socks5_client(raw, "u", "p", target, err, sizeof err);
    ok(rc == 0, "socks5 client handshake (RFC 1929 user/pass)");
    if (rc == 0)
        raw->ops->destroy(raw);
#ifdef _WIN32
    if (th != NULL) {
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
    }
#else
    if (th != NULL)
        iw_thread_join(th);
#endif

    /* proxy requires auth but none offered → clean error */
    ctx.got_userauth = 1;
#ifdef _WIN32
    th = CreateThread(NULL, 0, fake_socks_thread, &ctx, 0, NULL);
#else
    th = iw_thread_create(fake_socks_thread, &ctx);
#endif
    raw = NULL;
    ok(iw_tcp_connect(0x7f000001u, port, &raw) == 0, "connect to fake proxy 3");
    err[0] = '\0';
    rc = ygg_socks5_client(raw, NULL, NULL, target, err, sizeof err);
    ok(rc == -1 && strstr(err, "authentication") != NULL,
       "socks5 client reports required authentication");
#ifdef _WIN32
    if (th != NULL) {
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
    }
#else
    if (th != NULL)
        iw_thread_join(th);
#endif

    /* invalid target → clean error */
    raw = NULL;
    ok(iw_tcp_connect(0x7f000001u, port, &raw) == 0, "connect to fake proxy 4");
    err[0] = '\0';
    rc = ygg_socks5_client(raw, NULL, NULL, "no-port-here", err, sizeof err);
    ok(rc == -1 && strstr(err, "invalid target") != NULL,
       "socks5 client rejects target without port");
#ifdef _WIN32
    closesocket((SOCKET)ctx.listen_fd);
#else
    close(ctx.listen_fd);
#endif
}

/* ---- UNIX sockets ---- */

static void test_unix_sockets(void)
{
#ifdef _WIN32
    iw_conn *c = NULL;
    ygg_unix_listener *l = NULL;
    char err[256];
    err[0] = '\0';
    ok(ygg_unix_connect("C:\\nope.sock", &c, err, sizeof err) == -1 &&
       strstr(err, "not supported") != NULL,
       "unix connect reports unsupported platform on Windows");
    err[0] = '\0';
    ok(ygg_unix_listen("C:\\nope.sock", &l, err, sizeof err) == -1 &&
       strstr(err, "not supported") != NULL,
       "unix listen reports unsupported platform on Windows");
#else
    ygg_unix_listener *l = NULL;
    iw_conn *c = NULL, *server = NULL;
    char err[256];
    char buf[256];
    char path[64];
    int rc;
    snprintf(path, sizeof path, "/tmp/ygg_linkproto_test_%d.sock",
             (int)getpid());
    err[0] = '\0';
    rc = ygg_unix_listen(path, &l, err, sizeof err);
    ok(rc == 0 && l != NULL, "unix listen");
    if (l != NULL) {
        ok(ygg_unix_connect(path, &c, err, sizeof err) == 0 && c != NULL,
           "unix connect");
        if (c != NULL) {
            int waited;
            for (waited = 0; waited < 40; waited++) {
                rc = ygg_unix_listener_accept(l, &server, 100);
                if (rc == 1)
                    break;
                iw_sleep_ms(50);
            }
            ok(rc == 1 && server != NULL, "unix accept");
        }
        if (server != NULL) {
            ok(conn_write_all(c, "unix-hello", 10) == 0, "unix client write");
            ok(conn_read_until(server, "unix-hello", buf, sizeof buf, 3000),
               "unix server read");
            server->ops->destroy(server);
        }
        if (c != NULL)
            c->ops->destroy(c);
        ygg_unix_listener_close(l);
        unlink(path);
    }
#endif
}

/* ---- per-interface source binding ---- */

static void test_sintf_binding(void)
{
    uint8_t src[16];
    int src_family = 0;
    uint32_t scope = 0;
    char err[256];
    uint32_t idx;

    idx = ygg_sintf_index("definitely-not-an-iface-42");
    ok(idx == 0, "sintf index of a missing interface is 0");
    {
        uint8_t dst16[16] = {8, 8, 8, 8, 0, 0, 0, 0,
                             0, 0, 0, 0, 0, 0, 0, 0};
        err[0] = '\0';
        ok(ygg_sintf_source("definitely-not-an-iface-42", 4, dst16, 0, src,
                            &src_family, &scope, err, sizeof err) == -1 &&
           strstr(err, "not found") != NULL,
           "sintf source reports missing interface");
    }
    /* An existing interface exists under its index 1..N — find any up
     * interface by scanning the low indexes. */
    {
        char name[16];
        uint32_t i;
        int found = 0;
        for (i = 1; i < 64 && !found; i++) {
            uint8_t dst[16] = {8, 8, 8, 8, 0, 0, 0, 0,
                               0, 0, 0, 0, 0, 0, 0, 0};
            err[0] = '\0';
            snprintf(name, sizeof name, "%u", (unsigned)i);
            if (ygg_sintf_source(name, 4, dst, 0, src, &src_family, &scope,
                                 err, sizeof err) == 0) {
                found = 1;
                ok(src_family == 4 && src[0] != 127,
                   "sintf source on an up interface yields a global v4 src");
            } else if (strstr(err, "not found") != NULL) {
                /* index not present: keep scanning */
            } else if (strstr(err, "is not up") != NULL) {
                found = 1;
                ok(1, "sintf source reports down interface");
            }
        }
        ok(found, "some interface index could be resolved");
    }
}

int main(void)
{
    test_ws_loopback();
    test_ws_health_and_rejections();
    test_socks5_client();
    test_unix_sockets();
    test_sintf_binding();
    printf("test_linkproto: %d checks, %d failures\n", g_total, g_failed);
    return g_failed == 0 ? 0 : 1;
}
