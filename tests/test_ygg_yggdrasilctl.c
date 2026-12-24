/* Unit tests for yggdrasilctl-c (contract item 2.11, Я-2.11.8):
 * flag parsing, Go-compatible formatters, url.Parse subset, JSON re-indent,
 * table geometry, and (on POSIX) a local stub admin server exercising the
 * full client path incl. exit codes. Live comparison against the Go release
 * binary is done by tests/yggdrasilctl_live.sh. */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#else
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winsock2.h>
#endif
#include "yggdrasil/ctlcore.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "yggdrasil/json.h"

static int failures = 0;
static int checks = 0;

static void check(int cond, const char *what)
{
    checks++;
    if (!cond) {
        failures++;
        printf("FAIL: %s\n", what);
    }
}

static void check_str(const char *got, const char *want, const char *what)
{
    checks++;
    if (got == NULL || strcmp(got, want) != 0) {
        failures++;
        printf("FAIL: %s\n  got : [%s]\n  want: [%s]\n", what,
               got != NULL ? got : "(null)", want);
    }
}

/* ---- formatters ---- */
static void test_formatters(void)
{
    char b[64];
    int64_t r;
    ctl_duration_string(0, b, sizeof b);
    check_str(b, "0s", "duration 0");
    ctl_duration_string(45ll * 1000000000ll, b, sizeof b);
    check_str(b, "45s", "duration 45s");
    ctl_duration_string(90ll * 1000000000ll, b, sizeof b);
    check_str(b, "1m30s", "duration 90s");
    ctl_duration_string(3700ll * 1000000000ll, b, sizeof b);
    check_str(b, "1h1m40s", "duration 3700s");
    ctl_duration_string(86400ll * 1000000000ll, b, sizeof b);
    check_str(b, "24h0m0s", "duration 86400s");
    ctl_duration_round_sec(1400000000ll, &r);
    check(r == 1000000000ll, "round 1.4s");
    ctl_duration_round_sec(1500000000ll, &r);
    check(r == 2000000000ll, "round 1.5s (half up)");
    ctl_duration_round_sec(3700000000ll, &r);
    check(r == 4000000000ll, "round 3.7s");

    ctl_dataunit_string(0, b, sizeof b);
    check_str(b, "0B", "dataunit 0");
    ctl_dataunit_string(99, b, sizeof b);
    check_str(b, "99B", "dataunit 99");
    ctl_dataunit_string(100, b, sizeof b);
    check_str(b, "0.1KB", "dataunit 100");
    ctl_dataunit_string(1024, b, sizeof b);
    check_str(b, "1.0KB", "dataunit 1024");
    ctl_dataunit_string(5427, b, sizeof b);
    check_str(b, "5.3KB", "dataunit 5427");
    ctl_dataunit_string(1048576, b, sizeof b);
    check_str(b, "1.0MB", "dataunit 1M");
    ctl_dataunit_string(1073741824ull, b, sizeof b);
    check_str(b, "1.0GB", "dataunit 1G");
    ctl_dataunit_string(1099511627776ull, b, sizeof b);
    check_str(b, "1.0TB", "dataunit 1T");

    ctl_url_strip_query("tcp://h:1?k=v", b, sizeof b);
    check_str(b, "tcp://h:1", "strip query");
    ctl_url_strip_query("tcp://h:1?a=b#f", b, sizeof b);
    check_str(b, "tcp://h:1#f", "strip query keep fragment");
    ctl_url_strip_query("tcp://h:1", b, sizeof b);
    check_str(b, "tcp://h:1", "strip query none");

    {
        uint64_t v[3] = {1, 2, 3};
        ctl_u64list_string(v, 3, b, sizeof b);
        check_str(b, "[1 2 3]", "u64list 3");
        ctl_u64list_string(NULL, 0, b, sizeof b);
        check_str(b, "[]", "u64list empty");
    }
    check(ctl_display_width("abc") == 3, "display width ascii");
    check(ctl_display_width("\xd0\xb0\xd0\xb1") == 2, "display width utf8");
}

/* ---- flags ---- */
static char *mkargv[16];
static int parse(ctl_opts *o, char *err, size_t errcap, int argc,
                 const char *const *argv)
{
    int i;
    for (i = 0; i < argc; i++)
        mkargv[i] = (char *)argv[i];
    return ctl_parse_flags(argc, mkargv, o, err, errcap);

}

static void test_flags(void)
{
    char err[256];
    ctl_opts o;
    int rc;
    {
        const char *av[] = {"ctl"};
        rc = parse(&o, err, sizeof err, 1, av);
        check(rc == 0, "flags none rc");
        check(o.nargs == 0, "flags none nargs");
        check(o.borders == 1, "flags none borders default");
        check(o.injson == 0 && o.ver == 0, "flags none bools");
        check_str(o.server, CTL_DEFAULT_ADMIN_LISTEN, "flags none server");
        free(o.args);
    }
    {
        const char *av[] = {"ctl", "-json", "-borders=false", "-endpoint",
                            "tcp://h:1", "getself", "key=x"};
        rc = parse(&o, err, sizeof err, 7, av);
        check(rc == 0, "flags combo rc");
        check(o.injson == 1, "flags combo json");
        check(o.borders == 0, "flags combo borders false");
        check_str(o.server, "tcp://h:1", "flags combo endpoint");
        check(o.nargs == 2, "flags combo nargs");
        check_str(o.args[0], "getself", "flags combo cmd");
        check_str(o.args[1], "key=x", "flags combo arg");
        free(o.args);
    }
    {
        /* flags after the first positional argument are NOT parsed */
        const char *av[] = {"ctl", "getself", "-json"};
        rc = parse(&o, err, sizeof err, 3, av);
        check(rc == 0, "flags after cmd rc");
        check(o.injson == 0, "flags after cmd json stays false");
        check(o.nargs == 2, "flags after cmd nargs");
        check_str(o.args[1], "-json", "flags after cmd kept as arg");
        free(o.args);
    }
    {
        const char *av[] = {"ctl", "--json", "--", "-x"};
        rc = parse(&o, err, sizeof err, 4, av);
        check(rc == 0 && o.injson == 1, "double-dash json");
        check(o.nargs == 1 && strcmp(o.args[0], "-x") == 0, "double-dash stop");
        free(o.args);
    }
    {
        const char *av[] = {"ctl", "-foo"};
        rc = parse(&o, err, sizeof err, 2, av);
        check(rc == 2, "unknown flag rc");
        check_str(err, "flag provided but not defined: -foo", "unknown flag text");
        free(o.args);
    }
    {
        const char *av[] = {"ctl", "--foo"};
        rc = parse(&o, err, sizeof err, 2, av);
        check(rc == 2, "unknown dashdash flag rc");
        check_str(err, "flag provided but not defined: -foo", "unknown dashdash flag text");
        free(o.args);
    }
    {
        const char *av[] = {"ctl", "-endpoint"};
        rc = parse(&o, err, sizeof err, 2, av);
        check(rc == 2, "endpoint needs arg rc");
        check_str(err, "flag needs an argument: -endpoint", "endpoint needs arg text");
        free(o.args);
    }
    {
        const char *av[] = {"ctl", "-json=X"};
        rc = parse(&o, err, sizeof err, 2, av);
        check(rc == 2, "bad bool rc");
        check_str(err, "invalid boolean value \"X\" for -json: parse error",
                  "bad bool text exact");
        free(o.args);
    }
    {
        const char *av[] = {"ctl", "-json=1", "list"};
        rc = parse(&o, err, sizeof err, 3, av);
        check(rc == 0 && o.injson == 1, "bool =1");
        free(o.args);
    }
    /* -h/-help/--help: Go flag pkg special case -> Usage, exit 0 */
    {
        const char *a1[] = {"ctl", "-h"};
        const char *a2[] = {"ctl", "-help"};
        const char *a3[] = {"ctl", "--help"};
        const char *a4[] = {"ctl", "-json", "-h"};
        rc = parse(&o, err, sizeof err, 2, a1);
        check(rc == 0 && o.help == 1 && err[0] == '\0', "flag -h help");
        rc = parse(&o, err, sizeof err, 2, a2);
        check(rc == 0 && o.help == 1, "flag -help help");
        rc = parse(&o, err, sizeof err, 2, a3);
        check(rc == 0 && o.help == 1, "flag --help help");
        rc = parse(&o, err, sizeof err, 3, a4);
        check(rc == 0 && o.help == 1 && o.injson == 1, "flag -json -h");
    }
}
/* ---- url.Parse subset ---- */
static void test_url_parse(void)
{
    char sc[32], host[128];
    check(ctl_url_parse("unix:///var/run/x.sock", sc, sizeof sc, host,
                        sizeof host) == 0,
          "url unix ok");
    check_str(sc, "unix", "url unix scheme");
    check(ctl_url_parse("tcp://127.0.0.1:9001", sc, sizeof sc, host,
                        sizeof host) == 0,
          "url tcp ok");
    check_str(sc, "tcp", "url tcp scheme");
    check_str(host, "127.0.0.1:9001", "url tcp host");
    check(ctl_url_parse("UNIX:///p", sc, sizeof sc, host, sizeof host) == 0,
          "url upper ok");
    check_str(sc, "unix", "url upper scheme lowered");
    check(ctl_url_parse("foo://bar", sc, sizeof sc, host, sizeof host) == 0,
          "url foo ok");
    check_str(sc, "foo", "url foo scheme");
    check(ctl_url_parse("foo", sc, sizeof sc, host, sizeof host) == 0,
          "url bare word ok");
    check_str(sc, "", "url bare word no scheme");
    check(ctl_url_parse("localhost:9001", sc, sizeof sc, host,
                        sizeof host) == 0,
          "url host:port as scheme ok");
    check_str(sc, "localhost", "url localhost scheme");
    check(ctl_url_parse("127.0.0.1:19500", sc, sizeof sc, host,
                        sizeof host) == 1,
          "url ip:port parse error");
    check(ctl_url_parse("//127.0.0.1:1/x", sc, sizeof sc, host,
                        sizeof host) == 0,
          "url double slash ok");
    check_str(sc, "", "url double slash no scheme");
    check_str(host, "127.0.0.1:1", "url double slash host");
}

/* ---- JSON re-indent (Go MarshalIndent on RawMessage) ---- */
static void test_json_indent(void)
{
    char *out = NULL;
    const char *in = "{\"b\":1,\"a\":[1,2,[]],\"c\":{},\"d\":null,\"e\":\"x\"}";
    const char *want =
        "{\n  \"b\": 1,\n  \"a\": [\n    1,\n    2,\n    []\n  ],\n  \"c\": {},\n  \"d\": null,\n  \"e\": \"x\"\n}";
    check(ctl_json_indent_value(in, strlen(in), &out) == 0 && out != NULL,
          "indent ok");
    check_str(out, want, "indent exact");
    free(out);
    out = NULL;
    check(ctl_json_indent_value("null", 4, &out) == 0, "indent null ok");
    check_str(out, "null", "indent null");
    free(out);
    out = NULL;
    check(ctl_json_indent_value("{}", 2, &out) == 0, "indent empty obj");
    check_str(out, "{}", "indent empty obj text");
    free(out);
}

/* ---- portable capture stream (Win32 has no open_memstream) ---- */
static FILE *tmpstream_open(char **buf, size_t *len)
{
    *buf = NULL;
    *len = 0;
#ifdef _WIN32
    /* tmpfile() needs TEMP which may be unset on WinXP; use a plain file. */
    return fopen("yggctl_ts.tmp", "w+b");
#else
    return open_memstream(buf, len);
#endif
}

static void tmpstream_close(FILE *f, char **buf, size_t *len)
{
#ifdef _WIN32
    long n;
    if (f == NULL)
        return;
    fflush(f);
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    *buf = malloc((size_t)n + 1);
    if (*buf != NULL) {
        fread(*buf, 1, (size_t)n, f);
        (*buf)[n] = '\0';
    }
    *len = (size_t)n;
    fclose(f);
    remove("yggctl_ts.tmp");
#else
    (void)buf;
    (void)len;
    fclose(f);
#endif
}

/* ---- table geometry against the release reference lines ---- */
static void test_tables(void)
{
    char *buf = NULL;
    size_t blen = 0;
    FILE *f;
    ctl_table *t;

    f = tmpstream_open(&buf, &blen);
    t = ctl_table_new(2, 1);
    {
        const char *r0[2] = {"Build name:", "yggdrasil"};
        const char *r1[2] = {"Build version:", "0.5.16"};
        const char *r2[2] = {"Routing table size:", "1"};
        const char *r3[2] = {"Public key:", "ab"};
        ctl_table_add_row(t, r0);
        ctl_table_add_row(t, r1);
        ctl_table_add_row(t, r2);
        ctl_table_add_row(t, r3);
    }
    ctl_table_render(t, f);
    tmpstream_close(f, &buf, &blen);
    ctl_table_free(t);
    /* exact geometry with short values: col widths 19+2 and 9+2 */
    check_str(buf,
              "\xe2\x94\x8c\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80"
              "\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80"
              "\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80"
              "\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80"
              "\xe2\x94\x80\xe2\x94\x80\xe2\x94\xac\xe2\x94\x80\xe2\x94\x80"
              "\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80"
              "\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80"
              "\xe2\x94\x90\n"
              "\xe2\x94\x82 Build name:         \xe2\x94\x82 yggdrasil \xe2\x94\x82\n"
              "\xe2\x94\x82 Build version:      \xe2\x94\x82 0.5.16    \xe2\x94\x82\n"
              "\xe2\x94\x82 Routing table size: \xe2\x94\x82 1         \xe2\x94\x82\n"
              "\xe2\x94\x82 Public key:         \xe2\x94\x82 ab        \xe2\x94\x82\n"
              "\xe2\x94\x94\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80"
              "\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80"
              "\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80"
              "\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80"
              "\xe2\x94\x80\xe2\x94\x80\xe2\x94\xb4\xe2\x94\x80\xe2\x94\x80"
              "\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80"
              "\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80"
              "\xe2\x94\x98\n",
              "table exact geometry (short values)");
    free(buf);
    /* reference geometry from the Go release getself output (long values) */
    buf = NULL;
    blen = 0;
    f = tmpstream_open(&buf, &blen);
    t = ctl_table_new(2, 1);
    {
        const char *r0[2] = {"Build name:", "yggdrasil"};
        const char *r1[2] = {"Build version:", "0.5.16"};
        const char *r2[2] = {"IPv6 address:",
                             "200:e3d7:8bb1:76c7:7fa2:3583:ab4d:32d1"};
        const char *r3[2] = {"IPv6 subnet:", "300:e3d7:8bb1:76c7::/64"};
        const char *r4[2] = {"Routing table size:", "1"};
        const char *r5[2] = {
            "Public key:",
            "8e143a27449c402ee53e2a59669718d122f47ee08477e7398f24ad3f8bf92c13"};
        ctl_table_add_row(t, r0);
        ctl_table_add_row(t, r1);
        ctl_table_add_row(t, r2);
        ctl_table_add_row(t, r3);
        ctl_table_add_row(t, r4);
        ctl_table_add_row(t, r5);
    }
    ctl_table_render(t, f);
    tmpstream_close(f, &buf, &blen);
    ctl_table_free(t);
    check(strstr(buf, "Routing table size: \xe2\x94\x82 1") != NULL,
          "reference long-value geometry row present");
    check(strstr(buf, "8e143a27449c402ee53e2a59669718d122f47ee08477e7398f24ad3f8bf92c13 \xe2\x94\x82") != NULL,
          "reference long-value geometry right edge");
    free(buf);
}

/* ---- full client against a stub admin server ---- */
#ifdef _WIN32
typedef struct {
    const char *response;
} stub_ctx;

typedef struct {
    int lfd;
    stub_ctx *ctx;
    char *reqbuf;
    size_t reqcap;
} stub_thread_arg;

static DWORD WINAPI stub_thread(LPVOID p)
{
    stub_thread_arg *a = (stub_thread_arg *)p;
    int cfd = accept(a->lfd, NULL, NULL);
    char buf[1024];
    int n;
    size_t got = 0;
    if (cfd < 0)
        return 1;
    while (got < sizeof buf - 1) {
        n = recv(cfd, buf + got, (int)(sizeof buf - 1 - got), 0);
        if (n <= 0)
            break;
        got += (size_t)n;
        if (memchr(buf, '\n', got) != NULL)
            break;
    }
    buf[got] = '\0';
    if (a->reqbuf != NULL && a->reqcap > 0)
        snprintf(a->reqbuf, a->reqcap, "%s", buf);
    send(cfd, a->ctx->response, (int)strlen(a->ctx->response), 0);
    closesocket(cfd);
    return 0;
}

static int run_client_capture(char **argv, int argc, char **out, char **err,
                              int *rc)
{
    /* Win32 has no open_memstream; use plain files (tmpfile() needs TEMP). */
    FILE *fo = fopen("yggctl_out.tmp", "w+b");
    FILE *fe = fopen("yggctl_err.tmp", "w+b");
    long n;
    if (fo == NULL || fe == NULL) {
        *out = calloc(1, 1);
        *err = calloc(1, 1);
        *rc = -1;
        if (fo != NULL) fclose(fo);
        if (fe != NULL) fclose(fe);
        return 0;
    }
    *rc = ctl_run(argc, argv, fo, fe);
    fflush(fo);
    fflush(fe);
    fseek(fo, 0, SEEK_END);
    n = ftell(fo);
    fseek(fo, 0, SEEK_SET);
    *out = malloc((size_t)n + 1);
    fread(*out, 1, (size_t)n, fo);
    (*out)[n] = '\0';
    fseek(fe, 0, SEEK_END);
    n = ftell(fe);
    fseek(fe, 0, SEEK_SET);
    *err = malloc((size_t)n + 1);
    fread(*err, 1, (size_t)n, fe);
    (*err)[n] = '\0';
    fclose(fo);
    fclose(fe);
    remove("yggctl_out.tmp");
    remove("yggctl_err.tmp");
    return 0;
}

static void test_stub_server(void)
{
    WSADATA wsa;
    int lfd;
    struct sockaddr_in sa;
    int rc = 0;
    char *out = NULL, *err = NULL;
    static stub_ctx ctx;
    static char captured[1100];

    WSAStartup(MAKEWORD(2, 2), &wsa);
    lfd = (int)socket(AF_INET, SOCK_STREAM, 0);
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    check(bind(lfd, (struct sockaddr *)&sa, sizeof sa) == 0, "stub bind");
    {
        int sl = sizeof sa;
        check(getsockname(lfd, (struct sockaddr *)&sa, &sl) == 0,
              "stub getsockname");
    }
    check(listen(lfd, 4) == 0, "stub listen");

    /* scenario 1: getself pretty table + exact request bytes */
    {
        stub_thread_arg a;
        HANDLE th;
        char portstr[16];
        char *av[6];
        static char ep[64];
        ctx.response =
            "{\"status\":\"success\",\"request\":{\"request\":\"getself\","
            "\"arguments\":{}},\"response\":{\"build_name\":\"yggdrasil\","
            "\"build_version\":\"0.5.16\",\"key\":\"ab\",\"address\":\"200::1\","
            "\"routing_entries\":2,\"subnet\":\"300::/64\"}}\n";
        captured[0] = '\0';
        a.lfd = lfd;
        a.ctx = &ctx;
        a.reqbuf = captured;
        a.reqcap = sizeof captured;
        th = CreateThread(NULL, 0, stub_thread, &a, 0, NULL);
        snprintf(portstr, sizeof portstr, "%d", ntohs(sa.sin_port));
        av[0] = (char *)"ctl";
        av[1] = (char *)"-endpoint";
        snprintf(ep, sizeof ep, "tcp://127.0.0.1:%s", portstr);
        av[2] = ep;
        av[3] = (char *)"getself";
        av[4] = NULL;
        run_client_capture(av, 4, &out, &err, &rc);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        check(rc == 0, "stub getself rc");
        check_str(err, "", "stub getself no stderr");
        check(strstr(out, "Build name:") != NULL, "stub getself has rows");
        check(strstr(out, "200::1") != NULL, "stub getself address");
        check_str(captured, "{\"request\":\"getself\",\"arguments\":{}}\n",
                  "stub request bytes (Go json.Encoder wire format)");
        free(out);
        free(err);
    }
    /* scenario 2: error status */
    {
        stub_thread_arg a;
        HANDLE th;
        char portstr[16];
        char *av[5];
        static char ep[64];
        ctx.response = "{\"status\":\"error\",\"error\":\"unknown action 'x'\"}\n";
        a.lfd = lfd;
        a.ctx = &ctx;
        a.reqbuf = NULL;
        a.reqcap = 0;
        th = CreateThread(NULL, 0, stub_thread, &a, 0, NULL);
        snprintf(portstr, sizeof portstr, "%d", ntohs(sa.sin_port));
        av[0] = (char *)"ctl";
        av[1] = (char *)"-endpoint";
        snprintf(ep, sizeof ep, "tcp://127.0.0.1:%s", portstr);
        av[2] = ep;
        av[3] = (char *)"x";
        av[4] = NULL;
        run_client_capture(av, 4, &out, &err, &rc);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        check(rc == 1, "stub error rc");
        check_str(out, "Admin socket returned an error: unknown action 'x'\n",
                  "stub error text");
        free(out);
        free(err);
    }
    /* scenario 3: -json */
    {
        stub_thread_arg a;
        HANDLE th;
        char portstr[16];
        char *av[6];
        static char ep[64];
        ctx.response = "{\"status\":\"success\",\"response\":{\"peers\":[]}}\n";
        a.lfd = lfd;
        a.ctx = &ctx;
        a.reqbuf = NULL;
        a.reqcap = 0;
        th = CreateThread(NULL, 0, stub_thread, &a, 0, NULL);
        snprintf(portstr, sizeof portstr, "%d", ntohs(sa.sin_port));
        av[0] = (char *)"ctl";
        av[1] = (char *)"-json";
        av[2] = (char *)"-endpoint";
        snprintf(ep, sizeof ep, "tcp://127.0.0.1:%s", portstr);
        av[3] = ep;
        av[4] = (char *)"getpeers";
        av[5] = NULL;
        run_client_capture(av, 5, &out, &err, &rc);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        check(rc == 0, "stub json rc");
        check_str(out, "{\n  \"peers\": []\n}\n", "stub json output");
        free(out);
        free(err);
    }
    /* scenario 4: addpeer -> no output */
    {
        stub_thread_arg a;
        HANDLE th;
        char portstr[16];
        char *av[5];
        static char ep[64];
        ctx.response = "{\"status\":\"success\",\"response\":{}}\n";
        a.lfd = lfd;
        a.ctx = &ctx;
        a.reqbuf = NULL;
        a.reqcap = 0;
        th = CreateThread(NULL, 0, stub_thread, &a, 0, NULL);
        snprintf(portstr, sizeof portstr, "%d", ntohs(sa.sin_port));
        av[0] = (char *)"ctl";
        av[1] = (char *)"-endpoint";
        snprintf(ep, sizeof ep, "tcp://127.0.0.1:%s", portstr);
        av[2] = ep;
        av[3] = (char *)"addpeer";
        av[4] = NULL;
        run_client_capture(av, 4, &out, &err, &rc);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        check(rc == 0, "stub addpeer rc");
        check_str(out, "", "stub addpeer no output");
        free(out);
        free(err);
    }
    closesocket(lfd);
}
#else /* POSIX: fork-based stub */
typedef struct {
    const char *response; /* full response text incl. trailing \n */
} stub_ctx;

/* accept one connection, capture the request line into reqbuf (or NULL),
 * send the canned response, close. Runs in a forked child. */
static void stub_serve(int lfd, stub_ctx *ctx, char *reqbuf, size_t reqcap)
{
    int cfd = accept(lfd, NULL, NULL);
    char buf[1024];
    ssize_t n;
    size_t got = 0;
    if (cfd < 0)
        _exit(1);
    while (got < sizeof buf - 1) {
        n = recv(cfd, buf + got, sizeof buf - 1 - got, 0);
        if (n <= 0)
            break;
        got += (size_t)n;
        if (memchr(buf, '\n', got) != NULL)
            break;
    }
    buf[got] = '\0';
    if (reqbuf != NULL && reqcap > 0)
        snprintf(reqbuf, reqcap, "%s", buf);
    send(cfd, ctx->response, strlen(ctx->response), 0);
    close(cfd);
}

static int run_client_capture(char **argv, int argc, char **out, char **err,
                              int *rc)
{
    size_t lout = 0, lerr = 0;
    FILE *fo = open_memstream(out, &lout);
    FILE *fe = open_memstream(err, &lerr);
    *rc = ctl_run(argc, argv, fo, fe);
    fclose(fo);
    fclose(fe);
    return 0;
}

static void test_stub_server(void)
{
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    socklen_t sl = sizeof sa;
    int rc = 0;
    char *out = NULL, *err = NULL;
    pid_t pid;
    static stub_ctx ctx;

    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    check(bind(lfd, (struct sockaddr *)&sa, sizeof sa) == 0, "stub bind");
    check(getsockname(lfd, (struct sockaddr *)&sa, &sl) == 0, "stub getsockname");
    check(listen(lfd, 4) == 0, "stub listen");

    /* scenario 1: getself pretty table, exact request bytes */
    ctx.response =
        "{\"status\":\"success\",\"request\":{\"request\":\"getself\","
        "\"arguments\":{}},\"response\":{\"build_name\":\"yggdrasil\","
        "\"build_version\":\"0.5.16\",\"key\":\"ab\",\"address\":\"200::1\","
        "\"routing_entries\":2,\"subnet\":\"300::/64\"}}\n";
    {
        int pfd[2];
        static char captured[1100];
        captured[0] = '\0';
        if (pipe(pfd) != 0) {
            check(0, "stub pipe");
        }
        pid = fork();
        if (pid == 0) {
            char reqbuf[1100];
            close(pfd[0]);
            reqbuf[0] = '\0';
            stub_serve(lfd, &ctx, reqbuf, sizeof reqbuf);
            if (write(pfd[1], reqbuf, strlen(reqbuf)) < 0)
                _exit(2);
            _exit(0);
        }
        char portstr[16];
        char *av[6];
        snprintf(portstr, sizeof portstr, "%d", ntohs(sa.sin_port));
        av[0] = (char *)"ctl";
        av[1] = (char *)"-endpoint";
        {
            static char ep[64];
            snprintf(ep, sizeof ep, "tcp://127.0.0.1:%s", portstr);
            av[2] = ep;
        }
        av[3] = (char *)"getself";
        av[4] = NULL;
        close(pfd[1]);
        run_client_capture(av, 4, &out, &err, &rc);
        {
            ssize_t rn = read(pfd[0], captured, sizeof captured - 1);
            if (rn < 0)
                rn = 0;
            captured[rn] = '\0';
        }
        close(pfd[0]);
        waitpid(pid, NULL, 0);
        check(rc == 0, "stub getself rc");
        check_str(err, "", "stub getself no stderr");
        check(strstr(out, "Build name:") != NULL, "stub getself has rows");
        check(strstr(out, "yggdrasil") != NULL, "stub getself build name");
        check(strstr(out, "200::1") != NULL, "stub getself address");
        check_str(captured, "{\"request\":\"getself\",\"arguments\":{}}\n",
                  "stub request bytes (Go json.Encoder wire format)");
        free(out);
        free(err);
    }

    /* scenario 2: error status */
    {
        static stub_ctx ctx2;
        ctx2.response =
            "{\"status\":\"error\",\"error\":\"unknown action 'x'\"}\n";
        pid = fork();
        if (pid == 0) {
            stub_serve(lfd, &ctx2, NULL, 0);
            _exit(0);
        }
        {
            char portstr[16];
            char *av[5];
            snprintf(portstr, sizeof portstr, "%d", ntohs(sa.sin_port));
            av[0] = (char *)"ctl";
            av[1] = (char *)"-endpoint";
            {
                static char ep[64];
                snprintf(ep, sizeof ep, "tcp://127.0.0.1:%s", portstr);
                av[2] = ep;
            }
            av[3] = (char *)"x";
            av[4] = NULL;
            run_client_capture(av, 4, &out, &err, &rc);
            waitpid(pid, NULL, 0);
            check(rc == 1, "stub error rc");
            check_str(out, "Admin socket returned an error: unknown action 'x'\n",
                      "stub error text");
            free(out);
            free(err);
        }
    }

    /* scenario 3: -json and unknown command and addpeer */
    {
        static stub_ctx ctx3;
        ctx3.response = "{\"status\":\"success\",\"response\":{\"peers\":[]}}\n";
        pid = fork();
        if (pid == 0) {
            stub_serve(lfd, &ctx3, NULL, 0);
            _exit(0);
        }
        {
            char portstr[16];
            char *av[6];
            snprintf(portstr, sizeof portstr, "%d", ntohs(sa.sin_port));
            av[0] = (char *)"ctl";
            av[1] = (char *)"-json";
            av[2] = (char *)"-endpoint";
            {
                static char ep[64];
                snprintf(ep, sizeof ep, "tcp://127.0.0.1:%s", portstr);
                av[3] = ep;
            }
            av[4] = (char *)"getpeers";
            av[5] = NULL;
            run_client_capture(av, 5, &out, &err, &rc);
            waitpid(pid, NULL, 0);
            check(rc == 0, "stub json rc");
            check_str(out, "{\n  \"peers\": []\n}\n", "stub json output");
            free(out);
            free(err);
        }
    }
    {
        static stub_ctx ctx4;
        ctx4.response = "{\"status\":\"success\",\"response\":{}}\n";
        pid = fork();
        if (pid == 0) {
            stub_serve(lfd, &ctx4, NULL, 0);
            _exit(0);
        }
        {
            char portstr[16];
            char *av[5];
            snprintf(portstr, sizeof portstr, "%d", ntohs(sa.sin_port));
            av[0] = (char *)"ctl";
            av[1] = (char *)"-endpoint";
            {
                static char ep[64];
                snprintf(ep, sizeof ep, "tcp://127.0.0.1:%s", portstr);
                av[2] = ep;
            }
            av[3] = (char *)"addpeer";
            av[4] = NULL;
            run_client_capture(av, 4, &out, &err, &rc);
            waitpid(pid, NULL, 0);
            check(rc == 0, "stub addpeer rc");
            check_str(out, "", "stub addpeer no output");
            free(out);
            free(err);
        }
    }
    close(lfd);
}
#endif /* stub server */

int main(void)
{
    test_formatters();
    test_flags();
    test_url_parse();
    test_json_indent();
    test_tables();
    test_stub_server();
    if (failures == 0) {
        printf("all checks passed (%d)\n", checks);
        return 0;
    }
    printf("%d of %d checks FAILED\n", failures, checks);
    return 1;
}
