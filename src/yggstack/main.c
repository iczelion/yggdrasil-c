/* yggstack-c: CLI runtime for the Yggdrasil SOCKS5/forward gateway.
 * Flag parsing, logging, mapping specs and panic behaviour mirror
 * yggstack-go 1.0.7 cmd/yggstack/main.go (see src/ygg/gocli.c). */
#include "yggstack/yggstack.h"
#include "yggdrasil/addr.h"
#include "yggdrasil/admin.h"
#include "yggdrasil/config.h"
#include "yggdrasil/gocli.h"
#include "yggdrasil/goquote.h"
#include "yggdrasil/node.h"
#include "ironwood/iw_conn.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <arpa/inet.h>
#include <ctype.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>
#else
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#endif

#define STACK_BUILD_NAME "yggstack-1.0.7"
#define STACK_BUILD_VERSION "unknown"
#define STACK_MAIN_GO "/home/runner/work/yggstack/yggstack/cmd/yggstack/main.go"

static yggstack *g_stack;
static ygg_admin_server *g_admin;
static ygg_logger g_logger;
static volatile int g_stop_requested;
static int g_socks_is_unix;
static int g_socks_unix_fd = -1;
static char *g_socks_unix_path;

#ifdef _WIN32
static volatile LONG g_svc_stop_requested;
#endif

static void request_stop(int signal_number)
{
    (void)signal_number;
    g_stop_requested = 1;
    if (g_stack != NULL)
        yggstack_request_stop(g_stack);
}

/* ---- deferred (goroutine-ordered) listener log lines ---- */

typedef struct {
    char *message;
    int level;
} deferred_line;

static deferred_line g_deferred[128];
static int g_deferred_count;

static void log_dispatch(int level, const char *message)
{
    switch (level) {
    case YGG_NODE_LOG_ERROR:
        ygg_logger_errorf(&g_logger, "%s", message);
        break;
    case YGG_NODE_LOG_WARN:
        ygg_logger_warnf(&g_logger, "%s", message);
        break;
    case YGG_NODE_LOG_INFO:
        ygg_logger_infof(&g_logger, "%s", message);
        break;
    case YGG_NODE_LOG_DEBUG:
        ygg_logger_debugf(&g_logger, "%s", message);
        break;
    default:
        ygg_logger_printf(&g_logger, "%s", message);
        break;
    }
}

static void node_log_cb(void *context, int level, int deferred,
                        const char *message)
{
    (void)context;
    if (deferred) {
        if (g_deferred_count <
            (int)(sizeof g_deferred / sizeof g_deferred[0])) {
            g_deferred[g_deferred_count].message = strdup(message);
            g_deferred[g_deferred_count].level = level;
            g_deferred_count++;
        }
        return;
    }
    log_dispatch(level, message);
}

static void flush_deferred(void)
{
    int i;
    for (i = 0; i < g_deferred_count; i++) {
        if (g_deferred[i].message != NULL) {
            log_dispatch(g_deferred[i].level, g_deferred[i].message);
            free(g_deferred[i].message);
            g_deferred[i].message = NULL;
        }
    }
    g_deferred_count = 0;
}

/* ---- Go panic helpers (main.go line sites of the 1.0.7 release) ---- */

static void panic_at(const char *message, int line, unsigned int offset)
{
    char trace[512];
    snprintf(trace, sizeof trace,
             "goroutine 1 [running]:\nmain.main()\n\t%s:%d +0x%x\n",
             STACK_MAIN_GO, line, offset);
    ygg_go_panic(message, trace);
}

static void panic_mustcompile(const char *message, size_t pattern_len)
{
    char trace[768];
    snprintf(trace, sizeof trace,
             "goroutine 1 [running]:\nregexp.MustCompile({0xb74e18, "
             "0x%zx})\n\t/opt/hostedtoolcache/go/1.26.11/x64/src/regexp/"
             "regexp.go:313 +0xb4\nmain.main()\n\t%s:268 +0x211a\n",
             pattern_len, STACK_MAIN_GO);
    ygg_go_panic(message, trace);
}

/* Goroutine panic from a mapping goroutine (panicOrInterrupt inlined in
 * the closure, created by the go statement in main). */
static void panic_mapping(const char *message, int func_no, int line,
                          unsigned int offset, int created_line,
                          unsigned int created_offset)
{
    char trace[768];
    snprintf(trace, sizeof trace,
             "goroutine 12 [running]:\nmain.main.func%d({0x3eb021199b00?, "
             "0x3eb021199b30?})\n\t%s:%d +0x%x\ncreated by main.main in "
             "goroutine 1\n\t%s:%d +0x%x\n",
             func_no, STACK_MAIN_GO, line, offset, STACK_MAIN_GO,
             created_line, created_offset);
    ygg_go_panic(message, trace);
}

static void go_errno_text(int e, char *buf, size_t cap)
{
    const char *s = NULL;
    switch (e) {
    case EACCES: s = "permission denied"; break;
    case EPERM: s = "operation not permitted"; break;
    case EINVAL: s = "invalid argument"; break;
    case EADDRINUSE: s = "address already in use"; break;
    case EADDRNOTAVAIL: s = "cannot assign requested address"; break;
    case ENOENT: s = "no such file or directory"; break;
    case ENOTDIR: s = "not a directory"; break;
    case EISDIR: s = "is a directory"; break;
    case ECONNREFUSED: s = "connection refused"; break;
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

static char *read_all_stdin(size_t *len_out)
{
    size_t cap = 65536, len = 0;
    char *buf = (char *)malloc(cap);
    if (buf == NULL)
        return NULL;
    for (;;) {
        size_t n;
        if (len + 8192 + 1 > cap) {
            char *nb;
            cap *= 2;
            nb = (char *)realloc(buf, cap);
            if (nb == NULL) {
                free(buf);
                return NULL;
            }
            buf = nb;
        }
        n = fread(buf + len, 1, 8192, stdin);
        len += n;
        if (n < 8192)
            break;
    }
    buf[len] = '\0';
    *len_out = len;
    return buf;
}

static char *format_config(const ygg_config *config, int json_mode,
                           size_t *len_out)
{
    size_t cap = 1u << 20, len = 0;
    char *buf = (char *)malloc(cap);
    if (buf == NULL)
        return NULL;
    for (;;) {
        int ok = json_mode ? ygg_config_format_json(config, buf, cap, &len)
                           : ygg_config_format_hjson(config, buf, cap, &len);
        if (ok) {
            *len_out = len;
            return buf;
        }
        if (cap >= (64u << 20))
            break;
        cap *= 4;
        {
            char *nb = (char *)realloc(buf, cap);
            if (nb == NULL)
                break;
            buf = nb;
        }
    }
    free(buf);
    return NULL;
}

static void hex_encode_key(const uint8_t key[32], char out[65])
{
    static const char hexd[] = "0123456789abcdef";
    int i;
    for (i = 0; i < 32; i++) {
        out[i * 2] = hexd[(key[i] >> 4) & 0xF];
        out[i * 2 + 1] = hexd[key[i] & 0xF];
    }
    out[64] = '\0';
}

static void format_subnet_text(const uint8_t address[16], char *out,
                               size_t cap)
{
    uint8_t snet[16];
    char ip[46];
    memcpy(snet, address, 16);
    memset(snet + 8, 0, 8);
    snet[0] |= 0x01u; /* Go address.SubnetForKey: prefix last byte | 1 */
    ygg_addr_format(snet, ip);
    snprintf(out, cap, "%s/64", ip);
}

/* ---- Go mapping spec parser (types/mapping.go) ---- */

enum addr_kind { ADDR_NONE, ADDR_V4, ADDR_V6 };

typedef struct {
    char first_addr[128];
    long long first_port;
    char second_addr[128];
    long long second_port;
    int first_kind;
    uint32_t first_v4;
    uint8_t first_v6[16];
    int second_kind;
    uint32_t second_v4;
    uint8_t second_v6[16];
} go_mapping;

static int go_atoi64(const char *s, long long *out)
{
    const char *p = s;
    long long v = 0;
    int neg = 0;
    if (p == NULL || *p == '\0')
        return 0;
    if (*p == '+' || *p == '-') {
        neg = (*p == '-');
        p++;
    }
    if (*p == '\0')
        return 0;
    for (; *p != '\0'; p++) {
        if (*p < '0' || *p > '9')
            return 0;
        v = v * 10 + (*p - '0');
        if (v > 100000000000000000LL)
            return 0;
    }
    *out = neg ? -v : v;
    return 1;
}

/* net.SplitHostPort success/failure + extraction (Go semantics). */
static int go_split_hostport(const char *s, char *host, size_t hostcap,
                             char *port, size_t portcap)
{
    size_t hlen, plen;
    if (s[0] == '[') {
        const char *close = strchr(s, ']');
        if (close == NULL)
            return 0;
        if (close[1] == '\0')
            return 0; /* missing port */
        if (close[1] != ':')
            return 0; /* too many colons */
        hlen = (size_t)(close - s - 1);
        if (hlen + 1 > hostcap)
            return 0;
        memcpy(host, s + 1, hlen);
        host[hlen] = '\0';
        snprintf(port, portcap, "%s", close + 2);
        return 1;
    }
    {
        const char *colon = strrchr(s, ':');
        if (colon == NULL)
            return 0; /* missing port */
        if (memchr(s, ':', (size_t)(colon - s)) != NULL)
            return 0; /* too many colons */
        hlen = (size_t)(colon - s);
        plen = strlen(colon + 1);
        if (hlen + 1 > hostcap || plen + 1 > portcap)
            return 0;
        memcpy(host, s, hlen);
        host[hlen] = '\0';
        memcpy(port, colon + 1, plen + 1);
        return 1;
    }
}

/* XP-safe IP literal parser (inet_pton is absent from the XP
 * headers / ws2_32): strict dotted-quad for IPv4 (no leading zeros,
 * like inet_pton) and the project's own IPv6 parser. */
static int go_parse_ipv4_strict(const char *s, uint8_t out[4])
{
    int part;
    unsigned long v;
    const char *p = s;
    char *end;
    if (s == NULL || *s == '\0')
        return 0;
    for (part = 0; part < 4; part++) {
        if (*p < '0' || *p > '9')
            return 0;
        v = strtoul(p, &end, 10);
        if (v > 255 || end == p)
            return 0;
        if (end - p > 1 && *p == '0')
            return 0; /* no leading zeros, like inet_pton */
        out[part] = (uint8_t)v;
        p = end;
        if (part < 3) {
            if (*p != '.')
                return 0;
            p++;
        }
    }
    return *p == '\0';
}

static int go_parse_ip(const char *s, int *kind_out, uint32_t *v4_out,
                       uint8_t v6_out[16])
{
    uint8_t a4[4];
    uint8_t a6[16];
    if (s != NULL && go_parse_ipv4_strict(s, a4)) {
        *kind_out = ADDR_V4;
        *v4_out = ((uint32_t)a4[0] << 24) | ((uint32_t)a4[1] << 16) |
                  ((uint32_t)a4[2] << 8) | (uint32_t)a4[3];
        return 1;
    }
    if (s != NULL && ygg_addr_parse(s, a6)) {
        *kind_out = ADDR_V6;
        memcpy(v6_out, a6, 16);
        return 1;
    }
    return 0;
}

static int go_parse_mapping(const char *value, go_mapping *out, char *err,
                            size_t errcap)
{
#define MALFORMED()                                                        \
    do {                                                                   \
        snprintf(err, errcap, "Malformed mapping spec '%s'", value);       \
        return 0;                                                          \
    } while (0)
    char *copy = strdup(value);
    char *tokens[64];
    int ntok = 0;
    char *p;
    long long fp = 0, sp = 0;
    char fa[128] = "", sa[128] = "";
    if (copy == NULL) {
        snprintf(err, errcap, "Malformed mapping spec '%s'", value);
        return 0;
    }
    tokens[ntok++] = copy;
    for (p = copy; *p != '\0'; p++) {
        if (*p == ':') {
            *p = '\0';
            if (ntok >= 63)
                break;
            tokens[ntok++] = p + 1;
        }
    }
    if (ntok == 1) {
        if (!go_atoi64(tokens[0], &fp))
            MALFORMED();
        sp = fp;
    } else if (ntok == 2) {
        if (!go_atoi64(tokens[0], &fp) || !go_atoi64(tokens[1], &sp))
            MALFORMED();
    } else if (ntok == 3) {
        char joined[512], portstr[128];
        if (!go_atoi64(tokens[0], &fp))
            MALFORMED();
        snprintf(joined, sizeof joined, "%s:%s", tokens[1], tokens[2]);
        if (!go_split_hostport(joined, sa, sizeof sa, portstr,
                               sizeof portstr))
            MALFORMED();
        if (!go_atoi64(portstr, &sp))
            MALFORMED();
    } else if (ntok == 4) {
        char joined[512], p1[128], p2[128], fa2[128], sa2[128];
        snprintf(joined, sizeof joined, "%s:%s", tokens[0], tokens[1]);
        if (!go_split_hostport(joined, fa2, sizeof fa2, p1, sizeof p1))
            MALFORMED();
        snprintf(joined, sizeof joined, "%s:%s", tokens[2], tokens[3]);
        if (!go_split_hostport(joined, sa2, sizeof sa2, p2, sizeof p2))
            MALFORMED();
        if (!go_atoi64(p1, &fp) || !go_atoi64(p2, &sp))
            MALFORMED();
        snprintf(fa, sizeof fa, "%s", fa2);
        snprintf(sa, sizeof sa, "%s", sa2);
    } else {
        /* >4: reverse-walk (types/mapping.go) */
        char *toks[64];
        int n = ntok, i;
        memcpy(toks, tokens, sizeof toks);
        if (!go_atoi64(toks[n - 1], &sp))
            MALFORMED();
        n--;
        if (n >= 1 && strlen(toks[n - 1]) > 0 &&
            toks[n - 1][strlen(toks[n - 1]) - 1] == ']') {
            int found = -1;
            for (i = n - 1; i >= 0; i--) {
                if (toks[i][0] == '[') {
                    found = i;
                    break;
                }
            }
            if (found >= 0) {
                size_t o = 0;
                for (i = found; i < n; i++) {
                    if (i > found && o + 2 < sizeof sa)
                        sa[o++] = ':';
                    /* skip leading '[' of first token */
                    const char *seg = (i == found) ? toks[i] + 1 : toks[i];
                    size_t sl = strlen(seg);
                    if (i == n - 1 && sl > 0 && seg[sl - 1] == ']')
                        sl--;
                    if (o + sl >= sizeof sa)
                        sl = sizeof sa - o - 1;
                    memcpy(sa + o, seg, sl);
                    o += sl;
                }
                sa[o] = '\0';
                n = found;
            } else {
                snprintf(sa, sizeof sa, "%s", "");
            }
        } else {
            if (n >= 1)
                snprintf(sa, sizeof sa, "%s", toks[n - 1]);
            n--;
        }
        if (n < 1)
            MALFORMED();
        if (!go_atoi64(toks[n - 1], &fp))
            MALFORMED();
        n--;
        if (n > 0) {
            if (strlen(toks[n - 1]) > 0 &&
                toks[n - 1][strlen(toks[n - 1]) - 1] == ']') {
                int found = -1;
                for (i = n - 1; i >= 0; i--) {
                    if (toks[i][0] == '[') {
                        found = i;
                        break;
                    }
                }
                if (found >= 0) {
                    size_t o = 0;
                    for (i = found; i < n; i++) {
                        if (i > found && o + 2 < sizeof fa)
                            fa[o++] = ':';
                        const char *seg =
                            (i == found) ? toks[i] + 1 : toks[i];
                        size_t sl = strlen(seg);
                        if (i == n - 1 && sl > 0 && seg[sl - 1] == ']')
                            sl--;
                        if (o + sl >= sizeof fa)
                            sl = sizeof fa - o - 1;
                        memcpy(fa + o, seg, sl);
                        o += sl;
                    }
                    fa[o] = '\0';
                }
            } else {
                snprintf(fa, sizeof fa, "%s", toks[n - 1]);
            }
        }
    }
    free(copy);
    if (fp == 0 || sp == 0) {
        snprintf(err, errcap, "Ports must not be zero");
        return 0;
    }
    memset(out, 0, sizeof *out);
    snprintf(out->first_addr, sizeof out->first_addr, "%s", fa);
    snprintf(out->second_addr, sizeof out->second_addr, "%s", sa);
    out->first_port = fp;
    out->second_port = sp;
    out->first_kind = ADDR_NONE;
    out->second_kind = ADDR_NONE;
    return 1;
#undef MALFORMED
}

/* Go net.TCPAddr/UDPAddr String() for the mapping log/error lines. */
static void format_go_addr(char *out, size_t cap, int kind, uint32_t v4,
                           const uint8_t v6[16], long long port)
{
    char ip[64];
    if (kind == ADDR_NONE) {
        snprintf(out, cap, ":%lld", port);
        return;
    }
    if (kind == ADDR_V4) {
        snprintf(out, cap, "%u.%u.%u.%u:%lld", (v4 >> 24) & 255u,
                 (v4 >> 16) & 255u, (v4 >> 8) & 255u, v4 & 255u, port);
        return;
    }
    ygg_addr_format(v6, ip);
    snprintf(out, cap, "[%s]:%lld", ip, port);
}

typedef struct {
    go_mapping m;
    size_t manager_index;
} cli_mapping;

typedef struct {
    cli_mapping *items;
    size_t count, cap;
} mapping_list;

enum { MAP_LOCAL_TCP, MAP_LOCAL_UDP, MAP_REMOTE_TCP, MAP_REMOTE_UDP };

static int mapping_set(void *ctx, const char *value, char *err,
                       size_t errcap)
{
    int kind = (int)(intptr_t)ctx;
    mapping_list *list = NULL;
    /* lists are file-scope below via MAP_LIST() indirection */
    extern mapping_list g_map_lists[4];
    go_mapping m;
    char quoted[256];
    list = &g_map_lists[kind];
    if (!go_parse_mapping(value, &m, err, errcap))
        return -1;
    if (kind == MAP_LOCAL_TCP || kind == MAP_LOCAL_UDP) {
        if (strchr(m.second_addr, ':') == NULL) {
            snprintf(err, errcap,
                     "Yggdrasil listening address can be only IPv6");
            return -1;
        }
        if (m.first_addr[0] != '\0' &&
            !go_parse_ip(m.first_addr, &m.first_kind, &m.first_v4,
                         m.first_v6)) {
            ygg_go_quote_into(quoted, sizeof quoted, m.first_addr);
            snprintf(err, errcap, "invalid listen address %s", quoted);
            return -1;
        }
        if (m.second_addr[0] != '\0' &&
            !go_parse_ip(m.second_addr, &m.second_kind, &m.second_v4,
                         m.second_v6)) {
            ygg_go_quote_into(quoted, sizeof quoted, m.second_addr);
            snprintf(err, errcap, "invalid mapped address %s", quoted);
            return -1;
        }
    } else {
        if (m.first_addr[0] != '\0') {
            snprintf(err, errcap, "Yggdrasil listening must be empty");
            return -1;
        }
        if (m.second_addr[0] != '\0' &&
            !go_parse_ip(m.second_addr, &m.second_kind, &m.second_v4,
                         m.second_v6)) {
            ygg_go_quote_into(quoted, sizeof quoted, m.second_addr);
            snprintf(err, errcap, "invalid mapped address %s", quoted);
            return -1;
        }
    }
    if (list->count == list->cap) {
        size_t ncap = list->cap != 0 ? list->cap * 2 : 8;
        cli_mapping *nb =
            (cli_mapping *)realloc(list->items, ncap * sizeof *nb);
        if (nb == NULL) {
            snprintf(err, errcap, "out of memory");
            return -1;
        }
        list->items = nb;
        list->cap = ncap;
    }
    memset(&list->items[list->count], 0, sizeof(cli_mapping));
    list->items[list->count].m = m;
    list->count++;
    return 0;
}

mapping_list g_map_lists[4];

/* ---- Go net.Listen("tcp", addr) parsing for -socks ---- */

typedef struct {
    uint32_t ipv4;      /* host order */
    uint16_t port;
    char display[96];   /* Go TCPAddr String for error lines */
} socks_addr;

static int socks_parse_port(const char *s, uint16_t *port_out, char *err,
                            size_t errcap)
{
    const char *p = s;
    long long v = 0;
    int neg = 0, numeric = 1;
    if (*p == '\0') {
        *port_out = 0;
        return 1;
    }
    if (*p == '+' || *p == '-') {
        neg = (*p == '-');
        p++;
    }
    if (*p == '\0')
        numeric = 0;
    for (; numeric && *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            numeric = 0;
            break;
        }
        v = v * 10 + (*p - '0');
        if (v > 1000000)
            v = 1000000;
    }
    if (numeric) {
        if (neg)
            v = -v;
        if (v < 0 || v > 65535) {
            snprintf(err, errcap, "listen tcp: address %s: invalid port", s);
            return 0;
        }
        *port_out = (uint16_t)v;
        return 1;
    }
    {
        struct servent *se = getservbyname(s, "tcp");
        if (se == NULL) {
            snprintf(err, errcap, "listen tcp: lookup tcp/%s: unknown port",
                     s);
            return 0;
        }
        *port_out = (uint16_t)ntohs((uint16_t)se->s_port);
        return 1;
    }
}

static int socks_parse_addr(const char *value, socks_addr *out, char *err,
                            size_t errcap)
{
    char host[256], portstr[128];
    const char *colon;
    size_t hlen;
    /* net.SplitHostPort with Go error texts (prefix "listen tcp: ") */
    if (value[0] == '[') {
        const char *close = strchr(value, ']');
        if (close == NULL) {
            snprintf(err, errcap,
                     "listen tcp: address %s: missing ']' in address",
                     value);
            return 0;
        }
        if (close[1] == '\0') {
            snprintf(err, errcap,
                     "listen tcp: address %s: missing port in address",
                     value);
            return 0;
        }
        if (close[1] != ':') {
            snprintf(err, errcap,
                     "listen tcp: address %s: too many colons in address",
                     value);
            return 0;
        }
        hlen = (size_t)(close - value - 1);
        if (hlen >= sizeof host) {
            snprintf(err, errcap,
                     "listen tcp: address %s: too many colons in address",
                     value);
            return 0;
        }
        memcpy(host, value + 1, hlen);
        host[hlen] = '\0';
        snprintf(portstr, sizeof portstr, "%s", close + 2);
    } else {
        colon = strrchr(value, ':');
        if (colon == NULL) {
            snprintf(err, errcap,
                     "listen tcp: address %s: missing port in address",
                     value);
            return 0;
        }
        if (memchr(value, ':', (size_t)(colon - value)) != NULL) {
            snprintf(err, errcap,
                     "listen tcp: address %s: too many colons in address",
                     value);
            return 0;
        }
        hlen = (size_t)(colon - value);
        if (hlen >= sizeof host)
            hlen = sizeof host - 1;
        memcpy(host, value, hlen);
        host[hlen] = '\0';
        snprintf(portstr, sizeof portstr, "%s", colon + 1);
    }
    if (!socks_parse_port(portstr, &out->port, err, errcap))
        return 0;
    out->ipv4 = 0;
    if (host[0] == '\0') {
        snprintf(out->display, sizeof out->display, ":%u",
                 (unsigned)out->port);
        return 1;
    }
    {
        int kind;
        uint32_t v4 = 0;
        uint8_t v6[16];
        if (go_parse_ip(host, &kind, &v4, v6)) {
            if (kind == ADDR_V4) {
                out->ipv4 = v4;
                snprintf(out->display, sizeof out->display,
                         "%u.%u.%u.%u:%u", (v4 >> 24) & 255u,
                         (v4 >> 16) & 255u, (v4 >> 8) & 255u, v4 & 255u,
                         (unsigned)out->port);
            } else {
                char ip[46];
                size_t b;
                int unspecified = 1;
                ygg_addr_format(v6, ip);
                snprintf(out->display, sizeof out->display, "[%s]:%u", ip,
                         (unsigned)out->port);
                for (b = 0; b < sizeof v6; b++)
                    if (v6[b] != 0)
                        unspecified = 0;
                if (!unspecified) {
                    /* The SOCKS listener is IPv4-only. Refuse an explicit
                     * IPv6 bind instead of silently widening it to 0.0.0.0;
                     * [::] still maps to the IPv4 wildcard. */
                    snprintf(err, errcap,
                             "listen tcp %s: bind: invalid argument",
                             out->display);
                    return 0;
                }
                out->ipv4 = 0;
            }
            return 1;
        }
    }
    {
        struct addrinfo hints, *res = NULL;
        struct addrinfo *ai;
        int gai;
        memset(&hints, 0, sizeof hints);
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        gai = getaddrinfo(host, NULL, &hints, &res);
        if (gai != 0 || res == NULL) {
            if (res != NULL)
                freeaddrinfo(res);
            snprintf(err, errcap, "listen tcp: lookup %s: %s", host,
                     (gai == EAI_AGAIN || gai == EAI_FAIL)
                         ? "server misbehaving"
                         : "no such host");
            return 0;
        }
        out->ipv4 = 0;
        for (ai = res; ai != NULL; ai = ai->ai_next) {
            if (ai->ai_family == AF_INET &&
                ai->ai_addr != NULL) {
                const struct sockaddr_in *sin =
                    (const struct sockaddr_in *)ai->ai_addr;
                out->ipv4 = ntohl(sin->sin_addr.s_addr);
                break;
            }
        }
        freeaddrinfo(res);
        snprintf(out->display, sizeof out->display, "%u.%u.%u.%u:%u",
                 (out->ipv4 >> 24) & 255u, (out->ipv4 >> 16) & 255u,
                 (out->ipv4 >> 8) & 255u, out->ipv4 & 255u,
                 (unsigned)out->port);
        return 1;
    }
}

/* ---- SOCKS unix listener (startup parity; see note in run) ---- */

#ifndef _WIN32
static volatile int g_socks_unix_stop;
static pthread_t g_socks_unix_thread;
static int g_socks_unix_thread_started;

static void *unix_accept_thread(void *arg)
{
    /* arg is the yggstack (kept alive by the caller; the thread is joined
     * before the stack is destroyed). Connections are handed to the SOCKS5
     * server (which takes ownership of the fd) — parity with Go serving
     * SOCKS over the unix listener. */
    yggstack *stack = (yggstack *)arg;
    int fd = g_socks_unix_fd;
    while (!g_socks_unix_stop) {
        struct pollfd pfd;
        int rc;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        rc = poll(&pfd, 1, 100);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (rc == 0)
            continue;
        if ((pfd.revents & POLLIN) != 0) {
            int c = accept(fd, NULL, NULL);
            if (c >= 0)
                (void)yggstack_socks_add_unix_client(stack, c);
        } else if (pfd.revents != 0) {
            break;
        }
    }
    return NULL;
}

static int unix_dial_probe(const char *path)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un addr;
    int rc;
    if (fd < 0)
        return -1;
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof addr.sun_path, "%s", path);
    rc = connect(fd, (struct sockaddr *)&addr, sizeof addr);
    close(fd);
    return rc == 0 ? 1 : -1;
}
#endif

/* Bind the unix SOCKS socket with Go main's exact failure behaviour.
 * On success returns 0 with g_socks_unix_fd held open. Panics in Go
 * style otherwise (never returns). */
static void socks_unix_listen(const char *path)
{
#ifndef _WIN32
    struct sockaddr_un addr;
    int fd, saved_errno;
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        char ebuf[128], msg[1024];
        go_errno_text(errno, ebuf, sizeof ebuf);
        snprintf(msg, sizeof msg, "listen unix %s: bind: %s", path, ebuf);
        panic_at(msg, 341, 0x30be);
    }
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof addr.sun_path) {
        char msg[1024];
        snprintf(msg, sizeof msg,
                 "listen unix %s: bind: invalid argument", path);
        panic_at(msg, 341, 0x30be);
    }
    snprintf(addr.sun_path, sizeof addr.sun_path, "%s", path);
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        saved_errno = errno;
        close(fd);
        if (saved_errno == EADDRINUSE) {
            if (unix_dial_probe(path) > 0) {
                char msg[1024];
                snprintf(msg, sizeof msg,
                         "Another yggstack instance is listening on "
                         "socket '%s'",
                         path);
                panic_at(msg, 338, 0x307f);
            }
            if (unlink(path) != 0) {
                char ebuf[128], msg[1024];
                go_errno_text(errno, ebuf, sizeof ebuf);
                snprintf(msg, sizeof msg, "unlinkat %s: %s", path, ebuf);
                panic_at(msg, 334, 0x3095);
            }
            /* Go 1.0.7 release bug: after unlinking a dead socket it
             * serves on a nil listener and SIGSEGVs in a goroutine. */
            {
                char trace[1024];
                snprintf(trace, sizeof trace,
                         "goroutine 25 [running]:\n"
                         "github.com/things-go/go-socks5.(*Server).Serve("
                         "0x3a5a67e22480, {0x0, 0x0})\n"
                         "\t/home/runner/go/pkg/mod/github.com/things-go/"
                         "go-socks5@v0.1.3/server.go:115 +0x33\n"
                         "main.main.func2()\n"
                         "\t%s:345 +0x25\n",
                         STACK_MAIN_GO);
                ygg_go_panic(
                    "runtime error: invalid memory address or nil "
                    "pointer dereference\n[signal SIGSEGV: segmentation "
                    "violation code=0x1 addr=0x0 pc=0x686b33]",
                    trace);
            }
        }
        {
            char ebuf[128], msg[1024];
            go_errno_text(saved_errno, ebuf, sizeof ebuf);
            snprintf(msg, sizeof msg, "listen unix %s: bind: %s", path,
                     ebuf);
            panic_at(msg, 341, 0x30be);
        }
    }
    if (listen(fd, 128) != 0) {
        char ebuf[128], msg[1024];
        go_errno_text(errno, ebuf, sizeof ebuf);
        close(fd);
        unlink(path);
        snprintf(msg, sizeof msg, "listen unix %s: bind: %s", path, ebuf);
        panic_at(msg, 341, 0x30be);
    }
    g_socks_unix_fd = fd;
    g_socks_unix_path = strdup(path);
    g_socks_unix_stop = 0;
    if (pthread_create(&g_socks_unix_thread, NULL, unix_accept_thread,
                       g_stack) == 0)
        g_socks_unix_thread_started = 1;
#else
    char msg[1024];
    snprintf(msg, sizeof msg, "listen unix %s: bind: not supported", path);
    panic_at(msg, 341, 0x30be);
    (void)path;
#endif
}

static void print_usage(FILE *stream, const char *program)
{
    /* Byte-for-byte yggstack (Go) flag.PrintDefaults output. */
    fprintf(stream,
        "Usage of %s:\n"
        "  -address\n"
        "    \tuse in combination with either -useconf or -useconffile, outputs your IPv6 address\n"
        "  -autoconf\n"
        "    \tautomatic mode (dynamic IP, peer with IPv6 neighbors)\n"
        "  -exportkey\n"
        "    \tuse in combination with either -useconf or -useconffile, outputs your private key in PEM format\n"
        "  -genconf\n"
        "    \tprint a new config to stdout\n"
        "  -json\n"
        "    \tprint configuration from -genconf or -normaliseconf as JSON instead of HJSON\n"
        "  -local-tcp value\n"
        "    \tTCP ports to forward to the remote Yggdradil node, e.g. 22:[a:b:c:d]:22, 127.0.0.1:22:[a:b:c:d]:22\n"
        "  -local-udp value\n"
        "    \tUDP ports to forward to the remote Yggdrasil node, e.g. 22:[a:b:c:d]:2022, 127.0.0.1:[a:b:c:d]:22\n"
        "  -loglevel string\n"
        "    \tloglevel to enable (default \"info\")\n"
        "  -logto string\n"
        "    \tfile path to log to, \"syslog\" or \"stdout\" (default \"stdout\")\n"
        "  -nameserver string\n"
        "    \tthe Yggdrasil IPv6 address to use as a DNS server for SOCKS\n"
        "  -normaliseconf\n"
        "    \tuse in combination with either -useconf or -useconffile, outputs your configuration normalised\n"
        "  -publickey\n"
        "    \tuse in combination with either -useconf or -useconffile, outputs your public key\n"
        "  -remote-tcp value\n"
        "    \tTCP ports to expose to the network, e.g. 22, 2022:22, 22:192.168.1.1:2022\n"
        "  -remote-udp value\n"
        "    \tUDP ports to expose to the network, e.g. 22, 2022:22, 22:192.168.1.1:2022\n"
        "  -socks string\n"
        "    \taddress to listen on for SOCKS, i.e. :1080; or UNIX socket file path, i.e. /tmp/yggstack.sock\n"
        "  -subnet\n"
        "    \tuse in combination with either -useconf or -useconffile, outputs your IPv6 subnet\n"
        "  -useconf\n"
        "    \tread HJSON/JSON config from stdin\n"
        "  -useconffile string\n"
        "    \tread HJSON/JSON config from specified file path\n"
        "  -version\n"
        "    \tprints the version of this build\n",
        program);
}

static void print_defaults_only(FILE *stream)
{
    /* Byte-for-byte yggstack (Go) flag.PrintDefaults output. */
    fprintf(stream,
        "  -address\n"
        "    \tuse in combination with either -useconf or -useconffile, outputs your IPv6 address\n"
        "  -autoconf\n"
        "    \tautomatic mode (dynamic IP, peer with IPv6 neighbors)\n"
        "  -exportkey\n"
        "    \tuse in combination with either -useconf or -useconffile, outputs your private key in PEM format\n"
        "  -genconf\n"
        "    \tprint a new config to stdout\n"
        "  -json\n"
        "    \tprint configuration from -genconf or -normaliseconf as JSON instead of HJSON\n"
        "  -local-tcp value\n"
        "    \tTCP ports to forward to the remote Yggdradil node, e.g. 22:[a:b:c:d]:22, 127.0.0.1:22:[a:b:c:d]:22\n"
        "  -local-udp value\n"
        "    \tUDP ports to forward to the remote Yggdrasil node, e.g. 22:[a:b:c:d]:2022, 127.0.0.1:[a:b:c:d]:22\n"
        "  -loglevel string\n"
        "    \tloglevel to enable (default \"info\")\n"
        "  -logto string\n"
        "    \tfile path to log to, \"syslog\" or \"stdout\" (default \"stdout\")\n"
        "  -nameserver string\n"
        "    \tthe Yggdrasil IPv6 address to use as a DNS server for SOCKS\n"
        "  -normaliseconf\n"
        "    \tuse in combination with either -useconf or -useconffile, outputs your configuration normalised\n"
        "  -publickey\n"
        "    \tuse in combination with either -useconf or -useconffile, outputs your public key\n"
        "  -remote-tcp value\n"
        "    \tTCP ports to expose to the network, e.g. 22, 2022:22, 22:192.168.1.1:2022\n"
        "  -remote-udp value\n"
        "    \tUDP ports to expose to the network, e.g. 22, 2022:22, 22:192.168.1.1:2022\n"
        "  -socks string\n"
        "    \taddress to listen on for SOCKS, i.e. :1080; or UNIX socket file path, i.e. /tmp/yggstack.sock\n"
        "  -subnet\n"
        "    \tuse in combination with either -useconf or -useconffile, outputs your IPv6 subnet\n"
        "  -useconf\n"
        "    \tread HJSON/JSON config from stdin\n"
        "  -useconffile string\n"
        "    \tread HJSON/JSON config from specified file path\n"
        "  -version\n"
        "    \tprints the version of this build\n");
}


static void stack_usage(ygg_flags *fs)
{
    print_usage(stderr, fs->argv0);
}

/* C-only hidden flags kept for existing deployments (they are not Go
 * flags and never appear in usage): --config/-c <file> (alias of
 * -useconffile) and --socks5-bind <addr> (alias of -socks). Matched
 * tokens are removed from argv before Go-style parsing. */
static int hidden_prescan(int argc, char **argv, const char **conffile_out,
                          const char **socks_out)
{
    int i, out = 1;
    *conffile_out = NULL;
    *socks_out = NULL;
    for (i = 1; i < argc; i++) {
        char *arg = argv[i];
        if (strcmp(arg, "--") == 0) {
            while (i < argc)
                argv[out++] = argv[i++];
            break;
        }
        if ((strcmp(arg, "--config") == 0 || strcmp(arg, "-c") == 0) &&
            i + 1 < argc) {
            *conffile_out = argv[i + 1];
            i++;
            continue;
        }
        if (strcmp(arg, "--socks5-bind") == 0 && i + 1 < argc) {
            *socks_out = argv[i + 1];
            i++;
            continue;
        }
        argv[out++] = arg;
    }
    argv[out] = NULL;
    return out;
}

static int yggstack_main_run(int argc, char **argv);

#ifdef _WIN32

static int g_svc_argc;
static char **g_svc_argv;
static SERVICE_STATUS_HANDLE g_svc_status_handle;
static SERVICE_STATUS g_svc_status;
static void svc_report(DWORD state, DWORD win32_exit, DWORD specific_exit,
                       DWORD wait_hint)
{
    static DWORD checkpoint = 1u;
    g_svc_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_svc_status.dwCurrentState = state;
    g_svc_status.dwWin32ExitCode = win32_exit;
    g_svc_status.dwServiceSpecificExitCode = specific_exit;
    g_svc_status.dwControlsAccepted =
        (state == SERVICE_START_PENDING)
            ? 0u
            : (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN);
    g_svc_status.dwWaitHint = wait_hint;
    g_svc_status.dwCheckPoint =
        (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING)
            ? checkpoint++
            : 0u;
    if (g_svc_status_handle != NULL)
        SetServiceStatus(g_svc_status_handle, &g_svc_status);
}

static void WINAPI svc_control_handler(DWORD control)
{
    if (control != SERVICE_CONTROL_STOP && control != SERVICE_CONTROL_SHUTDOWN)
        return;
    svc_report(SERVICE_STOP_PENDING, NO_ERROR, 0u, 15000u);
    InterlockedExchange(&g_svc_stop_requested, 1L);
    if (g_stack != NULL)
        yggstack_request_stop(g_stack);
}

static void WINAPI svc_service_main(DWORD argc, LPSTR *argv)
{
    int exit_code;
    (void)argc;
    (void)argv;
    g_svc_status_handle =
        RegisterServiceCtrlHandlerA("yggstackd", svc_control_handler);
    if (g_svc_status_handle == 0)
        return;
    svc_report(SERVICE_START_PENDING, NO_ERROR, 0u, 15000u);
    if (freopen("C:\\yggstack\\yggstackd.log", "a", stdout) == NULL)
        (void)freopen("NUL", "w", stdout);
    if (freopen("C:\\yggstack\\yggstackd.log", "a", stderr) == NULL)
        (void)freopen("NUL", "w", stderr);
    svc_report(SERVICE_RUNNING, NO_ERROR, 0u, 0u);
    exit_code = yggstack_main_run(g_svc_argc, g_svc_argv);
    fflush(stdout);
    fflush(stderr);
    if (exit_code == 0)
        svc_report(SERVICE_STOPPED, NO_ERROR, 0u, 0u);
    else
        svc_report(SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR,
                   (DWORD)exit_code, 0u);
}

#endif /* _WIN32 */

static int yggstack_main_run(int argc, char **argv)
{
    ygg_config config;
    ygg_config_error config_error;
    yggstack_error stack_error;
    ygg_flags fs;
    int genconf = 0, useconf = 0, normaliseconf = 0, exportkey = 0;
    int confjson = 0, autoconf = 0, ver = 0;
    int getaddr = 0, getsnet = 0, getpkey = 0;
    const char *useconffile = "";
    const char *logto = "stdout";
    const char *loglevel = "info";
    const char *socks_value = "";
    const char *nameserver_value = "";
    int prc;
    int exit_code = 1;
    size_t i;

    setvbuf(stdout, NULL, _IONBF, 0);
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif
    if (iw_tcp_init() != 0)
        return 2;
    {
        const char *hidden_conf = NULL, *hidden_socks = NULL;
        int na = hidden_prescan(argc, argv, &hidden_conf, &hidden_socks);
        if (hidden_conf != NULL)
            useconffile = hidden_conf;
        if (hidden_socks != NULL)
            socks_value = hidden_socks;
        argc = na;
    }
    ygg_flags_init(&fs, argv[0]);
    ygg_flags_set_usage(&fs, stack_usage);
    ygg_flag_bool(&fs, "genconf", &genconf);
    ygg_flag_bool(&fs, "useconf", &useconf);
    ygg_flag_string(&fs, "useconffile", &useconffile);
    ygg_flag_bool(&fs, "normaliseconf", &normaliseconf);
    ygg_flag_bool(&fs, "exportkey", &exportkey);
    ygg_flag_bool(&fs, "json", &confjson);
    ygg_flag_bool(&fs, "autoconf", &autoconf);
    ygg_flag_bool(&fs, "version", &ver);
    ygg_flag_string(&fs, "logto", &logto);
    ygg_flag_bool(&fs, "address", &getaddr);
    ygg_flag_bool(&fs, "subnet", &getsnet);
    ygg_flag_bool(&fs, "publickey", &getpkey);
    ygg_flag_string(&fs, "loglevel", &loglevel);
    ygg_flag_string(&fs, "socks", &socks_value);
    ygg_flag_string(&fs, "nameserver", &nameserver_value);
    ygg_flag_custom(&fs, "local-tcp", mapping_set,
                    (void *)(intptr_t)MAP_LOCAL_TCP);
    ygg_flag_custom(&fs, "local-udp", mapping_set,
                    (void *)(intptr_t)MAP_LOCAL_UDP);
    ygg_flag_custom(&fs, "remote-tcp", mapping_set,
                    (void *)(intptr_t)MAP_REMOTE_TCP);
    ygg_flag_custom(&fs, "remote-udp", mapping_set,
                    (void *)(intptr_t)MAP_REMOTE_UDP);
    prc = ygg_flags_parse(&fs, argc, argv, 0);
    if (prc != 0)
        return prc == 1 ? 0 : 2;

    (void)signal(SIGINT, request_stop);
#ifdef SIGTERM
    (void)signal(SIGTERM, request_stop);
#endif

    ygg_logger_init(&g_logger);
    ygg_logger_open(&g_logger, logto, STACK_BUILD_NAME);
    if (normaliseconf)
        ygg_logger_set_level(&g_logger, "error");
    else
        ygg_logger_set_level(&g_logger, loglevel);

    memset(&config, 0, sizeof config);
    ygg_config_init(&config);
    if (!ygg_config_init_defaults(&config, &config_error))
        panic_at(config_error.message, 107, 0x3100);
    if (ver) {
        printf("Build name: %s\n", STACK_BUILD_NAME);
        printf("Build version: %s\n", STACK_BUILD_VERSION);
        ygg_config_free(&config);
        return 0;
    }
    if (autoconf) {
        ygg_config_set_admin_listen(&config, "none");
    } else if (useconf) {
        size_t text_len = 0;
        char *text = read_all_stdin(&text_len);
        if (text == NULL)
            panic_at("out of memory", 123, 0x312b);
        if (!ygg_config_parse_text(text, text_len, &config, &config_error)) {
            free(text);
            panic_at(config_error.message, 123, 0x312b);
        }
        free(text);
    } else if (useconffile[0] != '\0') {
        if (!ygg_config_load_file(useconffile, &config, &config_error)) {
            if (config_error.stage == 1)
                panic_at(config_error.message, 129, 0x3145);
            panic_at(config_error.message, 132, 0x3137);
        }
    } else if (genconf) {
        size_t len = 0;
        char *buf;
        ygg_config_set_admin_listen(&config, "none");
        buf = format_config(&config, confjson, &len);
        if (buf == NULL)
            panic_at("out of memory", 151, 0x3100);
        fwrite(buf, 1, len, stdout);
        free(buf);
        ygg_config_free(&config);
        return 0;
    } else {
        fputs("Usage:\n", stdout);
        print_defaults_only(stderr);
        if (getaddr || getsnet)
            fputs("\nError: You need to specify some config data using "
                  "-useconf or -useconffile.\n",
                  stdout);
        ygg_config_free(&config);
        return 0;
    }

    if (getaddr) {
        uint8_t address[16];
        char text[46];
        ygg_addr_for_key(config.private_key + 32, address);
        ygg_addr_format(address, text);
        printf("%s\n", text);
        ygg_config_free(&config);
        return 0;
    }
    if (getsnet) {
        uint8_t address[16];
        char text[64];
        ygg_addr_for_key(config.private_key + 32, address);
        format_subnet_text(address, text, sizeof text);
        printf("%s\n", text);
        ygg_config_free(&config);
        return 0;
    }
    if (getpkey) {
        char hex[65];
        hex_encode_key(config.private_key + 32, hex);
        printf("%s\n", hex);
        ygg_config_free(&config);
        return 0;
    }
    if (normaliseconf) {
        size_t len = 0;
        char *buf;
        ygg_config_set_admin_listen(&config, "none");
        if (config.private_key_path != NULL &&
            config.private_key_path[0] != '\0')
            ygg_config_clear_private_key(&config);
        buf = format_config(&config, confjson, &len);
        if (buf == NULL)
            panic_at("out of memory", 186, 0x3100);
        fwrite(buf, 1, len, stdout);
        free(buf);
        ygg_config_free(&config);
        return 0;
    }
    if (exportkey) {
        char pem[512];
        size_t plen = 0;
        if (!ygg_config_format_pem_private_key(&config, pem, sizeof pem,
                                               &plen))
            panic_at("out of memory", 194, 0x3100);
        fwrite(pem, 1, plen, stdout);
        fputc('\n', stdout);
        ygg_config_free(&config);
        return 0;
    }

    /* AllowedPublicKeys hex decoding precedes core.New (no Build lines
     * yet): panic :232. */
    for (i = 0; i < config.allowed_public_keys.count; i++) {
        uint8_t tmp[32];
        size_t dlen = 0;
        char herr[160];
        if (!ygg_config_hex_decode_go(config.allowed_public_keys.items[i],
                                      tmp, sizeof tmp, &dlen, herr,
                                      sizeof herr))
            panic_at(herr, 232, 0x3113);
    }
    ygg_logger_infof(&g_logger, "Build name: %s", STACK_BUILD_NAME);
    /* a "unknown" build version is not logged by core.New */
    if (yggstack_create(&config, &g_stack, &stack_error) != YGGSTACK_OK) {
        char msg[512];
        if (strcmp(stack_error.field, "Peers") == 0 ||
            strcmp(stack_error.field, "InterfacePeers") == 0)
            snprintf(msg, sizeof msg,
                     "failed to apply configuration option core.Peer: %s",
                     stack_error.message);
        else
            snprintf(msg, sizeof msg, "%s", stack_error.message);
        panic_at(msg, 237, 0x3107);
    }
    ygg_node_set_log_fn(yggstack_get_node(g_stack), node_log_cb, NULL);
    (void)yggstack_start_node(g_stack, &stack_error);
    {
        char public_key_hex[65];
        char address_text[46];
        char subnet_text[64];
        hex_encode_key(ygg_node_public_key(yggstack_get_node(g_stack))->b,
                       public_key_hex);
        ygg_addr_format(yggstack_address(g_stack), address_text);
        format_subnet_text(yggstack_address(g_stack), subnet_text,
                           sizeof subnet_text);
        ygg_logger_printf(&g_logger, "Your public key is %s", public_key_hex);
        ygg_logger_printf(&g_logger, "Your IPv6 address is %s", address_text);
        ygg_logger_printf(&g_logger, "Your IPv6 subnet is %s", subnet_text);
        ygg_logger_printf(&g_logger, "Your Yggstack resolver name is %s.pk.ygg",
                          public_key_hex);
    }
    flush_deferred();
    /* Admin socket: admin.New exits(1) by itself on listen failure. */
    {
        const char *admin_listen =
            config.admin_listen != NULL ? config.admin_listen : "";
        char errbuf[640];
        char bound[320];
        int kind = 0;
        int rc = ygg_admin_server_start_ex(yggstack_get_node(g_stack),
                                           admin_listen, &g_admin, errbuf,
                                           sizeof errbuf, &kind, bound,
                                           sizeof bound);
        if (rc < 0) {
            ygg_logger_errorf(&g_logger, "%s", errbuf);
            yggstack_destroy(g_stack);
            g_stack = NULL;
            ygg_config_free(&config);
            return 1;
        }
        if (rc == 2)
            ygg_logger_warnf(&g_logger, "%s", errbuf);
        if (g_admin != NULL)
            ygg_logger_printf(&g_logger,
                              "%s admin socket listening on %s",
                              kind == 2 ? "UNIX" : "TCP", bound);
    }
    /* Multicast: regexp.MustCompile per interface (panic :268). */
    for (i = 0; i < config.multicast_interfaces_count; i++) {
        char rerr[1200];
        const char *pat = config.multicast_interfaces[i].regex != NULL
                              ? config.multicast_interfaces[i].regex
                              : "";
        if (!ygg_go_regexp_validate(pat, rerr, sizeof rerr))
            panic_mustcompile(rerr, strlen(pat));
    }
    if (yggstack_start_multicast(g_stack, &stack_error) != YGGSTACK_OK)
        panic_at(stack_error.message, 272, 0x3100);

    /* Register forwards with the stack (bind happens below, in Go
     * goroutine order). */
    {
        int k;
        for (k = 0; k < 4; k++) {
            mapping_list *list = &g_map_lists[k];
            size_t j;
            for (j = 0; j < list->count; j++) {
                go_mapping *m = &list->items[j].m;
                yggstack_result r = YGGSTACK_OK;
                uint32_t listen_v4 = 0;
                if ((k == MAP_LOCAL_TCP || k == MAP_LOCAL_UDP) &&
                    m->first_kind == ADDR_V4)
                    listen_v4 = m->first_v4;
                switch (k) {
                case MAP_LOCAL_TCP:
                    r = yggstack_add_local_tcp(
                        g_stack, listen_v4, (uint16_t)m->first_port,
                        m->second_v6, (uint16_t)m->second_port);
                    break;
                case MAP_LOCAL_UDP:
                    r = yggstack_add_local_udp(
                        g_stack, listen_v4, (uint16_t)m->first_port,
                        m->second_v6, (uint16_t)m->second_port);
                    break;
                case MAP_REMOTE_TCP:
                    r = yggstack_add_remote_tcp(
                        g_stack, (uint16_t)m->first_port,
                        m->second_kind == ADDR_V4 ? m->second_v4 : 0x7f000001u,
                        (uint16_t)m->second_port);
                    break;
                default:
                    r = yggstack_add_remote_udp(
                        g_stack, (uint16_t)m->first_port,
                        m->second_kind == ADDR_V4 ? m->second_v4 : 0x7f000001u,
                        (uint16_t)m->second_port);
                    break;
                }
                if (r != YGGSTACK_OK) {
                    panic_at("too many port mappings (limit reached)",
                             73, 0);
                }
            }
        }
    }
    /* Fix manager indices: tcp manager holds local+remote tcp specs in
     * add order; we add local-tcp first, then remote-tcp (and likewise
     * udp). Go logs in per-kind flag order; the stacks' managers are
     * fed in the same per-kind order. Recompute indices properly: */
    {
        size_t lt = 0, lu = 0, rt = 0, ru = 0, j;
        /* tcp manager: locals were added in MAP_LOCAL_TCP pass, remotes
         * in MAP_REMOTE_TCP pass; index = position within its kind
         * offset by the other kind's count that precedes it. */
        for (j = 0; j < g_map_lists[MAP_LOCAL_TCP].count; j++)
            g_map_lists[MAP_LOCAL_TCP].items[j].manager_index = lt++;
        for (j = 0; j < g_map_lists[MAP_REMOTE_TCP].count; j++)
            g_map_lists[MAP_REMOTE_TCP].items[j].manager_index = lt + rt++;
        for (j = 0; j < g_map_lists[MAP_LOCAL_UDP].count; j++)
            g_map_lists[MAP_LOCAL_UDP].items[j].manager_index = lu++;
        for (j = 0; j < g_map_lists[MAP_REMOTE_UDP].count; j++)
            g_map_lists[MAP_REMOTE_UDP].items[j].manager_index = lu + ru++;
    }

    /* SOCKS server. */
    if (socks_value != NULL && socks_value[0] != '\0') {
        if (nameserver_value != NULL && nameserver_value[0] != '\0') {
            /* SplitHostPort; on error the port defaults to "dns". */
            char host[256], portstr[128];
            long long nsport = 53;
            int have_hostport =
                go_split_hostport(nameserver_value, host, sizeof host,
                                  portstr, sizeof portstr);
            const char *h = have_hostport ? host : nameserver_value;
            int kind;
            uint32_t v4 = 0;
            uint8_t v6[16];
            if (have_hostport) {
                uint16_t p16;
                char perr[256];
                if (socks_parse_port(portstr, &p16, perr, sizeof perr))
                    nsport = p16;
            }
            if (nsport > 0 && nsport <= 65535 &&
                go_parse_ip(h, &kind, &v4, v6) && kind == ADDR_V6)
                (void)yggstack_set_nameserver(g_stack, v6,
                                              (uint16_t)nsport);
            /* unusable nameserver strings are deferred to query time
             * by Go's resolver; startup is unaffected */
        } else {
            ygg_logger_infof(&g_logger, "DNS nameserver is not set!");
            ygg_logger_infof(
                &g_logger,
                "SOCKS server will not be able to resolve hostnames other "
                "than .pk.ygg !");
        }
        if (strchr(socks_value, ':') != NULL) {
            socks_addr sa;
            char perr[512];
            int oserr = 0;
            ygg_logger_infof(&g_logger, "Starting SOCKS server on %s",
                             socks_value);
            if (!socks_parse_addr(socks_value, &sa, perr, sizeof perr))
                panic_at(perr, 313, 0x30ca);
            (void)yggstack_set_socks(g_stack, sa.ipv4, sa.port);
            if (yggstack_start_socks(g_stack, &oserr) != YGGSTACK_OK) {
                char ebuf[128], msg[768];
                go_errno_text(oserr, ebuf, sizeof ebuf);
                snprintf(msg, sizeof msg, "listen tcp %s: bind: %s",
                         sa.display, ebuf);
                panic_at(msg, 313, 0x30ca);
            }
            g_socks_is_unix = 0;
        } else {
            ygg_logger_infof(&g_logger,
                             "Starting SOCKS server with socket file %s",
                             socks_value);
            g_socks_is_unix = 1;
            {
                int oserr = 0;
                if (yggstack_start_socks_unix(g_stack, &oserr) !=
                    YGGSTACK_OK) {
                    char ebuf[128], msg[768];
                    go_errno_text(oserr, ebuf, sizeof ebuf);
                    snprintf(msg, sizeof msg, "listen unix %s: bind: %s",
                             socks_value, ebuf);
                    panic_at(msg, 341, 0x30be);
                }
            }
            socks_unix_listen(socks_value);
        }
    }

    /* Port mappings, in Go's goroutine creation order:
     * local-tcp, local-udp, remote-tcp, remote-udp. */
    {
        int k;
        for (k = 0; k < 4; k++) {
            mapping_list *list = &g_map_lists[k];
            size_t j;
            for (j = 0; j < list->count; j++) {
                cli_mapping *e = &list->items[j];
                go_mapping *m = &e->m;
                char mapped[128], listen[128], msg[768];
                int udp = (k == MAP_LOCAL_UDP || k == MAP_REMOTE_UDP);
                if (k == MAP_REMOTE_TCP || k == MAP_REMOTE_UDP) {
                    int kind = m->second_kind;
                    uint32_t v4 = m->second_v4;
                    uint8_t v6[16];
                    if (kind == ADDR_NONE) {
                        kind = ADDR_V6;
                        memset(v6, 0, 16);
                        v6[15] = 1; /* Go default: IPv6 loopback */
                    } else {
                        memcpy(v6, m->second_v6, 16);
                    }
                    {
                        yggstack_result sr = udp
                            ? yggstack_start_udp_forward(
                                  g_stack, e->manager_index, NULL)
                            : yggstack_start_tcp_forward(
                                  g_stack, e->manager_index, NULL);
                        if (sr != YGGSTACK_OK) {
                            format_go_addr(listen, sizeof listen, ADDR_NONE,
                                           0, NULL, m->first_port);
                            snprintf(msg, sizeof msg,
                                     "listen %s %s: bind: address already in use",
                                     udp ? "udp" : "tcp", listen);
                            if (udp)
                                panic_mapping(msg, 6, 478, 0, 474, 0);
                            else
                                panic_mapping(msg, 5, 450, 0, 447, 0);
                        }
                    }
                    format_go_addr(mapped, sizeof mapped, kind, v4, v6,
                                   m->second_port);
                    ygg_logger_infof(
                        &g_logger, "Mapping Yggdrasil %s port %lld to %s",
                        udp ? "UDP" : "TCP", m->first_port, mapped);
                } else {
                    int oserr = 0;
                    yggstack_result r;
                    if (m->first_port < 0 || m->first_port > 65535) {
                        format_go_addr(listen, sizeof listen, m->first_kind,
                                       m->first_v4, m->first_v6,
                                       m->first_port);
                        snprintf(msg, sizeof msg,
                                 "listen %s %s: bind: invalid argument",
                                 udp ? "udp" : "tcp", listen);
                        if (udp)
                            panic_mapping(msg, 4, 389, 0x5c5, 385, 0x2abe);
                        else
                            panic_mapping(msg, 3, 361, 0x251, 358, 0x2950);
                    }
                    r = udp ? yggstack_start_udp_forward(
                                  g_stack, e->manager_index, &oserr)
                            : yggstack_start_tcp_forward(
                                  g_stack, e->manager_index, &oserr);
                    if (r != YGGSTACK_OK) {
                        char ebuf[128];
                        format_go_addr(listen, sizeof listen, m->first_kind,
                                       m->first_v4, m->first_v6,
                                       m->first_port);
                        go_errno_text(oserr, ebuf, sizeof ebuf);
                        snprintf(msg, sizeof msg, "listen %s %s: bind: %s",
                                 udp ? "udp" : "tcp", listen, ebuf);
                        if (udp)
                            panic_mapping(msg, 4, 389, 0x5c5, 385, 0x2abe);
                        else
                            panic_mapping(msg, 3, 361, 0x251, 358, 0x2950);
                    }
                    format_go_addr(mapped, sizeof mapped, m->second_kind,
                                   m->second_v4, m->second_v6,
                                   m->second_port);
                    ygg_logger_infof(&g_logger,
                                     "Mapping local %s port %lld to "
                                     "Yggdrasil %s",
                                     udp ? "UDP" : "TCP", m->first_port,
                                     mapped);
                }
            }
        }
    }

    exit_code = 0;
    while (!yggstack_stopping(g_stack) && !g_stop_requested) {
#ifdef _WIN32
        if (g_svc_stop_requested != 0L && g_stack != NULL)
            yggstack_request_stop(g_stack);
#endif
        if (yggstack_run_once(g_stack, 20u) != YGGSTACK_OK) {
            exit_code = 1;
            break;
        }
    }

    ygg_admin_server_stop(g_admin);
    g_admin = NULL;
    if (g_socks_is_unix && g_socks_unix_fd >= 0) {
#ifndef _WIN32
        g_socks_unix_stop = 1;
        if (g_socks_unix_thread_started) {
            (void)pthread_join(g_socks_unix_thread, NULL);
            g_socks_unix_thread_started = 0;
        }
        shutdown(g_socks_unix_fd, SHUT_RDWR);
        close(g_socks_unix_fd);
        if (g_socks_unix_path != NULL)
            unlink(g_socks_unix_path);
#endif
        g_socks_unix_fd = -1;
        if (g_socks_unix_path != NULL) {
            free(g_socks_unix_path);
            g_socks_unix_path = NULL;
        }
        ygg_logger_infof(&g_logger, "Stopped SOCKS5 UNIX socket listener");
    } else if (socks_value != NULL && socks_value[0] != '\0' &&
               strchr(socks_value, ':') != NULL) {
        ygg_logger_infof(&g_logger, "Stopped SOCKS5 TCP listener");
    }
    yggstack_destroy(g_stack);
    g_stack = NULL;
    flush_deferred();
    ygg_config_free(&config);
    return exit_code;
}

#ifdef _WIN32
int main(int argc, char **argv)
{
    static char svc_name[] = "yggstackd";
    SERVICE_TABLE_ENTRYA dispatch_table[] = {{svc_name, svc_service_main},
                                             {NULL, NULL}};
    g_svc_argc = argc;
    g_svc_argv = argv;
    if (StartServiceCtrlDispatcherA(dispatch_table))
        return 0;
    if (GetLastError() != ERROR_FAILED_SERVICE_CONTROLLER_CONNECT)
        fprintf(stderr,
                "warning: StartServiceCtrlDispatcher failed (%lu)\n",
                (unsigned long)GetLastError());
    return yggstack_main_run(argc, argv);
}
#else
int main(int argc, char **argv)
{
    return yggstack_main_run(argc, argv);
}
#endif
