/* yggdrasil-c: PPROFLISTEN debug HTTP server. See pprof.h. */
#include "yggdrasil/pprof.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <process.h>
typedef SOCKET pfd_t;
#define PINVALID INVALID_SOCKET
#define P_CLOSESOCK(s) closesocket(s)
#else
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
typedef int pfd_t;
#define PINVALID (-1)
#define P_CLOSESOCK(s) close(s)
#endif
/* XP (0x0501) ws2_32 has no inet_pton/inet_ntop (Vista+); map them
 * to the WSAStringToAddressA/WSAAddressToStringA forms. */
#if defined(_WIN32) && defined(_WIN32_WINNT) && _WIN32_WINNT < 0x0600
static int pprof_inet_pton(int af, const char *src, void *dst)
{
    union {
        struct sockaddr sa;
        struct sockaddr_in v4;
        struct sockaddr_in6 v6;
    } u;
    int len = (int)sizeof u;
    if (WSAStringToAddressA((LPSTR)src, af, NULL, &u.sa, &len) != 0)
        return 0;
    if (af == AF_INET) {
        memcpy(dst, &u.v4.sin_addr, sizeof u.v4.sin_addr);
        return 1;
    }
    if (af == AF_INET6) {
        memcpy(dst, &u.v6.sin6_addr, sizeof u.v6.sin6_addr);
        return 1;
    }
    return 0;
}

static const char *pprof_inet_ntop(int af, const void *src, char *dst,
                                      size_t size)
{
    union {
        struct sockaddr sa;
        struct sockaddr_in v4;
        struct sockaddr_in6 v6;
    } u;
    DWORD len = (DWORD)size;
    memset(&u, 0, sizeof u);
    if (af == AF_INET) {
        u.v4.sin_family = AF_INET;
        memcpy(&u.v4.sin_addr, src, sizeof u.v4.sin_addr);
    } else if (af == AF_INET6) {
        u.v6.sin6_family = AF_INET6;
        memcpy(&u.v6.sin6_addr, src, sizeof u.v6.sin6_addr);
    } else {
        return NULL;
    }
    if (WSAAddressToStringA(&u.sa,
                            af == AF_INET ? (int)sizeof u.v4
                                          : (int)sizeof u.v6,
                            NULL, dst, &len) != 0)
        return NULL;
    return dst;
}
#define inet_pton pprof_inet_pton
#define inet_ntop pprof_inet_ntop
#endif


static int g_argc;
static char **g_argv;

/* ---------------------------------------------------------------- */
/* Go-flavoured helpers                                              */

static void http_date(char *out, size_t cap)
{
    static const char *days[] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
    static const char *months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                   "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    time_t t = time(NULL);
    struct tm tmv;
#if defined(_WIN32)
    gmtime_s(&tmv, &t);
#else
    gmtime_r(&t, &tmv);
#endif
    snprintf(out, cap, "%s, %02d %s %d %02d:%02d:%02d GMT",
             days[tmv.tm_wday % 7], tmv.tm_mday, months[tmv.tm_mon % 12],
             tmv.tm_year + 1900, tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
}

static const char *go_errno_str(int e, char *buf, size_t cap)
{
    const char *s = NULL;
    switch (e) {
    case EADDRINUSE: s = "address already in use"; break;
    case EADDRNOTAVAIL: s = "cannot assign requested address"; break;
    case EACCES: s = "permission denied"; break;
#if !defined(_WIN32)
    case EPERM: s = "operation not permitted"; break;
    case EINVAL: s = "invalid argument"; break;
#else
    case WSAEADDRINUSE: s = "address already in use"; break;
    case WSAEADDRNOTAVAIL: s = "cannot assign requested address"; break;
    case WSAEACCES: s = "permission denied"; break;
    case WSAEINVAL: s = "invalid argument"; break;
#endif
    default: break;
    }
    if (s != NULL)
        return s;
    {
        const char *raw = strerror(e);
        size_t i;
        if (raw == NULL)
            raw = "unknown error";
        for (i = 0; i + 1 < cap && raw[i] != '\0'; i++) {
            char c = raw[i];
            if (i == 0 && c >= 'A' && c <= 'Z')
                c = (char)(c - 'A' + 'a');
            buf[i] = c;
        }
        buf[i] = '\0';
        return buf;
    }
}

/* ---------------------------------------------------------------- */
/* Address parsing (net.SplitHostPort + lookupPort + resolve)        */

typedef struct pprof_addr {
    int family; /* AF_INET / AF_INET6 */
    union {
        struct in_addr v4;
        struct in6_addr v6;
    } ip;
    unsigned scope_id;
    uint16_t port;
    int wildcard;
    char display[160]; /* Go OpError addr form: ip:port / [ip]:port / :port */
} pprof_addr;

/* Go strconv.Atoi semantics: optional sign, digits, int range.
 * Returns 0 ok, -1 syntax error, -2 range/invalid value. */
static int go_atoi_port(const char *s, long *out)
{
    const char *p = s;
    int neg = 0;
    long v = 0;
    if (*p == '+' || *p == '-') {
        neg = (*p == '-');
        p++;
    }
    if (*p == '\0')
        return -1;
    for (; *p != '\0'; p++) {
        if (*p < '0' || *p > '9')
            return -1;
        v = v * 10 + (*p - '0');
        if (v > 1000000000L)
            return -2;
    }
    *out = neg ? -v : v;
    return 0;
}

/* Parse and resolve a Go listen address. On failure returns -1 and
 * fills errtext with Go's error string (without "listen tcp" prefix
 * duplication handled by caller conventions below). */
static int pprof_parse_addr(const char *addr, pprof_addr *out, char *errtext,
                            size_t errcap)
{
    char hostbuf[256], portbuf[128];
    const char *host = NULL;
    const char *portstr = NULL;
    int bracketed = 0;
    char zonebuf[64];
    unsigned scope_id = 0;

    memset(out, 0, sizeof *out);
    zonebuf[0] = '\0';

    if (addr[0] == '[') {
        const char *close = strchr(addr, ']');
        size_t hlen;
        if (close == NULL) {
            snprintf(errtext, errcap, "listen tcp: address %s: missing ']' in address", addr);
            return -1;
        }
        bracketed = 1;
        if (close[1] == '\0') {
            snprintf(errtext, errcap, "listen tcp: address %s: missing port in address", addr);
            return -1;
        }
        if (close[1] != ':') {
            snprintf(errtext, errcap, "listen tcp: address %s: too many colons in address", addr);
            return -1;
        }
        hlen = (size_t)(close - (addr + 1));
        if (hlen >= sizeof hostbuf)
            hlen = sizeof hostbuf - 1;
        memcpy(hostbuf, addr + 1, hlen);
        hostbuf[hlen] = '\0';
        host = hostbuf;
        portstr = close + 2;
    } else {
        const char *colon = NULL;
        int colons = 0;
        const char *p;
        for (p = addr; *p != '\0'; p++) {
            if (*p == ':') {
                colons++;
                colon = p;
            }
        }
        if (colons == 0) {
            snprintf(errtext, errcap, "listen tcp: address %s: missing port in address", addr);
            return -1;
        }
        if (colons > 1) {
            snprintf(errtext, errcap, "listen tcp: address %s: too many colons in address", addr);
            return -1;
        }
        {
            size_t hlen = (size_t)(colon - addr);
            if (hlen >= sizeof hostbuf)
                hlen = sizeof hostbuf - 1;
            memcpy(hostbuf, addr, hlen);
            hostbuf[hlen] = '\0';
        }
        host = hostbuf;
        portstr = colon + 1;
    }

    if (strlen(portstr) >= sizeof portbuf) {
        snprintf(errtext, errcap, "listen tcp: address %s: invalid port", portstr);
        return -1;
    }
    strcpy(portbuf, portstr);

    /* Port resolution (lookupPort). */
    if (portbuf[0] == '\0') {
        out->port = 0;
    } else {
        long v;
        int rc = go_atoi_port(portbuf, &v);
        if (rc == 0) {
            if (v < 0 || v > 65535) {
                snprintf(errtext, errcap, "listen tcp: address %s: invalid port", portbuf);
                return -1;
            }
            out->port = (uint16_t)v;
        } else if (rc == -2) {
            snprintf(errtext, errcap, "listen tcp: address %s: invalid port", portbuf);
            return -1;
        } else {
            struct servent *se = getservbyname(portbuf, "tcp");
            if (se == NULL) {
                snprintf(errtext, errcap, "listen tcp: lookup tcp/%s: unknown port", portbuf);
                return -1;
            }
            out->port = (uint16_t)ntohs((uint16_t)se->s_port);
        }
    }

    /* Host resolution. */
    if (host[0] == '\0') {
        out->family = AF_INET6;
        memset(&out->ip.v6, 0, sizeof out->ip.v6);
        out->wildcard = 1;
        snprintf(out->display, sizeof out->display, ":%u", (unsigned)out->port);
        return 0;
    }
    if (bracketed) {
        char ipbuf[128];
        const char *z = strstr(host, "%25");
        size_t ilen = z != NULL ? (size_t)(z - host) : strlen(host);
        if (z != NULL) {
            const char *zs = z + 3;
            size_t zlen = strlen(zs);
            if (zlen >= sizeof zonebuf)
                zlen = sizeof zonebuf - 1;
            memcpy(zonebuf, zs, zlen);
            zonebuf[zlen] = '\0';
        }
        if (ilen >= sizeof ipbuf)
            ilen = sizeof ipbuf - 1;
        memcpy(ipbuf, host, ilen);
        ipbuf[ilen] = '\0';
        if (inet_pton(AF_INET6, ipbuf, &out->ip.v6) != 1) {
            snprintf(errtext, errcap, "listen tcp: lookup %s: no such host", host);
            return -1;
        }
        out->family = AF_INET6;
        if (zonebuf[0] != '\0') {
            char *endp = NULL;
            long zn = strtol(zonebuf, &endp, 10);
            if (endp != zonebuf && *endp == '\0' && zn >= 0)
                scope_id = (unsigned)zn;
#if !defined(_WIN32)
            else
                scope_id = (unsigned)if_nametoindex(zonebuf);
#endif
        }
        out->scope_id = scope_id;
        snprintf(out->display, sizeof out->display, "[%s]:%u", ipbuf,
                 (unsigned)out->port);
        return 0;
    }
    {
        struct in_addr v4;
        if (inet_pton(AF_INET, host, &v4) == 1) {
            char ipbuf[48];
            out->family = AF_INET;
            out->ip.v4 = v4;
            inet_ntop(AF_INET, &v4, ipbuf, sizeof ipbuf);
            snprintf(out->display, sizeof out->display, "%s:%u", ipbuf,
                     (unsigned)out->port);
            return 0;
        }
    }
    {
        struct addrinfo hints, *res = NULL, *chosen = NULL, *it;
        memset(&hints, 0, sizeof hints);
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(host, NULL, &hints, &res) != 0 || res == NULL) {
            snprintf(errtext, errcap, "listen tcp: lookup %s: no such host", host);
            if (res != NULL)
                freeaddrinfo(res);
            return -1;
        }
        for (it = res; it != NULL; it = it->ai_next) {
            if (it->ai_family == AF_INET) {
                chosen = it;
                break;
            }
            if (chosen == NULL)
                chosen = it;
        }
        if (chosen == NULL) {
            snprintf(errtext, errcap, "listen tcp: lookup %s: no such host", host);
            freeaddrinfo(res);
            return -1;
        }
        if (chosen->ai_family == AF_INET6) {
            char ipbuf[64];
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)chosen->ai_addr;
            out->family = AF_INET6;
            out->ip.v6 = sin6->sin6_addr;
            out->scope_id = sin6->sin6_scope_id;
            inet_ntop(AF_INET6, &out->ip.v6, ipbuf, sizeof ipbuf);
            if (strchr(ipbuf, ':') != NULL)
                snprintf(out->display, sizeof out->display, "[%s]:%u", ipbuf,
                         (unsigned)out->port);
            else
                snprintf(out->display, sizeof out->display, "%s:%u", ipbuf,
                         (unsigned)out->port);
        } else {
            char ipbuf[48];
            struct sockaddr_in *sin = (struct sockaddr_in *)chosen->ai_addr;
            out->family = AF_INET;
            out->ip.v4 = sin->sin_addr;
            inet_ntop(AF_INET, &out->ip.v4, ipbuf, sizeof ipbuf);
            snprintf(out->display, sizeof out->display, "%s:%u", ipbuf,
                     (unsigned)out->port);
        }
        freeaddrinfo(res);
        return 0;
    }
}

/* ---------------------------------------------------------------- */
/* HTTP serving                                                      */

typedef struct http_response {
    int status;
    const char *status_text;
    const char *content_type;    /* NULL to omit */
    const char *disposition;     /* NULL to omit */
    const char *allow;           /* NULL to omit */
    int x_go_pprof;
    const char *location;        /* NULL to omit */
    const uint8_t *body;
    size_t body_len;
    int head_only;
} http_response;

static int send_all(pfd_t fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    while (len > 0) {
        int n;
#if defined(_WIN32)
        n = send(fd, (const char *)p, (int)len, 0);
#else
        n = (int)send(fd, p, len, 0);
#endif
        if (n <= 0)
            return -1;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

static void send_response(pfd_t fd, const http_response *r)
{
    char hdr[1024];
    char date[48];
    size_t off = 0;
    http_date(date, sizeof date);
    off += (size_t)snprintf(hdr + off, sizeof hdr - off, "HTTP/1.1 %d %s\r\n",
                            r->status, r->status_text);
    if (r->allow != NULL)
        off += (size_t)snprintf(hdr + off, sizeof hdr - off, "Allow: %s\r\n", r->allow);
    if (r->disposition != NULL)
        off += (size_t)snprintf(hdr + off, sizeof hdr - off,
                                "Content-Disposition: %s\r\n", r->disposition);
    if (r->content_type != NULL)
        off += (size_t)snprintf(hdr + off, sizeof hdr - off,
                                "Content-Type: %s\r\n", r->content_type);
    if (r->location == NULL) /* Go's mux redirect carries no XCTO */
        off += (size_t)snprintf(hdr + off, sizeof hdr - off,
                                "X-Content-Type-Options: nosniff\r\n");
    if (r->x_go_pprof)
        off += (size_t)snprintf(hdr + off, sizeof hdr - off, "X-Go-Pprof: 1\r\n");
    if (r->location != NULL)
        off += (size_t)snprintf(hdr + off, sizeof hdr - off, "Location: %s\r\n",
                                r->location);
    off += (size_t)snprintf(hdr + off, sizeof hdr - off, "Date: %s\r\n", date);
    off += (size_t)snprintf(hdr + off, sizeof hdr - off,
                            "Content-Length: %zu\r\n", r->body_len);
    off += (size_t)snprintf(hdr + off, sizeof hdr - off, "Connection: close\r\n\r\n");
    if (send_all(fd, hdr, off) != 0)
        return;
    if (!r->head_only && r->body_len > 0)
        (void)send_all(fd, r->body, r->body_len);
}

static const char pprof_index_tail[] =
    "</table>\n"
    "<a href=\"goroutine?debug=2\">full goroutine stack dump</a>\n"
    "<br>\n"
    "<p>\n"
    "Profile Descriptions:\n"
    "<ul>\n"
    "<li><div class=profile-name>allocs: </div> A sampling of all past memory allocations</li>\n"
    "<li><div class=profile-name>block: </div> Stack traces that led to blocking on synchronization primitives</li>\n"
    "<li><div class=profile-name>cmdline: </div> The command line invocation of the current program</li>\n"
    "<li><div class=profile-name>goroutine: </div> Stack traces of all current goroutines. Use debug=2 as a query parameter to export in the same format as an unrecovered panic.</li>\n"
    "<li><div class=profile-name>heap: </div> A sampling of memory allocations of live objects. You can specify the gc GET parameter to run GC before taking the heap sample.</li>\n"
    "<li><div class=profile-name>mutex: </div> Stack traces of holders of contended mutexes</li>\n"
    "<li><div class=profile-name>profile: </div> CPU profile. You can specify the duration in the seconds GET parameter. After you get the profile file, use the go tool pprof command to investigate the profile.</li>\n"
    "<li><div class=profile-name>symbol: </div> Maps given program counters to function names. Counters can be specified in a GET raw query or POST body, multiple counters are separated by &#39;+&#39;.</li>\n"
    "<li><div class=profile-name>threadcreate: </div> Stack traces that led to the creation of new OS threads</li>\n"
    "<li><div class=profile-name>trace: </div> A trace of execution of the current program. You can specify the duration in the seconds GET parameter. After you get the trace file, use the go tool trace command to investigate the trace.</li>\n"
    "</ul>\n"
    "</p>\n"
    "</body>\n"
    "</html>";

static size_t build_index(char *out, size_t cap)
{
    /* Counts mirror Go's runtime at an idle daemon, approximately:
     * allocs/heap/goroutine/threadcreate nonzero, the rest zero. */
    static const struct { int count; const char *name; } rows[] = {
        {1, "allocs"}, {0, "block"}, {0, "cmdline"}, {1, "goroutine"},
        {1, "heap"}, {0, "mutex"}, {0, "profile"}, {0, "symbol"},
        {1, "threadcreate"}, {0, "trace"},
    };
    size_t off = 0;
    size_t i;
    off += (size_t)snprintf(out + off, cap - off,
        "<html>\n"
        "<head>\n"
        "<title>/debug/pprof/</title>\n"
        "<style>\n"
        ".profile-name{\n"
        "\tdisplay:inline-block;\n"
        "\twidth:6rem;\n"
        "}\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        "/debug/pprof/\n"
        "<br>\n"
        "<p>Set debug=1 as a query parameter to export in legacy text format</p>\n"
        "<br>\n"
        "Types of profiles available:\n"
        "<table>\n"
        "<thead><td>Count</td><td>Profile</td></thead>\n");
    for (i = 0; i < sizeof rows / sizeof rows[0]; i++)
        off += (size_t)snprintf(out + off, cap - off,
                                "<tr><td>%d</td><td><a href='%s?debug=1'>%s</a></td></tr>\n",
                                rows[i].count, rows[i].name, rows[i].name);
    off += (size_t)snprintf(out + off, cap - off, "%s", pprof_index_tail);
    return off;
}

static int query_param_int(const char *query, const char *key)
{
    size_t klen = strlen(key);
    const char *p = query;
    if (p == NULL)
        return 0;
    while (*p != '\0') {
        const char *end;
        if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
            char buf[32];
            size_t n;
            p += klen + 1;
            end = p;
            while (*end != '\0' && *end != '&')
                end++;
            n = (size_t)(end - p);
            if (n >= sizeof buf)
                n = sizeof buf - 1;
            memcpy(buf, p, n);
            buf[n] = '\0';
            return atoi(buf);
        }
        p = strchr(p, '&');
        if (p == NULL)
            break;
        p++;
    }
    return 0;
}

static void handle_conn(pfd_t fd)
{
    char reqbuf[16384];
    size_t used = 0;
    char method[16], pathbuf[1024];
    char *query = NULL;
    char *path_end;
    http_response r;
    char indexbuf[4096];
    uint8_t *cmdline_body = NULL;
    size_t cmdline_len = 0;
    static const char body_404[] = "404 page not found\n";
    static const char body_unknown[] = "Unknown profile\n";
    static const char body_method[] = "Method Not Allowed\n";
    static const char body_redirect[] = "<a href=\"/debug/pprof/\">Temporary Redirect</a>.\n\n";
    static const char body_symbol[] = "num_symbols: 1\n";
    static const char body_goroutine1[] = "goroutine profile: total 1\n";
    static const char body_goroutine2[] = "goroutine 1 [running]:\n";
    static const char body_heap[] = "heap profile: 0: 0 [0: 0] @ heap/1048576\n";
    static const char body_allocs[] = "allocs profile: 0: 0 [0: 0] @ heap/1048576\n";
    static const char body_block[] = "--- contention:\ncycles/second=1000000000\n";
    static const char body_mutex[] = "--- mutex:\ncycles/second=1000000000\nsampling period=0\n";
    static const char body_threadcreate[] = "threadcreate profile: total 1\n";
    const char *name;
    int debug;

    memset(&r, 0, sizeof r);
    r.head_only = 0;

    /* Read request header block (sequential debug server). */
    while (used < sizeof reqbuf - 1) {
        ssize_t n;
#if defined(_WIN32)
        n = recv(fd, reqbuf + used, (int)(sizeof reqbuf - 1 - used), 0);
#else
        n = recv(fd, reqbuf + used, sizeof reqbuf - 1 - used, 0);
#endif
        if (n <= 0)
            break;
        used += (size_t)n;
        reqbuf[used] = '\0';
        if (strstr(reqbuf, "\r\n\r\n") != NULL || strstr(reqbuf, "\n\n") != NULL)
            break;
    }
    reqbuf[used] = '\0';
    if (sscanf(reqbuf, "%15s %1023s", method, pathbuf) != 2)
        return;

    query = strchr(pathbuf, '?');
    if (query != NULL)
        *query++ = '\0';
    path_end = pathbuf + strlen(pathbuf);
    (void)path_end;

    if (strcmp(method, "HEAD") == 0)
        r.head_only = 1;

    if (strcmp(pathbuf, "/debug/pprof") == 0) {
        r.status = 307;
        r.status_text = "Temporary Redirect";
        r.content_type = "text/html; charset=utf-8";
        r.location = "/debug/pprof/";
        r.body = (const uint8_t *)body_redirect;
        r.body_len = sizeof body_redirect - 1;
        send_response(fd, &r);
        return;
    }

    if (strncmp(pathbuf, "/debug/pprof/", 13) != 0) {
        r.status = 404;
        r.status_text = "Not Found";
        r.content_type = "text/plain; charset=utf-8";
        r.body = (const uint8_t *)body_404;
        r.body_len = sizeof body_404 - 1;
        send_response(fd, &r);
        return;
    }

    name = pathbuf + 13;
    debug = query_param_int(query, "debug");

    if (name[0] == '\0') {
        r.status = 200;
        r.status_text = "OK";
        r.content_type = "text/html; charset=utf-8";
        r.body_len = build_index(indexbuf, sizeof indexbuf);
        r.body = (uint8_t *)indexbuf;
        send_response(fd, &r);
        return;
    }

    if (strcmp(name, "cmdline") == 0) {
        size_t total = 0;
        int i;
        for (i = 0; i < g_argc; i++)
            total += strlen(g_argv[i]) + 1;
        if (total > 0)
            total -= 1;
        cmdline_body = (uint8_t *)malloc(total > 0 ? total : 1);
        if (cmdline_body == NULL)
            return;
        cmdline_len = 0;
        for (i = 0; i < g_argc; i++) {
            size_t l = strlen(g_argv[i]);
            if (i > 0)
                cmdline_body[cmdline_len++] = '\0';
            memcpy(cmdline_body + cmdline_len, g_argv[i], l);
            cmdline_len += l;
        }
        r.status = 200;
        r.status_text = "OK";
        r.content_type = "text/plain; charset=utf-8";
        r.body = cmdline_body;
        r.body_len = cmdline_len;
        send_response(fd, &r);
        free(cmdline_body);
        return;
    }

    if (strcmp(name, "symbol") == 0) {
        if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) {
            r.status = 405;
            r.status_text = "Method Not Allowed";
            r.allow = "GET, HEAD";
            r.content_type = "text/plain; charset=utf-8";
            r.body = (const uint8_t *)body_method;
            r.body_len = sizeof body_method - 1;
            send_response(fd, &r);
            return;
        }
        r.status = 200;
        r.status_text = "OK";
        r.content_type = "text/plain; charset=utf-8";
        r.body = (const uint8_t *)body_symbol;
        r.body_len = sizeof body_symbol - 1;
        send_response(fd, &r);
        return;
    }

    {
        static const char *const profiles[] = {
            "goroutine", "heap", "allocs", "block", "mutex", "threadcreate",
        };
        size_t i;
        int known = 0;
        for (i = 0; i < sizeof profiles / sizeof profiles[0]; i++)
            if (strcmp(name, profiles[i]) == 0)
                known = 1;
        if (strcmp(name, "profile") == 0 || strcmp(name, "trace") == 0)
            known = 1;
        if (!known) {
            r.status = 404;
            r.status_text = "Not Found";
            r.content_type = "text/plain; charset=utf-8";
            r.x_go_pprof = 1;
            r.body = (const uint8_t *)body_unknown;
            r.body_len = sizeof body_unknown - 1;
            send_response(fd, &r);
            return;
        }
    }

    /* Profile endpoints: binary stubs by default, minimal legacy
     * text stubs for debug>=1 (goroutine debug=2 gets the panic-style
     * header). Go bodies are runtime profiles and cannot be matched. */
    {
        char disp[80];
        const char *text = NULL;
        size_t text_len = 0;
        static const uint8_t empty[1] = {0};

        snprintf(disp, sizeof disp, "attachment; filename=\"%s\"", name);
        if (debug >= 1 && strcmp(name, "goroutine") == 0 && debug >= 2) {
            text = body_goroutine2;
            text_len = sizeof body_goroutine2 - 1;
        } else if (debug >= 1 && strcmp(name, "goroutine") == 0) {
            text = body_goroutine1;
            text_len = sizeof body_goroutine1 - 1;
        } else if (debug >= 1 && strcmp(name, "heap") == 0) {
            text = body_heap;
            text_len = sizeof body_heap - 1;
        } else if (debug >= 1 && strcmp(name, "allocs") == 0) {
            text = body_allocs;
            text_len = sizeof body_allocs - 1;
        } else if (debug >= 1 && strcmp(name, "block") == 0) {
            text = body_block;
            text_len = sizeof body_block - 1;
        } else if (debug >= 1 && strcmp(name, "mutex") == 0) {
            text = body_mutex;
            text_len = sizeof body_mutex - 1;
        } else if (debug >= 1 && strcmp(name, "threadcreate") == 0) {
            text = body_threadcreate;
            text_len = sizeof body_threadcreate - 1;
        }
        r.status = 200;
        r.status_text = "OK";
        r.disposition = disp;
        if (text != NULL && !(strcmp(name, "profile") == 0 || strcmp(name, "trace") == 0)) {
            /* Go legacy text profile responses carry no disposition. */
            r.disposition = NULL;
            r.content_type = "text/plain; charset=utf-8";
            r.body = (const uint8_t *)text;
            r.body_len = text_len;
        } else {
            r.content_type = "application/octet-stream";
            r.body = empty;
            r.body_len = 0;
        }
        send_response(fd, &r);
    }
}

/* ---------------------------------------------------------------- */

typedef struct pprof_server {
    char addr_text[512];
} pprof_server;

static void pprof_fail(const char *errtext)
{
    fprintf(stderr, "DEBUG: %s", errtext);
    fflush(stderr);
}

static void *pprof_thread_main(void *arg)
{
    pprof_server *srv = (pprof_server *)arg;
    pprof_addr pa;
    char errtext[512];
    char ebuf[128];
    pfd_t fd = PINVALID;
    int one = 1;

    errtext[0] = '\0';
    if (pprof_parse_addr(srv->addr_text, &pa, errtext, sizeof errtext) != 0) {
        pprof_fail(errtext);
        return NULL;
    }

    fd = socket(pa.family, SOCK_STREAM, IPPROTO_TCP);
    if (fd == PINVALID) {
#if defined(_WIN32)
        int e = WSAGetLastError();
#else
        int e = errno;
#endif
        snprintf(errtext, sizeof errtext, "listen tcp %s: %s",
                 pa.display, go_errno_str(e, ebuf, sizeof ebuf));
        pprof_fail(errtext);
        return NULL;
    }
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
#if defined(IPV6_V6ONLY)
    if (pa.family == AF_INET6) {
        int off = pa.wildcard ? 0 : 1;
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&off, sizeof off);
    }
#endif
    {
        int brc;
        if (pa.family == AF_INET6) {
            struct sockaddr_in6 sa;
            memset(&sa, 0, sizeof sa);
            sa.sin6_family = AF_INET6;
            sa.sin6_port = htons(pa.port);
            sa.sin6_scope_id = pa.scope_id;
            sa.sin6_addr = pa.ip.v6;
            brc = bind(fd, (struct sockaddr *)&sa, sizeof sa);
        } else {
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof sa);
            sa.sin_family = AF_INET;
            sa.sin_port = htons(pa.port);
            sa.sin_addr = pa.ip.v4;
            brc = bind(fd, (struct sockaddr *)&sa, sizeof sa);
        }
        if (brc != 0) {
#if defined(_WIN32)
            int e = WSAGetLastError();
#else
            int e = errno;
#endif
            snprintf(errtext, sizeof errtext, "listen tcp %s: bind: %s",
                     pa.display, go_errno_str(e, ebuf, sizeof ebuf));
            P_CLOSESOCK(fd);
            pprof_fail(errtext);
            return NULL;
        }
    }
    if (listen(fd, 16) != 0) {
#if defined(_WIN32)
        int e = WSAGetLastError();
#else
        int e = errno;
#endif
        snprintf(errtext, sizeof errtext, "listen tcp %s: %s",
                 pa.display, go_errno_str(e, ebuf, sizeof ebuf));
        P_CLOSESOCK(fd);
        pprof_fail(errtext);
        return NULL;
    }

    for (;;) {
        pfd_t cfd = accept(fd, NULL, NULL);
        if (cfd == PINVALID)
            continue;
#if defined(_WIN32)
        {
            DWORD rto = 5000;
            setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof rto);
        }
#else
        {
            struct timeval tv;
            tv.tv_sec = 5;
            tv.tv_usec = 0;
            setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        }
#endif
        handle_conn(cfd);
        P_CLOSESOCK(cfd);
    }
    return NULL;
}

void ygg_pprof_maybe_start(int argc, char **argv)
{
    const char *addr = getenv("PPROFLISTEN");
    pprof_server *srv;

    g_argc = argc;
    g_argv = argv;
    if (addr == NULL || addr[0] == '\0')
        return;
    fprintf(stderr, "DEBUG: Starting pprof on %s\n", addr);
    fflush(stderr);
    srv = (pprof_server *)calloc(1, sizeof *srv);
    if (srv == NULL)
        return;
    snprintf(srv->addr_text, sizeof srv->addr_text, "%s", addr);
#if defined(_WIN32)
    {
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);
        if (_beginthreadex(NULL, 0, (unsigned (__stdcall *)(void *))pprof_thread_main, srv, 0, NULL) == 0)
            free(srv);
    }
#else
    {
        pthread_t th;
        if (pthread_create(&th, NULL, pprof_thread_main, srv) == 0)
            pthread_detach(th);
        else
            free(srv);
    }
#endif
}
