/* yggdrasilctl-c core — C port of cmd/yggdrasilctl (yggdrasil-go v0.5.16,
 * official release behavior per contract item 2.11). */
#ifndef _WIN32
#define _DEFAULT_SOURCE 1
#endif
#include "yggdrasil/ctlcore.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <io.h>
#else
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

#include "yggdrasil/hjson.h"
#include "yggdrasil/json.h"

/* ------------------------------------------------------------------ */
/* log buffer (Go: log.New(&bytes.Buffer{}, "", log.Flags()) — LstdFlags) */

static char ctl_lbuf[16384];
static size_t ctl_llen;

void ctl_log_reset(void)
{
    ctl_llen = 0;
    ctl_lbuf[0] = '\0';
}

void ctl_logf(const char *fmt, ...)
{
    char stamp[32];
    time_t now = time(NULL);
    struct tm tmv;
    va_list ap;
    int n;

#ifdef _WIN32
    localtime_s(&tmv, &now);
#else
    localtime_r(&now, &tmv);
#endif
    strftime(stamp, sizeof stamp, "%Y/%m/%d %H:%M:%S", &tmv);
    if (ctl_llen + 64 >= sizeof ctl_lbuf)
        return;
    n = snprintf(ctl_lbuf + ctl_llen, sizeof ctl_lbuf - ctl_llen, "%s ",
                 stamp);
    if (n > 0)
        ctl_llen += (size_t)n;
    va_start(ap, fmt);
    n = vsnprintf(ctl_lbuf + ctl_llen, sizeof ctl_lbuf - ctl_llen, fmt, ap);
    va_end(ap);
    if (n > 0) {
        ctl_llen += (size_t)n;
        if (ctl_llen >= sizeof ctl_lbuf)
            ctl_llen = sizeof ctl_lbuf - 1;
    }
    /* Go log appends \n only when the message does not already end in one */
    if (ctl_llen > 0 && ctl_lbuf[ctl_llen - 1] != '\n' &&
        ctl_llen + 1 < sizeof ctl_lbuf) {
        ctl_lbuf[ctl_llen++] = '\n';
        ctl_lbuf[ctl_llen] = '\0';
    }
}

const char *ctl_log_data(void) { return ctl_lbuf; }
size_t ctl_log_size(void) { return ctl_llen; }

/* ------------------------------------------------------------------ */
/* Go-compatible formatters */

void ctl_duration_string(int64_t ns, char *out, size_t cap)
{
    int neg = 0;
    uint64_t d, sec, h, m, s;
    if (ns < 0) {
        neg = 1;
        d = (uint64_t)(-(ns + 1)) + 1u;
    } else {
        d = (uint64_t)ns;
    }
    sec = d / 1000000000ull;
    if (sec == 0) {
        snprintf(out, cap, "%s0s", neg ? "-" : "");
        return;
    }
    h = sec / 3600ull;
    m = (sec / 60ull) % 60ull;
    s = sec % 60ull;
    if (h != 0)
        snprintf(out, cap, "%s%lluh%llum%llus", neg ? "-" : "",
                 (unsigned long long)h, (unsigned long long)m,
                 (unsigned long long)s);
    else if (m != 0)
        snprintf(out, cap, "%s%llum%llus", neg ? "-" : "",
                 (unsigned long long)m, (unsigned long long)s);
    else
        snprintf(out, cap, "%s%llus", neg ? "-" : "", (unsigned long long)s);
}

void ctl_duration_round_sec(int64_t ns, int64_t *out_ns)
{
    /* Go time.Duration.Round(time.Second): nearest, half away from zero */
    int64_t sec = 1000000000ll;
    int64_t r;
    if (ns >= 0) {
        r = ns % sec;
        if (r + r >= sec)
            ns += sec - r;
        else
            ns -= r;
    } else {
        r = -((-ns) % sec);
        if (r + r <= -sec)
            ns -= sec + r;
        else
            ns -= r;
    }
    *out_ns = ns;
}

void ctl_dataunit_string(uint64_t b, char *out, size_t cap)
{
    if (b >= 1024ull * 1024ull * 1024ull * 1024ull)
        snprintf(out, cap, "%.1fTB",
                 (double)b / 1024.0 / 1024.0 / 1024.0 / 1024.0);
    else if (b >= 1024ull * 1024ull * 1024ull)
        snprintf(out, cap, "%.1fGB", (double)b / 1024.0 / 1024.0 / 1024.0);
    else if (b >= 1024ull * 1024ull)
        snprintf(out, cap, "%.1fMB", (double)b / 1024.0 / 1024.0);
    else if (b >= 100ull)
        snprintf(out, cap, "%.1fKB", (double)b / 1024.0);
    else
        snprintf(out, cap, "%lluB", (unsigned long long)b);
}

void ctl_url_strip_query(const char *uri, char *out, size_t cap)
{
    /* Go: url.Parse(uri); u.RawQuery = ""; u.String()
     * For clean URIs this removes "?query" and keeps "#fragment". */
    const char *q = strchr(uri, '?');
    const char *hash = strchr(uri, '#');
    if (q == NULL) {
        snprintf(out, cap, "%s", uri);
        return;
    }
    if (hash != NULL && hash > q) {
        size_t head = (size_t)(q - uri);
        if (head >= cap)
            head = cap - 1;
        memcpy(out, uri, head);
        out[head] = '\0';
        snprintf(out + head, cap - head, "%s", hash);
    } else {
        size_t head = (size_t)(q - uri);
        if (head >= cap)
            head = cap - 1;
        memcpy(out, uri, head);
        out[head] = '\0';
    }
}

void ctl_u64list_string(const uint64_t *v, size_t n, char *out, size_t cap)
{
    size_t i, off = 0;
    int w = snprintf(out, cap, "[");
    if (w > 0)
        off = (size_t)w;
    for (i = 0; i < n; i++) {
        w = snprintf(out + off, off < cap ? cap - off : 0, "%s%llu",
                     i ? " " : "", (unsigned long long)v[i]);
        if (w > 0)
            off += (size_t)w;
        if (off >= cap)
            return;
    }
    snprintf(out + off, off < cap ? cap - off : 0, "]");
}

size_t ctl_display_width(const char *s)
{
    size_t w = 0;
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        if (*p < 0x80) {
            p += 1;
        } else if ((*p & 0xE0) == 0xC0) {
            p += (*p & 0x1F) ? 2 : 1;
        } else if ((*p & 0xF0) == 0xE0) {
            p += 3;
        } else if ((*p & 0xF8) == 0xF0) {
            p += 4;
        } else {
            p += 1;
        }
        w++;
    }
    return w;
}

/* ------------------------------------------------------------------ */
/* table writer (tablewriter v1.1.5 with RowAlignment left,
 * HeaderAlignment center, HeaderAutoFormat off) */

struct ctl_table {
    int ncols;
    int borders;
    char **header; /* ncols entries or NULL */
    char **cells;  /* nrows * ncols */
    int nrows;
    int cap;
};

ctl_table *ctl_table_new(int ncols, int borders)
{
    ctl_table *t = calloc(1, sizeof *t);
    if (t == NULL)
        return NULL;
    t->ncols = ncols;
    t->borders = borders;
    return t;
}

void ctl_table_free(ctl_table *t)
{
    int i;
    if (t == NULL)
        return;
    if (t->header != NULL) {
        for (i = 0; i < t->ncols; i++)
            free(t->header[i]);
        free(t->header);
    }
    for (i = 0; i < t->nrows * t->ncols; i++)
        free(t->cells[i]);
    free(t->cells);
    free(t);
}

int ctl_table_set_header(ctl_table *t, const char *const *cols)
{
    int i;
    t->header = calloc((size_t)t->ncols, sizeof(char *));
    if (t->header == NULL)
        return -1;
    for (i = 0; i < t->ncols; i++) {
        t->header[i] = strdup(cols[i] != NULL ? cols[i] : "");
        if (t->header[i] == NULL)
            return -1;
    }
    return 0;
}

int ctl_table_add_row(ctl_table *t, const char *const *vals)
{
    int i;
    if (t->nrows >= t->cap) {
        int ncap = t->cap ? t->cap * 2 : 8;
        char **nc = realloc(t->cells,
                            (size_t)ncap * (size_t)t->ncols * sizeof(char *));
        if (nc == NULL)
            return -1;
        t->cells = nc;
        t->cap = ncap;
    }
    for (i = 0; i < t->ncols; i++) {
        t->cells[t->nrows * t->ncols + i] =
            strdup(vals[i] != NULL ? vals[i] : "");
        if (t->cells[t->nrows * t->ncols + i] == NULL)
            return -1;
    }
    t->nrows++;
    return 0;
}

/* cell = " " + aligned(text, width, center?) + " " */
static void ctl_write_cell(FILE *out, const char *text, size_t width, int center)
{
    size_t len = ctl_display_width(text);
    size_t pad = width > len ? width - len : 0;
    size_t left = center ? pad / 2 : 0;
    size_t right = pad - left;
    size_t i;
    fputc(' ', out);
    for (i = 0; i < left; i++)
        fputc(' ', out);
    fputs(text, out);
    for (i = 0; i < right; i++)
        fputc(' ', out);
    fputc(' ', out);
}

/* Border glyphs (Go tablewriter StyleLight set). See the codepage
 * note on ctl_select_glyphs below. */
typedef struct ctl_glyphs {
    const char *tl, *tc, *tr, *ml, *mc, *mr, *bl, *bc, *br, *h, *v;
} ctl_glyphs;

static const ctl_glyphs ctl_glyphs_utf8 = {
    "\xe2\x94\x8c", "\xe2\x94\xac", "\xe2\x94\x90",
    "\xe2\x94\x9c", "\xe2\x94\xbc", "\xe2\x94\xa4",
    "\xe2\x94\x94", "\xe2\x94\xb4", "\xe2\x94\x98",
    "\xe2\x94\x80", "\xe2\x94\x82"
};
#ifdef _WIN32
static const ctl_glyphs ctl_glyphs_ascii = {
    "+", "+", "+", "+", "+", "+", "+", "+", "+", "-", "|"
};

static char ctl_glyph_oem_buf[11][4];
static ctl_glyphs ctl_glyphs_oem;
static int ctl_glyph_oem_ready;
static int ctl_glyph_oem_ok;

static int ctl_glyph_to_oem(const char *utf8, char *dst, size_t cap)
{
    const unsigned char *u = (const unsigned char *)utf8;
    wchar_t wc;
    int n;
    /* All glyphs used here are U+2500..U+253C: E2 94 <0x80..0xBF>. */
    if (u[0] != 0xe2 || u[1] != 0x94 || u[2] < 0x80 || u[2] > 0xbf ||
        u[3] != '\0')
        return 0;
    wc = (wchar_t)(0x2500 + (u[2] - 0x80));
    n = WideCharToMultiByte(CP_OEMCP, 0, &wc, 1, dst, (int)cap - 1,
                            NULL, NULL);
    if (n != 1 || dst[0] == '?' || dst[0] == '\0')
        return 0;
    dst[n] = '\0';
    return 1;
}

static int ctl_build_oem_glyphs(void)
{
    const char *utf8s[11] = {ctl_glyphs_utf8.tl, ctl_glyphs_utf8.tc,
                             ctl_glyphs_utf8.tr, ctl_glyphs_utf8.ml,
                             ctl_glyphs_utf8.mc, ctl_glyphs_utf8.mr,
                             ctl_glyphs_utf8.bl, ctl_glyphs_utf8.bc,
                             ctl_glyphs_utf8.br, ctl_glyphs_utf8.h,
                             ctl_glyphs_utf8.v};
    int i;
    if (ctl_glyph_oem_ready)
        return ctl_glyph_oem_ok;
    ctl_glyph_oem_ready = 1;
    ctl_glyph_oem_ok = 1;
    for (i = 0; i < 11; i++) {
        if (!ctl_glyph_to_oem(utf8s[i], ctl_glyph_oem_buf[i],
                              sizeof ctl_glyph_oem_buf[i])) {
            ctl_glyph_oem_ok = 0;
            break;
        }
    }
    if (ctl_glyph_oem_ok) {
        ctl_glyphs_oem.tl = ctl_glyph_oem_buf[0];
        ctl_glyphs_oem.tc = ctl_glyph_oem_buf[1];
        ctl_glyphs_oem.tr = ctl_glyph_oem_buf[2];
        ctl_glyphs_oem.ml = ctl_glyph_oem_buf[3];
        ctl_glyphs_oem.mc = ctl_glyph_oem_buf[4];
        ctl_glyphs_oem.mr = ctl_glyph_oem_buf[5];
        ctl_glyphs_oem.bl = ctl_glyph_oem_buf[6];
        ctl_glyphs_oem.bc = ctl_glyph_oem_buf[7];
        ctl_glyphs_oem.br = ctl_glyph_oem_buf[8];
        ctl_glyphs_oem.h = ctl_glyph_oem_buf[9];
        ctl_glyphs_oem.v = ctl_glyph_oem_buf[10];
    }
    return ctl_glyph_oem_ok;
}
#endif /* _WIN32 */

/* Go writes UTF-8 unconditionally. On a Windows console whose
 * output codepage is the OEM one (cmd.exe defaults: CP437/866),
 * UTF-8 box glyphs display as garbage, so transcode them to the
 * OEM codepage there. UTF-8 consoles (65001, e.g. Windows
 * Terminal), redirected output and non-Windows keep UTF-8; a
 * console switched to an ANSI codepage (no box glyphs) gets the
 * ASCII style. Streams other than stdout always get UTF-8. */
static const ctl_glyphs *ctl_select_glyphs(FILE *out)
{
#ifdef _WIN32
    if (out == stdout && _isatty(_fileno(out))) {
        UINT cp = GetConsoleOutputCP();
        if (cp == 65001u)
            return &ctl_glyphs_utf8;
        if (cp == GetOEMCP() && ctl_build_oem_glyphs())
            return &ctl_glyphs_oem;
        return &ctl_glyphs_ascii;
    }
#else
    (void)out;
#endif
    return &ctl_glyphs_utf8;
}

static void ctl_hline(FILE *out, const size_t *w, int ncols,
                      const char *l, const char *m, const char *r,
                      const char *h)
{
    int i, j;
    fputs(l, out);
    for (i = 0; i < ncols; i++) {
        if (i)
            fputs(m, out);
        for (j = 0; j < (int)(w[i] + 2); j++)
            fputs(h, out);
    }
    fputs(r, out);
    fputc('\n', out);
}

void ctl_table_render(const ctl_table *t, FILE *out)
{
    size_t w[32];
    int i, r;
    int has_header = t->header != NULL;
    if (t->ncols > 32)
        return;
    for (i = 0; i < t->ncols; i++)
        w[i] = has_header ? ctl_display_width(t->header[i]) : 0;
    for (r = 0; r < t->nrows; r++) {
        for (i = 0; i < t->ncols; i++) {
            size_t cw = ctl_display_width(t->cells[r * t->ncols + i]);
            if (cw > w[i])
                w[i] = cw;
        }
    }
    if (t->borders) {
        const ctl_glyphs *g = ctl_select_glyphs(out);
        ctl_hline(out, w, t->ncols, g->tl, g->tc, g->tr, g->h);
        if (has_header) {
            for (i = 0; i < t->ncols; i++) {
                fputs(g->v, out);
                ctl_write_cell(out, t->header[i], w[i], 1);
            }
            fputs(g->v, out);
            fputc('\n', out);
            if (t->nrows > 0)
                ctl_hline(out, w, t->ncols, g->ml, g->mc, g->mr, g->h);
        }
        for (r = 0; r < t->nrows; r++) {
            for (i = 0; i < t->ncols; i++) {
                fputs(g->v, out);
                ctl_write_cell(out, t->cells[r * t->ncols + i], w[i], 0);
            }
            fputs(g->v, out);
            fputc('\n', out);
        }
        ctl_hline(out, w, t->ncols, g->bl, g->bc, g->br, g->h);
    } else {
        if (has_header) {
            for (i = 0; i < t->ncols; i++)
                ctl_write_cell(out, t->header[i], w[i], 1);
            fputc('\n', out);
        }
        for (r = 0; r < t->nrows; r++) {
            for (i = 0; i < t->ncols; i++)
                ctl_write_cell(out, t->cells[r * t->ncols + i], w[i], 0);
            fputc('\n', out);
        }
    }
}

/* ------------------------------------------------------------------ */
/* Go-style errno texts for dial errors */

const char *ctl_go_errno_text(int err)
{
#ifdef _WIN32
    switch (err) {
    case WSAECONNREFUSED:
        return "connection refused";
    case WSAENETUNREACH:
        return "network is unreachable";
    case WSAEHOSTUNREACH:
        return "no route to host";
    case WSAETIMEDOUT:
        return "connection timed out";
    case WSAECONNRESET:
        return "connection reset by peer";
    case WSAEADDRINUSE:
        return "address already in use";
    case WSAEADDRNOTAVAIL:
        return "cannot assign requested address";
    case WSAEACCES:
        return "permission denied";
    case WSAEINVAL:
        return "invalid argument";
    case WSAEMFILE:
        return "too many open files";
    default:
        return "connect: unknown error";
    }
#else
    switch (err) {
    case ECONNREFUSED:
        return "connection refused";
    case ENOENT:
        return "no such file or directory";
    case EACCES:
    case EPERM:
        return "permission denied";
    case ENETUNREACH:
        return "network is unreachable";
    case EHOSTUNREACH:
        return "no route to host";
    case ETIMEDOUT:
        return "connection timed out";
    case ECONNRESET:
        return "connection reset by peer";
    case EADDRINUSE:
        return "address already in use";
    case EADDRNOTAVAIL:
        return "cannot assign requested address";
    case EINVAL:
        return "invalid argument";
    case EAFNOSUPPORT:
        return "address family not supported by protocol";
    default:
        return strerror(err);
    }
#endif
}

/* ------------------------------------------------------------------ */
/* Go url.Parse subset (behavior verified against the 0.5.16 release) */

static int is_alpha(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}
static int is_scheme_char(char c)
{
    return is_alpha(c) || (c >= '0' && c <= '9') || c == '+' || c == '-' ||
           c == '.';
}

int ctl_url_parse(const char *s, char *scheme, size_t schemecap,
                  char *host, size_t hostcap)
{
    size_t i;
    int has_scheme = 0;
    const char *rest = s;
    scheme[0] = '\0';
    host[0] = '\0';

    if (s[0] != '\0' && is_alpha(s[0])) {
        i = 1;
        while (s[i] != '\0' && is_scheme_char(s[i]))
            i++;
        if (s[i] == ':') {
            size_t k;
            if (i >= schemecap)
                i = schemecap - 1;
            for (k = 0; k < i; k++)
                scheme[k] = (char)((s[k] >= 'A' && s[k] <= 'Z')
                                       ? s[k] - 'A' + 'a'
                                       : s[k]);
            scheme[i] = '\0';
            has_scheme = 1;
            rest = s + i + 1;
        }
    }
    if (!has_scheme) {
        /* no scheme: error when the first path segment contains ':' */
        const char *slash = strchr(rest, '/');
        const char *colon = strchr(rest, ':');
        if (colon != NULL && (slash == NULL || colon < slash))
            return 1; /* "first path segment in URL cannot contain colon" */
        if (rest[0] == '/' && rest[1] == '/') {
            const char *auth = rest + 2;
            const char *end = auth;
            const char *at;
            while (*end != '\0' && *end != '/' && *end != '?' && *end != '#')
                end++;
            at = memchr(auth, '@', (size_t)(end - auth));
            if (at != NULL)
                auth = at + 1;
            if ((size_t)(end - auth) >= hostcap)
                return 1;
            memcpy(host, auth, (size_t)(end - auth));
            host[end - auth] = '\0';
        }
        return 0;     /* scheme "" */
    }
    if (rest[0] == '/' && rest[1] == '/') {
        const char *auth = rest + 2;
        const char *end = auth;
        const char *at;
        while (*end != '\0' && *end != '/' && *end != '?' && *end != '#')
            end++;
        at = memchr(auth, '@', (size_t)(end - auth));
        if (at != NULL)
            auth = at + 1;
        if ((size_t)(end - auth) >= hostcap)
            return 1;
        memcpy(host, auth, (size_t)(end - auth));
        host[end - auth] = '\0';
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Go flag parsing (flag.FlagSet, single parse; first positional arg
 * stops flag parsing; "--" stops flag parsing) */

static int parse_bool_value(const char *v, int *out)
{
    if (strcmp(v, "1") == 0 || strcmp(v, "t") == 0 || strcmp(v, "T") == 0 ||
        strcmp(v, "true") == 0 || strcmp(v, "TRUE") == 0 ||
        strcmp(v, "True") == 0) {
        *out = 1;
        return 1;
    }
    if (strcmp(v, "0") == 0 || strcmp(v, "f") == 0 || strcmp(v, "F") == 0 ||
        strcmp(v, "false") == 0 || strcmp(v, "FALSE") == 0 ||
        strcmp(v, "False") == 0) {
        *out = 0;
        return 1;
    }
    return 0;
}

int ctl_parse_flags(int argc, char **argv, ctl_opts *o,
                    char *errmsg, size_t errcap)
{
    int i;
    int positional = 0;
    errmsg[0] = '\0';
    memset(o, 0, sizeof *o);
    o->endpoint = CTL_DEFAULT_ADMIN_LISTEN;
    o->server = CTL_DEFAULT_ADMIN_LISTEN;
    o->borders = 1;
    o->args = calloc((size_t)(argc + 1), sizeof(char *));
    o->nargs = 0;
    for (i = 1; i < argc; i++) {
        char *a = argv[i];
        if (!positional && strcmp(a, "--") == 0) {
            positional = 1;
            continue;
        }
        if (!positional && a[0] == '-' && a[1] != '\0') {
            char namebuf[64];
            const char *name = a + 1;
            const char *eq = NULL;
            size_t nlen;
            if (a[1] == '-')
                name = a + 2;
            if (name[0] == '-' || name[0] == '=') {
                snprintf(errmsg, errcap, "bad flag syntax: %s", a);
                return 2;
            }
            eq = strchr(name, '=');
            nlen = eq != NULL ? (size_t)(eq - name) : strlen(name);
            if (nlen >= sizeof namebuf)
                nlen = sizeof namebuf - 1;
            memcpy(namebuf, name, nlen);
            namebuf[nlen] = '\0';
            if (strcmp(namebuf, "json") == 0 || strcmp(namebuf, "borders") == 0 ||
                strcmp(namebuf, "version") == 0) {
                int val = 1;
                if (eq != NULL && !parse_bool_value(eq + 1, &val)) {
                    snprintf(errmsg, errcap,
                             "invalid boolean value \"%s\" for -%s: parse error",
                             eq + 1, namebuf);
                    return 2;
                }
                if (strcmp(namebuf, "json") == 0)
                    o->injson = val;
                else if (strcmp(namebuf, "borders") == 0)
                    o->borders = val;
                else
                    o->ver = val;
            } else if (strcmp(namebuf, "endpoint") == 0) {
                const char *val = NULL;
                if (eq != NULL) {
                    val = eq + 1;
                } else if (i + 1 < argc) {
                    val = argv[++i];
                } else {
                    snprintf(errmsg, errcap,
                             "flag needs an argument: -%s", namebuf);
                    return 2;
                }
                o->server = val;
                o->endpoint = val;
            } else if (strcmp(namebuf, "h") == 0 || strcmp(namebuf, "help") == 0) {
                /* Go flag pkg special case: -h/-help prints Usage and
                 * exits 0 with no error line (flag.ExitOnError), and
                 * stops parsing immediately (later flags ignored). */
                o->help = 1;
                o->args[o->nargs] = NULL;
                return 0;
            } else {
                snprintf(errmsg, errcap,
                         "flag provided but not defined: -%s", namebuf);
                return 2;
            }
            continue;
        }
        /* first positional argument stops flag parsing (Go flag pkg) */
        positional = 1;
        o->args[o->nargs++] = a;
    }
    o->args[o->nargs] = NULL;
    return 0;
}

/* ------------------------------------------------------------------ */
/* usage (flag.Usage of the Go release: split between stderr and stdout) */

/* Go release flag.Usage: writes alternate between stderr (Usage line and
 * PrintDefaults) and stdout (the rest) in this exact order. */
static void ctl_usage(FILE *out, FILE *err, const char *argv0)
{
    fprintf(err, "Usage: %s [options] command [key=value] [key=value] ...\n\n",
            argv0);
    fprintf(out, "Options:\n");
    fprintf(err, "  -borders\n    \tOutput borders on tables (default true)\n");
    fprintf(err, "  -endpoint string\n    \tAdmin socket endpoint (default \"%s\")\n",
            CTL_DEFAULT_ADMIN_LISTEN);
    fprintf(err, "  -json\n    \tOutput in JSON format (as opposed to pretty-print)\n");
    fprintf(err, "  -version\n    \tPrints the version of this build\n");
    fprintf(out, "\n");
    fprintf(out, "Please note that options must always specified BEFORE the command\non the command line or they will be ignored.\n");
    fprintf(out, "\n");
    fprintf(out, "Commands:\n  - Use \"list\" for a list of available commands\n");
    fprintf(out, "\n");
    fprintf(out, "Examples:\n");
    fprintf(out, "  -  %s list\n", argv0);
    fprintf(out, "  -  %s getPeers\n", argv0);
    fprintf(out, "  -  %s -endpoint=tcp://localhost:9001 getPeers\n", argv0);
    fprintf(out, "  -  %s -endpoint=unix:///var/run/ygg.sock getPeers\n", argv0);
}

/* ------------------------------------------------------------------ */
/* JSON re-indent: Go json.MarshalIndent(json.RawMessage, "", "  ")
 * keeps member order and verbatim leaf spans (numbers/strings as sent). */

typedef struct {
    char *buf;
    size_t len, cap;
    int err;
} sb;

static void sb_put(sb *s, const char *txt, size_t n)
{
    if (s->err)
        return;
    if (s->len + n + 1 > s->cap) {
        size_t ncap = s->cap ? s->cap * 2 : 256;
        char *nb;
        while (ncap < s->len + n + 1)
            ncap *= 2;
        nb = realloc(s->buf, ncap);
        if (nb == NULL) {
            s->err = 1;
            return;
        }
        s->buf = nb;
        s->cap = ncap;
    }
    memcpy(s->buf + s->len, txt, n);
    s->len += n;
    s->buf[s->len] = '\0';
}

static void sb_indent(sb *s, int depth)
{
    int i;
    for (i = 0; i < depth; i++)
        sb_put(s, "  ", 2);
}

static int json_indent_rec(sb *s, const ygg_json_val *v, int depth);

static int json_indent_rec(sb *s, const ygg_json_val *v, int depth)
{
    switch (v->type) {
    case YGG_JSON_OBJECT: {
        ygg_json_member m;
        size_t idx = 0;
        int first = 1;
        sb_put(s, "{", 1);
        while (ygg_json_object_member(v, idx, &m)) {
            if (!first)
                sb_put(s, ",", 1);
            sb_put(s, "\n", 1);
            sb_indent(s, depth + 1);
            sb_put(s, m.key.start, m.key.length);
            sb_put(s, ": ", 2);
            if (!json_indent_rec(s, &m.value, depth + 1))
                return 0;
            first = 0;
            idx++;
        }
        if (!first) {
            sb_put(s, "\n", 1);
            sb_indent(s, depth);
        }
        sb_put(s, "}", 1);
        return 1;
    }
    case YGG_JSON_ARRAY: {
        const char *p = v->start;
        int first = 1;
        sb_put(s, "[", 1);
        if (v->length >= 2) {
            size_t off = 1; /* skip '[' */
            while (off + 1 < v->length) {
                ygg_json_val el;
                size_t consumed = 0;
                char jerr[64];
                if (!ygg_json_scan(p + off, v->length - off, &el, &consumed,
                                   jerr, sizeof jerr))
                    break;
                if (!first)
                    sb_put(s, ",", 1);
                sb_put(s, "\n", 1);
                sb_indent(s, depth + 1);
                if (!json_indent_rec(s, &el, depth + 1))
                    return 0;
                first = 0;
                off += consumed;
                while (off + 1 < v->length &&
                       (p[off] == ',' || p[off] == ' ' || p[off] == '\t' ||
                        p[off] == '\n' || p[off] == '\r'))
                    off++;
            }
        }
        if (!first) {
            sb_put(s, "\n", 1);
            sb_indent(s, depth);
        }
        sb_put(s, "]", 1);
        return 1;
    }
    default:
        /* scalar: verbatim span (already valid JSON text) */
        sb_put(s, v->start, v->length);
        return 1;
    }
}

int ctl_json_indent_value(const char *text, size_t len, char **out)
{
    ygg_json_val v;
    size_t consumed = 0;
    char jerr[128];
    sb s;
    *out = NULL;
    if (!ygg_json_scan(text, len, &v, &consumed, jerr, sizeof jerr))
        return 1;
    memset(&s, 0, sizeof s);
    if (!json_indent_rec(&s, &v, 0) || s.err) {
        free(s.buf);
        return 1;
    }
    *out = s.buf;
    return 0;
}

/* ------------------------------------------------------------------ */
/* network */

typedef struct {
    int fd;
} ctl_conn;

#ifdef _WIN32
static int ctl_net_init_done = 0;
static void ctl_net_init(void)
{
    WSADATA wsa;
    if (!ctl_net_init_done) {
        WSAStartup(MAKEWORD(2, 2), &wsa);
        ctl_net_init_done = 1;
    }
}
#else
static void ctl_net_init(void) {}
#endif

#ifdef _WIN32
/* WinXP ws2tcpip.h exposes inet_ntop only for Vista+; provide our own
 * minimal IPv4/IPv6 text conversion for the dial error strings. */
static const char *ctl_inet_ntop(int af, const void *src, char *dst,
                                 size_t size)
{
    if (af == AF_INET) {
        const unsigned char *b = (const unsigned char *)src;
        snprintf(dst, size, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
        return dst;
    }
    if (af == AF_INET6) {
        const unsigned char *b = (const unsigned char *)src;
        unsigned words[8];
        int i;
        for (i = 0; i < 8; i++)
            words[i] = ((unsigned)b[i * 2] << 8) | (unsigned)b[i * 2 + 1];
        /* uncompressed form — exactly what Go prints for [::1] style
         * addresses in dial errors? Go uses "::1" — compress zero runs. */
        {
            int best_base = -1, best_len = 0, cur_base = -1, cur_len = 0;
            size_t off = 0;
            int j;
            for (j = 0; j < 8; j++) {
                if (words[j] == 0) {
                    if (cur_base < 0)
                        cur_base = j;
                    cur_len++;
                    if (cur_len > best_len) {
                        best_base = cur_base;
                        best_len = cur_len;
                    }
                } else {
                    cur_base = -1;
                    cur_len = 0;
                }
            }
            if (best_len < 2) {
                best_base = -1;
                best_len = 0;
            }
            for (j = 0; j < 8;) {
                if (j == best_base) {
                    int k;
                    if (off + 2 >= size)
                        break;
                    if (j == 0)
                        dst[off++] = ':';
                    dst[off++] = ':';
                    j += best_len;
                    if (j >= 8)
                        break;
                    continue;
                }
                if (off + 6 >= size)
                    break;
                if (j != 0 && j != best_base + best_len)
                    dst[off++] = ':';
                else if (j == best_base + best_len && j != 0) {
                    /* ":x" after "::" — no extra colon needed */
                } else if (j != 0) {
                    dst[off++] = ':';
                }
                off += (size_t)snprintf(dst + off, size - off, "%x",
                                        words[j]);
                j++;
            }
            dst[off] = '\0';
            return dst;
        }
    }
    return NULL;
}
#define inet_ntop ctl_inet_ntop
#endif /* _WIN32 */

/* Dial host:port. Returns 0 on success, else fills errtext (Go dial text). */
static int ctl_dial_tcp(const char *host, ctl_conn *c, char *errtext,
                        size_t errcap)
{
    char hostname[256], port[32];
    const char *colon;
    int rc, first_err = 0;
    char first_addr[620] = "";
    struct addrinfo hints, *res = NULL, *ai;
    ctl_net_init();
    c->fd = -1;
    if (host[0] == '\0') {
        snprintf(errtext, errcap, "dial tcp: missing address");
        return -1;
    }
    if (host[0] == '[') {
        const char *rb = strchr(host, ']');
        if (rb == NULL || rb[1] != ':') {
            snprintf(errtext, errcap, "dial tcp %s: missing port in address",
                     host);
            return -1;
        }
        if ((size_t)(rb - host - 1) >= sizeof hostname) {
            snprintf(errtext, errcap, "dial tcp %s: address too long", host);
            return -1;
        }
        memcpy(hostname, host + 1, (size_t)(rb - host - 1));
        hostname[rb - host - 1] = '\0';
        snprintf(port, sizeof port, "%s", rb + 2);
    } else {
        colon = strrchr(host, ':');
        if (colon == NULL) {
            snprintf(errtext, errcap, "dial tcp %s: missing port in address",
                     host);
            return -1;
        }
        if ((size_t)(colon - host) >= sizeof hostname) {
            snprintf(errtext, errcap, "dial tcp %s: address too long", host);
            return -1;
        }
        memcpy(hostname, host, (size_t)(colon - host));
        hostname[colon - host] = '\0';
        snprintf(port, sizeof port, "%s", colon + 1);
    }
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    rc = getaddrinfo(hostname[0] ? hostname : NULL, port[0] ? port : NULL,
                     &hints, &res);
    if (rc != 0 || res == NULL) {
        snprintf(errtext, errcap, "dial tcp %s: no such host", host);
        if (res != NULL)
            freeaddrinfo(res);
        return -1;
    }
    for (ai = res; ai != NULL; ai = ai->ai_next) {
        char addrbuf[320];
        char full[600];
        int fd;
        void *addrptr = NULL;
        unsigned short pnum = 0;
        if (ai->ai_family == AF_INET) {
            addrptr = &((struct sockaddr_in *)ai->ai_addr)->sin_addr;
            pnum = ntohs(((struct sockaddr_in *)ai->ai_addr)->sin_port);
        } else if (ai->ai_family == AF_INET6) {
            addrptr = &((struct sockaddr_in6 *)ai->ai_addr)->sin6_addr;
            pnum = ntohs(((struct sockaddr_in6 *)ai->ai_addr)->sin6_port);
        } else {
            continue;
        }
        inet_ntop(ai->ai_family, addrptr, addrbuf, sizeof addrbuf);
        if (ai->ai_family == AF_INET6) {
            size_t l = strlen(addrbuf);
            memmove(addrbuf + 1, addrbuf, l + 1);
            addrbuf[0] = '[';
            addrbuf[l + 1] = ']';
            addrbuf[l + 2] = '\0';
        }
        snprintf(full, sizeof full, "%s:%u", addrbuf, (unsigned)pnum);
        if (first_addr[0] == '\0')
            snprintf(first_addr, sizeof first_addr, "%s", full);
        fd = (int)socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) {
#ifdef _WIN32
            first_err = WSAGetLastError();
#else
            first_err = errno;
#endif
            continue;
        }
        if (connect(fd, ai->ai_addr, (int)ai->ai_addrlen) == 0) {
            c->fd = fd;
            freeaddrinfo(res);
            return 0;
        }
#ifdef _WIN32
        first_err = WSAGetLastError();
        closesocket(fd);
#else
        first_err = errno;
        close(fd);
#endif
    }
    freeaddrinfo(res);
    /* Go reports the error of the FIRST dial attempt */
    snprintf(errtext, errcap, "dial tcp %s: connect: %s",
             first_addr[0] ? first_addr : host, ctl_go_errno_text(first_err));
    return -1;
}

static int ctl_dial_unix(const char *path, ctl_conn *c, char *errtext,
                         size_t errcap)
{
    c->fd = -1;
#ifdef _WIN32
    /* WinXP/Win7 have no AF_UNIX in Winsock (Go needs Windows 10 1803+);
     * fail with a Go-style dial error. */
    snprintf(errtext, errcap, "dial unix %s: connect: %s", path,
             ctl_go_errno_text(-1));
    return -1;
#else
    {
        struct sockaddr_un sa;
        int fd;
        size_t plen = strlen(path);
        if (plen >= sizeof sa.sun_path) {
            snprintf(errtext, errcap, "dial unix %s: connect: invalid argument",
                     path);
            return -1;
        }
        memset(&sa, 0, sizeof sa);
        sa.sun_family = AF_UNIX;
        memcpy(sa.sun_path, path, plen + 1);
        fd = (int)socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) {
            snprintf(errtext, errcap, "dial unix %s: connect: %s", path,
                     ctl_go_errno_text(errno));
            return -1;
        }
        if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
            int e = errno;
            close(fd);
            snprintf(errtext, errcap, "dial unix %s: connect: %s", path,
                     ctl_go_errno_text(e));
            return -1;
        }
        c->fd = fd;
        return 0;
    }
#endif
}

static void ctl_conn_close(ctl_conn *c)
{
    if (c->fd >= 0) {
#ifdef _WIN32
        closesocket(c->fd);
#else
        close(c->fd);
#endif
        c->fd = -1;
    }
}

static int ctl_send_all(ctl_conn *c, const char *buf, size_t len)
{
    while (len > 0) {
#ifdef _WIN32
        int n = send(c->fd, buf, (int)len, 0);
#else
        ssize_t n = send(c->fd, buf, len, 0);
#endif
        if (n <= 0)
            return -1;
        buf += n;
        len -= (size_t)n;
    }
    return 0;
}

/* Read until one complete JSON value is scanned or EOF, mirroring Go's
 * json.Decoder.Decode: an invalid character fails immediately, an incomplete
 * value waits for more input. Returns 0 ok, 1 EOF (empty/blank input),
 * 2 unexpected EOF, 3 scan error (text in scanerr). */
static int ctl_recv_json(ctl_conn *c, char **outbuf, size_t *outlen,
                         char *scanerr, size_t scanerrcap)
{
    size_t cap = 8192, len = 0;
    int have_nonspace = 0;
    char *buf = malloc(cap);
    *outbuf = NULL;
    *outlen = 0;
    if (buf == NULL)
        return 3;
    for (;;) {
        ygg_json_val v;
        size_t consumed = 0;
#ifdef _WIN32
        int n;
#else
        ssize_t n;
#endif
        if (len > 0) {
            if (ygg_json_scan(buf, len, &v, &consumed, scanerr, scanerrcap)) {
                buf[len] = '\0';
                *outbuf = buf;
                *outlen = len;
                return 0;
            }
            /* Incomplete value -> keep reading; anything else is a
             * decoder error right now (Go json.Decoder semantics). */
            if (strncmp(scanerr, "unexpected end of JSON input", 27) != 0) {
                free(buf);
                return 3;
            }
        }
        if (len + 4096 + 1 > cap) {
            char *nb;
            cap *= 2;
            nb = realloc(buf, cap);
            if (nb == NULL) {
                free(buf);
                return 3;
            }
            buf = nb;
        }
        n = recv(c->fd, buf + len, 4096, 0);
        if (n <= 0) {
            size_t i;
            for (i = 0; i < len; i++) {
                if (buf[i] != ' ' && buf[i] != '\t' && buf[i] != '\n' &&
                    buf[i] != '\r')
                    have_nonspace = 1;
            }
            free(buf);
            if (!have_nonspace)
                return 1; /* EOF */
            return 2;     /* unexpected EOF */
        }
        len += (size_t)n;
    }
}

/* ------------------------------------------------------------------ */
/* pretty-printers (response rendering per command) */

static void print_table_rows(FILE *out, int borders, int has_header,
                             const char *const *headers, int ncols,
                             char ***rows, int nrows)
{
    ctl_table *t = ctl_table_new(ncols, borders);
    int r;
    if (t == NULL)
        return;
    if (has_header)
        ctl_table_set_header(t, headers);
    for (r = 0; r < nrows; r++)
        ctl_table_add_row(t, (const char *const *)rows[r]);
    ctl_table_render(t, out);
    ctl_table_free(t);
}

typedef struct {
    char **v;
    int n, cap;
} strvec;
static void sv_free(strvec *s)
{
    int i;
    for (i = 0; i < s->n; i++)
        free(s->v[i]);
    free(s->v);
    memset(s, 0, sizeof *s);
}
static void sv_add(strvec *s, const char *txt)
{
    if (s->n >= s->cap) {
        int nc = s->cap ? s->cap * 2 : 16;
        char **nv = realloc(s->v, (size_t)nc * sizeof(char *));
        if (nv == NULL)
            return;
        s->v = nv;
        s->cap = nc;
    }
    s->v[s->n] = strdup(txt != NULL ? txt : "");
    if (s->v[s->n] != NULL)
        s->n++;
}

/* response helpers: read fields from a scanned JSON object */
static void resp_get_str(const ygg_json_val *obj, const char *key, char *out,
                         size_t cap)
{
    ygg_json_val v;
    out[0] = '\0';
    if (obj != NULL && ygg_json_object_find(obj, key, &v) &&
        v.type == YGG_JSON_STRING)
        ygg_json_string_decode(&v, out, cap);
}
static int64_t resp_get_i64(const ygg_json_val *obj, const char *key,
                            int64_t dflt)
{
    ygg_json_val v;
    if (obj != NULL && ygg_json_object_find(obj, key, &v)) {
        if (v.type == YGG_JSON_NUMBER) {
            char num[32];
            size_t l = v.length < sizeof num - 1 ? v.length : sizeof num - 1;
            memcpy(num, v.start, l);
            num[l] = '\0';
            return strtoll(num, NULL, 10);
        }
        if (v.type == YGG_JSON_BOOL)
            return v.boolean ? 1 : 0;
    }
    return dflt;
}
static uint64_t resp_get_u64(const ygg_json_val *obj, const char *key,
                            uint64_t dflt)
{
    ygg_json_val v;
    if (obj != NULL && ygg_json_object_find(obj, key, &v)) {
        if (v.type == YGG_JSON_NUMBER) {
            char num[32];
            size_t l = v.length < sizeof num - 1 ? v.length : sizeof num - 1;
            memcpy(num, v.start, l);
            num[l] = '\0';
            return strtoull(num, NULL, 10);
        }
        if (v.type == YGG_JSON_BOOL)
            return v.boolean ? 1 : 0;
    }
    return dflt;
}
static int resp_get_bool(const ygg_json_val *obj, const char *key, int dflt)
{
    ygg_json_val v;
    if (obj != NULL && ygg_json_object_find(obj, key, &v)) {
        if (v.type == YGG_JSON_BOOL)
            return v.boolean;
        if (v.type == YGG_JSON_NUMBER)
            return resp_get_i64(obj, key, 0) != 0;
    }
    return dflt;
}
static double resp_get_double(const ygg_json_val *obj, const char *key,
                              double dflt)
{
    ygg_json_val v;
    if (obj != NULL && ygg_json_object_find(obj, key, &v) &&
        v.type == YGG_JSON_NUMBER) {
        char num[48];
        size_t l = v.length < sizeof num - 1 ? v.length : sizeof num - 1;
        memcpy(num, v.start, l);
        num[l] = '\0';
        return strtod(num, NULL);
    }
    return dflt;
}

/* iterate array elements of obj[key]; calls cb(el, ud) */
typedef int (*elem_cb)(const ygg_json_val *el, void *ud);
static int resp_each(const ygg_json_val *obj, const char *key, elem_cb cb,
                     void *ud)
{
    ygg_json_val arr;
    const char *p;
    size_t off;
    if (obj == NULL || !ygg_json_object_find(obj, key, &arr) ||
        arr.type != YGG_JSON_ARRAY)
        return 0;
    p = arr.start;
    if (arr.length < 2)
        return 0;
    off = 1;
    while (off + 1 < arr.length) {
        ygg_json_val el;
        size_t consumed = 0;
        char jerr[64];
        if (!ygg_json_scan(p + off, arr.length - off, &el, &consumed, jerr,
                           sizeof jerr))
            break;
        if (!cb(&el, ud))
            return -1;
        off += consumed;
        while (off + 1 < arr.length &&
               (p[off] == ',' || p[off] == ' ' || p[off] == '\t' ||
                p[off] == '\n' || p[off] == '\r'))
            off++;
    }
    return 0;
}

/* ---- per-command renderers ---- */

typedef struct {
    int borders;
    FILE *out;
} render_ctx;

typedef struct {
    strvec cmd, args, desc;
} list_acc;

static int list_elem(const ygg_json_val *el, void *ud)
{
    list_acc *a = (list_acc *)ud;
    char cmdv[128] = "", descv[256] = "", argsv[700] = "";
    resp_get_str(el, "command", cmdv, sizeof cmdv);
    resp_get_str(el, "description", descv, sizeof descv);
    {
        ygg_json_val fv;
        size_t aoff = 0;
        if (ygg_json_object_find(el, "fields", &fv) &&
            fv.type == YGG_JSON_ARRAY && fv.length >= 2) {
            const char *fp = fv.start;
            size_t foff = 1;
            int first = 1;
            while (foff + 1 < fv.length) {
                ygg_json_val fe;
                size_t fc = 0;
                char fj[64];
                char ftxt[128] = "";
                if (!ygg_json_scan(fp + foff, fv.length - foff, &fe, &fc, fj,
                                   sizeof fj))
                    break;
                if (fe.type == YGG_JSON_STRING)
                    ygg_json_string_decode(&fe, ftxt, sizeof ftxt);
                if (!first)
                    aoff += (size_t)snprintf(argsv + aoff, sizeof argsv - aoff,
                                              ", ");
                aoff += (size_t)snprintf(argsv + aoff, sizeof argsv - aoff,
                                          "%s=...", ftxt);
                first = 0;
                foff += fc;
                while (foff + 1 < fv.length &&
                       (fp[foff] == ',' || fp[foff] == ' ' || fp[foff] == '\t' ||
                        fp[foff] == '\n' || fp[foff] == '\r'))
                    foff++;
            }
        }
    }
    sv_add(&a->cmd, cmdv);
    sv_add(&a->args, argsv);
    sv_add(&a->desc, descv);
    return 1;
}

static void render_list(const ygg_json_val *resp, const render_ctx *rc)
{
    const char *headers[3] = {"Command", "Arguments", "Description"};
    list_acc a;
    int nrows, i;
    char ***rows = NULL;
    memset(&a, 0, sizeof a);
    resp_each(resp, "list", list_elem, &a);
    nrows = a.cmd.n;
    if (nrows > 0) {
        rows = calloc((size_t)nrows, sizeof(char **));
        for (i = 0; i < nrows; i++) {
            rows[i] = calloc(3, sizeof(char *));
            rows[i][0] = a.cmd.v[i];
            rows[i][1] = a.args.v[i];
            rows[i][2] = a.desc.v[i];
        }
    }
    print_table_rows(rc->out, rc->borders, 1, headers, 3, rows, nrows);
    if (rows != NULL) {
        for (i = 0; i < nrows; i++)
            free(rows[i]);
        free(rows);
    }
    sv_free(&a.cmd);
    sv_free(&a.args);
    sv_free(&a.desc);
}

static void render_getself(const ygg_json_val *resp, const render_ctx *rc)
{
    char build_name[256], build_version[256], ipaddr[128], subnet[128],
        pub[256];
    char routing[32];
    const char *rows[6][2];
    int i;
    resp_get_str(resp, "build_name", build_name, sizeof build_name);
    resp_get_str(resp, "build_version", build_version, sizeof build_version);
    resp_get_str(resp, "address", ipaddr, sizeof ipaddr);
    resp_get_str(resp, "subnet", subnet, sizeof subnet);
    resp_get_str(resp, "key", pub, sizeof pub);
    snprintf(routing, sizeof routing, "%llu",
             (unsigned long long)resp_get_u64(resp, "routing_entries", 0));
    rows[0][0] = "Build name:";
    rows[0][1] = build_name;
    rows[1][0] = "Build version:";
    rows[1][1] = build_version;
    rows[2][0] = "IPv6 address:";
    rows[2][1] = ipaddr;
    rows[3][0] = "IPv6 subnet:";
    rows[3][1] = subnet;
    rows[4][0] = "Routing table size:";
    rows[4][1] = routing;
    rows[5][0] = "Public key:";
    rows[5][1] = pub;
    {
        ctl_table *t = ctl_table_new(2, rc->borders);
        if (t == NULL)
            return;
        for (i = 0; i < 6; i++)
            ctl_table_add_row(t, rows[i]);
        ctl_table_render(t, rc->out);
        ctl_table_free(t);
    }
}

typedef struct {
    strvec uri, state, dir, ipaddr, uptime, rtt, rx, tx, down, up, pr, cost,
        lasterr;
} peers_acc;

static int peer_elem(const ygg_json_val *el, void *ud)
{
    peers_acc *a = (peers_acc *)ud;
    char uri[512] = "", uris[600] = "", ip[128] = "", last_error[256] = "";
    char uptime_s[96] = "", rtt_s[64] = "-", rx_s[64] = "", tx_s[64] = "";
    char rxr_s[128] = "-", txr_s[128] = "-", pr_s[32] = "", cost_s[32] = "";
    char lasterr_s[640] = "-";
    const char *state = "Up";
    const char *dir = "Out";
    int up = resp_get_bool(el, "up", 0);
    int inbound = resp_get_bool(el, "inbound", 0);
    int64_t latency_ns = resp_get_i64(el, "latency", 0);
    double uptime_f = resp_get_double(el, "uptime", 0.0);
    uint64_t rxb = resp_get_u64(el, "bytes_recvd", 0);
    uint64_t txb = resp_get_u64(el, "bytes_sent", 0);
    uint64_t rxrate = resp_get_u64(el, "rate_recvd", 0);
    uint64_t txrate = resp_get_u64(el, "rate_sent", 0);
    int64_t lasterr_ns = resp_get_i64(el, "last_error_time", 0);
    int64_t rounded;

    resp_get_str(el, "remote", uri, sizeof uri);
    if (uri[0] != '\0')
        ctl_url_strip_query(uri, uris, sizeof uris);
    resp_get_str(el, "address", ip, sizeof ip);
    resp_get_str(el, "last_error", last_error, sizeof last_error);

    if (!up) {
        state = "Down";
        if (last_error[0] != '\0') {
            char dur[96];
            ctl_duration_round_sec(lasterr_ns, &rounded);
            ctl_duration_string(rounded, dur, sizeof dur);
            snprintf(lasterr_s, sizeof lasterr_s, "%s ago: %s", dur,
                     last_error);
        }
    } else if (latency_ns > 0) {
        double rttms = (double)(latency_ns / 1000) / 1000.0;
        if (rttms > 0)
            snprintf(rtt_s, sizeof rtt_s, "%.02fms", rttms);
    }
    if (inbound)
        dir = "In";
    {
        int64_t usec = (int64_t)uptime_f; /* float64 -> int64 truncation */
        ctl_duration_string(usec * 1000000000ll, uptime_s, sizeof uptime_s);
    }
    ctl_dataunit_string(rxb, rx_s, sizeof rx_s);
    ctl_dataunit_string(txb, tx_s, sizeof tx_s);
    if (rxrate > 0) {
        char du[96];
        ctl_dataunit_string((uint64_t)rxrate, du, sizeof du);
        snprintf(rxr_s, sizeof rxr_s, "%s/s", du);
    }
    if (txrate > 0) {
        char du[96];
        ctl_dataunit_string((uint64_t)txrate, du, sizeof du);
        snprintf(txr_s, sizeof txr_s, "%s/s", du);
    }
    snprintf(pr_s, sizeof pr_s, "%llu",
             (unsigned long long)resp_get_u64(el, "priority", 0));
    snprintf(cost_s, sizeof cost_s, "%llu",
             (unsigned long long)resp_get_u64(el, "cost", 0));

    sv_add(&a->uri, uris);
    sv_add(&a->state, state);
    sv_add(&a->dir, dir);
    sv_add(&a->ipaddr, ip);
    sv_add(&a->uptime, uptime_s);
    sv_add(&a->rtt, rtt_s);
    sv_add(&a->rx, rx_s);
    sv_add(&a->tx, tx_s);
    sv_add(&a->down, rxr_s);
    sv_add(&a->up, txr_s);
    sv_add(&a->pr, pr_s);
    sv_add(&a->cost, cost_s);
    sv_add(&a->lasterr, lasterr_s);
    return 1;
}

static void render_getpeers(const ygg_json_val *resp, const render_ctx *rc)
{
    const char *headers[13] = {"URI",       "State",  "Dir",   "IP Address",
                               "Uptime",    "RTT",    "RX",    "TX",
                               "Down",      "Up",     "Pr",    "Cost",
                               "Last Error"};
    peers_acc a;
    int n, i;
    char ***rows = NULL;
    memset(&a, 0, sizeof a);
    resp_each(resp, "peers", peer_elem, &a);
    n = a.uri.n;
    if (n > 0) {
        rows = calloc((size_t)n, sizeof(char **));
        for (i = 0; i < n; i++) {
            rows[i] = calloc(13, sizeof(char *));
            rows[i][0] = a.uri.v[i];
            rows[i][1] = a.state.v[i];
            rows[i][2] = a.dir.v[i];
            rows[i][3] = a.ipaddr.v[i];
            rows[i][4] = a.uptime.v[i];
            rows[i][5] = a.rtt.v[i];
            rows[i][6] = a.rx.v[i];
            rows[i][7] = a.tx.v[i];
            rows[i][8] = a.down.v[i];
            rows[i][9] = a.up.v[i];
            rows[i][10] = a.pr.v[i];
            rows[i][11] = a.cost.v[i];
            rows[i][12] = a.lasterr.v[i];
        }
    }
    print_table_rows(rc->out, rc->borders, 1, headers, 13, rows, n);
    if (rows != NULL) {
        for (i = 0; i < n; i++)
            free(rows[i]);
        free(rows);
    }
    sv_free(&a.uri);
    sv_free(&a.state);
    sv_free(&a.dir);
    sv_free(&a.ipaddr);
    sv_free(&a.uptime);
    sv_free(&a.rtt);
    sv_free(&a.rx);
    sv_free(&a.tx);
    sv_free(&a.down);
    sv_free(&a.up);
    sv_free(&a.pr);
    sv_free(&a.cost);
    sv_free(&a.lasterr);
}

typedef struct {
    strvec key, addr, parent, seq;
} tree_acc;

static int tree_elem(const ygg_json_val *el, void *ud)
{
    tree_acc *a = (tree_acc *)ud;
    char key[256] = "", addr[128] = "", parent[256] = "", seq[32] = "";
    resp_get_str(el, "key", key, sizeof key);
    resp_get_str(el, "address", addr, sizeof addr);
    resp_get_str(el, "parent", parent, sizeof parent);
    snprintf(seq, sizeof seq, "%lld",
             (unsigned long long)resp_get_u64(el, "sequence", 0));
    sv_add(&a->key, key);
    sv_add(&a->addr, addr);
    sv_add(&a->parent, parent);
    sv_add(&a->seq, seq);
    return 1;
}

static void render_gettree(const ygg_json_val *resp, const render_ctx *rc)
{
    const char *headers[4] = {"Public Key", "IP Address", "Parent",
                              "Sequence"};
    tree_acc a;
    int n, i;
    char ***rows = NULL;
    memset(&a, 0, sizeof a);
    resp_each(resp, "tree", tree_elem, &a);
    n = a.key.n;
    if (n > 0) {
        rows = calloc((size_t)n, sizeof(char **));
        for (i = 0; i < n; i++) {
            rows[i] = calloc(4, sizeof(char *));
            rows[i][0] = a.key.v[i];
            rows[i][1] = a.addr.v[i];
            rows[i][2] = a.parent.v[i];
            rows[i][3] = a.seq.v[i];
        }
    }
    print_table_rows(rc->out, rc->borders, 1, headers, 4, rows, n);
    if (rows != NULL) {
        for (i = 0; i < n; i++)
            free(rows[i]);
        free(rows);
    }
    sv_free(&a.key);
    sv_free(&a.addr);
    sv_free(&a.parent);
    sv_free(&a.seq);
}

typedef struct {
    strvec key, addr, path, seq;
} paths_acc;

static int paths_elem(const ygg_json_val *el, void *ud)
{
    paths_acc *a = (paths_acc *)ud;
    char key[256] = "", addr[128] = "", seq[32] = "", pathv[512] = "[]";
    resp_get_str(el, "key", key, sizeof key);
    resp_get_str(el, "address", addr, sizeof addr);
    snprintf(seq, sizeof seq, "%lld",
             (unsigned long long)resp_get_u64(el, "sequence", 0));
    {
        ygg_json_val pv;
        uint64_t vals[64];
        size_t n = 0;
        const char *p;
        size_t off;
        if (ygg_json_object_find(el, "path", &pv) &&
            pv.type == YGG_JSON_ARRAY && pv.length >= 2) {
            p = pv.start;
            off = 1;
            while (off + 1 < pv.length && n < 64) {
                ygg_json_val num;
                size_t consumed = 0;
                char jerr[64];
                if (!ygg_json_scan(p + off, pv.length - off, &num, &consumed,
                                   jerr, sizeof jerr))
                    break;
                if (num.type == YGG_JSON_NUMBER) {
                    char nb[32];
                    size_t l = num.length < sizeof nb - 1 ? num.length
                                                          : sizeof nb - 1;
                    memcpy(nb, num.start, l);
                    nb[l] = '\0';
                    vals[n++] = strtoull(nb, NULL, 10);
                } else if (num.type == YGG_JSON_NULL) {
                    vals[n++] = 0;
                }
                off += consumed;
                while (off + 1 < pv.length &&
                       (p[off] == ',' || p[off] == ' ' || p[off] == '\t' ||
                        p[off] == '\n' || p[off] == '\r'))
                    off++;
            }
            ctl_u64list_string(vals, n, pathv, sizeof pathv);
        }
    }
    sv_add(&a->key, key);
    sv_add(&a->addr, addr);
    sv_add(&a->path, pathv);
    sv_add(&a->seq, seq);
    return 1;
}

static void render_getpaths(const ygg_json_val *resp, const render_ctx *rc)
{
    const char *headers[4] = {"Public Key", "IP Address", "Path", "Seq"};
    paths_acc a;
    int n, i;
    char ***rows = NULL;
    memset(&a, 0, sizeof a);
    resp_each(resp, "paths", paths_elem, &a);
    n = a.key.n;
    if (n > 0) {
        rows = calloc((size_t)n, sizeof(char **));
        for (i = 0; i < n; i++) {
            rows[i] = calloc(4, sizeof(char *));
            rows[i][0] = a.key.v[i];
            rows[i][1] = a.addr.v[i];
            rows[i][2] = a.path.v[i];
            rows[i][3] = a.seq.v[i];
        }
    }
    print_table_rows(rc->out, rc->borders, 1, headers, 4, rows, n);
    if (rows != NULL) {
        for (i = 0; i < n; i++)
            free(rows[i]);
        free(rows);
    }
    sv_free(&a.key);
    sv_free(&a.addr);
    sv_free(&a.path);
    sv_free(&a.seq);
}

typedef struct {
    strvec key, addr, uptime, rx, tx;
} sessions_acc;

static int sessions_elem(const ygg_json_val *el, void *ud)
{
    sessions_acc *a = (sessions_acc *)ud;
    char key[256] = "", addr[128] = "", uptime_s[64] = "", rx_s[64] = "",
         tx_s[64] = "";
    double uptime_f = resp_get_double(el, "uptime", 0.0);
    int64_t usec = (int64_t)uptime_f;
    resp_get_str(el, "key", key, sizeof key);
    resp_get_str(el, "address", addr, sizeof addr);
    ctl_duration_string(usec * 1000000000ll, uptime_s, sizeof uptime_s);
    {
        char du[64];
        ctl_dataunit_string(resp_get_u64(el, "bytes_recvd", 0), du,
                            sizeof du);
        snprintf(rx_s, sizeof rx_s, "%s", du);
        ctl_dataunit_string(resp_get_u64(el, "bytes_sent", 0), du,
                            sizeof du);
        snprintf(tx_s, sizeof tx_s, "%s", du);
    }
    sv_add(&a->key, key);
    sv_add(&a->addr, addr);
    sv_add(&a->uptime, uptime_s);
    sv_add(&a->rx, rx_s);
    sv_add(&a->tx, tx_s);
    return 1;
}

static void render_getsessions(const ygg_json_val *resp, const render_ctx *rc)
{
    const char *headers[5] = {"Public Key", "IP Address", "Uptime", "RX",
                              "TX"};
    sessions_acc a;
    int n, i;
    char ***rows = NULL;
    memset(&a, 0, sizeof a);
    resp_each(resp, "sessions", sessions_elem, &a);
    n = a.key.n;
    if (n > 0) {
        rows = calloc((size_t)n, sizeof(char **));
        for (i = 0; i < n; i++) {
            rows[i] = calloc(5, sizeof(char *));
            rows[i][0] = a.key.v[i];
            rows[i][1] = a.addr.v[i];
            rows[i][2] = a.uptime.v[i];
            rows[i][3] = a.rx.v[i];
            rows[i][4] = a.tx.v[i];
        }
    }
    print_table_rows(rc->out, rc->borders, 1, headers, 5, rows, n);
    if (rows != NULL) {
        for (i = 0; i < n; i++)
            free(rows[i]);
        free(rows);
    }
    sv_free(&a.key);
    sv_free(&a.addr);
    sv_free(&a.uptime);
    sv_free(&a.rx);
    sv_free(&a.tx);
}

static void render_getnodeinfo(const ygg_json_val *resp, const render_ctx *rc)
{
    /* Go: for _, v := range resp { fmt.Println(string(v)); break } */
    if (resp == NULL || resp->type != YGG_JSON_OBJECT)
        return;
    {
        ygg_json_member m;
        if (ygg_json_object_member(resp, 0, &m)) {
            fwrite(m.value.start, 1, m.value.length, rc->out);
            fputc('\n', rc->out);
        }
    }
}

typedef struct {
    strvec name, addr, beacon, listen, password;
} mcast_acc;

static int mcast_elem(const ygg_json_val *el, void *ud)
{
    mcast_acc *a = (mcast_acc *)ud;
    char name[256] = "", addr[128] = "";
    const char *yes = "Yes";
    const char *no = "-";
    resp_get_str(el, "name", name, sizeof name);
    resp_get_str(el, "address", addr, sizeof addr);
    sv_add(&a->name, name);
    sv_add(&a->addr, addr);
    sv_add(&a->beacon, resp_get_bool(el, "beacon", 0) ? yes : no);
    sv_add(&a->listen, resp_get_bool(el, "listen", 0) ? yes : no);
    sv_add(&a->password, resp_get_bool(el, "password", 0) ? yes : no);
    return 1;
}

static void render_getmulticastinterfaces(const ygg_json_val *resp,
                                          const render_ctx *rc)
{
    const char *headers[5] = {"Name", "Listen Address", "Beacon", "Listen",
                              "Password"};
    mcast_acc a;
    int n, i;
    char ***rows = NULL;
    memset(&a, 0, sizeof a);
    resp_each(resp, "multicast_interfaces", mcast_elem, &a);
    n = a.name.n;
    if (n > 0) {
        rows = calloc((size_t)n, sizeof(char **));
        for (i = 0; i < n; i++) {
            rows[i] = calloc(5, sizeof(char *));
            rows[i][0] = a.name.v[i];
            rows[i][1] = a.addr.v[i];
            rows[i][2] = a.beacon.v[i];
            rows[i][3] = a.listen.v[i];
            rows[i][4] = a.password.v[i];
        }
    }
    print_table_rows(rc->out, rc->borders, 1, headers, 5, rows, n);
    if (rows != NULL) {
        for (i = 0; i < n; i++)
            free(rows[i]);
        free(rows);
    }
    sv_free(&a.name);
    sv_free(&a.addr);
    sv_free(&a.beacon);
    sv_free(&a.listen);
    sv_free(&a.password);
}

static void render_gettun(const ygg_json_val *resp, const render_ctx *rc)
{
    int enabled = resp_get_bool(resp, "enabled", 0);
    const char *row0[2];
    char name[256] = "", mtu[32] = "";
    row0[0] = "TUN enabled:";
    row0[1] = enabled ? "true" : "false";
    {
        ctl_table *t = ctl_table_new(2, rc->borders);
        if (t == NULL)
            return;
        ctl_table_add_row(t, row0);
        if (enabled) {
            const char *row1[2];
            const char *row2[2];
            resp_get_str(resp, "name", name, sizeof name);
            snprintf(mtu, sizeof mtu, "%llu",
                     (long long)resp_get_u64(resp, "mtu", 0));
            row1[0] = "Interface name:";
            row1[1] = name;
            row2[0] = "Interface MTU:";
            row2[1] = mtu;
            ctl_table_add_row(t, row1);
            ctl_table_add_row(t, row2);
        }
        ctl_table_render(t, rc->out);
        ctl_table_free(t);
    }
}

/* ------------------------------------------------------------------ */
/* endpoint resolution (Go cmdLineEnv.setEndpoint) */

/* returns 0 ok, 1 -> panic text in panicmsg */
static int ctl_set_endpoint(ctl_opts *o, char *panicmsg, size_t paniccap)
{
    if (strcmp(o->server, CTL_DEFAULT_ADMIN_LISTEN) != 0) {
        o->endpoint = o->server;
        ctl_logf("Using endpoint %s from command line", o->endpoint);
        return 0;
    }
    {
        FILE *f = fopen(CTL_DEFAULT_CONFIG_FILE, "rb");
        if (f == NULL) {
            ctl_logf("Can't open config file from default location %s",
                     CTL_DEFAULT_CONFIG_FILE);
            ctl_logf("Falling back to platform default %s",
                     CTL_DEFAULT_ADMIN_LISTEN);
            o->endpoint = CTL_DEFAULT_ADMIN_LISTEN;
            return 0;
        }
        {
            char *buf = NULL;
            size_t len = 0, cap = 0;
            int c;
            while ((c = fgetc(f)) != EOF) {
                if (len + 2 > cap) {
                    cap = cap ? cap * 2 : 4096;
                    buf = realloc(buf, cap);
                    if (buf == NULL) {
                        fclose(f);
                        snprintf(panicmsg, paniccap,
                                 "runtime error: out of memory");
                        return 1;
                    }
                }
                buf[len++] = (char)c;
            }
            fclose(f);
            if (len >= 2 && buf != NULL &&
                ((unsigned char)buf[0] == 0xFF &&
                 (unsigned char)buf[1] == 0xFE)) {
                /* UTF-16LE -> UTF-8 (BMP subset) */
                char *nb = malloc(len / 2 * 3 + 4);
                size_t i, o2 = 0;
                if (nb == NULL) {
                    free(buf);
                    snprintf(panicmsg, paniccap,
                             "runtime error: out of memory");
                    return 1;
                }
                for (i = 2; i + 1 < len; i += 2) {
                    unsigned cp = (unsigned char)buf[i] |
                                  ((unsigned char)buf[i + 1] << 8);
                    if (cp < 0x80) {
                        nb[o2++] = (char)cp;
                    } else if (cp < 0x800) {
                        nb[o2++] = (char)(0xC0 | (cp >> 6));
                        nb[o2++] = (char)(0x80 | (cp & 0x3F));
                    } else {
                        nb[o2++] = (char)(0xE0 | (cp >> 12));
                        nb[o2++] = (char)(0x80 | ((cp >> 6) & 0x3F));
                        nb[o2++] = (char)(0x80 | (cp & 0x3F));
                    }
                }
                nb[o2] = '\0';
                free(buf);
                buf = nb;
                len = o2;
            } else if (len >= 2 && buf != NULL &&
                       (unsigned char)buf[0] == 0xFE &&
                       (unsigned char)buf[1] == 0xFF) {
                /* UTF-16BE -> UTF-8 (BMP subset) */
                char *nb = malloc(len / 2 * 3 + 4);
                size_t i, o2 = 0;
                if (nb == NULL) {
                    free(buf);
                    snprintf(panicmsg, paniccap,
                             "runtime error: out of memory");
                    return 1;
                }
                for (i = 2; i + 1 < len; i += 2) {
                    unsigned cp = ((unsigned char)buf[i] << 8) |
                                  (unsigned char)buf[i + 1];
                    if (cp < 0x80) {
                        nb[o2++] = (char)cp;
                    } else if (cp < 0x800) {
                        nb[o2++] = (char)(0xC0 | (cp >> 6));
                        nb[o2++] = (char)(0x80 | (cp & 0x3F));
                    } else {
                        nb[o2++] = (char)(0xE0 | (cp >> 12));
                        nb[o2++] = (char)(0x80 | ((cp >> 6) & 0x3F));
                        nb[o2++] = (char)(0x80 | (cp & 0x3F));
                    }
                }
                nb[o2] = '\0';
                free(buf);
                buf = nb;
                len = o2;
            }
            if (buf == NULL) {
                snprintf(panicmsg, paniccap,
                         "runtime error: slice bounds out of range");
                return 1;
            }
            {
                ygg_hjson_value *root = NULL;
                ygg_hjson_error herr;
                if (!ygg_hjson_parse(buf, len, &root, &herr)) {
                    /* Go: hjson.Unmarshal error -> panic(err) */
                    snprintf(panicmsg, paniccap, "%d:%d: %s", (int)herr.line,
                             (int)herr.column, herr.message);
                    free(buf);
                    return 1;
                }
                free(buf);
                {
                    const ygg_hjson_value *v =
                        ygg_hjson_object_get(root, "AdminListen");
                    if (v != NULL && v->type == YGG_HJSON_STRING &&
                        v->as.scalar.length > 0 &&
                        !(v->as.scalar.length == 4 &&
                          memcmp(v->as.scalar.text, "none", 4) == 0)) {
                        static char epbuf[512];
                        size_t l = v->as.scalar.length;
                        if (l >= sizeof epbuf)
                            l = sizeof epbuf - 1;
                        memcpy(epbuf, v->as.scalar.text, l);
                        epbuf[l] = '\0';
                        o->endpoint = epbuf;
                        ctl_logf("Found platform default config file %s",
                                 CTL_DEFAULT_CONFIG_FILE);
                        ctl_logf("Using endpoint %s from AdminListen",
                                 o->endpoint);
                    } else {
                        ctl_logf("Configuration file doesn't contain appropriate AdminListen option");
                        ctl_logf("Falling back to platform default %s",
                                 CTL_DEFAULT_ADMIN_LISTEN);
                        o->endpoint = CTL_DEFAULT_ADMIN_LISTEN;
                    }
                }
                ygg_hjson_free(root);
            }
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* request collection + encoding (Go main.go arg loop, verbatim) */

typedef struct {
    char *k;
    char *v;
} kvpair;

/* Fills command ("" when args[0] was a flag or absent) and the kv list.
 * Returns -1 on OOM. */
static int ctl_collect_request(char **args, int nargs, char *command,
                               size_t cmdcap, kvpair *kvs, int *nkvs,
                               int maxkvs)
{
    int i;
    command[0] = '\0';
    *nkvs = 0;
    for (i = 0; i < nargs; i++) {
        char *tok = args[i];
        if (i == 0) {
            if (tok[0] == '-') {
                ctl_logf("Ignoring flag %s as it should be specified before other parameters\n",
                         tok);
                continue;
            }
            ctl_logf("Sending request: %s\n", tok);
            snprintf(command, cmdcap, "%s", tok);
            continue;
        }
        {
            char *eq = strchr(tok, '=');
            if (eq == NULL) {
                ctl_logf("Ignoring invalid argument: %s", tok);
                continue;
            }
            if (*nkvs >= maxkvs)
                continue;
            kvs[*nkvs].k = malloc((size_t)(eq - tok) + 1);
            if (kvs[*nkvs].k == NULL)
                return -1;
            memcpy(kvs[*nkvs].k, tok, (size_t)(eq - tok));
            kvs[*nkvs].k[eq - tok] = '\0';
            kvs[*nkvs].v = strdup(eq + 1);
            if (kvs[*nkvs].v == NULL) {
                free(kvs[*nkvs].k);
                return -1;
            }
            (*nkvs)++;
        }
    }
    /* Go json.Marshal(map[string]string) sorts keys */
    {
        int a, b;
        for (a = 0; a < *nkvs; a++)
            for (b = a + 1; b < *nkvs; b++)
                if (strcmp(kvs[a].k, kvs[b].k) > 0) {
                    kvpair t = kvs[a];
                    kvs[a] = kvs[b];
                    kvs[b] = t;
                }
    }
    return 0;
}

/* Build {"request":<cmd>,"arguments":{...}}\n ; frees kvs. */
static int ctl_encode_request(const char *cmd, kvpair *kvs, int nkvs,
                              char **out, size_t *outlen)
{
    ygg_json_writer w;
    int i;
    ygg_json_writer_init(&w, 0);
    ygg_json_obj_begin(&w);
    ygg_json_kv_str(&w, "request", cmd != NULL ? cmd : "");
    ygg_json_key(&w, "arguments");
    ygg_json_obj_begin(&w);
    for (i = 0; i < nkvs; i++) {
        ygg_json_kv_str(&w, kvs[i].k, kvs[i].v);
        free(kvs[i].k);
        free(kvs[i].v);
    }
    ygg_json_obj_end(&w);
    ygg_json_obj_end(&w);
    ygg_json_writer_raw(&w, "\n", 1);
    if (w.err) {
        ygg_json_writer_free(&w);
        return -1;
    }
    *out = w.buf;
    *outlen = w.len;
    w.buf = NULL;
    ygg_json_writer_free(&w);
    return 0;
}

/* ------------------------------------------------------------------ */
/* the run */

static void lower_copy(const char *s, char *out, size_t cap)
{
    size_t i;
    for (i = 0; s[i] != '\0' && i + 1 < cap; i++)
        out[i] = (s[i] >= 'A' && s[i] <= 'Z') ? (char)(s[i] - 'A' + 'a')
                                              : s[i];
    out[i] = '\0';
}


/* ------------------------------------------------------------------ */
/* Go encoding/json unmarshal type validation for admin envelopes and */
/* typed command responses (error texts mirror the Go decoder).       */

typedef enum {
    JF_RAW,
    JF_STRING,
    JF_BOOL,
    JF_UINT64,
    JF_INT64,
    JF_FLOAT64,
    JF_SLICE_STRING,
    JF_SLICE_UINT64,
    JF_SLICE_STRUCT,
    JF_STRUCT
} jf_kind;

typedef struct jf_schema jf_schema;

typedef struct {
    const char *name;        /* json field name */
    jf_kind kind;
    const char *type_name;   /* Go type name for errors */
    const char *elem_name;   /* element Go type name (slices) */
    const jf_schema *sub;    /* element/struct schema */
} jf_field;

struct jf_schema {
    const jf_field *fields;
    int nfields;
};

typedef struct {
    const char *top_name; /* outermost struct type name ("" for envelope) */
    char path[256];
    char err[512];
} jf_ctx;

static const char *jf_kind_word(const ygg_json_val *v)
{
    switch (v->type) {
    case YGG_JSON_OBJECT: return "object";
    case YGG_JSON_ARRAY: return "array";
    case YGG_JSON_STRING: return "string";
    case YGG_JSON_NUMBER: return "number";
    case YGG_JSON_BOOL: return "bool";
    default: return "null";
    }
}

static void jf_num_literal(const ygg_json_val *v, char *buf, size_t cap)
{
    size_t n = v->length;
    if (n >= cap)
        n = cap - 1;
    memcpy(buf, v->start, n);
    buf[n] = '\0';
}

static int jf_field_error(jf_ctx *ctx, const char *value_desc,
                          const char *type_name)
{
    snprintf(ctx->err, sizeof ctx->err,
             "json: cannot unmarshal %s into Go struct field %s%s of type %s",
             value_desc, ctx->top_name, ctx->path, type_name);
    return 0;
}

static int jf_elem_error(jf_ctx *ctx, const char *value_desc,
                         const char *type_name)
{
    if (ctx->path[0] == '\0')
        snprintf(ctx->err, sizeof ctx->err,
                 "json: cannot unmarshal %s into Go value of type %s",
                 value_desc, type_name);
    else
        snprintf(ctx->err, sizeof ctx->err,
                 "json: cannot unmarshal %s into %s%s of type %s",
                 value_desc, ctx->top_name, ctx->path, type_name);
    return 0;
}

/* path is the field path WITHOUT the segment being validated; field
 * errors append nothing (path already includes the field), element
 * errors are reported at the element's own path. */
static int jf_validate(const ygg_json_val *v, const jf_field *f, jf_ctx *ctx,
                       int is_field);

static int jf_validate_struct(const ygg_json_val *v, const jf_schema *schema,
                              jf_ctx *ctx)
{
    size_t idx;
    for (idx = 0;; idx++) {
        ygg_json_member m;
        char key[128];
        const jf_field *f = NULL;
        int exact = 0, i;
        size_t saved_path_len;
        if (!ygg_json_object_member(v, idx, &m))
            break;
        if (!ygg_json_string_decode(&m.key, key, sizeof key))
            continue;
        for (i = 0; i < schema->nfields; i++)
            if (strcmp(key, schema->fields[i].name) == 0) {
                f = &schema->fields[i];
                exact = 1;
                break;
            }
        if (!exact)
            for (i = 0; i < schema->nfields; i++)
                if (strcasecmp(key, schema->fields[i].name) == 0) {
                    f = &schema->fields[i];
                    break;
                }
        if (f == NULL)
            continue;
        saved_path_len = strlen(ctx->path);
        {
            size_t pl = saved_path_len;
            if (pl + 1 + strlen(key) < sizeof ctx->path) {
                ctx->path[pl] = '.';
                strcpy(ctx->path + pl + 1, key);
            }
        }
        if (!jf_validate(&m.value, f, ctx, 1))
            return 0;
        ctx->path[saved_path_len] = '\0';
    }
    return 1;
}

static int jf_check_uint(const ygg_json_val *v, int is_signed)
{
    char lit[64];
    const char *s;
    unsigned long long limit =
        is_signed ? 9223372036854775807ULL : 18446744073709551615ULL;
    unsigned long long acc = 0;
    jf_num_literal(v, lit, sizeof lit);
    s = lit;
    if (is_signed && *s == '-') {
        /* magnitude limit for INT64_MIN */
        limit = 9223372036854775808ULL;
        s++;
    }
    if (*s == '\0')
        return 0;
    for (; *s != '\0'; s++) {
        unsigned int digit;
        if (*s < '0' || *s > '9')
            return 0;
        digit = (unsigned int)(*s - '0');
        if (acc > (limit - digit) / 10ULL)
            return 0;
        acc = acc * 10ULL + digit;
    }
    return 1;
}

static int jf_validate(const ygg_json_val *v, const jf_field *f, jf_ctx *ctx,
                       int is_field)
{
    char lit[80];
    if (v->type == YGG_JSON_NULL || f->kind == JF_RAW)
        return 1;
    switch (f->kind) {
    case JF_STRING:
        if (v->type != YGG_JSON_STRING)
            return is_field ? jf_field_error(ctx, jf_kind_word(v), f->type_name)
                            : jf_elem_error(ctx, jf_kind_word(v), f->type_name);
        return 1;
    case JF_BOOL:
        if (v->type != YGG_JSON_BOOL)
            return is_field ? jf_field_error(ctx, jf_kind_word(v), f->type_name)
                            : jf_elem_error(ctx, jf_kind_word(v), f->type_name);
        return 1;
    case JF_FLOAT64:
        if (v->type != YGG_JSON_NUMBER)
            return is_field ? jf_field_error(ctx, jf_kind_word(v), f->type_name)
                            : jf_elem_error(ctx, jf_kind_word(v), f->type_name);
        {
            char lit2[80];
            char *endp = NULL;
            double dv;
            jf_num_literal(v, lit2, sizeof lit2);
            errno = 0;
            dv = strtod(lit2, &endp);
            (void)dv;
            if (endp == lit2 || *endp != '\0' ||
                (errno == ERANGE && (dv != 0.0 && dv == dv * 2))) {
                char desc[96];
                snprintf(desc, sizeof desc, "number %s", lit2);
                return is_field ? jf_field_error(ctx, desc, f->type_name)
                                : jf_elem_error(ctx, desc, f->type_name);
            }
        }
        return 1;
    case JF_UINT64:
    case JF_INT64:
        if (v->type != YGG_JSON_NUMBER)
            return is_field ? jf_field_error(ctx, jf_kind_word(v), f->type_name)
                            : jf_elem_error(ctx, jf_kind_word(v), f->type_name);
        if (!jf_check_uint(v, f->kind == JF_INT64)) {
            char desc[96];
            jf_num_literal(v, lit, sizeof lit);
            snprintf(desc, sizeof desc, "number %s", lit);
            return is_field ? jf_field_error(ctx, desc, f->type_name)
                            : jf_elem_error(ctx, desc, f->type_name);
        }
        return 1;
    case JF_SLICE_STRING:
    case JF_SLICE_UINT64:
    case JF_SLICE_STRUCT: {
        size_t off, index = 0;
        jf_field elem;
        if (v->type != YGG_JSON_ARRAY)
            return is_field ? jf_field_error(ctx, jf_kind_word(v), f->type_name)
                            : jf_elem_error(ctx, jf_kind_word(v), f->type_name);
        if (v->length < 2)
            return 1;
        memset(&elem, 0, sizeof elem);
        if (f->kind == JF_SLICE_STRING) {
            elem.kind = JF_STRING;
            elem.type_name = "string";
        } else if (f->kind == JF_SLICE_UINT64) {
            elem.kind = JF_UINT64;
            elem.type_name = "uint64";
        } else {
            elem.kind = JF_STRUCT;
            elem.type_name = f->elem_name;
            elem.sub = f->sub;
        }
        off = 1;
        while (off + 1 < v->length) {
            ygg_json_val el;
            size_t consumed = 0, saved_path_len = strlen(ctx->path);
            char jerr[32];
            if (!ygg_json_scan(v->start + off, v->length - off, &el,
                               &consumed, jerr, sizeof jerr))
                break;
            {
                char seg[24];
                snprintf(seg, sizeof seg, ".%zu", index);
                if (saved_path_len + strlen(seg) < sizeof ctx->path)
                    strcpy(ctx->path + saved_path_len, seg);
            }
            if (!jf_validate(&el, &elem, ctx, 0))
                return 0;
            ctx->path[saved_path_len] = '\0';
            index++;
            off += consumed;
            while (off + 1 < v->length &&
                   (v->start[off] == ',' || v->start[off] == ' ' ||
                    v->start[off] == '\t' || v->start[off] == '\n' ||
                    v->start[off] == '\r'))
                off++;
        }
        return 1;
    }
    case JF_STRUCT:
        if (v->type != YGG_JSON_OBJECT)
            return is_field ? jf_field_error(ctx, jf_kind_word(v), f->type_name)
                            : jf_elem_error(ctx, jf_kind_word(v), f->type_name);
        return jf_validate_struct(v, f->sub, ctx);
    default:
        return 1;
    }
}

static const jf_field jf_getself_fields[] = {
    {"build_name", JF_STRING, "string", NULL, NULL},
    {"build_version", JF_STRING, "string", NULL, NULL},
    {"key", JF_STRING, "string", NULL, NULL},
    {"address", JF_STRING, "string", NULL, NULL},
    {"routing_entries", JF_UINT64, "uint64", NULL, NULL},
    {"subnet", JF_STRING, "string", NULL, NULL},
};
static const jf_field jf_listentry_fields[] = {
    {"command", JF_STRING, "string", NULL, NULL},
    {"description", JF_STRING, "string", NULL, NULL},
    {"fields", JF_SLICE_STRING, "[]string", "string", NULL},
};
static const jf_schema jf_listentry_schema = {jf_listentry_fields, 3};
static const jf_field jf_list_fields[] = {
    {"list", JF_SLICE_STRUCT, "[]admin.ListEntry", "admin.ListEntry",
     &jf_listentry_schema},
};
static const jf_field jf_peerentry_fields[] = {
    {"remote", JF_STRING, "string", NULL, NULL},
    {"up", JF_BOOL, "bool", NULL, NULL},
    {"inbound", JF_BOOL, "bool", NULL, NULL},
    {"address", JF_STRING, "string", NULL, NULL},
    {"key", JF_STRING, "string", NULL, NULL},
    {"port", JF_UINT64, "uint64", NULL, NULL},
    {"priority", JF_UINT64, "uint64", NULL, NULL},
    {"cost", JF_UINT64, "uint64", NULL, NULL},
    {"bytes_recvd", JF_UINT64, "admin.DataUnit", NULL, NULL},
    {"bytes_sent", JF_UINT64, "admin.DataUnit", NULL, NULL},
    {"rate_recvd", JF_UINT64, "admin.DataUnit", NULL, NULL},
    {"rate_sent", JF_UINT64, "admin.DataUnit", NULL, NULL},
    {"uptime", JF_FLOAT64, "float64", NULL, NULL},
    {"latency", JF_INT64, "time.Duration", NULL, NULL},
    {"last_error_time", JF_INT64, "time.Duration", NULL, NULL},
    {"last_error", JF_STRING, "string", NULL, NULL},
};
static const jf_schema jf_peerentry_schema = {jf_peerentry_fields, 16};
static const jf_field jf_getpeers_fields[] = {
    {"peers", JF_SLICE_STRUCT, "[]admin.PeerEntry", "admin.PeerEntry",
     &jf_peerentry_schema},
};
static const jf_field jf_treeentry_fields[] = {
    {"address", JF_STRING, "string", NULL, NULL},
    {"key", JF_STRING, "string", NULL, NULL},
    {"parent", JF_STRING, "string", NULL, NULL},
    {"sequence", JF_UINT64, "uint64", NULL, NULL},
};
static const jf_schema jf_treeentry_schema = {jf_treeentry_fields, 4};
static const jf_field jf_gettree_fields[] = {
    {"tree", JF_SLICE_STRUCT, "[]admin.TreeEntry", "admin.TreeEntry",
     &jf_treeentry_schema},
};
static const jf_field jf_pathentry_fields[] = {
    {"address", JF_STRING, "string", NULL, NULL},
    {"key", JF_STRING, "string", NULL, NULL},
    {"path", JF_SLICE_UINT64, "[]uint64", "uint64", NULL},
    {"sequence", JF_UINT64, "uint64", NULL, NULL},
};
static const jf_schema jf_pathentry_schema = {jf_pathentry_fields, 4};
static const jf_field jf_getpaths_fields[] = {
    {"paths", JF_SLICE_STRUCT, "[]admin.PathEntry", "admin.PathEntry",
     &jf_pathentry_schema},
};
static const jf_field jf_sessionentry_fields[] = {
    {"address", JF_STRING, "string", NULL, NULL},
    {"key", JF_STRING, "string", NULL, NULL},
    {"bytes_recvd", JF_UINT64, "admin.DataUnit", NULL, NULL},
    {"bytes_sent", JF_UINT64, "admin.DataUnit", NULL, NULL},
    {"uptime", JF_FLOAT64, "float64", NULL, NULL},
};
static const jf_schema jf_sessionentry_schema = {jf_sessionentry_fields, 5};
static const jf_field jf_getsessions_fields[] = {
    {"sessions", JF_SLICE_STRUCT, "[]admin.SessionEntry",
     "admin.SessionEntry", &jf_sessionentry_schema},
};
static const jf_field jf_mcaststate_fields[] = {
    {"name", JF_STRING, "string", NULL, NULL},
    {"address", JF_STRING, "string", NULL, NULL},
    {"beacon", JF_BOOL, "bool", NULL, NULL},
    {"listen", JF_BOOL, "bool", NULL, NULL},
    {"password", JF_BOOL, "bool", NULL, NULL},
};
static const jf_schema jf_mcaststate_schema = {jf_mcaststate_fields, 5};
static const jf_field jf_getmcast_fields[] = {
    {"multicast_interfaces", JF_SLICE_STRUCT,
     "[]multicast.MulticastInterfaceState",
     "multicast.MulticastInterfaceState", &jf_mcaststate_schema},
};
static const jf_field jf_gettun_fields[] = {
    {"enabled", JF_BOOL, "bool", NULL, NULL},
    {"name", JF_STRING, "string", NULL, NULL},
    {"mtu", JF_UINT64, "uint64", NULL, NULL},
};
static const jf_field jf_request_fields[] = {
    {"request", JF_STRING, "string", NULL, NULL},
    {"arguments", JF_RAW, "json.RawMessage", NULL, NULL},
};
static const jf_schema jf_request_schema = {jf_request_fields, 2};
static const jf_field jf_envelope_fields[] = {
    {"status", JF_STRING, "string", NULL, NULL},
    {"error", JF_STRING, "string", NULL, NULL},
    {"request", JF_STRUCT, "admin.AdminSocketRequest", NULL,
     &jf_request_schema},
    {"response", JF_RAW, "json.RawMessage", NULL, NULL},
};
static const jf_schema jf_envelope_schema = {jf_envelope_fields, 4};
static const jf_schema jf_getself_schema = {jf_getself_fields, 6};
static const jf_schema jf_list_schema = {jf_list_fields, 1};
static const jf_schema jf_getpeers_schema = {jf_getpeers_fields, 1};
static const jf_schema jf_gettree_schema = {jf_gettree_fields, 1};
static const jf_schema jf_getpaths_schema = {jf_getpaths_fields, 1};
static const jf_schema jf_getsessions_schema = {jf_getsessions_fields, 1};
static const jf_schema jf_getmcast_schema = {jf_getmcast_fields, 1};
static const jf_schema jf_gettun_schema = {jf_gettun_fields, 3};

typedef struct {
    const char *cmd;
    const char *top_name;
    const char *full_type;
    const jf_schema *schema; /* NULL = map (getnodeinfo) */
} jf_resp_type;

static const jf_resp_type jf_resp_types[] = {
    {"list", "ListResponse", "admin.ListResponse", &jf_list_schema},
    {"getself", "GetSelfResponse", "admin.GetSelfResponse", &jf_getself_schema},
    {"getpeers", "GetPeersResponse", "admin.GetPeersResponse",
     &jf_getpeers_schema},
    {"gettree", "GetTreeResponse", "admin.GetTreeResponse", &jf_gettree_schema},
    {"getpaths", "GetPathsResponse", "admin.GetPathsResponse",
     &jf_getpaths_schema},
    {"getsessions", "GetSessionsResponse", "admin.GetSessionsResponse",
     &jf_getsessions_schema},
    {"getnodeinfo", "GetNodeInfoResponse", "core.GetNodeInfoResponse", NULL},
    {"getmulticastinterfaces", "GetMulticastInterfacesResponse",
     "multicast.GetMulticastInterfacesResponse", &jf_getmcast_schema},
    {"gettun", "GetTUNResponse", "tun.GetTUNResponse", &jf_gettun_schema},
};

/* returns 1 ok, 0 with err filled; -1 when cmd is not a typed command */
static int ctl_validate_envelope(const ygg_json_val *env, char *err,
                                 size_t errcap)
{
    jf_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.top_name = "";
    if (!jf_validate_struct(env, &jf_envelope_schema, &ctx)) {
        snprintf(err, errcap, "%s", ctx.err);
        return 0;
    }
    return 1;
}

static int ctl_validate_response(const char *lcmd, const ygg_json_val *resp,
                                 char *err, size_t errcap)
{
    const jf_resp_type *t = NULL;
    size_t i;
    jf_ctx ctx;
    for (i = 0; i < sizeof jf_resp_types / sizeof jf_resp_types[0]; i++)
        if (strcmp(lcmd, jf_resp_types[i].cmd) == 0) {
            t = &jf_resp_types[i];
            break;
        }
    if (t == NULL)
        return -1;
    if (resp->type == YGG_JSON_NULL)
        return 1;
    memset(&ctx, 0, sizeof ctx);
    ctx.top_name = t->top_name;
    if (resp->type != YGG_JSON_OBJECT) {
        snprintf(err, errcap,
                 "json: cannot unmarshal %s into Go value of type %s",
                 jf_kind_word(resp), t->full_type);
        return 0;
    }
    if (t->schema == NULL)
        return 1; /* map[string]json.RawMessage */
    if (!jf_validate_struct(resp, t->schema, &ctx)) {
        snprintf(err, errcap, "%s", ctx.err);
        return 0;
    }
    return 1;
}

/* Go json field matching for the envelope: case-insensitive, last
 * duplicate wins. */
static int ctl_find_ci(const ygg_json_val *obj, const char *key,
                       ygg_json_val *out)
{
    size_t idx;
    int found = 0;
    for (idx = 0;; idx++) {
        ygg_json_member m;
        char kbuf[128];
        if (!ygg_json_object_member(obj, idx, &m))
            break;
        if (!ygg_json_string_decode(&m.key, kbuf, sizeof kbuf))
            continue;
        if (strcasecmp(kbuf, key) == 0) {
            *out = m.value;
            found = 1;
        }
    }
    return found;
}

int ctl_run(int argc, char **argv, FILE *out, FILE *err)
{
    ctl_opts o;
    char errmsg[256] = "";
    char panicmsg[640] = "";
    ctl_conn conn;
    int rc;
    char scheme[64], host[512];
    int urlrc;
    char *req = NULL;
    size_t reqlen = 0;
    char *respbuf = NULL;
    size_t resplen = 0;
    char scanerr[512] = "";
    ygg_json_val env;
    size_t consumed = 0;
    ygg_json_val vstatus, verr, vresp;
    int vresp_present = 0;
    char status[32] = "";
    char command[512] = "";
    char lcmd[256] = "";
    kvpair kvs[64];
    int nkvs = 0;
    render_ctx rctx;

    /* Go's os.Stdout/os.Stderr are unbuffered; match that so byte order
     * matches even when both are redirected into one file. */
    if (out == stdout)
        setvbuf(stdout, NULL, _IONBF, 0);
    if (err == stderr)
        setvbuf(stderr, NULL, _IONBF, 0);
    ctl_log_reset();
    rc = ctl_parse_flags(argc, argv, &o, errmsg, sizeof errmsg);
    if (rc == 2) {
        fprintf(err, "%s\n", errmsg);
        ctl_usage(out, err, argv[0]);
        free(o.args);
        return 2;
    }
    if (o.help) {
        ctl_usage(out, err, argv[0]);
        free(o.args);
        return 0;
    }
    if (o.ver) {
        fprintf(out, "Build name: %s\n", CTL_BUILD_NAME);
        fprintf(out, "Build version: %s\n", CTL_BUILD_VERSION);
        fprintf(out,
                "To get the version number of the running Yggdrasil node, run %s getSelf\n",
                argv[0]);
        free(o.args);
        return 0;
    }
    if (o.nargs == 0) {
        ctl_usage(out, err, argv[0]);
        free(o.args);
        return 0;
    }

    if (ctl_set_endpoint(&o, panicmsg, sizeof panicmsg) != 0)
        goto do_panic;

    urlrc = ctl_url_parse(o.endpoint, scheme, sizeof scheme, host, sizeof host);
    if (urlrc != 0) {
        /* Go url.Parse error -> u == nil -> u.Host panics before the log
         * line is written (verified against the release binary). */
        snprintf(panicmsg, sizeof panicmsg,
                 "runtime error: invalid memory address or nil pointer dereference");
        goto do_panic;
    }
    if (strcmp(scheme, "unix") == 0) {
        char derr[560];
        ctl_logf("Connecting to UNIX socket %s", o.endpoint + 7);
        if (ctl_dial_unix(o.endpoint + 7, &conn, derr, sizeof derr) != 0) {
            snprintf(panicmsg, sizeof panicmsg, "%.*s", (int)sizeof panicmsg - 1, derr);
            goto do_panic;
        }
    } else if (strcmp(scheme, "tcp") == 0) {
        char derr[560];
        ctl_logf("Connecting to TCP socket %s", host);
        if (ctl_dial_tcp(host, &conn, derr, sizeof derr) != 0) {
            snprintf(panicmsg, sizeof panicmsg, "%.*s", (int)sizeof panicmsg - 1, derr);
            goto do_panic;
        }
    } else {
        ctl_logf("Unknown protocol or malformed address - check your endpoint");
        snprintf(panicmsg, sizeof panicmsg, "protocol not supported");
        goto do_panic;
    }
    ctl_logf("Connected");

    if (ctl_collect_request(o.args, o.nargs, command, sizeof command, kvs,
                            &nkvs, 64) != 0) {
        snprintf(panicmsg, sizeof panicmsg, "runtime error: out of memory");
        ctl_conn_close(&conn);
        goto do_panic;
    }
    if (ctl_encode_request(command, kvs, nkvs, &req, &reqlen) != 0) {
        snprintf(panicmsg, sizeof panicmsg, "runtime error: out of memory");
        ctl_conn_close(&conn);
        goto do_panic;
    }
    if (ctl_send_all(&conn, req, reqlen) != 0) {
        snprintf(panicmsg, sizeof panicmsg, "write: broken pipe");
        ctl_conn_close(&conn);
        free(req);
        goto do_panic;
    }
    free(req);
    ctl_logf("Request sent");
    {
        int rr = ctl_recv_json(&conn, &respbuf, &resplen, scanerr,
                               sizeof scanerr);
        ctl_conn_close(&conn);
        if (rr == 1) {
            snprintf(panicmsg, sizeof panicmsg, "EOF");
            goto do_panic;
        }
        if (rr == 2) {
            snprintf(panicmsg, sizeof panicmsg, "unexpected EOF");
            goto do_panic;
        }
        if (rr != 0) {
            snprintf(panicmsg, sizeof panicmsg, "%.*s", (int)sizeof panicmsg - 1, scanerr);
            goto do_panic;
        }
    }
    if (!ygg_json_scan(respbuf, resplen, &env, &consumed, scanerr,
                       sizeof scanerr)) {
        snprintf(panicmsg, sizeof panicmsg, "%.*s", (int)sizeof panicmsg - 1, scanerr);
        goto do_panic;
    }
    memset(&vresp, 0, sizeof vresp);
    vresp.type = YGG_JSON_NULL;
    vresp.start = "null";
    vresp.length = 4;
    if (env.type == YGG_JSON_NULL) {
        /* Go: Decode(&recv) with a null value leaves recv nil; the
         * recv.Status access panics (recovered as a Fatal error). */
        snprintf(panicmsg, sizeof panicmsg,
                 "runtime error: invalid memory address or nil pointer dereference");
        goto do_panic;
    }
    if (env.type != YGG_JSON_OBJECT) {
        snprintf(panicmsg, sizeof panicmsg,
                 "json: cannot unmarshal %s into Go value of type admin.AdminSocketResponse",
                 env.type == YGG_JSON_BOOL   ? "bool"
                 : env.type == YGG_JSON_NUMBER ? "number"
                 : env.type == YGG_JSON_STRING ? "string"
                 : env.type == YGG_JSON_ARRAY  ? "array"
                                               : "object");
        goto do_panic;
    }
    if (!ctl_validate_envelope(&env, panicmsg, sizeof panicmsg))
        goto do_panic;
    if (ctl_find_ci(&env, "status", &vstatus) &&
        vstatus.type == YGG_JSON_STRING)
        ygg_json_string_decode(&vstatus, status, sizeof status);
    if (ctl_find_ci(&env, "response", &vresp))
        vresp_present = 1;
    if (strcmp(status, "error") == 0) {
        char etext[512] = "";
        if (ctl_find_ci(&env, "error", &verr) &&
            verr.type == YGG_JSON_STRING)
            ygg_json_string_decode(&verr, etext, sizeof etext);
        if (etext[0] != '\0')
            fprintf(out, "Admin socket returned an error: %s\n", etext);
        else
            fprintf(out, "Admin socket returned an error but didn't specify any error text\n");
        free(respbuf);
        free(o.args);
        return 1;
    }
    if (o.injson) {
        char *indented = NULL;
        if (ctl_json_indent_value(vresp.start, vresp.length, &indented) == 0 &&
            indented != NULL) {
            fprintf(out, "%s\n", indented);
            free(indented);
        }
        free(respbuf);
        free(o.args);
        return 0;
    }
    rctx.out = out;
    rctx.borders = o.borders;
    lower_copy(command, lcmd, sizeof lcmd);
    {
        char verr[640];
        int vr = ctl_validate_response(lcmd, &vresp, verr, sizeof verr);
        if (vr == 0) {
            snprintf(panicmsg, sizeof panicmsg, "%s", verr);
            goto do_panic;
        }
        if (vr > 0 && !vresp_present) {
            /* Go: json.Unmarshal(nil RawMessage) for typed commands */
            snprintf(panicmsg, sizeof panicmsg,
                     "unexpected end of JSON input");
            goto do_panic;
        }
    }
    if (strcmp(lcmd, "list") == 0) {
        render_list(&vresp, &rctx);
    } else if (strcmp(lcmd, "getself") == 0) {
        render_getself(&vresp, &rctx);
    } else if (strcmp(lcmd, "getpeers") == 0) {
        render_getpeers(&vresp, &rctx);
    } else if (strcmp(lcmd, "gettree") == 0) {
        render_gettree(&vresp, &rctx);
    } else if (strcmp(lcmd, "getpaths") == 0) {
        render_getpaths(&vresp, &rctx);
    } else if (strcmp(lcmd, "getsessions") == 0) {
        render_getsessions(&vresp, &rctx);
    } else if (strcmp(lcmd, "getnodeinfo") == 0) {
        render_getnodeinfo(&vresp, &rctx);
    } else if (strcmp(lcmd, "getmulticastinterfaces") == 0) {
        render_getmulticastinterfaces(&vresp, &rctx);
    } else if (strcmp(lcmd, "gettun") == 0) {
        render_gettun(&vresp, &rctx);
    } else if (strcmp(lcmd, "addpeer") == 0 ||
               strcmp(lcmd, "removepeer") == 0) {
        /* no output */
    } else {
        /* Go: fmt.Println(string(recv.Response)) — absent raw response
         * prints an empty line, literal null prints "null". */
        if (vresp_present) {
            fwrite(vresp.start, 1, vresp.length, out);
        }
        fputc('\n', out);
    }
    free(respbuf);
    free(o.args);
    return 0;

do_panic:
    /* Go: recover() -> logger.Println("Fatal error:", r); fmt.Print(buf) */
    ctl_logf("Fatal error: %s", panicmsg);
    fwrite(ctl_log_data(), 1, ctl_log_size(), out);
    free(respbuf);
    free(o.args);
    return 1;
}
