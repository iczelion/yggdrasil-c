/* Go flag-package mimic + gologme/log-compatible logger + Go panic
 * emulation for the yggdrasil / yggstack / yggdrasilctl front ends.
 * Semantics mirror Go 1.24 flag.parseOne/PrintDefaults error paths,
 * strconv.ParseBool/ParseInt (base 0), gologme/log v1.3.0 levels and
 * yggdrasil-go's setLogLevel helper. */
#include "yggdrasil/gocli.h"
#include "yggdrasil/goquote.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

/* ------------------------------------------------------------------ */
/* strconv helpers                                                    */
/* ------------------------------------------------------------------ */

int ygg_go_parse_bool(const char *s, int *out)
{
    if (strcmp(s, "1") == 0 || strcmp(s, "t") == 0 || strcmp(s, "T") == 0 ||
        strcmp(s, "true") == 0 || strcmp(s, "TRUE") == 0 ||
        strcmp(s, "True") == 0) {
        *out = 1;
        return 1;
    }
    if (strcmp(s, "0") == 0 || strcmp(s, "f") == 0 || strcmp(s, "F") == 0 ||
        strcmp(s, "false") == 0 || strcmp(s, "FALSE") == 0 ||
        strcmp(s, "False") == 0) {
        *out = 0;
        return 1;
    }
    return 0;
}

static int digit_value(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'Z')
        return c - 'A' + 10;
    return 99;
}

/* Go strconv.ParseInt(s, 0, 64): base 0 (0x/0b/0o/leading-0 prefixes,
 * underscores per Go literal rules). Returns 0 ok, 1 syntax, 2 range. */
int ygg_go_parse_int(const char *s, long long *out)
{
    const char *p = s;
    int neg = 0;
    int base = 10;
    int any = 0;
    int range = 0;
    unsigned long long limit, cutoff, cutlim, n = 0;
    int prev_underscore_ok = 0; /* previous char may precede '_' */
    if (out == NULL)
        return 1;
    *out = 0;
    if (p == NULL || *p == '\0')
        return 1;
    if (*p == '+' || *p == '-') {
        neg = (*p == '-');
        p++;
    }
    if (*p == '\0')
        return 1;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        base = 16;
        p += 2;
        prev_underscore_ok = 1; /* Go: underscore may follow the prefix */
    } else if (p[0] == '0' && (p[1] == 'b' || p[1] == 'B')) {
        base = 2;
        p += 2;
        prev_underscore_ok = 1;
    } else if (p[0] == '0' && (p[1] == 'o' || p[1] == 'O')) {
        base = 8;
        p += 2;
        prev_underscore_ok = 1;
    } else if (p[0] == '0') {
        base = 8; /* leading zero: octal, digit itself consumed below */
    }
    limit = neg ? 9223372036854775808ull : 9223372036854775807ull;
    cutoff = limit / (unsigned)base + 1;
    cutlim = 0;
    (void)cutlim;
    /* Go ParseUint loop: syntax check per digit, then range checks
     * (a range error returns immediately, before later characters). */
    for (; *p != '\0'; p++) {
        int d;
        unsigned long long n1;
        if (*p == '_') {
            /* Go underscoreOK: '_' must follow a digit or a base
             * prefix and precede a digit. */
            int next_ok = (p[1] >= '0' && p[1] <= '9') ||
                          (p[1] >= 'a' && p[1] <= 'z') ||
                          (p[1] >= 'A' && p[1] <= 'Z');
            if (!prev_underscore_ok || !next_ok)
                return 1;
            prev_underscore_ok = 0;
            continue;
        }
        d = digit_value((unsigned char)*p);
        if (d >= base)
            return 1;
        any = 1;
        if (n >= cutoff) {
            range = 1;
            break;
        }
        n *= (unsigned)base;
        n1 = n + (unsigned)d;
        if (n1 < n || n1 > limit) {
            range = 1;
            break;
        }
        n = n1;
        prev_underscore_ok = 1;
    }
    if (!any)
        return 1;
    if (range)
        n = limit;
    if (neg)
        *out = (n == 9223372036854775808ull) ? (-9223372036854775807ll - 1)
                                             : -(long long)n;
    else
        *out = (long long)n;
    return range ? 2 : 0;
}

/* ------------------------------------------------------------------ */
/* flag set                                                           */
/* ------------------------------------------------------------------ */

void ygg_flags_init(ygg_flags *fs, const char *argv0)
{
    memset(fs, 0, sizeof *fs);
    fs->argv0 = argv0 != NULL ? argv0 : "";
}

void ygg_flags_set_usage(ygg_flags *fs, ygg_usage_fn fn)
{
    fs->usage = fn;
}

static ygg_flag *flags_add(ygg_flags *fs, const char *name, ygg_flag_kind kind)
{
    ygg_flag *f;
    if (fs->ndefs >= (int)(sizeof fs->defs / sizeof fs->defs[0]))
        return NULL;
    f = &fs->defs[fs->ndefs++];
    memset(f, 0, sizeof *f);
    f->name = name;
    f->kind = kind;
    return f;
}

int ygg_flag_bool(ygg_flags *fs, const char *name, int *ptr)
{
    ygg_flag *f = flags_add(fs, name, YGG_FLAG_BOOL);
    if (f == NULL)
        return -1;
    f->bool_ptr = ptr;
    return 0;
}

int ygg_flag_string(ygg_flags *fs, const char *name, const char **ptr)
{
    ygg_flag *f = flags_add(fs, name, YGG_FLAG_STRING);
    if (f == NULL)
        return -1;
    f->str_ptr = ptr;
    return 0;
}

int ygg_flag_int(ygg_flags *fs, const char *name, long long *ptr)
{
    ygg_flag *f = flags_add(fs, name, YGG_FLAG_INT);
    if (f == NULL)
        return -1;
    f->int_ptr = ptr;
    return 0;
}

int ygg_flag_custom(ygg_flags *fs, const char *name, ygg_flag_set_fn fn,
                    void *ctx)
{
    ygg_flag *f = flags_add(fs, name, YGG_FLAG_CUSTOM);
    if (f == NULL)
        return -1;
    f->set_fn = fn;
    f->set_ctx = ctx;
    return 0;
}

static ygg_flag *flags_lookup(ygg_flags *fs, const char *name, size_t len)
{
    int i;
    for (i = 0; i < fs->ndefs; i++) {
        if (strlen(fs->defs[i].name) == len &&
            memcmp(fs->defs[i].name, name, len) == 0)
            return &fs->defs[i];
    }
    return NULL;
}

static int flags_failf(ygg_flags *fs, int quiet, const char *fmt, ...)
{
    va_list ap;
    char msg[640];
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    snprintf(fs->errmsg, sizeof fs->errmsg, "%s", msg);
    if (!quiet) {
        fprintf(stderr, "%s\n", msg);
        if (fs->usage != NULL)
            fs->usage(fs);
    }
    return 2;
}

int ygg_flags_parse(ygg_flags *fs, int argc, char **argv, int quiet)
{
    int i = 1;
    fs->args = (const char *const *)(argv + argc);
    fs->nargs = 0;
    fs->errmsg[0] = '\0';
    for (;;) {
        const char *s;
        const char *name;
        size_t num_minuses = 1;
        ygg_flag *flag;
        const char *value = NULL;
        int has_value = 0;
        const char *eq = NULL;
        size_t name_len;
        size_t k;
        if (i >= argc)
            break;
        s = argv[i];
        if (s == NULL || strlen(s) < 2 || s[0] != '-')
            break; /* first non-flag argument stops parsing */
        if (s[1] == '-') {
            num_minuses++;
            if (s[2] == '\0') {
                i++; /* "--" terminates the flag list */
                break;
            }
        }
        name = s + num_minuses;
        if (name[0] == '\0' || name[0] == '-' || name[0] == '=') {
            return flags_failf(fs, quiet, "bad flag syntax: %s", s);
        }
        /* split at first '=' (Go: scan from index 1) */
        for (k = 1; name[k] != '\0'; k++) {
            if (name[k] == '=') {
                eq = name + k;
                break;
            }
        }
        name_len = eq != NULL ? (size_t)(eq - name) : strlen(name);
        i++; /* consume the flag argument */
        flag = flags_lookup(fs, name, name_len);
        if (flag == NULL) {
            if ((name_len == 4 && memcmp(name, "help", 4) == 0) ||
                (name_len == 1 && name[0] == 'h')) {
                if (!quiet && fs->usage != NULL)
                    fs->usage(fs);
                fs->args = (const char *const *)(argv + i);
                fs->nargs = argc - i;
                return 1; /* ErrHelp */
            }
            return flags_failf(fs, quiet,
                               "flag provided but not defined: -%.*s",
                               (int)name_len, name);
        }
        if (eq != NULL) {
            has_value = 1;
            value = eq + 1;
        }
        if (flag->kind == YGG_FLAG_BOOL) {
            int v;
            if (has_value) {
                if (!ygg_go_parse_bool(value, &v)) {
                    char qv[128];
                    ygg_go_quote_into(qv, sizeof qv, value);
                    return flags_failf(
                        fs, quiet,
                        "invalid boolean value %s for -%.*s: parse error",
                        qv, (int)name_len, name);
                }
            } else {
                v = 1;
            }
            *flag->bool_ptr = v;
            continue;
        }
        if (!has_value) {
            if (i < argc) {
                has_value = 1;
                value = argv[i++];
            }
        }
        if (!has_value) {
            return flags_failf(fs, quiet, "flag needs an argument: -%.*s",
                               (int)name_len, name);
        }
        switch (flag->kind) {
        case YGG_FLAG_STRING:
            *flag->str_ptr = value;
            break;
        case YGG_FLAG_INT: {
            long long v;
            int rc = ygg_go_parse_int(value, &v);
            if (rc != 0) {
                char qv[128];
                ygg_go_quote_into(qv, sizeof qv, value);
                if (flag->int_ptr != NULL)
                    *flag->int_ptr = v;
                return flags_failf(fs, quiet,
                                   "invalid value %s for flag -%.*s: %s", qv,
                                   (int)name_len, name,
                                   rc == 2 ? "value out of range"
                                           : "parse error");
            }
            *flag->int_ptr = v;
            break;
        }
        case YGG_FLAG_CUSTOM: {
            char err[256];
            err[0] = '\0';
            if (flag->set_fn(flag->set_ctx, value, err, sizeof err) != 0) {
                char qv[128];
                ygg_go_quote_into(qv, sizeof qv, value);
                return flags_failf(fs, quiet,
                                   "invalid value %s for flag -%.*s: %s", qv,
                                   (int)name_len, name, err);
            }
            break;
        }
        default:
            break;
        }
    }
    fs->args = (const char *const *)(argv + (i < argc ? i : argc));
    fs->nargs = argc - (i < argc ? i : argc);
    return 0;
}

/* ------------------------------------------------------------------ */
/* logger (gologme/log v1.3.0 subset)                                 */
/* ------------------------------------------------------------------ */

void ygg_logger_init(ygg_logger *lg)
{
    memset(lg, 0, sizeof *lg);
    /* gologme.New: panic and fatal enabled by default, the rest off. */
    lg->enabled[YGG_LOG_PANIC] = 1;
    lg->enabled[YGG_LOG_FATAL] = 1;
    lg->syslog_fd = -1;
    lg->out = stdout;
}

void ygg_logger_open(ygg_logger *lg, const char *logto, const char *ident)
{
    if (logto == NULL)
        logto = "stdout";
    if (ident != NULL)
        snprintf(lg->ident, sizeof lg->ident, "%s", ident);
    if (strcmp(logto, "stdout") == 0) {
        lg->out = stdout;
        return;
    }
    if (strcmp(logto, "syslog") == 0) {
#ifndef _WIN32
        int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
        if (fd >= 0) {
            struct sockaddr_un addr;
            memset(&addr, 0, sizeof addr);
            addr.sun_family = AF_UNIX;
            snprintf(addr.sun_path, sizeof addr.sun_path, "/dev/log");
            if (connect(fd, (struct sockaddr *)&addr, sizeof addr) == 0) {
                lg->syslog_fd = fd;
                lg->out = stdout; /* unused while syslog_fd >= 0 */
                return;
            }
            close(fd);
        }
#endif
        /* Go: NewLogger failure leaves logger nil -> stdout fallback. */
        lg->out = stdout;
        ygg_logger_write(lg, YGG_LOG_WARN,
                         "Logging defaulting to stdout");
        return;
    }
    {
        FILE *f = fopen(logto, "a");
        if (f != NULL) {
            lg->out = f;
            lg->owned = f;
            /* Subsystem messages written straight to stderr (tun:,
             * multicast:, ...) would vanish under a Windows service,
             * which has no console. Mirror stderr into the same log
             * file (both streams are append-mode); in Go these go
             * through the logger to the -logto destination. */
            if (freopen(logto, "a", stderr) != NULL)
                setvbuf(stderr, NULL, _IONBF, 0);
            return;
        }
    }
    /* Go fallback: stdout + Warnln (suppressed: warn is still disabled
     * at this point in both mains, exactly like Go). */
    lg->out = stdout;
    ygg_logger_write(lg, YGG_LOG_WARN, "Logging defaulting to stdout");
}

void ygg_logger_close(ygg_logger *lg)
{
    if (lg->owned != NULL) {
        fclose(lg->owned);
        lg->owned = NULL;
    }
#ifndef _WIN32
    if (lg->syslog_fd >= 0) {
        close(lg->syslog_fd);
        lg->syslog_fd = -1;
    }
#endif
}

int ygg_logger_is_enabled(const ygg_logger *lg, int level)
{
    if (level < 0 || level >= YGG_LOG_COUNT)
        return 1; /* Printf ("") level: always printed */
    return lg->enabled[level];
}

/* yggdrasil-go setLogLevel: lowercase match against
 * error,warn,info,debug,trace; enables cumulatively up to the level.
 * Unknown levels log "Loglevel parse failed..." (suppressed: info is
 * not enabled yet) and fall back to info. */
void ygg_logger_set_level(ygg_logger *lg, const char *level)
{
    static const char *const names[5] = {"error", "warn", "info", "debug",
                                         "trace"};
    char lowered[32];
    size_t i, len;
    int target = -1;
    len = strlen(level != NULL ? level : "");
    if (len >= sizeof lowered)
        len = sizeof lowered - 1;
    for (i = 0; i < len; i++)
        lowered[i] = (char)tolower((unsigned char)level[i]);
    lowered[len] = '\0';
    for (i = 0; i < 5; i++) {
        if (strcmp(lowered, names[i]) == 0) {
            target = (int)i;
            break;
        }
    }
    if (target < 0) {
        ygg_logger_write(lg, YGG_LOG_INFO,
                         "Loglevel parse failed. Set default level(info)");
        target = 2; /* info */
    }
    for (i = 0; i <= (size_t)target; i++)
        lg->enabled[YGG_LOG_ERROR + (int)i] = 1;
}

void ygg_logger_write(ygg_logger *lg, int level, const char *message)
{
    char buf[8192];
    size_t mlen;
    if (lg == NULL)
        return;
    if (level >= 0 && !ygg_logger_is_enabled(lg, level))
        return;
    if (message == NULL)
        message = "";
    mlen = strlen(message);
#ifndef _WIN32
    if (lg->syslog_fd >= 0) {
        /* hashicorp/go-syslog: "<pri>" + message, no date header (the
         * mains clear Ldate|Ltime for syslog loggers). Priority is the
         * LOG_NOTICE the mains asked for, facility daemon=3: 3*8+5. */
        char pkt[8192];
        int n = snprintf(pkt, sizeof pkt, "<29>%s", message);
        if (n > 0) {
            ssize_t sent = send(lg->syslog_fd, pkt, (size_t)n, 0);
            (void)sent;
        }
        return;
    }
#endif
    {
        FILE *out = lg->out != NULL ? lg->out : stdout;
        time_t now = time(NULL);
        struct tm tmv;
        char header[32];
        size_t hlen, total;
        size_t copy_len = mlen < sizeof buf - 32 ? mlen : sizeof buf - 33;
#ifdef _WIN32
        localtime_s(&tmv, &now);
#else
        localtime_r(&now, &tmv);
#endif
        /* gologme Flags() = Ldate|Ltime: "2009/01/23 01:23:23 " */
        strftime(header, sizeof header, "%Y/%m/%d %H:%M:%S ", &tmv);
        hlen = strlen(header);
        memcpy(buf, header, hlen);
        memcpy(buf + hlen, message, copy_len);
        total = hlen + copy_len;
        if (copy_len == 0 || buf[total - 1] != '\n')
            buf[total++] = '\n';
        buf[total] = '\0';
#ifndef _WIN32
        flockfile(out);
#endif
        fwrite(buf, 1, total, out);
        fflush(out);
#ifndef _WIN32
        funlockfile(out);
#endif
    }
}

static void logger_vformat(ygg_logger *lg, int level, const char *fmt,
                           va_list ap)
{
    char buf[4096];
    if (lg == NULL || !ygg_logger_is_enabled(lg, level))
        return;
    vsnprintf(buf, sizeof buf, fmt, ap);
    ygg_logger_write(lg, level, buf);
}

void ygg_logger_printf(ygg_logger *lg, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    logger_vformat(lg, -1, fmt, ap);
    va_end(ap);
}

void ygg_logger_infof(ygg_logger *lg, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    logger_vformat(lg, YGG_LOG_INFO, fmt, ap);
    va_end(ap);
}

void ygg_logger_warnf(ygg_logger *lg, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    logger_vformat(lg, YGG_LOG_WARN, fmt, ap);
    va_end(ap);
}

void ygg_logger_errorf(ygg_logger *lg, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    logger_vformat(lg, YGG_LOG_ERROR, fmt, ap);
    va_end(ap);
}

void ygg_logger_debugf(ygg_logger *lg, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    logger_vformat(lg, YGG_LOG_DEBUG, fmt, ap);
    va_end(ap);
}

/* ------------------------------------------------------------------ */
/* Go panic emulation                                                 */
/* ------------------------------------------------------------------ */

void ygg_go_panic(const char *message, const char *trace)
{
    (void)fflush(stdout);
    fprintf(stderr, "panic: %s\n\n%s", message != NULL ? message : "",
            trace != NULL ? trace : "");
    (void)fflush(stderr);
    exit(2);
}

void ygg_go_panic_or_interrupt(int cancelled, const char *message,
                               const char *trace)
{
    if (!cancelled)
        ygg_go_panic(message, trace);
}

/* ------------------------------------------------------------------ */
/* Go regexp/syntax (RE2) validator: error-for-error parity for the  */
/* multicast Regex MustCompile panic sites. Only the accept/reject   */
/* decision and the error code/expression text are reproduced.       */
/* ------------------------------------------------------------------ */

typedef struct {
    const unsigned char *p;
    size_t len;
    size_t pos;
    int failed;
    char code[48];
    size_t expr_lo, expr_hi;
    size_t group_stack[1024];
    int group_depth;
} re_parser;

static void re_fail(re_parser *r, const char *code, size_t lo, size_t hi)
{
    if (r->failed)
        return;
    r->failed = 1;
    snprintf(r->code, sizeof r->code, "%s", code);
    r->expr_lo = lo;
    r->expr_hi = hi;
}

static int re_decode_rune(re_parser *r, size_t pos, uint32_t *rune_out)
{
    uint32_t v = 0;
    int n = ygg_go_utf8_decode(r->p + pos, r->len - pos, &v);
    if (rune_out != NULL)
        *rune_out = v;
    return n < 0 ? 1 : n;
}

/* fold a unicode class name for comparison: lowercase, strip _ - space */
static void re_fold_name(const char *in, size_t len, char *out, size_t cap)
{
    size_t o = 0, i;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '_' || c == '-' || c == ' ')
            continue;
        if (o + 1 < cap)
            out[o++] = (char)tolower(c);
    }
    out[o] = '\0';
}

static const char *const re_categories[] = {
    "c",   "other",     "cc",  "control",   "cf", "format",
    "cn",  "unassigned", "co", "privateuse", "cs", "surrogate",
    "l",   "letter",     "ll",  "lowercaseletter", "lm", "modifierletter",
    "lo",  "otherletter", "lt", "titlecaseletter", "lu", "uppercaseletter",
    "m",   "mark",       "mc",  "spacingmark", "me", "enclosingmark",
    "mn",  "nonspacingmark", "n", "number", "nd", "decimalnumber",
    "nl",  "letternumber", "no", "othernumber", "p", "punct",
    "punctuation", "pc", "connectorpunctuation", "pd", "dashpunctuation",
    "pe",  "closepunctuation", "pf", "finalpunctuation", "pi",
    "initialpunctuation", "po", "otherpunctuation", "ps", "openpunctuation",
    "s",   "symbol",     "sc",  "currencysymbol", "sk", "modifiersymbol",
    "sm",  "mathsymbol", "so",  "othersymbol", "z", "separator",
    "zl",  "lineseparator", "zp", "paragraphseparator", "zs",
    "spaceseparator", "any", NULL};

static const char *const re_scripts[] = {
    "adlm", "aghb", "ahom", "anatolianhieroglyphs", "arabic", "armenian",
    "avestan", "balinese", "bamum", "bassavah", "batak", "bengali",
    "bhaiksuki", "bopomofo", "brahmi", "braille", "buginese", "buhid",
    "canadianaboriginal", "carian", "caucasianalbanian", "chakma", "cham",
    "cherokee", "chorasmian", "common", "coptic", "cuneiform", "cypriot",
    "cyprominoan", "cyrillic", "deseret", "devanagari", "divesakuru",
    "dogra", "duployan", "egyptianhieroglyphs", "elbasan", "elymaic",
    "ethiopian", "georgian", "glagolitic", "gothic", "grantha", "greek",
    "gujarati", "gunjalagondi", "gurmukhi", "han", "hangul", "hanifirohingya",
    "hanunoo", "hatran", "hebrew", "hiragana", "imperialaramaic",
    "inherited", "inscriptionalpahlavi", "inscriptionalparthian",
    "javanese", "kaithi", "kannada", "katakana", "kayahli", "kharoshthi",
    "khmer", "khojki", "khudawadi", "lao", "latin", "lepcha", "limbu",
    "lineara", "linearb", "lisu", "lycian", "lydian", "mahajani", "makasar",
    "malayalam", "mandaic", "manichaean", "marchen", "masaramgondi", "mayan",
    "mayanumerals", "medefaidrin", "meeteimayek", "mendekikakui",
    "meroiticcursive", "meroitichieroglyphs", "miao", "modi", "mongolian",
    "mro", "multani", "myanmar", "nabataean", "nagmundari", "nandinagari",
    "newtailue", "newa", "nko", "nushu", "ogham", "olchiki", "oldhungarian",
    "olditalic", "oldnortharabian", "oldpermic", "oldpersian", "oldsogdian",
    "oldsoutharabian", "oldturkic", "olduyghur", "oriya", "osage", "osmanya",
    "pahawhhmong", "palmyrene", "paucinhau", "phagspa", "phoenician",
    "psalterpahlavi", "rejang", "runic", "samaritan", "saurashtra",
    "sharada", "shavian", "siddham", "signwriting", "sinhala", "sogdian",
    "sorasompeng", "soyombo", "sundanese", "sylotinagri", "symbols",
    "syriac", "tagalog", "tagbanwa", "taile", "taitham", "taiviet", "takri",
    "tamil", "tangsa", "telugu", "thaana", "thai", "tibetan", "tifinagh",
    "tirhuta", "toto", "ugaritic", "vai", "vithkuqi", "wancho", "warangciti",
    "yi", "zanabazarsquare", NULL};

static const char *const re_posix_classes[] = {
    "alnum", "alpha", "ascii", "blank", "cntrl", "digit", "graph", "lower",
    "print", "punct", "space", "upper", "word", "xdigit", NULL};

static int re_name_in(const char *const *list, const char *folded)
{
    int i;
    for (i = 0; list[i] != NULL; i++)
        if (strcmp(list[i], folded) == 0)
            return 1;
    return 0;
}

/* Try to parse a {n}, {n,}, {n,m} repeat at r->pos ('{').
 * Returns: 0 = not a repeat spec (literal '{'),
 *          1 = valid spec (fills end/min/max),
 *          -1 = malformed counts (invalid repeat count). */
static int re_try_repeat_spec(re_parser *r, size_t *end_out,
                              long *min_out, long *max_out)
{
    size_t i = r->pos + 1;
    long v1 = 0, v2 = -1;
    int ndigits1 = 0, ndigits2 = 0, overflow = 0;
    while (i < r->len && isdigit(r->p[i])) {
        if (v1 <= 100000)
            v1 = v1 * 10 + (r->p[i] - '0');
        if (v1 > 1000)
            overflow = 1;
        ndigits1++;
        i++;
    }
    if (ndigits1 == 0)
        return 0;
    if (i < r->len && r->p[i] == ',') {
        i++;
        v2 = 0;
        while (i < r->len && isdigit(r->p[i])) {
            if (v2 <= 100000)
                v2 = v2 * 10 + (r->p[i] - '0');
            if (v2 > 1000)
                overflow = 1;
            ndigits2++;
            i++;
        }
        if (i >= r->len || r->p[i] != '}')
            return 0;
        if (ndigits2 == 0)
            v2 = -1;
    } else if (i < r->len && r->p[i] == '}') {
        v2 = v1;
    } else {
        return 0;
    }
    i++; /* '}' */
    if (overflow || v1 > 1000 || (v2 >= 0 && v2 > 1000) ||
        (v2 >= 0 && v2 < v1))
        return -1;
    *end_out = i;
    *min_out = v1;
    *max_out = v2;
    return 1;
}

enum re_escape_kind {
    RE_ESC_LITERAL,
    RE_ESC_CLASS,
    RE_ESC_ASSERTION,
    RE_ESC_EOF_IN_CLASS
};

/* Parse an escape at r->pos (on '\\'). Fills kind and, for literals, the
 * rune value. On failure sets the parser error (Go expressions). */
static int re_parse_escape(re_parser *r, int in_class, int *kind_out,
                           uint32_t *rune_out)
{
    size_t esc_start = r->pos;
    unsigned char c;
    r->pos++; /* backslash */
    if (r->pos >= r->len) {
        *kind_out = RE_ESC_EOF_IN_CLASS;
        re_fail(r, "trailing backslash at end of expression", r->pos, r->pos);
        return -1;
    }
    (void)in_class;
    c = r->p[r->pos];
    switch (c) {
    case 'a': *rune_out = 7; r->pos++; *kind_out = RE_ESC_LITERAL; return 0;
    case 'f': *rune_out = 12; r->pos++; *kind_out = RE_ESC_LITERAL; return 0;
    case 'n': *rune_out = 10; r->pos++; *kind_out = RE_ESC_LITERAL; return 0;
    case 'r': *rune_out = 13; r->pos++; *kind_out = RE_ESC_LITERAL; return 0;
    case 't': *rune_out = 9; r->pos++; *kind_out = RE_ESC_LITERAL; return 0;
    case 'v': *rune_out = 11; r->pos++; *kind_out = RE_ESC_LITERAL; return 0;
    case 'x': {
        r->pos++;
        if (r->pos < r->len && r->p[r->pos] == '{') {
            size_t digits_start;
            unsigned long v = 0;
            int ndig = 0;
            r->pos++;
            digits_start = r->pos;
            while (r->pos < r->len) {
                unsigned char d = r->p[r->pos];
                int dv;
                if (isdigit(d))
                    dv = d - '0';
                else if (d >= 'a' && d <= 'f')
                    dv = d - 'a' + 10;
                else if (d >= 'A' && d <= 'F')
                    dv = d - 'A' + 10;
                else
                    break;
                v = v * 16ul + (unsigned long)dv;
                ndig++;
                r->pos++;
                if (v > 0x10FFFFul) {
                    /* Go errors before consuming the closing brace */
                    re_fail(r, "invalid escape sequence", esc_start, r->pos);
                    return -1;
                }
            }
            if (r->pos >= r->len) {
                re_fail(r, "invalid escape sequence", esc_start, r->pos);
                return -1;
            }
            if (r->p[r->pos] != '}') {
                /* bad digit: Go includes the offending character */
                re_fail(r, "invalid escape sequence", esc_start, r->pos + 1);
                return -1;
            }
            if (ndig == 0) {
                re_fail(r, "invalid escape sequence", esc_start, r->pos + 1);
                return -1;
            }
            (void)digits_start;
            r->pos++;
            *rune_out = (uint32_t)v;
            *kind_out = RE_ESC_LITERAL;
            return 0;
        }
        /* \xHH: exactly two hex digits */
        {
            int i, v = 0;
            for (i = 0; i < 2; i++) {
                unsigned char d = r->pos < r->len ? r->p[r->pos] : 0;
                int dv;
                if (isdigit(d))
                    dv = d - '0';
                else if (d >= 'a' && d <= 'f')
                    dv = d - 'a' + 10;
                else if (d >= 'A' && d <= 'F')
                    dv = d - 'A' + 10;
                else {
                    size_t end = r->pos < r->len ? r->pos + 1 : r->pos;
                    /* Go includes up to two chars after \x in the expr */
                    size_t want = esc_start + 2 + 2;
                    if (end < want && want <= r->len)
                        end = want;
                    re_fail(r, "invalid escape sequence", esc_start, end);
                    return -1;
                }
                v = v * 16 + dv;
                r->pos++;
            }
            *rune_out = (uint32_t)v;
            *kind_out = RE_ESC_LITERAL;
            return 0;
        }
    }
    case 'd':
    case 'D':
    case 's':
    case 'S':
    case 'w':
    case 'W':
        r->pos++;
        *kind_out = RE_ESC_CLASS;
        return 0;
    case 'p':
    case 'P': {
        r->pos++;
        if (r->pos < r->len && r->p[r->pos] == '{') {
            size_t name_start = r->pos + 1;
            size_t i = name_start;
            char folded[96];
            while (i < r->len && r->p[i] != '}')
                i++;
            if (i >= r->len) {
                re_fail(r, "invalid character class range", esc_start, r->len);
                return -1;
            }
            re_fold_name((const char *)r->p + name_start, i - name_start,
                         folded, sizeof folded);
            if (!re_name_in(re_categories, folded) &&
                !re_name_in(re_scripts, folded)) {
                re_fail(r, "invalid character class range", esc_start, i + 1);
                return -1;
            }
            r->pos = i + 1;
            *kind_out = RE_ESC_CLASS;
            return 0;
        }
        if (r->pos >= r->len) {
            re_fail(r, "invalid character class range", esc_start, r->pos);
            return -1;
        }
        {
            static const char singles[] = "LMNPSZC";
            unsigned char sc = r->p[r->pos];
            if (strchr(singles, (int)sc) == NULL) {
                re_fail(r, "invalid character class range", esc_start,
                        r->pos + 1);
                return -1;
            }
            r->pos++;
            *kind_out = RE_ESC_CLASS;
            return 0;
        }
    }
    case 'b':
    case 'B':
        if (in_class) {
            re_fail(r, "invalid escape sequence", esc_start, esc_start + 2);
            return -1;
        }
        r->pos++;
        *kind_out = RE_ESC_ASSERTION;
        return 0;
    case 'A':
    case 'z':
        if (in_class) {
            re_fail(r, "invalid escape sequence", esc_start, esc_start + 2);
            return -1;
        }
        r->pos++;
        *kind_out = RE_ESC_ASSERTION;
        return 0;
    case 'Q':
        if (in_class) {
            re_fail(r, "invalid escape sequence", esc_start, esc_start + 2);
            return -1;
        }
        r->pos++;
        while (r->pos < r->len) {
            if (r->p[r->pos] == '\\' && r->pos + 1 < r->len &&
                r->p[r->pos + 1] == 'E') {
                r->pos += 2;
                break;
            }
            r->pos++;
        }
        *kind_out = RE_ESC_LITERAL;
        *rune_out = 0;
        return 0;
    default:
        if (c >= '0' && c <= '7') {
            int i, v = 0;
            for (i = 0; i < 3 && r->pos < r->len && r->p[r->pos] >= '0' &&
                            r->p[r->pos] <= '7';
                 i++) {
                v = v * 8 + (r->p[r->pos] - '0');
                r->pos++;
            }
            *rune_out = (uint32_t)v;
            *kind_out = RE_ESC_LITERAL;
            return 0;
        }
        if (isalnum(c) || c == ' ' || c == '_') {
            re_fail(r, "invalid escape sequence", esc_start, esc_start + 2);
            return -1;
        }
        /* punctuation/symbol: literal escaped char */
        {
            uint32_t rv;
            int n = re_decode_rune(r, r->pos, &rv);
            r->pos += (size_t)n;
            *rune_out = rv;
            *kind_out = RE_ESC_LITERAL;
            return 0;
        }
    }
}

static int re_parse_alt(re_parser *r, int in_group);

/* Parse a character class starting at '['. Returns 0 ok. */
static int re_parse_class(re_parser *r)
{
    size_t class_start = r->pos;
    int first = 1;
    r->pos++; /* '[' */
    if (r->pos < r->len && r->p[r->pos] == '^')
        r->pos++;
    for (;;) {
        uint32_t lo = 0;
        int lo_is_class = 0;
        size_t item_start = r->pos;
        size_t item_end;
        if (r->pos >= r->len) {
            re_fail(r, "missing closing ]", class_start, r->len);
            return -1;
        }
        if (r->p[r->pos] == ']' && !first) {
            r->pos++;
            return 0;
        }
        /* POSIX class [:name:] / [:^name:] */
        if (r->p[r->pos] == '[' && r->pos + 1 < r->len &&
            r->p[r->pos + 1] == ':') {
            size_t i = r->pos + 2;
            int neg = 0;
            if (i < r->len && r->p[i] == '^') {
                neg = 1;
                i++;
            }
            (void)neg;
            while (i + 1 < r->len &&
                   !(r->p[i] == ':' && r->p[i + 1] == ']'))
                i++;
            if (i + 1 < r->len) {
                /* POSIX class names are case-sensitive in Go */
                char raw[64];
                size_t nlen = i - (r->pos + 2 + (neg ? 1 : 0));
                if (nlen >= sizeof raw)
                    nlen = sizeof raw - 1;
                memcpy(raw, r->p + r->pos + 2 + (neg ? 1 : 0), nlen);
                raw[nlen] = '\0';
                if (!re_name_in(re_posix_classes, raw)) {
                    re_fail(r, "invalid character class range", r->pos,
                            i + 2);
                    return -1;
                }
                r->pos = i + 2;
                lo_is_class = 1;
                item_end = r->pos;
                first = 0;
                /* possible range after a class: '-' stays literal */
                (void)item_start;
                (void)item_end;
                continue;
            }
            /* no closing ":]": '[' is a literal */
        }
        /* one class atom */
        if (r->p[r->pos] == '\\') {
            int kind;
            size_t es = r->pos;
            if (re_parse_escape(r, 1, &kind, &lo) != 0)
                return -1;
            if (kind == RE_ESC_CLASS)
                lo_is_class = 1;
            (void)es;
        } else {
            int n = re_decode_rune(r, r->pos, &lo);
            r->pos += (size_t)n;
        }
        item_end = r->pos;
        first = 0;
        /* range? */
        if (!lo_is_class && r->pos < r->len && r->p[r->pos] == '-' &&
            r->pos + 1 < r->len && r->p[r->pos + 1] != ']') {
            uint32_t hi = 0;
            size_t hi_start = r->pos + 1;
            size_t hi_end;
            int hi_is_class = 0;
            r->pos++; /* '-' */
            if (r->p[r->pos] == '[' && r->pos + 1 < r->len &&
                r->p[r->pos + 1] == ':') {
                /* POSIX class as range end: Go reports a class range */
                size_t i = r->pos + 2;
                while (i + 1 < r->len &&
                       !(r->p[i] == ':' && r->p[i + 1] == ']'))
                    i++;
                if (i + 1 < r->len) {
                    hi_end = i + 2;
                    re_fail(r, "invalid character class range", item_start,
                            hi_end);
                    return -1;
                }
            }
            if (r->p[r->pos] == '\\') {
                int kind;
                if (re_parse_escape(r, 1, &kind, &hi) != 0)
                    return -1;
                if (kind == RE_ESC_CLASS)
                    hi_is_class = 1;
            } else {
                int n = re_decode_rune(r, r->pos, &hi);
                r->pos += (size_t)n;
            }
            hi_end = r->pos;
            if (hi_is_class) {
                /* Go: "invalid escape sequence" with the class escape
                 * text (for \p: just "\p", the name is not consumed into
                 * the expression). */
                size_t eend = hi_start + 2;
                if (r->p[hi_start + 1] == 'p' || r->p[hi_start + 1] == 'P')
                    eend = hi_start + 2;
                re_fail(r, "invalid escape sequence", hi_start, eend);
                return -1;
            }
            if (hi < lo) {
                re_fail(r, "invalid character class range", item_start, hi_end);
                return -1;
            }
            (void)hi_start;
        }
        (void)item_end;
        (void)item_start;
    }
}

/* Parse one atom (no repeat handling). Returns 0 ok (atom consumed,
 * possibly a whole group), -1 on error. */
static int re_parse_atom(re_parser *r)
{
    unsigned char c = r->p[r->pos];
    if (c == '(') {
        size_t group_start = r->pos;
        int is_group = 1;
        r->pos++;
        if (r->pos < r->len && r->p[r->pos] == '?') {
            r->pos++;
            if (r->pos >= r->len) {
                re_fail(r, "invalid or unsupported Perl syntax", group_start,
                        r->pos);
                return -1;
            }
            if (r->p[r->pos] == 'P') {
                if (r->pos + 1 < r->len && r->p[r->pos + 1] == '<') {
                    size_t name_start = r->pos + 2;
                    size_t i = name_start;
                    while (i < r->len && r->p[i] != '>')
                        i++;
                    if (i >= r->len) {
                        re_fail(r, "invalid named capture", group_start,
                                r->len);
                        return -1;
                    }
                    {
                        size_t k;
                        int ok = i > name_start;
                        for (k = name_start; k < i; k++) {
                            unsigned char nc = r->p[k];
                            if (!isalnum(nc) && nc != '_')
                                ok = 0;
                        }
                        if (!ok) {
                            re_fail(r, "invalid named capture", group_start,
                                    i + 1);
                            return -1;
                        }
                    }
                    r->pos = i + 1;
                } else {
                    size_t eend = r->pos + 1 < r->len ? r->pos + 2 : r->pos + 1;
                    re_fail(r, "invalid or unsupported Perl syntax",
                            group_start, eend);
                    return -1;
                }
            } else if (r->p[r->pos] == '<') {
                size_t name_start = r->pos + 1;
                size_t i = name_start;
                while (i < r->len && r->p[i] != '>')
                    i++;
                if (i >= r->len) {
                    re_fail(r, "invalid named capture", group_start, r->len);
                    return -1;
                }
                {
                    size_t k;
                    int ok = i > name_start;
                    for (k = name_start; k < i; k++) {
                        unsigned char nc = r->p[k];
                        if (!isalnum(nc) && nc != '_')
                            ok = 0;
                    }
                    if (!ok) {
                        re_fail(r, "invalid named capture", group_start,
                                i + 1);
                        return -1;
                    }
                }
                r->pos = i + 1;
            } else if (r->p[r->pos] == ':') {
                r->pos++;
            } else {
                /* flags: [i m s U x] with one optional '-' */
                int seen_minus = 0;
                int done = 0;
                while (!done) {
                    unsigned char fc;
                    if (r->pos >= r->len) {
                        re_fail(r, "invalid or unsupported Perl syntax",
                                group_start, r->pos);
                        return -1;
                    }
                    fc = r->p[r->pos];
                    if (fc == 'i' || fc == 'm' || fc == 's' || fc == 'U') {
                        r->pos++;
                    } else if (fc == '-' && !seen_minus) {
                        seen_minus = 1;
                        r->pos++;
                    } else if (fc == ':') {
                        r->pos++;
                        done = 1;
                    } else if (fc == ')') {
                        r->pos++;
                        return 0; /* flag-only group: complete atom */
                    } else {
                        re_fail(r, "invalid or unsupported Perl syntax",
                                group_start, r->pos + 1);
                        return -1;
                    }
                }
            }
        }
        if (is_group) {
            if (r->group_depth <
                (int)(sizeof r->group_stack / sizeof r->group_stack[0]))
                r->group_stack[r->group_depth++] = group_start;
            if (re_parse_alt(r, 1) != 0)
                return -1;
            if (r->pos >= r->len) {
                size_t lo = r->group_depth > 0
                                ? r->group_stack[0]
                                : group_start;
                re_fail(r, "missing closing )", lo, r->len);
                return -1;
            }
            /* re_parse_alt stops at ')' */
            r->pos++;
            if (r->group_depth > 0)
                r->group_depth--;
            return 0;
        }
        return 0;
    }
    if (c == '[')
        return re_parse_class(r);
    if (c == '\\') {
        int kind;
        uint32_t rv;
        return re_parse_escape(r, 0, &kind, &rv);
    }
    /* literal rune (including '.', '^', '$', ']', '}', '{' when not a
     * valid repeat, and all other runes) */
    {
        uint32_t rv;
        int n = re_decode_rune(r, r->pos, &rv);
        r->pos += (size_t)n;
    }
    return 0;
}

static int re_parse_piece(re_parser *r)
{
    unsigned char c;
    size_t prev_lo = 0, prev_hi = 0;
    int have_prev = 0;
    if (r->pos >= r->len)
        return 0;
    c = r->p[r->pos];
    if (c == '*' || c == '+' || c == '?') {
        re_fail(r, "missing argument to repetition operator", r->pos,
                r->pos + 1);
        return -1;
    }
    if (c == '{') {
        size_t end = 0;
        long mn = 0, mx = 0;
        int rs = re_try_repeat_spec(r, &end, &mn, &mx);
        if (rs == 1) {
            re_fail(r, "missing argument to repetition operator", r->pos,
                    end);
            return -1;
        }
        if (rs < 0) {
            size_t i = r->pos + 1;
            while (i < r->len && r->p[i] != '}')
                i++;
            if (i < r->len)
                i++;
            re_fail(r, "invalid repeat count", r->pos, i);
            return -1;
        }
        /* literal '{' */
    }
    if (re_parse_atom(r) != 0)
        return -1;
    for (;;) {
        size_t op_start, op_end;
        if (r->pos >= r->len)
            break;
        c = r->p[r->pos];
        if (c == '*' || c == '+' || c == '?') {
            op_start = r->pos;
            r->pos++;
            if (r->pos < r->len && r->p[r->pos] == '?')
                r->pos++; /* lazy marker */
            op_end = r->pos;
            if (have_prev) {
                re_fail(r, "invalid nested repetition operator", prev_lo,
                        op_end);
                return -1;
            }
            have_prev = 1;
            prev_lo = op_start;
            prev_hi = op_end;
            continue;
        }
        if (c == '{') {
            size_t end = 0;
            long mn = 0, mx = 0;
            int rs = re_try_repeat_spec(r, &end, &mn, &mx);
            if (rs == 0)
                break; /* literal '{' starts the next piece */
            if (rs < 0) {
                size_t i = r->pos + 1;
                while (i < r->len && r->p[i] != '}')
                    i++;
                if (i < r->len)
                    i++;
                re_fail(r, "invalid repeat count", r->pos, i);
                return -1;
            }
            op_start = r->pos;
            r->pos = end;
            if (r->pos < r->len && r->p[r->pos] == '?')
                r->pos++;
            op_end = r->pos;
            if (have_prev) {
                re_fail(r, "invalid nested repetition operator", prev_lo,
                        op_end);
                return -1;
            }
            have_prev = 1;
            prev_lo = op_start;
            prev_hi = op_end;
            (void)mn;
            (void)mx;
            continue;
        }
        break;
    }
    (void)prev_hi;
    return 0;
}

static int re_parse_alt(re_parser *r, int in_group)
{
    for (;;) {
        while (r->pos < r->len) {
            unsigned char c = r->p[r->pos];
            if (c == '|')
                break;
            if (c == ')') {
                if (!in_group) {
                    re_fail(r, "unexpected )", 0, r->len);
                    return -1;
                }
                return 0;
            }
            if (re_parse_piece(r) != 0)
                return -1;
        }
        if (r->pos < r->len && r->p[r->pos] == '|') {
            r->pos++;
            continue;
        }
        return 0;
    }
}

static int re_valid_utf8(const unsigned char *s, size_t len)
{
    size_t i = 0;
    while (i < len) {
        uint32_t v;
        int n = ygg_go_utf8_decode(s + i, len - i, &v);
        if (n < 0)
            return 0;
        i += (size_t)n;
    }
    return 1;
}

int ygg_go_regexp_validate(const char *pattern, char *err, size_t errcap)
{
    re_parser r;
    char expr_buf[1024];
    if (pattern == NULL)
        pattern = "";
    memset(&r, 0, sizeof r);
    r.p = (const unsigned char *)pattern;
    r.len = strlen(pattern);
    if (!re_valid_utf8(r.p, r.len)) {
        r.failed = 1;
        snprintf(r.code, sizeof r.code, "invalid UTF-8");
        r.expr_lo = 0;
        r.expr_hi = r.len;
    } else if (re_parse_alt(&r, 0) != 0) {
        /* error already recorded */
    }
    if (!r.failed) {
        if (r.pos < r.len && r.p[r.pos] == ')') {
            re_fail(&r, "unexpected )", 0, r.len);
        } else {
            return 1;
        }
    }
    {
        size_t lo = r.expr_lo, hi = r.expr_hi;
        char quoted[1200];
        size_t frag_len = hi - lo;
        int needs_quote = 0;
        size_t i;
        if (hi > r.len)
            hi = r.len;
        if (frag_len >= sizeof expr_buf)
            frag_len = sizeof expr_buf - 1;
        memcpy(expr_buf, r.p + lo, frag_len);
        expr_buf[frag_len] = '\0';
        for (i = 0; i < r.len; i++) {
            if (pattern[i] == '`' || (unsigned char)pattern[i] < 0x20) {
                needs_quote = 1;
                break;
            }
        }
        if (needs_quote) {
            ygg_go_quote_into(quoted, sizeof quoted, pattern);
        } else {
            snprintf(quoted, sizeof quoted, "`%s`", pattern);
        }
        snprintf(err, errcap, "regexp: Compile(%s): error parsing regexp: %s: `%s`",
                 quoted, r.code, expr_buf);
    }
    return 0;
}
