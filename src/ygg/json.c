/* JSON utilities: scanner (Go-style errors), writer, DOM serializer. */
#include "yggdrasil/json.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------------- scanner ---------------- */

static void set_err(char *err, size_t errcap, const char *fmt, char c)
{
    if (err == NULL || errcap == 0)
        return;
    if (c != 0)
        snprintf(err, errcap, fmt, c);
    else
        snprintf(err, errcap, "%s", fmt);
}

static const char *skip_ws(const char *p, const char *end)
{
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r'))
        p++;
    return p;
}

static int scan_value(const char *p, const char *end, ygg_json_val *val,
                      const char **out_end, char *err, size_t errcap);

/* Go encoding/json scanner quoteChar(). */
static void go_quote_char(char *buf, size_t cap, unsigned char c)
{
    switch (c) {
    case '\'': snprintf(buf, cap, "'\\''"); return;
    case '"': snprintf(buf, cap, "'\"'"); return;
    case '\n': snprintf(buf, cap, "'\\n'"); return;
    case '\r': snprintf(buf, cap, "'\\r'"); return;
    case '\t': snprintf(buf, cap, "'\\t'"); return;
    default:
        if (c >= 0x20 && c < 0x7f)
            snprintf(buf, cap, "'%c'", c);
        else
            snprintf(buf, cap, "'\\x%02x'", c);
        return;
    }
}

static void set_err_char(char *err, size_t errcap, const char *context,
                         unsigned char c)
{
    char qc[16], tmp[192];
    go_quote_char(qc, sizeof qc, c);
    snprintf(tmp, sizeof tmp, "invalid character %s %s", qc, context);
    set_err(err, errcap, tmp, 0);
}

/* Go encoding/json scanner quoteString(): backquotes when possible,
 * else strconv.Quote (byte-wise approximation for non-ASCII). */
static void go_quote_string(char *buf, size_t cap, const char *s, size_t len)
{
    size_t i;
    int can_backquote = 1;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '`' || c == '\r' || (c < 0x20 && c != '\t') || c >= 0x7f) {
            can_backquote = 0;
            break;
        }
    }
    if (can_backquote) {
        if (cap > len + 2) {
            buf[0] = '`';
            memcpy(buf + 1, s, len);
            buf[len + 1] = '`';
            buf[len + 2] = '\0';
        } else if (cap > 0) {
            buf[0] = '\0';
        }
        return;
    }
    {
        size_t o = 0;
        if (cap == 0)
            return;
        if (o + 1 < cap)
            buf[o++] = '"';
        for (i = 0; i < len; i++) {
            unsigned char c = (unsigned char)s[i];
            char esc[8];
            const char *rep = NULL;
            switch (c) {
            case '"': rep = "\\\""; break;
            case '\\': rep = "\\\\"; break;
            case '\n': rep = "\\n"; break;
            case '\r': rep = "\\r"; break;
            case '\t': rep = "\\t"; break;
            default:
                if (c >= 0x20 && c < 0x7f) {
                    esc[0] = (char)c;
                    esc[1] = '\0';
                    rep = esc;
                } else {
                    snprintf(esc, sizeof esc, "\\x%02x", c);
                    rep = esc;
                }
                break;
            }
            if (o + strlen(rep) + 1 < cap) {
                size_t rl = strlen(rep);
                memcpy(buf + o, rep, rl);
                o += rl;
            }
        }
        if (o + 1 < cap)
            buf[o++] = '"';
        buf[o] = '\0';
    }
}

static int scan_string(const char *p, const char *end, ygg_json_val *val,
                       const char **out_end, char *err, size_t errcap)
{
    const char *start = p;
    if (p >= end || *p != '"') {
        set_err(err, errcap, "invalid character '%c' looking for beginning of string", 0);
        return 0;
    }
    p++;
    while (p < end && *p != '"') {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20) {
            set_err_char(err, errcap, "in string", c);
            return 0;
        }
        if (c == '\\') {
            const char *esc_start = p;
            p++;
            if (p >= end)
                goto truncated;
            switch (*p) {
            case '"': case '\\': case '/': case 'b':
            case 'f': case 'n': case 'r': case 't':
                break;
            case 'u': {
                int i;
                for (i = 0; i < 4; i++) {
                    char h;
                    p++;
                    if (p >= end)
                        goto truncated;
                    h = *p;
                    if (!((h >= '0' && h <= '9') || (h >= 'a' && h <= 'f') ||
                          (h >= 'A' && h <= 'F'))) {
                        char qs[64], tmp[128];
                        size_t sl = (size_t)(end - esc_start);
                        if (sl > 6)
                            sl = 6;
                        go_quote_string(qs, sizeof qs, esc_start, sl);
                        snprintf(tmp, sizeof tmp,
                                 "invalid escape sequence %s in string", qs);
                        set_err(err, errcap, tmp, 0);
                        return 0;
                    }
                }
                break;
            }
            default: {
                char qs[64], tmp[128];
                go_quote_string(qs, sizeof qs, esc_start, 2);
                snprintf(tmp, sizeof tmp,
                         "invalid escape sequence %s in string", qs);
                set_err(err, errcap, tmp, 0);
                return 0;
            }
            }
            p++;
        } else {
            p++;
        }
    }
    if (p >= end)
        goto truncated;
    p++; /* closing quote */
    val->type = YGG_JSON_STRING;
    val->start = start;
    val->length = (size_t)(p - start);
    val->boolean = 0;
    *out_end = p;
    return 1;
truncated:
    set_err(err, errcap, "unexpected end of JSON input", 0);
    return 0;
}

static int scan_number(const char *p, const char *end, ygg_json_val *val,
                       const char **out_end, char *err, size_t errcap)
{
    const char *start = p;
    if (p < end && *p == '-')
        p++;
    if (p >= end || *p < '0' || *p > '9')
        goto bad;
    if (*p == '0') {
        p++;
    } else {
        while (p < end && *p >= '0' && *p <= '9')
            p++;
    }
    if (p < end && *p == '.') {
        p++;
        if (p >= end || *p < '0' || *p > '9')
            goto bad;
        while (p < end && *p >= '0' && *p <= '9')
            p++;
    }
    if (p < end && (*p == 'e' || *p == 'E')) {
        p++;
        if (p < end && (*p == '+' || *p == '-'))
            p++;
        if (p >= end || *p < '0' || *p > '9')
            goto bad;
        while (p < end && *p >= '0' && *p <= '9')
            p++;
    }
    val->type = YGG_JSON_NUMBER;
    val->start = start;
    val->length = (size_t)(p - start);
    val->boolean = 0;
    *out_end = p;
    return 1;
bad:
    if (p >= end) {
        set_err(err, errcap, "unexpected end of JSON input", 0);
        return 0;
    }
    set_err_char(err, errcap, "in numeric literal", (unsigned char)*p);
    return 0;
}

static int scan_container(const char *p, const char *end, ygg_json_val *val,
                          const char **out_end, char *err, size_t errcap)
{
    char open = *p;
    char close = (open == '{') ? '}' : ']';
    const char *start = p;
    int expect_key = 1; /* object: waiting for a key; array: unused */
    p++;
    p = skip_ws(p, end);
    if (p < end && *p == close) {
        p++;
        val->type = (open == '{') ? YGG_JSON_OBJECT : YGG_JSON_ARRAY;
        val->start = start;
        val->length = (size_t)(p - start);
        val->boolean = 0;
        *out_end = p;
        return 1;
    }
    for (;;) {
        ygg_json_val item;
        p = skip_ws(p, end);
        if (p >= end)
            goto truncated;
        if (open == '{') {
            if (expect_key) {
                if (*p != '"') {
                    set_err_char(err, errcap,
                                 "looking for beginning of object key string",
                                 (unsigned char)*p);
                    return 0;
                }
                if (!scan_string(p, end, &item, &p, err, errcap))
                    return 0;
                p = skip_ws(p, end);
                if (p >= end)
                    goto truncated;
                if (*p != ':') {
                    set_err_char(err, errcap, "after object key",
                                 (unsigned char)*p);
                    return 0;
                }
                p++;
                expect_key = 0;
                continue;
            }
            if (!scan_value(p, end, &item, &p, err, errcap))
                return 0;
            p = skip_ws(p, end);
            if (p >= end)
                goto truncated;
            if (*p == ',') {
                p++;
                expect_key = 1;
                continue;
            }
            if (*p == close) {
                p++;
                break;
            }
            set_err_char(err, errcap, "after object key:value pair",
                         (unsigned char)*p);
            return 0;
        } else {
            if (!scan_value(p, end, &item, &p, err, errcap))
                return 0;
            p = skip_ws(p, end);
            if (p >= end)
                goto truncated;
            if (*p == ',') {
                p++;
                continue;
            }
            if (*p == close) {
                p++;
                break;
            }
            set_err_char(err, errcap, "after array element",
                         (unsigned char)*p);
            return 0;
        }
    }
    val->type = (open == '{') ? YGG_JSON_OBJECT : YGG_JSON_ARRAY;
    val->start = start;
    val->length = (size_t)(p - start);
    val->boolean = 0;
    *out_end = p;
    return 1;
truncated:
    set_err(err, errcap, "unexpected end of JSON input", 0);
    return 0;
}

static int scan_literal(const char *p, const char *end, const char *lit,
                        size_t litlen, int type, int boolean,
                        ygg_json_val *val, const char **out_end, char *err,
                        size_t errcap)
{
    size_t i;
    for (i = 1; i < litlen; i++) {
        if (p + i >= end) {
            set_err(err, errcap, "unexpected end of JSON input", 0);
            return 0;
        }
        if (p[i] != lit[i]) {
            char qc[16], tmp[160];
            go_quote_char(qc, sizeof qc, (unsigned char)p[i]);
            snprintf(tmp, sizeof tmp,
                     "invalid character %s in literal %s (expecting '%c')",
                     qc, lit, lit[i]);
            set_err(err, errcap, tmp, 0);
            return 0;
        }
    }
    val->type = type;
    val->start = p;
    val->length = litlen;
    val->boolean = boolean;
    *out_end = p + litlen;
    return 1;
}

static int scan_value(const char *p, const char *end, ygg_json_val *val,
                      const char **out_end, char *err, size_t errcap)
{
    p = skip_ws(p, end);
    if (p >= end) {
        set_err(err, errcap, "unexpected end of JSON input", 0);
        return 0;
    }
    switch (*p) {
    case '{':
    case '[':
        return scan_container(p, end, val, out_end, err, errcap);
    case '"':
        return scan_string(p, end, val, out_end, err, errcap);
    case 't':
        return scan_literal(p, end, "true", 4, YGG_JSON_BOOL, 1, val,
                            out_end, err, errcap);
    case 'f':
        return scan_literal(p, end, "false", 5, YGG_JSON_BOOL, 0, val,
                            out_end, err, errcap);
    case 'n':
        return scan_literal(p, end, "null", 4, YGG_JSON_NULL, 0, val,
                            out_end, err, errcap);
    default:
        if (*p == '-' || (*p >= '0' && *p <= '9'))
            return scan_number(p, end, val, out_end, err, errcap);
        break;
    }
    {
        char qc[16], tmp[160];
        go_quote_char(qc, sizeof qc, (unsigned char)*p);
        snprintf(tmp, sizeof tmp,
                 "invalid character %s looking for beginning of value", qc);
        set_err(err, errcap, tmp, 0);
    }
    return 0;
}

int ygg_json_scan(const char *text, size_t len, ygg_json_val *val,
                  size_t *consumed, char *err, size_t errcap)
{
    const char *end = text + len;
    const char *after = NULL;
    if (err && errcap)
        err[0] = '\0';
    if (!scan_value(text, end, val, &after, err, errcap))
        return 0;
    *consumed = (size_t)(after - text);
    return 1;
}

/* ---------------- object access ---------------- */

int ygg_json_object_member(const ygg_json_val *obj, size_t index,
                           ygg_json_member *out)
{
    const char *p, *end;
    size_t i = 0;
    int expect_key = 1;
    if (obj == NULL || obj->type != YGG_JSON_OBJECT || obj->length < 2)
        return 0;
    p = obj->start + 1;
    end = obj->start + obj->length - 1;
    while (p < end) {
        ygg_json_val key, value;
        const char *after;
        char scratch[8];
        p = skip_ws(p, end);
        if (p >= end || *p == '}')
            return 0;
        if (expect_key) {
            if (!scan_string(p, end, &key, &after, scratch, sizeof scratch))
                return 0;
            p = skip_ws(after, end);
            if (p >= end || *p != ':')
                return 0;
            p = skip_ws(p + 1, end);
            if (!scan_value(p, end, &value, &after, scratch, sizeof scratch))
                return 0;
            p = skip_ws(after, end);
            if (i == index) {
                out->key = key;
                out->value = value;
                return 1;
            }
            i++;
            if (p < end && *p == ',') {
                p++;
                expect_key = 1;
            }
        }
    }
    return 0;
}

static void key_decode(const ygg_json_val *key, char *out, size_t cap)
{
    (void)ygg_json_string_decode(key, out, cap);
}

int ygg_json_object_find(const ygg_json_val *obj, const char *key,
                         ygg_json_val *out)
{
    size_t i;
    char buf[256];
    int found = 0;
    for (i = 0;; i++) {
        ygg_json_member m;
        if (!ygg_json_object_member(obj, i, &m))
            break;
        key_decode(&m.key, buf, sizeof buf);
        if (strcmp(buf, key) == 0) {
            *out = m.value;
            found = 1; /* last duplicate wins, like Go */
        }
    }
    return found;
}

int ygg_json_is_null(const ygg_json_val *v)
{
    return v != NULL && v->type == YGG_JSON_NULL;
}

/* ---------------- string decode ---------------- */

static int hex4(const char *p, unsigned *out)
{
    unsigned v = 0;
    int i;
    for (i = 0; i < 4; i++) {
        char c = p[i];
        v <<= 4;
        if (c >= '0' && c <= '9')
            v |= (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f')
            v |= (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F')
            v |= (unsigned)(c - 'A' + 10);
        else
            return 0;
    }
    *out = v;
    return 1;
}

static size_t utf8_encode(unsigned cp, char *out)
{
    if (cp < 0x80) {
        out[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        out[0] = (char)(0xC0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        out[0] = (char)(0xE0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    out[0] = (char)(0xF0 | (cp >> 18));
    out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
    out[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

int ygg_json_string_decode(const ygg_json_val *str, char *out, size_t cap)
{
    const char *p, *end;
    size_t o = 0;
    if (str == NULL || str->type != YGG_JSON_STRING || str->length < 2 ||
        out == NULL || cap == 0)
        return 0;
    p = str->start + 1;
    end = str->start + str->length - 1;
    while (p < end) {
        unsigned char c = (unsigned char)*p;
        if (c == '\\') {
            p++;
            if (p >= end)
                return 0;
            switch (*p) {
            case '"': case '\\': case '/':
                if (o + 1 >= cap)
                    return 0;
                out[o++] = *p;
                break;
            case 'b':
                if (o + 1 >= cap)
                    return 0;
                out[o++] = '\b';
                break;
            case 'f':
                if (o + 1 >= cap)
                    return 0;
                out[o++] = '\f';
                break;
            case 'n':
                if (o + 1 >= cap)
                    return 0;
                out[o++] = '\n';
                break;
            case 'r':
                if (o + 1 >= cap)
                    return 0;
                out[o++] = '\r';
                break;
            case 't':
                if (o + 1 >= cap)
                    return 0;
                out[o++] = '\t';
                break;
            case 'u': {
                unsigned cp;
                char tmp[4];
                size_t n;
                if (p + 4 >= end + 0 && (size_t)(end - p) < 5)
                    return 0;
                if (!hex4(p + 1, &cp))
                    return 0;
                p += 4;
                if (cp >= 0xD800 && cp <= 0xDBFF && (size_t)(end - p) >= 6 &&
                    p[1] == '\\' && p[2] == 'u') {
                    unsigned lo;
                    if (hex4(p + 3, &lo) && lo >= 0xDC00 && lo <= 0xDFFF) {
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                        p += 6;
                    }
                }
                n = utf8_encode(cp, tmp);
                if (o + n >= cap)
                    return 0;
                memcpy(out + o, tmp, n);
                o += n;
                break;
            }
            default:
                return 0;
            }
            p++;
        } else {
            if (o + 1 >= cap)
                return 0;
            out[o++] = (char)c;
            p++;
        }
    }
    out[o] = '\0';
    return 1;
}

/* ---------------- writer ---------------- */

void ygg_json_writer_init(ygg_json_writer *w, int pretty)
{
    memset(w, 0, sizeof *w);
    w->pretty = pretty;
}

void ygg_json_writer_free(ygg_json_writer *w)
{
    free(w->buf);
    w->buf = NULL;
    w->len = w->cap = 0;
}

void ygg_json_writer_raw(ygg_json_writer *w, const char *text, size_t len)
{
    if (w->err)
        return;
    if (w->len + len + 1 > w->cap) {
        size_t ncap = w->cap ? w->cap : 256;
        char *nbuf;
        while (ncap < w->len + len + 1)
            ncap *= 2;
        nbuf = (char *)realloc(w->buf, ncap);
        if (nbuf == NULL) {
            w->err = 1;
            return;
        }
        w->buf = nbuf;
        w->cap = ncap;
    }
    memcpy(w->buf + w->len, text, len);
    w->len += len;
    w->buf[w->len] = '\0';
}

static void put_indent(ygg_json_writer *w)
{
    int i;
    if (!w->pretty)
        return;
    ygg_json_writer_raw(w, "\n", 1);
    for (i = 0; i < w->depth; i++)
        ygg_json_writer_raw(w, "  ", 2);
}

static void put_sep(ygg_json_writer *w)
{
    if (w->need_comma)
        ygg_json_writer_raw(w, ",", 1);
    w->need_comma = 0;
}

/* value separator: comma + indent when the value is an array element */
static void put_item_sep(ygg_json_writer *w)
{
    int is_arr = w->depth > 0 && w->kinds[w->depth - 1] == 1;
    if (w->need_comma)
        ygg_json_writer_raw(w, ",", 1);
    if (is_arr)
        put_indent(w);
    w->need_comma = 0;
}

static void container_begin(ygg_json_writer *w, char open)
{
    put_item_sep(w);
    ygg_json_writer_raw(w, &open, 1);
    if (w->depth < 64)
        w->kinds[w->depth] = (unsigned char)(open == '[' ? 1 : 0);
    w->depth++;
    w->need_comma = 0;
}

static void container_end(ygg_json_writer *w, char close, int had_items)
{
    w->depth--;
    if (had_items)
        put_indent(w);
    ygg_json_writer_raw(w, &close, 1);
    w->need_comma = 1;
}

void ygg_json_obj_begin(ygg_json_writer *w) { container_begin(w, '{'); }
void ygg_json_arr_begin(ygg_json_writer *w) { container_begin(w, '['); }

void ygg_json_obj_end(ygg_json_writer *w)
{
    int had = w->need_comma;
    /* need_comma is 1 after a member; recompute had_items: after the last
     * member need_comma is 1. container_end treats that as "had items". */
    container_end(w, '}', had);
}

void ygg_json_arr_end(ygg_json_writer *w)
{
    int had = w->need_comma;
    container_end(w, ']', had);
}

void ygg_json_key(ygg_json_writer *w, const char *key)
{
    put_sep(w);
    put_indent(w);
    ygg_json_str(w, key);
    ygg_json_writer_raw(w, w->pretty ? ": " : ":", (size_t)(w->pretty ? 2 : 1));
    w->need_comma = 0; /* value follows immediately */
}

void ygg_json_strn(ygg_json_writer *w, const char *s, size_t n)
{
    size_t i;
    put_item_sep(w);
    ygg_json_writer_raw(w, "\"", 1);
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
        case '"':
            ygg_json_writer_raw(w, "\\\"", 2);
            break;
        case '\\':
            ygg_json_writer_raw(w, "\\\\", 2);
            break;
        case '\b':
            ygg_json_writer_raw(w, "\\b", 2);
            break;
        case '\f':
            ygg_json_writer_raw(w, "\\f", 2);
            break;
        case '\n':
            ygg_json_writer_raw(w, "\\n", 2);
            break;
        case '\r':
            ygg_json_writer_raw(w, "\\r", 2);
            break;
        case '\t':
            ygg_json_writer_raw(w, "\\t", 2);
            break;
        case '<':
            ygg_json_writer_raw(w, "\\u003c", 6);
            break;
        case '>':
            ygg_json_writer_raw(w, "\\u003e", 6);
            break;
        case '&':
            ygg_json_writer_raw(w, "\\u0026", 6);
            break;
        default:
            if (c < 0x20) {
                char esc[7];
                snprintf(esc, sizeof esc, "\\u%04x", c);
                ygg_json_writer_raw(w, esc, 6);
            } else {
                ygg_json_writer_raw(w, (const char *)&s[i], 1);
            }
            break;
        }
    }
    ygg_json_writer_raw(w, "\"", 1);
    w->need_comma = 1;
}

void ygg_json_str(ygg_json_writer *w, const char *s)
{
    ygg_json_strn(w, s, s ? strlen(s) : 0);
}

void ygg_json_bool(ygg_json_writer *w, int b)
{
    put_item_sep(w);
    if (b)
        ygg_json_writer_raw(w, "true", 4);
    else
        ygg_json_writer_raw(w, "false", 5);
    w->need_comma = 1;
}

void ygg_json_uint(ygg_json_writer *w, uint64_t v)
{
    char num[24];
    snprintf(num, sizeof num, "%llu", (unsigned long long)v);
    put_item_sep(w);
    ygg_json_writer_raw(w, num, strlen(num));
    w->need_comma = 1;
}

void ygg_json_int(ygg_json_writer *w, int64_t v)
{
    char num[24];
    snprintf(num, sizeof num, "%lld", (long long)v);
    put_item_sep(w);
    ygg_json_writer_raw(w, num, strlen(num));
    w->need_comma = 1;
}

void ygg_json_secs_ms(ygg_json_writer *w, uint64_t ms)
{
    char num[32];
    uint64_t whole = ms / 1000u;
    uint64_t frac = ms % 1000u;
    if (frac == 0) {
        snprintf(num, sizeof num, "%llu", (unsigned long long)whole);
    } else {
        char tail[8];
        size_t tl;
        snprintf(tail, sizeof tail, "%03llu", (unsigned long long)frac);
        tl = strlen(tail);
        while (tl > 1 && tail[tl - 1] == '0')
            tail[--tl] = '\0';
        snprintf(num, sizeof num, "%llu.%s", (unsigned long long)whole, tail);
    }
    put_item_sep(w);
    ygg_json_writer_raw(w, num, strlen(num));
    w->need_comma = 1;
}

/* Go float64 seconds (Duration.Seconds()) JSON form: decimal with
 * up to 9 fractional digits, trailing zeros trimmed (matches
 * encoding/json shortest-roundtrip output for ns < 2^53). */
void ygg_json_secs_ns(ygg_json_writer *w, uint64_t ns)
{
    char num[40];
    uint64_t whole = ns / 1000000000ull;
    uint64_t frac = ns % 1000000000ull;
    if (frac == 0) {
        snprintf(num, sizeof num, "%llu", (unsigned long long)whole);
    } else {
        char tail[16];
        size_t tl;
        snprintf(tail, sizeof tail, "%09llu", (unsigned long long)frac);
        tl = strlen(tail);
        while (tl > 1 && tail[tl - 1] == '0')
            tail[--tl] = '\0';
        snprintf(num, sizeof num, "%llu.%s", (unsigned long long)whole, tail);
    }
    put_item_sep(w);
    ygg_json_writer_raw(w, num, strlen(num));
    w->need_comma = 1;
}

void ygg_json_null(ygg_json_writer *w)
{
    put_item_sep(w);
    ygg_json_writer_raw(w, "null", 4);
    w->need_comma = 1;
}

void ygg_json_kv_str(ygg_json_writer *w, const char *key, const char *val)
{
    ygg_json_key(w, key);
    ygg_json_str(w, val);
}

void ygg_json_kv_uint(ygg_json_writer *w, const char *key, uint64_t v)
{
    ygg_json_key(w, key);
    ygg_json_uint(w, v);
}

void ygg_json_kv_bool(ygg_json_writer *w, const char *key, int b)
{
    ygg_json_key(w, key);
    ygg_json_bool(w, b);
}

/* ---------------- DOM serializer (Go map marshal) ---------------- */

typedef struct key_ref {
    const ygg_hjson_member *m;
} key_ref;

static int key_ref_cmp(const void *a, const void *b)
{
    const key_ref *x = (const key_ref *)a;
    const key_ref *y = (const key_ref *)b;
    return strcmp(x->m->key, y->m->key);
}

/* Render a number literal exactly like Go's encoding/json floatEncoder does
 * for an interface{} decoded value (hjson-go decodes all numbers to float64
 * and json.Marshal prints the shortest form: 'f' notation for
 * 1e-6 <= |f| < 1e21, otherwise 'e' notation with a cleaned-up exponent).
 * Falls back to the verbatim literal when the text is not a valid double. */
static void write_number_go(ygg_json_writer *w, const char *text, size_t len)
{
    char lit[64];
    char digits[32];
    char out[64];
    char shortest[64];
    const char *p;
    char *endp;
    size_t nd = 0;
    int exp10 = 0;         /* decimal exponent of the first digit */
    int neg = 0;
    int prec;
    double f;
    double absf;
    int use_e;
    size_t i;
    if (len == 0 || len >= sizeof lit) {
        ygg_json_val_raw(w, text, len);
        return;
    }
    memcpy(lit, text, len);
    lit[len] = '\0';
    f = strtod(lit, &endp);
    if (endp != lit + len || f != f) {  /* not fully parsed, or NaN */
        ygg_json_val_raw(w, text, len);
        return;
    }
    if (f == 0.0) {
        ygg_json_val_raw(w, (signbit(f) ? "-0" : "0"),
                         (size_t)(signbit(f) ? 2 : 1));
        return;
    }
    absf = fabs(f);
    use_e = (absf < 1e-6 || absf >= 1e21);
    /* shortest representation that round-trips through double */
    for (prec = 1; prec <= 17; prec++) {
        snprintf(shortest, sizeof shortest, "%.*g", prec, f);
        if (strtod(shortest, NULL) == f)
            break;
    }
    /* decompose shortest into sign, digits and decimal exponent */
    p = shortest;
    if (*p == '-') {
        neg = 1;
        p++;
    }
    {
        int seen_digit = 0, seen_dot = 0, epart = 0, esign = 1, eval = 0;
        int frac_digits = 0;
        for (; *p != '\0'; p++) {
            if (*p == 'e' || *p == 'E') {
                epart = 1;
                continue;
            }
            if (epart) {
                if (*p == '-')
                    esign = -1;
                else if (*p >= '0' && *p <= '9')
                    eval = eval * 10 + (*p - '0');
                continue;
            }
            if (*p == '.') {
                seen_dot = 1;
                continue;
            }
            if (*p >= '0' && *p <= '9') {
                if (!seen_digit && *p == '0') {
                    /* leading zeros before the value are handled via
                     * frac_digits/exp below */
                }
                if (nd < sizeof digits - 1)
                    digits[nd++] = *p;
                if (seen_dot)
                    frac_digits++;
                if (!seen_digit) {
                    seen_digit = 1;
                    /* exponent of first significant digit decided below */
                }
            }
        }
        digits[nd] = '\0';
        /* strip trailing zeros (no value change) */
        while (nd > 1 && digits[nd - 1] == '0') {
            digits[--nd] = '\0';
            if (frac_digits > 0)
                frac_digits--;
        }
        if (frac_digits > (int)nd)
            frac_digits = (int)nd;
        /* value = 0.digits * 10^(exp10) */
        exp10 = esign * eval + ((int)nd - frac_digits);
        (void)seen_dot;
    }
    i = 0;
    if (neg)
        out[i++] = '-';
    if (!use_e) {
        /* plain decimal, no exponent (Go 'f' form) */
        if (exp10 >= (int)nd) {
            /* integer, possibly with trailing zeros */
            memcpy(out + i, digits, nd);
            i += nd;
            while (exp10 > (int)nd && i < sizeof out - 1) {
                out[i++] = '0';
                exp10--;
            }
        } else if (exp10 > 0) {
            memcpy(out + i, digits, (size_t)exp10);
            i += (size_t)exp10;
            out[i++] = '.';
            memcpy(out + i, digits + exp10, nd - (size_t)exp10);
            i += nd - (size_t)exp10;
        } else {
            out[i++] = '0';
            out[i++] = '.';
            {
                int z;
                for (z = 0; z < -exp10 && i < sizeof out - 1; z++)
                    out[i++] = '0';
            }
            memcpy(out + i, digits, nd);
            i += nd;
        }
    } else {
        /* 'e' form: d.dddde±dd with the exponent zero-padded to 2,
         * then "e-0X" cleaned to "e-X" (Go floatEncoder). */
        int e = exp10 - 1;
        int ae;
        out[i++] = digits[0];
        if (nd > 1) {
            out[i++] = '.';
            memcpy(out + i, digits + 1, nd - 1);
            i += nd - 1;
        }
        out[i++] = 'e';
        out[i++] = (e < 0) ? '-' : '+';
        ae = (e < 0) ? -e : e;
        if (ae >= 100)
            out[i++] = (char)('0' + ae / 100);
        if (ae >= 10)
            out[i++] = (char)('0' + (ae / 10) % 10);
        out[i++] = (char)('0' + ae % 10);
    }
    ygg_json_val_raw(w, out, i);
}

static int write_dom(const ygg_hjson_value *v, ygg_json_writer *w)
{
    size_t i;
    if (v == NULL) {
        ygg_json_null(w);
        return 0;
    }
    switch (v->type) {
    case YGG_HJSON_NULL:
        ygg_json_null(w);
        return 0;
    case YGG_HJSON_BOOL:
        ygg_json_bool(w, v->as.boolean);
        return 0;
    case YGG_HJSON_NUMBER:
        write_number_go(w, v->as.scalar.text, v->as.scalar.length);
        return 0;
    case YGG_HJSON_STRING:
        ygg_json_strn(w, v->as.scalar.text, v->as.scalar.length);
        return 0;
    case YGG_HJSON_ARRAY:
        ygg_json_arr_begin(w);
        for (i = 0; i < v->as.array.count; i++)
            if (write_dom(v->as.array.items[i], w) != 0)
                return -1;
        ygg_json_arr_end(w);
        return 0;
    case YGG_HJSON_OBJECT: {
        key_ref *refs = NULL;
        size_t n = v->as.object.count;
        if (n != 0) {
            size_t kept = 0;
            refs = (key_ref *)calloc(n, sizeof *refs);
            if (refs == NULL)
                return -1;
            /* Go parity (hjson-go -> map[string]interface{}): when a key is
             * repeated only the last occurrence is rendered. */
            for (i = 0; i < n; i++) {
                size_t j;
                int later_dup = 0;
                for (j = i + 1; j < n; j++)
                    if (strcmp(v->as.object.items[i].key,
                               v->as.object.items[j].key) == 0) {
                        later_dup = 1;
                        break;
                    }
                if (!later_dup)
                    refs[kept++].m = &v->as.object.items[i];
            }
            n = kept;
            qsort(refs, n, sizeof *refs, key_ref_cmp);
        }
        ygg_json_obj_begin(w);
        for (i = 0; i < n; i++) {
            ygg_json_key(w, refs[i].m->key);
            if (write_dom(refs[i].m->value, w) != 0) {
                free(refs);
                return -1;
            }
        }
        ygg_json_obj_end(w);
        free(refs);
        return 0;
    }
    }
    return -1;
}

int ygg_hjson_to_json(const ygg_hjson_value *v, ygg_json_writer *w)
{
    return write_dom(v, w);
}

void ygg_json_key_raw(ygg_json_writer *w, const char *text, size_t len)
{
    put_sep(w);
    put_indent(w);
    ygg_json_writer_raw(w, text, len);
    ygg_json_writer_raw(w, w->pretty ? ": " : ":", (size_t)(w->pretty ? 2 : 1));
    w->need_comma = 0;
}

void ygg_json_val_raw(ygg_json_writer *w, const char *text, size_t len)
{
    put_item_sep(w);
    ygg_json_writer_raw(w, text, len);
    w->need_comma = 1;
}

void ygg_json_echo(ygg_json_writer *w, const ygg_json_val *v)
{
    if (v == NULL) {
        ygg_json_null(w);
        return;
    }
    switch (v->type) {
    case YGG_JSON_OBJECT: {
        size_t i;
        ygg_json_obj_begin(w);
        for (i = 0;; i++) {
            ygg_json_member m;
            if (!ygg_json_object_member(v, i, &m))
                break;
            ygg_json_key_raw(w, m.key.start, m.key.length);
            ygg_json_echo(w, &m.value);
        }
        ygg_json_obj_end(w);
        break;
    }
    case YGG_JSON_ARRAY: {
        const char *p = v->start + 1;
        const char *end = v->start + v->length - 1;
        ygg_json_arr_begin(w);
        while (p < end) {
            ygg_json_val item;
            const char *after;
            char scratch[8];
            p = skip_ws(p, end);
            if (!scan_value(p, end, &item, &after, scratch, sizeof scratch))
                break;
            ygg_json_echo(w, &item);
            p = skip_ws(after, end);
            if (p < end && *p == ',')
                p++;
        }
        ygg_json_arr_end(w);
        break;
    }
    default:
        ygg_json_val_raw(w, v->start, v->length);
        break;
    }
}
