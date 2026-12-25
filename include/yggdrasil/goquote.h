/* Go strconv.Quote / %#U formatting helpers (header-only, no link deps). */
#ifndef YGGDRASIL_GOQUOTE_H
#define YGGDRASIL_GOQUOTE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Decode one UTF-8 rune from s[0..n). Returns bytes consumed (1 with
 * *rune_out = 0xFFFD byte value passthrough on invalid input handled by
 * caller); sets *rune_out. */
static inline int ygg_go_utf8_decode(const unsigned char *s, size_t n,
                                     uint32_t *rune_out)
{
    uint32_t r;
    int i;
    if (n == 0)
        return 0;
    if (s[0] < 0x80) {
        *rune_out = s[0];
        return 1;
    }
    if ((s[0] & 0xE0) == 0xC0 && n >= 2 && (s[1] & 0xC0) == 0x80) {
        r = ((uint32_t)(s[0] & 0x1F) << 6) | (uint32_t)(s[1] & 0x3F);
        if (r >= 0x80) {
            *rune_out = r;
            return 2;
        }
        return -1;
    }
    if ((s[0] & 0xF0) == 0xE0 && n >= 3 && (s[1] & 0xC0) == 0x80 &&
        (s[2] & 0xC0) == 0x80) {
        r = ((uint32_t)(s[0] & 0x0F) << 12) | ((uint32_t)(s[1] & 0x3F) << 6) |
            (uint32_t)(s[2] & 0x3F);
        if (r >= 0x800 && !(r >= 0xD800 && r <= 0xDFFF)) {
            *rune_out = r;
            return 3;
        }
        return -1;
    }
    if ((s[0] & 0xF8) == 0xF0 && n >= 4 && (s[1] & 0xC0) == 0x80 &&
        (s[2] & 0xC0) == 0x80 && (s[3] & 0xC0) == 0x80) {
        r = ((uint32_t)(s[0] & 0x07) << 18) | ((uint32_t)(s[1] & 0x3F) << 12) |
            ((uint32_t)(s[2] & 0x3F) << 6) | (uint32_t)(s[3] & 0x3F);
        if (r >= 0x10000 && r <= 0x10FFFF) {
            *rune_out = r;
            return 4;
        }
        return -1;
    }
    (void)i;
    return -1;
}

/* Approximate unicode.IsPrint for quoting: ASCII printable and space,
 * plus non-ASCII runes except a few separators. */
static inline int ygg_go_rune_printable(uint32_t r)
{
    if (r < 0x20)
        return 0;
    if (r < 0x7F)
        return 1;
    if (r == 0x7F || (r >= 0x80 && r < 0xA0))
        return 0;
    if (r == 0x2028 || r == 0x2029)
        return 0;
    return 1;
}

/* strconv.Quote: writes the quoted string (with surrounding double
 * quotes) into out, always NUL-terminated when cap > 0. */
static inline void ygg_go_quote_into(char *out, size_t cap, const char *text)
{
    size_t o = 0;
    size_t n = text != NULL ? strlen(text) : 0;
    size_t i = 0;
    const unsigned char *s = (const unsigned char *)(text != NULL ? text : "");
    char tmp[16];
    int tlen;
    (void)tmp;
    (void)tlen;
    /* append helper via macro-like inline code blocks */
#define YGG_Q_PUTC(c)                                            \
    do {                                                         \
        if (o + 1 < cap)                                         \
            out[o++] = (char)(c);                                \
    } while (0)
#define YGG_Q_PUTS(str)                                          \
    do {                                                         \
        const char *sp_ = (str);                                 \
        while (*sp_ != '\0' && o + 1 < cap)                      \
            out[o++] = *sp_++;                                   \
    } while (0)
    YGG_Q_PUTC('"');
    while (i < n) {
        uint32_t r = 0;
        int consumed = ygg_go_utf8_decode(s + i, n - i, &r);
        if (consumed < 0) {
            /* invalid UTF-8 byte: \xNN */
            static const char hexd[] = "0123456789abcdef";
            char esc[5];
            esc[0] = '\\';
            esc[1] = 'x';
            esc[2] = hexd[(s[i] >> 4) & 0xF];
            esc[3] = hexd[s[i] & 0xF];
            esc[4] = '\0';
            YGG_Q_PUTS(esc);
            i += 1;
            continue;
        }
        i += (size_t)consumed;
        switch (r) {
        case '"':
            YGG_Q_PUTS("\\\"");
            break;
        case '\\':
            YGG_Q_PUTS("\\\\");
            break;
        case '\a':
            YGG_Q_PUTS("\\a");
            break;
        case '\b':
            YGG_Q_PUTS("\\b");
            break;
        case '\f':
            YGG_Q_PUTS("\\f");
            break;
        case '\n':
            YGG_Q_PUTS("\\n");
            break;
        case '\r':
            YGG_Q_PUTS("\\r");
            break;
        case '\t':
            YGG_Q_PUTS("\\t");
            break;
        case '\v':
            YGG_Q_PUTS("\\v");
            break;
        default:
            if (ygg_go_rune_printable(r)) {
                size_t k;
                for (k = 0; k < (size_t)consumed; k++)
                    YGG_Q_PUTC(s[i - (size_t)consumed + k]);
            } else if (r < 0x80) {
                static const char hexd[] = "0123456789abcdef";
                char esc[5];
                esc[0] = '\\';
                esc[1] = 'x';
                esc[2] = hexd[(r >> 4) & 0xF];
                esc[3] = hexd[r & 0xF];
                esc[4] = '\0';
                YGG_Q_PUTS(esc);
            } else if (r < 0x10000) {
                char esc[8];
                int k;
                esc[0] = '\\';
                esc[1] = 'u';
                for (k = 0; k < 4; k++) {
                    static const char hexd[] = "0123456789abcdef";
                    esc[2 + k] = hexd[(r >> (12 - 4 * k)) & 0xF];
                }
                esc[6] = '\0';
                YGG_Q_PUTS(esc);
            } else {
                char esc[12];
                int k;
                esc[0] = '\\';
                esc[1] = 'U';
                for (k = 0; k < 8; k++) {
                    static const char hexd[] = "0123456789abcdef";
                    esc[2 + k] = hexd[(r >> (28 - 4 * k)) & 0xF];
                }
                esc[10] = '\0';
                YGG_Q_PUTS(esc);
            }
            break;
        }
    }
    YGG_Q_PUTC('"');
    if (cap > 0)
        out[o] = '\0';
#undef YGG_Q_PUTC
#undef YGG_Q_PUTS
}

/* Go %#U formatting for a rune value (byte range suffices for hex
 * errors): "U+007A 'z'" when printable, otherwise "U+000A". */
static inline void ygg_go_hash_u(char *out, size_t cap, unsigned int value)
{
    static const char hexd[] = "0123456789ABCDEF";
    size_t o = 0;
    char buf[24];
    int pos = 0;
    unsigned int v = value;
    char digits[8];
    int nd = 0;
    do {
        digits[nd++] = hexd[v & 0xF];
        v >>= 4;
    } while (v != 0 && nd < 8);
    while (nd < 4)
        digits[nd++] = '0';
    buf[pos++] = 'U';
    buf[pos++] = '+';
    while (nd > 0)
        buf[pos++] = digits[--nd];
    if (ygg_go_rune_printable(value) && value < 0x80) {
        buf[pos++] = ' ';
        buf[pos++] = '\'';
        if (value == '\'')
            buf[pos++] = '\\';
        else if (value == '\\')
            buf[pos++] = '\\';
        buf[pos++] = (char)value;
        buf[pos++] = '\'';
    }
    buf[pos] = '\0';
    while (buf[o] != '\0' && o + 1 < cap) {
        out[o] = buf[o];
        o++;
    }
    if (cap > 0)
        out[o] = '\0';
}

#endif /* YGGDRASIL_GOQUOTE_H */
