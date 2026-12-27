/* yggstack-c: mapping spec parser (see mapping.h). Extracted from
 * main.c verbatim except for the go_atoi64 overflow bound, which now
 * matches strconv.Atoi's int64 range exactly. */
#include "yggstack/mapping.h"

#include "yggdrasil/addr.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int go_atoi64(const char *s, long long *out)
{
    const char *p = s;
    int neg = 0;
    if (p == NULL || *p == '\0')
        return 0;
    if (*p == '+' || *p == '-') {
        neg = (*p == '-');
        p++;
    }
    if (*p == '\0')
        return 0;
    {
        unsigned long long limit = neg ? 9223372036854775808ULL
                                       : 9223372036854775807ULL;
        unsigned long long uv = 0;
        for (; *p != '\0'; p++) {
            unsigned int digit;
            if (*p < '0' || *p > '9')
                return 0;
            digit = (unsigned int)(*p - '0');
            if (uv > (limit - digit) / 10ULL)
                return 0; /* strconv.Atoi range error */
            uv = uv * 10ULL + digit;
        }
        if (neg)
            *out = (uv == 9223372036854775808ULL)
                       ? (-9223372036854775807LL - 1LL)
                       : -(long long)uv;
        else
            *out = (long long)uv;
    }
    return 1;
}

/* net.SplitHostPort success/failure + extraction (Go semantics). */
int go_split_hostport(const char *s, char *host, size_t hostcap,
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

int go_parse_ip(const char *s, int *kind_out, uint32_t *v4_out,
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

int go_parse_mapping(const char *value, go_mapping *out, char *err,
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

