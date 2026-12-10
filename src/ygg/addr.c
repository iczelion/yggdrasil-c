/* yggdrasil-c: port of yggdrasil 0.5.15 src/address (AddrForKey/SubnetForKey/GetKey). */
#include "yggdrasil/addr.h"

#include <string.h>

static void key_inv_copy(const uint8_t key[32], uint8_t buf[32])
{
    int i;
    for (i = 0; i < 32; i++)
        buf[i] = (uint8_t)~key[i];
}

void ygg_addr_for_key(const uint8_t key[32], uint8_t addr[YGG_ADDR_SIZE])
{
    uint8_t buf[32];
    uint8_t temp[16];
    size_t tlen = 0;
    int done = 0, ones = 0, nbits = 0;
    uint8_t bits = 0;
    int idx;

    key_inv_copy(key, buf);
    /* count leading1s of ~key, skip the first0, then pack remaining bits */
    for (idx = 0; idx < 256; idx++) {
        uint8_t bit = (uint8_t)((buf[idx / 8] & (0x80u >> (idx % 8))) >> (7 - (idx % 8)));
        if (!done && bit != 0) {
            ones++;
            continue;
        }
        if (!done && bit == 0) {
            done = 1;
            continue;
        }
        bits = (uint8_t)((bits << 1) | bit);
        nbits++;
        if (nbits == 8) {
            nbits = 0;
            if (tlen < YGG_ADDR_SIZE - 2)
                temp[tlen++] = bits;
        }
    }
    addr[0] = 0x02;
    addr[1] = (uint8_t)ones;
    memcpy(addr + 2, temp, tlen);
    if (2 + tlen < YGG_ADDR_SIZE)
        memset(addr + 2 + tlen, 0, YGG_ADDR_SIZE - 2 - tlen);
}

void ygg_subnet_for_key(const uint8_t key[32], uint8_t snet[YGG_SUBNET_SIZE])
{
    uint8_t addr[YGG_ADDR_SIZE];
    ygg_addr_for_key(key, addr);
    memcpy(snet, addr, YGG_SUBNET_SIZE);
    snet[0] |= 0x01;
}

void ygg_addr_get_key(const uint8_t addr[YGG_ADDR_SIZE], uint8_t out[32])
{
    int ones = addr[1];
    int key_offset, addr_offset, idx;

    memset(out, 0, 32);
    for (idx = 0; idx < ones && idx < 256; idx++)
        out[idx / 8] |= (uint8_t)(0x80u >> (idx % 8));
    key_offset = ones + 1;
    addr_offset = 16; /*8*1 +8: skip prefix byte + ones byte */
    for (idx = addr_offset; idx < 128; idx++) {
        uint8_t bits = (uint8_t)(addr[idx / 8] & (0x80u >> (idx % 8)));
        int key_idx = key_offset + (idx - addr_offset);
        int kb;
        if (!bits)
            continue;
        kb = key_idx / 8;
        if (kb >= 32)
            break;
        out[kb] |= (uint8_t)(0x80u >> (key_idx % 8));
    }
    for (idx = 0; idx < 32; idx++)
        out[idx] = (uint8_t)~out[idx];
}

void ygg_subnet_get_key(const uint8_t snet[YGG_SUBNET_SIZE], uint8_t out[32])
{
    uint8_t addr[YGG_ADDR_SIZE];
    memset(addr, 0, sizeof addr);
    memcpy(addr, snet, YGG_SUBNET_SIZE);
    ygg_addr_get_key(addr, out);
}

int ygg_addr_is_valid(const uint8_t addr[YGG_ADDR_SIZE])
{
    return addr[0] == 0x02;
}

int ygg_subnet_is_valid(const uint8_t snet[YGG_SUBNET_SIZE])
{
    return snet[0] == 0x03;
}

int ygg_addr_equal(const uint8_t a[YGG_ADDR_SIZE], const uint8_t b[YGG_ADDR_SIZE])
{
    return memcmp(a, b, YGG_ADDR_SIZE) == 0;
}

int ygg_subnet_equal(const uint8_t a[YGG_SUBNET_SIZE], const uint8_t b[YGG_SUBNET_SIZE])
{
    return memcmp(a, b, YGG_SUBNET_SIZE) == 0;
}

void ygg_addr_bloom_xform(const uint8_t in[32], uint8_t out[32])
{
    uint8_t snet[YGG_SUBNET_SIZE];
    ygg_subnet_for_key(in, snet);
    ygg_subnet_get_key(snet, out);
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Try to parse a trailing dotted-quad at p. Returns1 and sets *end on success. */
static int try_v4(const char *p, uint16_t *hi, uint16_t *lo, const char **end)
{
    uint32_t v[4];
    int k;
    const char *q = p;
    for (k = 0; k < 4; k++) {
        int acc = 0, nd = 0;
        while (*q >= '0' && *q <= '9') {
            acc = acc * 10 + (*q - '0');
            q++;
            nd++;
            if (acc > 255)
                return 0;
        }
        if (nd == 0 || nd > 3)
            return 0;
        v[k] = (uint32_t)acc;
        if (k < 3) {
            if (*q != '.')
                return 0;
            q++;
        }
    }
    *hi = (uint16_t)((v[0] << 8) | v[1]);
    *lo = (uint16_t)((v[2] << 8) | v[3]);
    *end = q;
    return 1;
}

int ygg_addr_parse(const char *s, uint8_t out[YGG_ADDR_SIZE])
{
    uint16_t w[8];
    int nt = 0, gap = -1, fill, i;
    const char *p = s;

    memset(w, 0, sizeof w);
    if (!s || !*s)
        return 0;
    if (p[0] == ':') {
        if (p[1] != ':')
            return 0;
        gap = 0;
        p += 2;
        if (*p == ':')
            return 0; /* triple colon */
        if (*p == '\0')
            goto emit;
    }
    for (;;) {
        uint32_t val = 0;
        int nd = 0;
        if (p[0] == ':' && p[1] == ':') {
            if (gap >= 0)
                return 0;
            gap = nt;
            p += 2;
            if (*p == ':')
                return 0; /* triple colon */
            if (*p == '\0')
                break;
            continue;
        }
        if (p[0] == ':') {
            p++;
            if (*p == '\0')
                return 0; /* trailing single colon */
            continue;
        }
        if (*p == '\0')
            break;
        {
            uint16_t hi, lo;
            const char *end;
            if (try_v4(p, &hi, &lo, &end) && *end == '\0') {
                if (nt + 2 > 8)
                    return 0;
                w[nt++] = hi;
                w[nt++] = lo;
                p = end;
                break;
            }
        }
        while (hex_val(p[nd]) >= 0) {
            val = (val << 4) | (uint32_t)hex_val(p[nd]);
            nd++;
            if (nd > 4)
                return 0;
        }
        if (nd == 0)
            return 0;
        if (nt >= 8)
            return 0;
        w[nt++] = (uint16_t)val;
        p += nd;
    }
emit:
    if (gap < 0) {
        if (nt != 8)
            return 0;
    } else {
        if (nt > 7)
            return 0;
        fill = 8 - nt;
        for (i = 7; i >= gap + fill; i--)
            w[i] = w[i - fill];
        for (i = gap; i < gap + fill; i++)
            w[i] = 0;
    }
    for (i = 0; i < 8; i++) {
        out[2 * i] = (uint8_t)(w[i] >> 8);
        out[2 * i + 1] = (uint8_t)(w[i] & 0xff);
    }
    return 1;
}

void ygg_addr_format(const uint8_t addr[YGG_ADDR_SIZE], char out[46])
{
    uint16_t w[8];
    int run = -1, run_len = 0, best = -1, best_len = 0;
    int i, pos = 0, just = 0;

    for (i = 0; i < 8; i++)
        w[i] = (uint16_t)((addr[2 * i] << 8) | addr[2 * i + 1]);
    for (i = 0; i < 8; i++) {
        if (w[i] == 0) {
            if (run < 0)
                run = i;
            run_len++;
        } else {
            if (run_len > best_len) {
                best = run;
                best_len = run_len;
            }
            run = -1;
            run_len = 0;
        }
    }
    if (run_len > best_len) {
        best = run;
        best_len = run_len;
    }
    if (best_len < 2)
        best = -1;

    for (i = 0; i < 8; i++) {
        char tmp[5];
        int n = 0, j;
        unsigned v;
        if (i == best) {
            out[pos++] = ':';
            out[pos++] = ':';
            i += best_len - 1;
            just = 1;
            continue;
        }
        if (i > 0 && !just)
            out[pos++] = ':';
        just = 0;
        v = w[i];
        if (v == 0) {
            tmp[n++] = '0';
        } else {
            char rev[5];
            int m = 0;
            while (v) {
                unsigned d = v & 0xf;
                rev[m++] = (char)(d < 10 ? '0' + d : 'a' + (d - 10));
                v >>= 4;
            }
            while (m)
                tmp[n++] = rev[--m];
        }
        for (j = 0; j < n; j++)
            out[pos++] = tmp[j];
    }
    out[pos] = '\0';
}
