/* ironwood-c: bloom filter with murmur3-128 x2 hashing, ported bit-for-bit
 * from bits-and-blooms/bloom v3 (vendor/murmur.go) and ironwood's
 * network/bloomfilter.go wire format. */
#include "ironwood/iw_bloom.h"
#include "ironwood/iw_wire.h"

#include <string.h>

/* ---- murmur3 digest128 (vendor/murmur.go) ---- */

#define C1_128 ((uint64_t)0x87c37b91114253d5ULL)
#define C2_128 ((uint64_t)0x4cf5ad432745937fULL)

typedef struct {
    uint64_t h1, h2;
} iw_digest128;

static uint64_t iw_rotl64(uint64_t x, int r)
{
    return (x << r) | (x >> (64 - r));
}

static uint64_t iw_fmix64(uint64_t k)
{
    k ^= k >> 33;
    k *= (uint64_t)0xff51afd7ed558ccdULL;
    k ^= k >> 33;
    k *= (uint64_t)0xc4ceb9fe1a85ec53ULL;
    k ^= k >> 33;
    return k;
}

static void iw_bmix_words(iw_digest128 *d, uint64_t k1, uint64_t k2)
{
    uint64_t h1 = d->h1, h2 = d->h2;

    k1 *= C1_128;
    k1 = iw_rotl64(k1, 31);
    k1 *= C2_128;
    h1 ^= k1;

    h1 = iw_rotl64(h1, 27);
    h1 += h2;
    h1 = h1 * 5 + 0x52dce729;

    k2 *= C2_128;
    k2 = iw_rotl64(k2, 33);
    k2 *= C1_128;
    h2 ^= k2;

    h2 = iw_rotl64(h2, 31);
    h2 += h1;
    h2 = h2 * 5 + 0x38495ab5;

    d->h1 = h1;
    d->h2 = h2;
}

static uint64_t iw_ld64_le(const uint8_t *p)
{
    return ((uint64_t)p[0])       | ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static void iw_bmix(iw_digest128 *d, const uint8_t *p, size_t len)
{
    size_t nblocks = len / 16;
    size_t i;
    for (i = 0; i < nblocks; i++)
        iw_bmix_words(d, iw_ld64_le(p + i * 16), iw_ld64_le(p + i * 16 + 8));
}

static void iw_sum128(const iw_digest128 *d, int pad_tail, size_t length,
                      const uint8_t *tail, size_t tail_len,
                      uint64_t *out_h1, uint64_t *out_h2)
{
    uint64_t h1 = d->h1, h2 = d->h2;
    uint64_t k1 = 0, k2 = 0;

    if (pad_tail) {
        switch ((tail_len + 1) & 15) {
        case 15: k2 ^= (uint64_t)1 << 48; break;
        case 14: k2 ^= (uint64_t)1 << 40; break;
        case 13: k2 ^= (uint64_t)1 << 32; break;
        case 12: k2 ^= (uint64_t)1 << 24; break;
        case 11: k2 ^= (uint64_t)1 << 16; break;
        case 10: k2 ^= (uint64_t)1 << 8;  break;
        case 9:
            k2 ^= (uint64_t)1 << 0;
            k2 *= C2_128;
            k2 = iw_rotl64(k2, 33);
            k2 *= C1_128;
            h2 ^= k2;
            break;
        case 8:  k1 ^= (uint64_t)1 << 56; break;
        case 7:  k1 ^= (uint64_t)1 << 48; break;
        case 6:  k1 ^= (uint64_t)1 << 40; break;
        case 5:  k1 ^= (uint64_t)1 << 32; break;
        case 4:  k1 ^= (uint64_t)1 << 24; break;
        case 3:  k1 ^= (uint64_t)1 << 16; break;
        case 2:  k1 ^= (uint64_t)1 << 8;  break;
        case 1:
            k1 ^= (uint64_t)1 << 0;
            k1 *= C1_128;
            k1 = iw_rotl64(k1, 31);
            k1 *= C2_128;
            h1 ^= k1;
            break;
        default: break;
        }
    }

    switch (tail_len & 15) {
    case 15: k2 ^= (uint64_t)tail[14] << 48; /* fallthrough */
    case 14: k2 ^= (uint64_t)tail[13] << 40; /* fallthrough */
    case 13: k2 ^= (uint64_t)tail[12] << 32; /* fallthrough */
    case 12: k2 ^= (uint64_t)tail[11] << 24; /* fallthrough */
    case 11: k2 ^= (uint64_t)tail[10] << 16; /* fallthrough */
    case 10: k2 ^= (uint64_t)tail[9]  << 8;  /* fallthrough */
    case 9:
        k2 ^= (uint64_t)tail[8] << 0;
        k2 *= C2_128;
        k2 = iw_rotl64(k2, 33);
        k2 *= C1_128;
        h2 ^= k2;
        __attribute__((fallthrough));
    case 8:  k1 ^= (uint64_t)tail[7] << 56; /* fallthrough */
    case 7:  k1 ^= (uint64_t)tail[6] << 48; /* fallthrough */
    case 6:  k1 ^= (uint64_t)tail[5] << 40; /* fallthrough */
    case 5:  k1 ^= (uint64_t)tail[4] << 32; /* fallthrough */
    case 4:  k1 ^= (uint64_t)tail[3] << 24; /* fallthrough */
    case 3:  k1 ^= (uint64_t)tail[2] << 16; /* fallthrough */
    case 2:  k1 ^= (uint64_t)tail[1] << 8;  /* fallthrough */
    case 1:
        k1 ^= (uint64_t)tail[0] << 0;
        k1 *= C1_128;
        k1 = iw_rotl64(k1, 31);
        k1 *= C2_128;
        h1 ^= k1;
        break;
    default: break;
    }

    h1 ^= (uint64_t)length;
    h2 ^= (uint64_t)length;

    h1 += h2;
    h2 += h1;

    h1 = iw_fmix64(h1);
    h2 = iw_fmix64(h2);

    h1 += h2;
    h2 += h1;

    *out_h1 = h1;
    *out_h2 = h2;
}

/* Port of digest128.sum256: murmur3(data) then murmur3(data||0x01),
 * giving four base hashes. Never allocates. */
static void iw_sum256(const uint8_t *data, size_t len,
                      uint64_t h[4])
{
    iw_digest128 d;
    size_t tail_len = len % 16;
    const uint8_t *tail = data + (len - tail_len);

    d.h1 = 0;
    d.h2 = 0;
    iw_bmix(&d, data, len);
    iw_sum128(&d, 0, len, tail, tail_len, &h[0], &h[1]);

    if (tail_len + 1 == 16) {
        /* No room left: virtually append1 as the high bit of word2. */
        uint64_t word1 = iw_ld64_le(tail);
        uint64_t word2 = (uint64_t)tail[8]       | ((uint64_t)tail[9] << 8)  |
                         ((uint64_t)tail[10] << 16) | ((uint64_t)tail[11] << 24) |
                         ((uint64_t)tail[12] << 32) | ((uint64_t)tail[13] << 40) |
                         ((uint64_t)tail[14] << 48) | ((uint64_t)1 << 56);
        iw_bmix_words(&d, word1, word2);
        iw_sum128(&d, 0, len + 1, data + len, 0, &h[2], &h[3]);
    } else {
        iw_sum128(&d, 1, len + 1, tail, tail_len, &h[2], &h[3]);
    }
}

/* location() + mod m, exactly as bloom v3. */
static uint64_t iw_bloom_location(const uint64_t h[4], unsigned i)
{
    uint64_t ii = (uint64_t)i;
    uint64_t v = h[ii % 2] + ii * h[2 + (((ii + (ii % 2)) % 4) / 2)];
    return v % IW_BLOOM_M;
}

/* ---- filter operations ---- */

void iw_bloom_init(iw_bloom *b)
{
    memset(b->w, 0, sizeof b->w);
}

void iw_bloom_add_key(iw_bloom *b, const iw_pubkey *key)
{
    uint64_t h[4];
    unsigned i;
    iw_sum256(key->b, IW_PUBKEY_SIZE, h);
    for (i = 0; i < IW_BLOOM_K; i++) {
        uint64_t loc = iw_bloom_location(h, i);
        b->w[loc >> 6] |= (uint64_t)1 << (loc & 63);
    }
}

void iw_bloom_add_filter(iw_bloom *b, const iw_bloom *other)
{
    size_t i;
    for (i = 0; i < IW_BLOOM_U; i++)
        b->w[i] |= other->w[i];
}

int iw_bloom_test(const iw_bloom *b, const uint8_t *key, size_t len)
{
    uint64_t h[4];
    unsigned i;
    if (len != IW_PUBKEY_SIZE)
        return 0;
    iw_sum256(key, len, h);
    for (i = 0; i < IW_BLOOM_K; i++) {
        uint64_t loc = iw_bloom_location(h, i);
        if (!((b->w[loc >> 6] >> (loc & 63)) & 1))
            return 0;
    }
    return 1;
}

int iw_bloom_equal(const iw_bloom *a, const iw_bloom *b)
{
    return memcmp(a->w, b->w, sizeof a->w) == 0;
}

void iw_bloom_copy(iw_bloom *dst, const iw_bloom *src)
{
    memcpy(dst->w, src->w, sizeof dst->w);
}

size_t iw_bloom_size(const iw_bloom *b)
{
    size_t size = IW_BLOOM_F + IW_BLOOM_F; /* flags0 + flags1 */
    size_t i;
    for (i = 0; i < IW_BLOOM_U; i++) {
        if (b->w[i] != 0 && b->w[i] != ~(uint64_t)0)
            size += 8;
    }
    return size;
}

size_t iw_bloom_encode(const iw_bloom *b, uint8_t *out)
{
    uint8_t flags0[IW_BLOOM_F], flags1[IW_BLOOM_F];
    size_t i, n = 0;

    memset(flags0, 0, sizeof flags0);
    memset(flags1, 0, sizeof flags1);

    for (i = 0; i < IW_BLOOM_U; i++) {
        if (b->w[i] == 0) {
            flags0[i / 8] |= (uint8_t)(0x80 >> (i % 8));
        } else if (b->w[i] == ~(uint64_t)0) {
            flags1[i / 8] |= (uint8_t)(0x80 >> (i % 8));
        }
    }

    memcpy(out + n, flags0, IW_BLOOM_F); n += IW_BLOOM_F;
    memcpy(out + n, flags1, IW_BLOOM_F); n += IW_BLOOM_F;

    for (i = 0; i < IW_BLOOM_U; i++) {
        uint64_t v = b->w[i];
        if (v != 0 && v != ~(uint64_t)0) {
            out[n]     = (uint8_t)(v >> 56);
            out[n + 1] = (uint8_t)(v >> 48);
            out[n + 2] = (uint8_t)(v >> 40);
            out[n + 3] = (uint8_t)(v >> 32);
            out[n + 4] = (uint8_t)(v >> 24);
            out[n + 5] = (uint8_t)(v >> 16);
            out[n + 6] = (uint8_t)(v >> 8);
            out[n + 7] = (uint8_t)(v);
            n += 8;
        }
    }
    return n;
}

iw_error iw_bloom_decode(iw_bloom *b, const uint8_t *data, size_t len)
{
    uint8_t flags0[IW_BLOOM_F], flags1[IW_BLOOM_F];
    size_t i, n = 0;
    iw_bloom tmp;

    if (len < IW_BLOOM_F + IW_BLOOM_F)
        return IW_ERR_DECODE;
    memcpy(flags0, data, IW_BLOOM_F);       n += IW_BLOOM_F;
    memcpy(flags1, data + n, IW_BLOOM_F);   n += IW_BLOOM_F;

    iw_bloom_init(&tmp);
    for (i = 0; i < IW_BLOOM_U; i++) {
        uint8_t f0 = flags0[i / 8] & (uint8_t)(0x80 >> (i % 8));
        uint8_t f1 = flags1[i / 8] & (uint8_t)(0x80 >> (i % 8));
        if (f0 != 0 && f1 != 0)
            return IW_ERR_DECODE;
        if (f0 != 0) {
            tmp.w[i] = 0;
        } else if (f1 != 0) {
            tmp.w[i] = ~(uint64_t)0;
        } else {
            uint64_t v;
            if (len - n < 8)
                return IW_ERR_DECODE;
            v = ((uint64_t)data[n] << 56) | ((uint64_t)data[n + 1] << 48) |
                ((uint64_t)data[n + 2] << 40) | ((uint64_t)data[n + 3] << 32) |
                ((uint64_t)data[n + 4] << 24) | ((uint64_t)data[n + 5] << 16) |
                ((uint64_t)data[n + 6] << 8)  | ((uint64_t)data[n + 7]);
            tmp.w[i] = v;
            n += 8;
        }
    }
    if (n != len)
        return IW_ERR_DECODE;
    *b = tmp;
    return 0;
}
