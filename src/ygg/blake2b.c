/* Small, self-contained BLAKE2b-512 implementation (RFC 7693). */
#include "yggdrasil/blake2b.h"
#include <string.h>

static const uint64_t iv[8] = {
    UINT64_C(0x6a09e667f3bcc908), UINT64_C(0xbb67ae8584caa73b),
    UINT64_C(0x3c6ef372fe94f82b), UINT64_C(0xa54ff53a5f1d36f1),
    UINT64_C(0x510e527fade682d1), UINT64_C(0x9b05688c2b3e6c1f),
    UINT64_C(0x1f83d9abfb41bd6b), UINT64_C(0x5be0cd19137e2179)
};
static const uint8_t sigma[12][16] = {
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15},
    {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3},
    {11, 8,12, 0, 5, 2,15,13,10,14, 3, 6, 7, 1, 9, 4},
    { 7, 9, 3, 1,13,12,11,14, 2, 6, 5,10, 4, 0,15, 8},
    { 9, 0, 5, 7, 2, 4,10,15,14, 1,11,12, 6, 8, 3,13},
    { 2,12, 6,10, 0,11, 8, 3, 4,13, 7, 5,15,14, 1, 9},
    {12, 5, 1,15,14,13, 4,10, 0, 7, 6, 3, 9, 2, 8,11},
    {13,11, 7,14,12, 1, 3, 9, 5, 0,15, 4, 8, 6, 2,10},
    { 6,15,14, 9,11, 3, 0, 8,12, 2,13, 7, 1, 4,10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5,15,11, 9,14, 3,12,13, 0},
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15},
    {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3}
};
static uint64_t load64le(const uint8_t *p)
{
    uint64_t v = 0; unsigned i;
    for (i = 0; i < 8; i++) v |= (uint64_t)p[i] << (8u * i);
    return v;
}
static void store64le(uint8_t *p, uint64_t v)
{
    unsigned i; for (i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8u * i));
}
#define ROR64(x,n) (((x) >> (n)) | ((x) << (64u - (n))))
#define G(v,a,b,c,d,x,y) do { \
    (v)[a] += (v)[b] + (x); (v)[d] = ROR64((v)[d] ^ (v)[a], 32); \
    (v)[c] += (v)[d];       (v)[b] = ROR64((v)[b] ^ (v)[c], 24); \
    (v)[a] += (v)[b] + (y); (v)[d] = ROR64((v)[d] ^ (v)[a], 16); \
    (v)[c] += (v)[d];       (v)[b] = ROR64((v)[b] ^ (v)[c], 63); \
} while (0)
static void compress(uint64_t h[8], const uint8_t block[128],
                     uint64_t t0, uint64_t t1, int last)
{
    uint64_t m[16], v[16]; unsigned i, r;
    for (i = 0; i < 16; i++) m[i] = load64le(block + i * 8u);
    for (i = 0; i < 8; i++) { v[i] = h[i]; v[i + 8] = iv[i]; }
    v[12] ^= t0; v[13] ^= t1; if (last) v[14] = ~v[14];
    for (r = 0; r < 12; r++) {
        const uint8_t *s = sigma[r];
        G(v,0,4,8,12,m[s[0]],m[s[1]]);   G(v,1,5,9,13,m[s[2]],m[s[3]]);
        G(v,2,6,10,14,m[s[4]],m[s[5]]); G(v,3,7,11,15,m[s[6]],m[s[7]]);
        G(v,0,5,10,15,m[s[8]],m[s[9]]); G(v,1,6,11,12,m[s[10]],m[s[11]]);
        G(v,2,7,8,13,m[s[12]],m[s[13]]);G(v,3,4,9,14,m[s[14]],m[s[15]]);
    }
    for (i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
}
static void add_count(uint64_t *lo, uint64_t *hi, uint64_t n)
{
    uint64_t old = *lo; *lo += n; if (*lo < old) ++*hi;
}
int ygg_blake2b512(uint8_t out[64], const uint8_t *message, size_t length,
                   const uint8_t *key, size_t key_length)
{
    uint64_t h[8], t0 = 0, t1 = 0; uint8_t block[128];
    size_t offset = 0, remaining; unsigned i;
    if (out == NULL || (length && message == NULL) ||
        (key_length && key == NULL) || key_length > 64u) return -1;
    memcpy(h, iv, sizeof h);
    h[0] ^= UINT64_C(0x01010040) ^ ((uint64_t)key_length << 8);
    if (key_length) {
        memset(block, 0, sizeof block); memcpy(block, key, key_length);
        add_count(&t0, &t1, 128);
        if (length == 0) { compress(h, block, t0, t1, 1); goto done; }
        compress(h, block, t0, t1, 0);
    }
    while (length - offset > 128u) {
        memcpy(block, message + offset, 128);
        add_count(&t0, &t1, 128); compress(h, block, t0, t1, 0);
        offset += 128;
    }
    remaining = length - offset;
    memset(block, 0, sizeof block);
    if (remaining) memcpy(block, message + offset, remaining);
    add_count(&t0, &t1, (uint64_t)remaining);
    compress(h, block, t0, t1, 1);
done:
    for (i = 0; i < 8; i++) store64le(out + i * 8u, h[i]);
    memset(block, 0, sizeof block); memset(h, 0, sizeof h);
    return 0;
}
#undef G
#undef ROR64
