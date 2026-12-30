/* yggdrasil-c: TLS 1.3 crypto primitives. See tls13_crypto.h. */
#include "yggdrasil/tls13_crypto.h"
#include <stdlib.h>
#include <string.h>

/* ---------------- streaming SHA-256 ---------------- */

static const uint32_t sha_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu,
    0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u,
    0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u,
    0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u,
    0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
    0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u,
    0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u, 0x1e376c08u,
    0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu,
    0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32u - (n))))

static uint32_t ld32be(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void st32be(uint8_t *p, uint32_t x)
{
    p[0] = (uint8_t)(x >> 24);
    p[1] = (uint8_t)(x >> 16);
    p[2] = (uint8_t)(x >> 8);
    p[3] = (uint8_t)x;
}

static void sha256_transform(ygg_tls_sha256_ctx *ctx, const uint8_t block[64])
{
    uint32_t w[64], a, b, c, d, e, f, g, h, t1, t2;
    unsigned i;
    for (i = 0; i < 16; i++)
        w[i] = ld32be(block + 4u * i);
    for (i = 16; i < 64; i++) {
        uint32_t s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = ctx->h[0]; b = ctx->h[1]; c = ctx->h[2]; d = ctx->h[3];
    e = ctx->h[4]; f = ctx->h[5]; g = ctx->h[6]; h = ctx->h[7];
    for (i = 0; i < 64; i++) {
        uint32_t s1 = ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t s0 = ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        t1 = h + s1 + ch + sha_k[i] + w[i];
        t2 = s0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d;
    ctx->h[4] += e; ctx->h[5] += f; ctx->h[6] += g; ctx->h[7] += h;
    memset(w, 0, sizeof w);
}

void ygg_tls_sha256_init(ygg_tls_sha256_ctx *ctx)
{
    static const uint32_t iv[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    memcpy(ctx->h, iv, sizeof iv);
    ctx->total = 0;
}

void ygg_tls_sha256_update(ygg_tls_sha256_ctx *ctx, const uint8_t *data,
                           size_t length)
{
    size_t fill = (size_t)(ctx->total & 63u);
    ctx->total += length;
    if (fill != 0) {
        size_t need = 64u - fill;
        if (length < need) {
            memcpy(ctx->buf + fill, data, length);
            return;
        }
        memcpy(ctx->buf + fill, data, need);
        sha256_transform(ctx, ctx->buf);
        data += need;
        length -= need;
    }
    while (length >= 64u) {
        sha256_transform(ctx, data);
        data += 64u;
        length -= 64u;
    }
    if (length != 0)
        memcpy(ctx->buf, data, length);
}

void ygg_tls_sha256_final(ygg_tls_sha256_ctx *ctx, uint8_t out[32])
{
    uint8_t pad[72];
    size_t fill = (size_t)(ctx->total & 63u);
    uint64_t bits = ctx->total * 8u;
    size_t pad_len = (fill < 56u) ? (56u - fill) : (120u - fill);
    unsigned i;
    memset(pad, 0, sizeof pad);
    pad[0] = 0x80u;
    for (i = 0; i < 8; i++)
        pad[pad_len + i] = (uint8_t)(bits >> (56u - 8u * i));
    ygg_tls_sha256_update(ctx, pad, pad_len + 8u);
    for (i = 0; i < 8; i++)
        st32be(out + 4u * i, ctx->h[i]);
}

void ygg_tls_sha256(uint8_t out[32], const uint8_t *data, size_t length)
{
    ygg_tls_sha256_ctx ctx;
    ygg_tls_sha256_init(&ctx);
    ygg_tls_sha256_update(&ctx, data, length);
    ygg_tls_sha256_final(&ctx, out);
}

/* ---------------- HMAC-SHA256 ---------------- */

void ygg_tls_hmac_sha256(uint8_t out[32], const uint8_t *key, size_t key_length,
                         const uint8_t *msg, size_t msg_length)
{
    uint8_t k[64], inner[32], pad[64];
    ygg_tls_sha256_ctx ctx;
    unsigned i;
    memset(k, 0, sizeof k);
    if (key_length > 64u) {
        ygg_tls_sha256(k, key, key_length);
    } else if (key_length != 0) {
        memcpy(k, key, key_length);
    }
    for (i = 0; i < 64u; i++)
        pad[i] = k[i] ^ 0x36u;
    ygg_tls_sha256_init(&ctx);
    ygg_tls_sha256_update(&ctx, pad, 64u);
    ygg_tls_sha256_update(&ctx, msg, msg_length);
    ygg_tls_sha256_final(&ctx, inner);
    for (i = 0; i < 64u; i++)
        pad[i] = k[i] ^ 0x5cu;
    ygg_tls_sha256_init(&ctx);
    ygg_tls_sha256_update(&ctx, pad, 64u);
    ygg_tls_sha256_update(&ctx, inner, 32u);
    ygg_tls_sha256_final(&ctx, out);
    memset(k, 0, sizeof k);
    memset(inner, 0, sizeof inner);
}

/* ---------------- HKDF-SHA256 ---------------- */

void ygg_tls_hkdf_extract(uint8_t out[32], const uint8_t *salt,
                          size_t salt_length, const uint8_t *ikm,
                          size_t ikm_length)
{
    static const uint8_t zeros[32] = {0};
    if (salt == NULL || salt_length == 0) {
        salt = zeros;
        salt_length = 32u;
    }
    ygg_tls_hmac_sha256(out, salt, salt_length, ikm, ikm_length);
}

void ygg_tls_hkdf_expand(uint8_t *out, size_t out_length, const uint8_t prk[32],
                         const uint8_t *info, size_t info_length)
{
    uint8_t t[32], msg[256 + 32 + 1];
    size_t done = 0;
    uint8_t counter = 1;
    if (info_length > 256u)
        info_length = 256u;
    if (out_length > 255u * 32u)
        out_length = 255u * 32u;
    while (done < out_length) {
        size_t mlen = 0, take;
        if (counter > 1u) {
            memcpy(msg, t, 32u);
            mlen = 32u;
        }
        if (info_length != 0) {
            memcpy(msg + mlen, info, info_length);
            mlen += info_length;
        }
        msg[mlen++] = counter;
        ygg_tls_hmac_sha256(t, prk, 32u, msg, mlen);
        take = out_length - done;
        if (take > 32u)
            take = 32u;
        memcpy(out + done, t, take);
        done += take;
        counter++;
    }
    memset(t, 0, sizeof t);
}

/* ---------------- ChaCha20 (RFC 8439) ---------------- */

#define ROTL32(x, n) (((x) << (n)) | ((x) >> (32u - (n))))

static void chacha_quarter(uint32_t s[16], unsigned a, unsigned b, unsigned c,
                           unsigned d)
{
    s[a] += s[b]; s[d] ^= s[a]; s[d] = ROTL32(s[d], 16);
    s[c] += s[d]; s[b] ^= s[c]; s[b] = ROTL32(s[b], 12);
    s[a] += s[b]; s[d] ^= s[a]; s[d] = ROTL32(s[d], 8);
    s[c] += s[d]; s[b] ^= s[c]; s[b] = ROTL32(s[b], 7);
}

static void chacha20_block(uint8_t out[64], const uint8_t key[32],
                           const uint8_t nonce[12], uint32_t counter)
{
    uint32_t s[16], x[16];
    unsigned i;
    s[0] = 0x61707865u; s[1] = 0x3320646eu; s[2] = 0x79622d32u; s[3] = 0x6b206574u;
    for (i = 0; i < 8; i++)
        s[4 + i] = (uint32_t)key[4u * i] | ((uint32_t)key[4u * i + 1] << 8) |
                   ((uint32_t)key[4u * i + 2] << 16) |
                   ((uint32_t)key[4u * i + 3] << 24);
    s[12] = counter;
    for (i = 0; i < 3; i++)
        s[13 + i] = (uint32_t)nonce[4u * i] | ((uint32_t)nonce[4u * i + 1] << 8) |
                    ((uint32_t)nonce[4u * i + 2] << 16) |
                    ((uint32_t)nonce[4u * i + 3] << 24);
    memcpy(x, s, sizeof x);
    for (i = 0; i < 10; i++) {
        chacha_quarter(x, 0, 4, 8, 12);
        chacha_quarter(x, 1, 5, 9, 13);
        chacha_quarter(x, 2, 6, 10, 14);
        chacha_quarter(x, 3, 7, 11, 15);
        chacha_quarter(x, 0, 5, 10, 15);
        chacha_quarter(x, 1, 6, 11, 12);
        chacha_quarter(x, 2, 7, 8, 13);
        chacha_quarter(x, 3, 4, 9, 14);
    }
    for (i = 0; i < 16; i++) {
        uint32_t v = x[i] + s[i];
        out[4u * i] = (uint8_t)v;
        out[4u * i + 1] = (uint8_t)(v >> 8);
        out[4u * i + 2] = (uint8_t)(v >> 16);
        out[4u * i + 3] = (uint8_t)(v >> 24);
    }
}

void ygg_tls_chacha20_xor(uint8_t *out, const uint8_t *in, size_t length,
                          const uint8_t key[32], const uint8_t nonce[12],
                          uint32_t counter)
{
    uint8_t ks[64];
    size_t off = 0;
    while (off < length) {
        size_t take = length - off;
        size_t i;
        if (take > 64u)
            take = 64u;
        chacha20_block(ks, key, nonce, counter);
        counter++;
        for (i = 0; i < take; i++)
            out[off + i] = in[off + i] ^ ks[i];
        off += take;
    }
    memset(ks, 0, sizeof ks);
}

/* ---------------- Poly1305 (RFC 8439 §2.5, donna 26-bit limbs) ------- */

void ygg_tls_poly1305(uint8_t tag[16], const uint8_t *msg, size_t msg_length,
                      const uint8_t key[32])
{
    uint32_t r0, r1, r2, r3, r4;
    uint32_t s1, s2, s3, s4;
    uint32_t h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0;
    uint64_t t[5];
    uint32_t g0, g1, g2, g3, g4;
    uint32_t c;

    r0 = ((uint32_t)key[0] | ((uint32_t)key[1] << 8) | ((uint32_t)key[2] << 16) |
          ((uint32_t)key[3] << 24)) & 0x3ffffffu;
    r1 = (((uint32_t)key[3] >> 2) | ((uint32_t)key[4] << 6) |
          ((uint32_t)key[5] << 14) | ((uint32_t)key[6] << 22)) & 0x3ffff03u;
    r2 = (((uint32_t)key[6] >> 4) | ((uint32_t)key[7] << 4) |
          ((uint32_t)key[8] << 12) | ((uint32_t)key[9] << 20)) & 0x3ffc0ffu;
    r3 = (((uint32_t)key[9] >> 6) | ((uint32_t)key[10] << 2) |
          ((uint32_t)key[11] << 10) | ((uint32_t)key[12] << 18)) & 0x3f03fffu;
    r4 = (((uint32_t)key[13]) | ((uint32_t)key[14] << 8) |
          ((uint32_t)key[15] << 16)) & 0x00fffffu;
    s1 = r1 * 5u; s2 = r2 * 5u; s3 = r3 * 5u; s4 = r4 * 5u;

    while (msg_length > 0) {
        uint32_t b0, b1, b2, b3, b4;
        size_t take = msg_length >= 16u ? 16u : msg_length;
        uint8_t blk[16];
        memset(blk, 0, sizeof blk);
        memcpy(blk, msg, take);
        if (take == 16u) {
            /* full block: add 2^128 */
            b0 = ((uint32_t)blk[0] | ((uint32_t)blk[1] << 8) |
                  ((uint32_t)blk[2] << 16) | ((uint32_t)blk[3] << 24));
            b1 = ((uint32_t)blk[4] | ((uint32_t)blk[5] << 8) |
                  ((uint32_t)blk[6] << 16) | ((uint32_t)blk[7] << 24));
            b2 = ((uint32_t)blk[8] | ((uint32_t)blk[9] << 8) |
                  ((uint32_t)blk[10] << 16) | ((uint32_t)blk[11] << 24));
            b3 = ((uint32_t)blk[12] | ((uint32_t)blk[13] << 8) |
                  ((uint32_t)blk[14] << 16) | ((uint32_t)blk[15] << 24));
            h0 += b0 & 0x3ffffffu;
            h1 += ((b1 << 6) | (b0 >> 26)) & 0x3ffffffu;
            h2 += ((b2 << 12) | (b1 >> 20)) & 0x3ffffffu;
            h3 += ((b3 << 18) | (b2 >> 14)) & 0x3ffffffu;
            h4 += (b3 >> 8) | (1u << 24);
            (void)b4;
        } else {
            blk[take] = 1u;
            b0 = ((uint32_t)blk[0] | ((uint32_t)blk[1] << 8) |
                  ((uint32_t)blk[2] << 16) | ((uint32_t)blk[3] << 24));
            b1 = ((uint32_t)blk[4] | ((uint32_t)blk[5] << 8) |
                  ((uint32_t)blk[6] << 16) | ((uint32_t)blk[7] << 24));
            b2 = ((uint32_t)blk[8] | ((uint32_t)blk[9] << 8) |
                  ((uint32_t)blk[10] << 16) | ((uint32_t)blk[11] << 24));
            b3 = ((uint32_t)blk[12] | ((uint32_t)blk[13] << 8) |
                  ((uint32_t)blk[14] << 16) | ((uint32_t)blk[15] << 24));
            h0 += b0 & 0x3ffffffu;
            h1 += ((b1 << 6) | (b0 >> 26)) & 0x3ffffffu;
            h2 += ((b2 << 12) | (b1 >> 20)) & 0x3ffffffu;
            h3 += ((b3 << 18) | (b2 >> 14)) & 0x3ffffffu;
            h4 += (b3 >> 8);
        }

        t[0] = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 +
               (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
        t[1] = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 +
               (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
        t[2] = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 +
               (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
        t[3] = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 +
               (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
        t[4] = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 +
               (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

        c = (uint32_t)(t[0] >> 26); h0 = (uint32_t)t[0] & 0x3ffffffu;
        t[1] += c; c = (uint32_t)(t[1] >> 26); h1 = (uint32_t)t[1] & 0x3ffffffu;
        t[2] += c; c = (uint32_t)(t[2] >> 26); h2 = (uint32_t)t[2] & 0x3ffffffu;
        t[3] += c; c = (uint32_t)(t[3] >> 26); h3 = (uint32_t)t[3] & 0x3ffffffu;
        t[4] += c; c = (uint32_t)(t[4] >> 26); h4 = (uint32_t)t[4] & 0x3ffffffu;
        h0 += c * 5u; c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;

        msg += take;
        msg_length -= take;
    }

    c = h1 >> 26; h1 &= 0x3ffffffu;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffffu;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffffu;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffffu;
    h0 += c * 5u; c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;

    g0 = h0 + 5u; c = g0 >> 26; g0 &= 0x3ffffffu;
    g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffffu;
    g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffffu;
    g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffffu;
    g4 = h4 + c - (1u << 26);

    {
        uint32_t mask = (g4 >> 31) - 1u;
        g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask;
        g4 &= mask;
        mask = ~mask;
        h0 = (h0 & mask) | g0;
        h1 = (h1 & mask) | g1;
        h2 = (h2 & mask) | g2;
        h3 = (h3 & mask) | g3;
        h4 = (h4 & mask) | g4;
    }

    h0 = (h0 | (h1 << 26)) & 0xffffffffu;
    h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffffu;
    h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffffu;
    h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffffu;

    {
        uint64_t f;
        f = (uint64_t)h0 + (uint32_t)(key[16] | ((uint32_t)key[17] << 8) |
                                      ((uint32_t)key[18] << 16) |
                                      ((uint32_t)key[19] << 24));
        h0 = (uint32_t)f;
        f = (uint64_t)h1 + (uint32_t)(key[20] | ((uint32_t)key[21] << 8) |
                                      ((uint32_t)key[22] << 16) |
                                      ((uint32_t)key[23] << 24)) + (f >> 32);
        h1 = (uint32_t)f;
        f = (uint64_t)h2 + (uint32_t)(key[24] | ((uint32_t)key[25] << 8) |
                                      ((uint32_t)key[26] << 16) |
                                      ((uint32_t)key[27] << 24)) + (f >> 32);
        h2 = (uint32_t)f;
        f = (uint64_t)h3 + (uint32_t)(key[28] | ((uint32_t)key[29] << 8) |
                                      ((uint32_t)key[30] << 16) |
                                      ((uint32_t)key[31] << 24)) + (f >> 32);
        h3 = (uint32_t)f;
    }
    tag[0] = (uint8_t)h0; tag[1] = (uint8_t)(h0 >> 8);
    tag[2] = (uint8_t)(h0 >> 16); tag[3] = (uint8_t)(h0 >> 24);
    tag[4] = (uint8_t)h1; tag[5] = (uint8_t)(h1 >> 8);
    tag[6] = (uint8_t)(h1 >> 16); tag[7] = (uint8_t)(h1 >> 24);
    tag[8] = (uint8_t)h2; tag[9] = (uint8_t)(h2 >> 8);
    tag[10] = (uint8_t)(h2 >> 16); tag[11] = (uint8_t)(h2 >> 24);
    tag[12] = (uint8_t)h3; tag[13] = (uint8_t)(h3 >> 8);
    tag[14] = (uint8_t)(h3 >> 16); tag[15] = (uint8_t)(h3 >> 24);
}

static int ct_eq(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t d = 0;
    size_t i;
    for (i = 0; i < n; i++)
        d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0u;
}

/* ---------------- ChaCha20-Poly1305 AEAD (RFC 8439 §2.8) ------------- */

static size_t pad16_len(size_t len)
{
    return (16u - (len & 15u)) & 15u;
}

int ygg_tls_chacha20poly1305_encrypt(uint8_t *out, const uint8_t key[32],
                                     const uint8_t nonce[12],
                                     const uint8_t *aad, size_t aad_length,
                                     const uint8_t *pt, size_t pt_length)
{
    uint8_t poly_key[64], tag[16], lens[16];
    uint8_t *mac;
    uint8_t *tmp;
    size_t total, off = 0;
    unsigned i;
    chacha20_block(poly_key, key, nonce, 0);
    ygg_tls_chacha20_xor(out, pt, pt_length, key, nonce, 1);
    mac = out + pt_length;
    total = aad_length + pad16_len(aad_length) + pt_length +
            pad16_len(pt_length) + 16u;
    tmp = (uint8_t *)malloc(total);
    if (tmp == NULL)
        return -1;
    if (aad_length != 0) {
        memcpy(tmp + off, aad, aad_length);
        off += aad_length;
    }
    memset(tmp + off, 0, pad16_len(aad_length));
    off += pad16_len(aad_length);
    if (pt_length != 0) {
        memcpy(tmp + off, out, pt_length);
        off += pt_length;
    }
    memset(tmp + off, 0, pad16_len(pt_length));
    off += pad16_len(pt_length);
    for (i = 0; i < 8u; i++) {
        uint64_t al = aad_length, pl = pt_length;
        lens[i] = (uint8_t)(al >> (8u * i));
        lens[8u + i] = (uint8_t)(pl >> (8u * i));
    }
    memcpy(tmp + off, lens, 16u);
    ygg_tls_poly1305(tag, tmp, off + 16u, poly_key);
    free(tmp);
    memcpy(mac, tag, 16u);
    memset(poly_key, 0, sizeof poly_key);
    return 0;
}

int ygg_tls_chacha20poly1305_decrypt(uint8_t *out, const uint8_t key[32],
                                     const uint8_t nonce[12],
                                     const uint8_t *aad, size_t aad_length,
                                     const uint8_t *ct, size_t ct_length)
{
    uint8_t poly_key[64], tag[16], lens[16];
    uint8_t *tmp;
    size_t pt_length, total, off = 0;
    unsigned i;
    if (ct_length < 16u)
        return -1;
    pt_length = ct_length - 16u;
    chacha20_block(poly_key, key, nonce, 0);
    total = aad_length + pad16_len(aad_length) + pt_length +
            pad16_len(pt_length) + 16u;
    tmp = (uint8_t *)malloc(total);
    if (tmp == NULL)
        return -1;
    if (aad_length != 0) {
        memcpy(tmp + off, aad, aad_length);
        off += aad_length;
    }
    memset(tmp + off, 0, pad16_len(aad_length));
    off += pad16_len(aad_length);
    if (pt_length != 0) {
        memcpy(tmp + off, ct, pt_length);
        off += pt_length;
    }
    memset(tmp + off, 0, pad16_len(pt_length));
    off += pad16_len(pt_length);
    for (i = 0; i < 8u; i++) {
        uint64_t al = aad_length, pl = pt_length;
        lens[i] = (uint8_t)(al >> (8u * i));
        lens[8u + i] = (uint8_t)(pl >> (8u * i));
    }
    memcpy(tmp + off, lens, 16u);
    ygg_tls_poly1305(tag, tmp, off + 16u, poly_key);
    free(tmp);
    if (!ct_eq(tag, ct + pt_length, 16u)) {
        memset(poly_key, 0, sizeof poly_key);
        return -1;
    }
    ygg_tls_chacha20_xor(out, ct, pt_length, key, nonce, 1);
    memset(poly_key, 0, sizeof poly_key);
    return 0;
}

/* ---------------- AES-128 (encrypt only) ---------------- */

static const uint8_t aes_sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t aes_rcon[11] = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

static void aes128_expand(uint8_t rk[176], const uint8_t key[16])
{
    unsigned i;
    memcpy(rk, key, 16);
    for (i = 4; i < 44; i++) {
        uint8_t t[4];
        memcpy(t, rk + 4u * (i - 1u), 4);
        if ((i & 3u) == 0u) {
            uint8_t tmp = t[0];
            t[0] = (uint8_t)(aes_sbox[t[1]] ^ aes_rcon[i >> 2]);
            t[1] = aes_sbox[t[2]];
            t[2] = aes_sbox[t[3]];
            t[3] = aes_sbox[tmp];
        }
        rk[4u * i + 0] = (uint8_t)(rk[4u * (i - 4u) + 0] ^ t[0]);
        rk[4u * i + 1] = (uint8_t)(rk[4u * (i - 4u) + 1] ^ t[1]);
        rk[4u * i + 2] = (uint8_t)(rk[4u * (i - 4u) + 2] ^ t[2]);
        rk[4u * i + 3] = (uint8_t)(rk[4u * (i - 4u) + 3] ^ t[3]);
    }
}

static uint8_t xtime(uint8_t x)
{
    return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1bu));
}

static void aes128_encrypt_rk(uint8_t out[16], const uint8_t rk[176],
                              const uint8_t in[16])
{
    uint8_t s[16];
    unsigned round, i;
    memcpy(s, in, 16);
    for (i = 0; i < 16u; i++)
        s[i] ^= rk[i];
    for (round = 1; round <= 10u; round++) {
        uint8_t t[16];
        for (i = 0; i < 16u; i++)
            t[i] = aes_sbox[s[i]];
        {
            uint8_t u;
            u = t[1]; t[1] = t[5]; t[5] = t[9]; t[9] = t[13]; t[13] = u;
            u = t[2]; t[2] = t[10]; t[10] = u;
            u = t[6]; t[6] = t[14]; t[14] = u;
            u = t[15]; t[15] = t[11]; t[11] = t[7]; t[7] = t[3]; t[3] = u;
        }
        if (round != 10u) {
            for (i = 0; i < 4u; i++) {
                uint8_t *c = t + 4u * i;
                uint8_t a0 = c[0], a1 = c[1], a2 = c[2], a3 = c[3];
                uint8_t r = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                c[0] ^= r ^ xtime((uint8_t)(a0 ^ a1));
                c[1] ^= r ^ xtime((uint8_t)(a1 ^ a2));
                c[2] ^= r ^ xtime((uint8_t)(a2 ^ a3));
                c[3] ^= r ^ xtime((uint8_t)(a3 ^ a0));
            }
        }
        for (i = 0; i < 16u; i++)
            s[i] = (uint8_t)(t[i] ^ rk[16u * round + i]);
    }
    memcpy(out, s, 16);
}

int ygg_tls_aes128_ecb_block(uint8_t out[16], const uint8_t key[16],
                             const uint8_t in[16])
{
    uint8_t rk[176];
    aes128_expand(rk, key);
    aes128_encrypt_rk(out, rk, in);
    memset(rk, 0, sizeof rk);
    return 0;
}

static void gf_mult(uint8_t x[16], const uint8_t y[16])
{
    uint8_t z[16] = {0}, v[16];
    int i;
    memcpy(v, y, 16);
    for (i = 0; i < 128; i++) {
        if ((x[i >> 3] >> (7 - (i & 7))) & 1u) {
            unsigned j;
            for (j = 0; j < 16u; j++)
                z[j] ^= v[j];
        }
        {
            uint8_t lsb = (uint8_t)(v[15] & 1u);
            unsigned j;
            for (j = 15; j > 0; j--)
                v[j] = (uint8_t)((v[j] >> 1) | (v[j - 1] << 7));
            v[0] >>= 1;
            if (lsb)
                v[0] ^= 0xe1u;
        }
    }
    memcpy(x, z, 16);
}

static void ghash_update(uint8_t y[16], const uint8_t h[16], const uint8_t *data,
                         size_t length)
{
    while (length >= 16u) {
        unsigned i;
        for (i = 0; i < 16u; i++)
            y[i] ^= data[i];
        gf_mult(y, h);
        data += 16u;
        length -= 16u;
    }
    if (length != 0) {
        uint8_t last[16];
        unsigned i;
        memset(last, 0, 16);
        memcpy(last, data, length);
        for (i = 0; i < 16u; i++)
            y[i] ^= last[i];
        gf_mult(y, h);
    }
}

static void gcm_derive(uint8_t j0[16], uint8_t s[16], const uint8_t rk[176],
                       const uint8_t nonce[12], const uint8_t *aad,
                       size_t aad_length, const uint8_t *ct, size_t ct_length)
{
    uint8_t h[16], y[16], lenblk[16], zero[16];
    unsigned i;
    uint64_t al = (uint64_t)aad_length * 8u, cl = (uint64_t)ct_length * 8u;
    memset(zero, 0, 16);
    aes128_encrypt_rk(h, rk, zero); /* H = E(0) */
    memcpy(j0, nonce, 12);
    j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
    memset(y, 0, 16);
    ghash_update(y, h, aad, aad_length);
    ghash_update(y, h, ct, ct_length);
    for (i = 0; i < 8u; i++) {
        lenblk[i] = (uint8_t)(al >> (56u - 8u * i));
        lenblk[8u + i] = (uint8_t)(cl >> (56u - 8u * i));
    }
    ghash_update(y, h, lenblk, 16u);
    memcpy(s, y, 16);
}

static void gcm_ctr32_inc(uint8_t ctr[16])
{
    unsigned i;
    for (i = 16; i > 12u; i--) {
        if (++ctr[i - 1] != 0u)
            break;
    }
}

int ygg_tls_aes128gcm_encrypt(uint8_t *out, const uint8_t key[16],
                              const uint8_t nonce[12], const uint8_t *aad,
                              size_t aad_length, const uint8_t *pt,
                              size_t pt_length)
{
    uint8_t rk[176], j0[16], s[16], ctr[16], ks[16];
    size_t off = 0;
    aes128_expand(rk, key);
    memcpy(ctr, nonce, 12);
    ctr[12] = 0; ctr[13] = 0; ctr[14] = 0; ctr[15] = 1;
    while (off < pt_length) {
        size_t take = pt_length - off;
        size_t i;
        if (take > 16u)
            take = 16u;
        gcm_ctr32_inc(ctr);
        aes128_encrypt_rk(ks, rk, ctr);
        for (i = 0; i < take; i++)
            out[off + i] = (uint8_t)(pt[off + i] ^ ks[i]);
        off += take;
    }
    gcm_derive(j0, s, rk, nonce, aad, aad_length, out, pt_length);
    aes128_encrypt_rk(ks, rk, j0);
    {
        unsigned i;
        for (i = 0; i < 16u; i++)
            out[pt_length + i] = (uint8_t)(s[i] ^ ks[i]);
    }
    memset(rk, 0, sizeof rk);
    memset(ks, 0, sizeof ks);
    return 0;
}

int ygg_tls_aes128gcm_decrypt(uint8_t *out, const uint8_t key[16],
                              const uint8_t nonce[12], const uint8_t *aad,
                              size_t aad_length, const uint8_t *ct,
                              size_t ct_length)
{
    uint8_t rk[176], j0[16], s[16], tag[16];
    size_t pt_length;
    if (ct_length < 16u)
        return -1;
    pt_length = ct_length - 16u;
    aes128_expand(rk, key);
    gcm_derive(j0, s, rk, nonce, aad, aad_length, ct, pt_length);
    aes128_encrypt_rk(tag, rk, j0);
    {
        unsigned i;
        for (i = 0; i < 16u; i++)
            tag[i] ^= s[i];
    }
    if (!ct_eq(tag, ct + pt_length, 16u)) {
        memset(rk, 0, sizeof rk);
        return -1;
    }
    {
        uint8_t ctr[16], ks[16];
        size_t off = 0;
        memcpy(ctr, nonce, 12);
        ctr[12] = 0; ctr[13] = 0; ctr[14] = 0; ctr[15] = 1;
        while (off < pt_length) {
            size_t take = pt_length - off;
            size_t i;
            if (take > 16u)
                take = 16u;
            gcm_ctr32_inc(ctr);
            aes128_encrypt_rk(ks, rk, ctr);
            for (i = 0; i < take; i++)
                out[off + i] = (uint8_t)(ct[off + i] ^ ks[i]);
            off += take;
        }
    }
    memset(rk, 0, sizeof rk);
    return 0;
}

/* ========================================================================
 * TLS 1.2 additions (F-18): SHA-1/SHA-384/SHA-512, HMAC dispatch,
 * generic AES (encrypt/decrypt, 128-256-bit keys) + AES-GCM for both key
 * sizes, and a small fixed-capacity bignum with NIST P-256/P-384/P-521
 * ECDH/ECDSA and RSA PKCS#1 v1.5 / PSS verification. Everything here is
 * handshake-time only; the bignum uses bitwise long division (slow but
 * simple and obviously correct — 4096-bit RSA and P-521 scalar
 * multiplication both complete well inside a handshake deadline).
 * ====================================================================== */

/* ---------------- SHA-1 ---------------- */

typedef struct {
    uint32_t h[5];
    uint8_t buf[64];
    uint64_t total;
    size_t buflen;
} ygg_tls_sha1_ctx;

static void ygg_tls_sha1_init(ygg_tls_sha1_ctx *ctx)
{
    ctx->h[0] = 0x67452301u;
    ctx->h[1] = 0xefcdab89u;
    ctx->h[2] = 0x98badcfeu;
    ctx->h[3] = 0x10325476u;
    ctx->h[4] = 0xc3d2e1f0u;
    ctx->total = 0;
    ctx->buflen = 0;
}

static void ygg_tls_sha1_block(ygg_tls_sha1_ctx *ctx, const uint8_t block[64])
{
    uint32_t w[80];
    uint32_t a, b, c, d, e, f, k;
    unsigned i;
    for (i = 0; i < 16u; i++)
        w[i] = ld32be(block + 4u * i);
    for (i = 16u; i < 80u; i++) {
        uint32_t x = w[i - 3u] ^ w[i - 8u] ^ w[i - 14u] ^ w[i - 16u];
        w[i] = (x << 1) | (x >> 31);
    }
    a = ctx->h[0]; b = ctx->h[1]; c = ctx->h[2]; d = ctx->h[3]; e = ctx->h[4];
    for (i = 0; i < 80u; i++) {
        uint32_t temp;
        if (i < 20u) {
            f = (b & c) | (~b & d);
            k = 0x5a827999u;
        } else if (i < 40u) {
            f = b ^ c ^ d;
            k = 0x6ed9eba1u;
        } else if (i < 60u) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8f1bbcdcu;
        } else {
            f = b ^ c ^ d;
            k = 0xca62c1d6u;
        }
        temp = ((a << 5) | (a >> 27)) + f + e + k + w[i];
        e = d; d = c;
        c = (b << 30) | (b >> 2);
        b = a; a = temp;
    }
    ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d;
    ctx->h[4] += e;
}

static void ygg_tls_sha1_update(ygg_tls_sha1_ctx *ctx, const uint8_t *data,
                                size_t length)
{
    ctx->total += length;
    while (length != 0u) {
        size_t take = 64u - ctx->buflen;
        if (take > length)
            take = length;
        memcpy(ctx->buf + ctx->buflen, data, take);
        ctx->buflen += take;
        data += take;
        length -= take;
        if (ctx->buflen == 64u) {
            ygg_tls_sha1_block(ctx, ctx->buf);
            ctx->buflen = 0;
        }
    }
}

static void ygg_tls_sha1_final(ygg_tls_sha1_ctx *ctx, uint8_t out[20])
{
    uint64_t bits = ctx->total * 8u;
    uint8_t pad = 0x80u;
    uint8_t zero = 0;
    unsigned i;
    ygg_tls_sha1_update(ctx, &pad, 1);
    while (ctx->buflen != 56u)
        ygg_tls_sha1_update(ctx, &zero, 1);
    for (i = 0; i < 8u; i++) {
        uint8_t b = (uint8_t)(bits >> (56u - 8u * i));
        ygg_tls_sha1_update(ctx, &b, 1);
    }
    for (i = 0; i < 5u; i++)
        st32be(out + 4u * i, ctx->h[i]);
}

/* ---------------- SHA-512 / SHA-384 ---------------- */

typedef struct {
    uint64_t h[8];
    uint8_t buf[128];
    uint64_t total;
    size_t buflen;
} ygg_tls_sha512_ctx;

static const uint64_t ygg_tls_sha512_k[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

static const uint64_t ygg_tls_sha512_h0[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
};

static const uint64_t ygg_tls_sha384_h0[8] = {
    0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL,
    0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
    0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL,
    0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL,
};

static void ygg_tls_sha512_block(ygg_tls_sha512_ctx *ctx,
                                 const uint8_t block[128])
{
    uint64_t w[80];
    unsigned i;
    for (i = 0; i < 16u; i++) {
        uint64_t v = 0;
        unsigned j;
        for (j = 0; j < 8u; j++)
            v = (v << 8) | block[8u * i + j];
        w[i] = v;
    }
    for (i = 16u; i < 80u; i++) {
        uint64_t x = w[i - 15u], y = w[i - 2u];
        uint64_t s1 = ((x >> 1) | (x << 63)) ^ ((x >> 8) | (x << 56)) ^
                      (x >> 7);
        uint64_t s2 = ((y >> 19) | (y << 45)) ^ ((y >> 61) | (y << 3)) ^
                      (y >> 6);
        w[i] = w[i - 16u] + s1 + w[i - 7u] + s2;
    }
    {
        uint64_t a = ctx->h[0], b = ctx->h[1], c = ctx->h[2], d = ctx->h[3];
        uint64_t e = ctx->h[4], f = ctx->h[5], g = ctx->h[6], h = ctx->h[7];
        for (i = 0; i < 80u; i++) {
            uint64_t s1 = ((e >> 14) | (e << 50)) ^ ((e >> 18) | (e << 46)) ^
                          ((e >> 41) | (e << 23));
            uint64_t ch = (e & f) ^ (~e & g);
            uint64_t t1 = h + s1 + ch + ygg_tls_sha512_k[i] + w[i];
            uint64_t s0 = ((a >> 28) | (a << 36)) ^ ((a >> 34) | (a << 30)) ^
                          ((a >> 39) | (a << 25));
            uint64_t mj = (a & b) ^ (a & c) ^ (b & c);
            uint64_t t2 = s0 + mj;
            h = g; g = f; f = e;
            e = d + t1;
            d = c; c = b; b = a;
            a = t1 + t2;
        }
        ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d;
        ctx->h[4] += e; ctx->h[5] += f; ctx->h[6] += g; ctx->h[7] += h;
    }
}

static void ygg_tls_sha512_update(ygg_tls_sha512_ctx *ctx, const uint8_t *data,
                                  size_t length)
{
    ctx->total += length;
    while (length != 0u) {
        size_t take = 128u - ctx->buflen;
        if (take > length)
            take = length;
        memcpy(ctx->buf + ctx->buflen, data, take);
        ctx->buflen += take;
        data += take;
        length -= take;
        if (ctx->buflen == 128u) {
            ygg_tls_sha512_block(ctx, ctx->buf);
            ctx->buflen = 0;
        }
    }
}

static void ygg_tls_sha512_finalize(ygg_tls_sha512_ctx *ctx, uint8_t *out,
                                    size_t outlen)
{
    uint64_t bits = ctx->total * 8u;
    uint8_t pad = 0x80u;
    uint8_t zero = 0;
    unsigned i;
    ygg_tls_sha512_update(ctx, &pad, 1);
    while (ctx->buflen != 112u)
        ygg_tls_sha512_update(ctx, &zero, 1);
    for (i = 0; i < 8u; i++) {
        uint8_t b = 0;
        ygg_tls_sha512_update(ctx, &b, 1);
    }
    for (i = 0; i < 8u; i++) {
        uint8_t b = (uint8_t)(bits >> (56u - 8u * i));
        ygg_tls_sha512_update(ctx, &b, 1);
    }
    for (i = 0; i < outlen; i++)
        out[i] = (uint8_t)(ctx->h[i >> 3] >> (56u - 8u * (i & 7u)));
}

static void ygg_tls_sha512_init(ygg_tls_sha512_ctx *ctx)
{
    memcpy(ctx->h, ygg_tls_sha512_h0, sizeof ctx->h);
    ctx->total = 0;
    ctx->buflen = 0;
}

static void ygg_tls_sha384_init(ygg_tls_sha512_ctx *ctx)
{
    memcpy(ctx->h, ygg_tls_sha384_h0, sizeof ctx->h);
    ctx->total = 0;
    ctx->buflen = 0;
}

/* ---------------- generic hash wrappers ---------------- */

size_t ygg_tls_hash_len(int hash_id)
{
    switch (hash_id) {
    case YGG_TLS_HASH_SHA1: return 20u;
    case YGG_TLS_HASH_SHA256: return 32u;
    case YGG_TLS_HASH_SHA384: return 48u;
    case YGG_TLS_HASH_SHA512: return 64u;
    default: return 0;
    }
}

static void ygg_tls_hash_stream_init(int hash_id, void *ctx)
{
    switch (hash_id) {
    case YGG_TLS_HASH_SHA1:
        ygg_tls_sha1_init((ygg_tls_sha1_ctx *)ctx);
        break;
    case YGG_TLS_HASH_SHA256:
        ygg_tls_sha256_init((ygg_tls_sha256_ctx *)ctx);
        break;
    case YGG_TLS_HASH_SHA384:
        ygg_tls_sha384_init((ygg_tls_sha512_ctx *)ctx);
        break;
    default:
        ygg_tls_sha512_init((ygg_tls_sha512_ctx *)ctx);
        break;
    }
}

static void ygg_tls_hash_stream_update(int hash_id, void *ctx,
                                       const uint8_t *data, size_t length)
{
    switch (hash_id) {
    case YGG_TLS_HASH_SHA1:
        ygg_tls_sha1_update((ygg_tls_sha1_ctx *)ctx, data, length);
        break;
    case YGG_TLS_HASH_SHA256:
        ygg_tls_sha256_update((ygg_tls_sha256_ctx *)ctx, data, length);
        break;
    case YGG_TLS_HASH_SHA384:
        ygg_tls_sha512_update((ygg_tls_sha512_ctx *)ctx, data, length);
        break;
    default:
        ygg_tls_sha512_update((ygg_tls_sha512_ctx *)ctx, data, length);
        break;
    }
}

static void ygg_tls_hash_stream_final(int hash_id, void *ctx, uint8_t *out)
{
    switch (hash_id) {
    case YGG_TLS_HASH_SHA1:
        ygg_tls_sha1_final((ygg_tls_sha1_ctx *)ctx, out);
        break;
    case YGG_TLS_HASH_SHA256:
        ygg_tls_sha256_final((ygg_tls_sha256_ctx *)ctx, out);
        break;
    case YGG_TLS_HASH_SHA384:
        ygg_tls_sha512_finalize((ygg_tls_sha512_ctx *)ctx, out, 48u);
        break;
    default:
        ygg_tls_sha512_finalize((ygg_tls_sha512_ctx *)ctx, out, 64u);
        break;
    }
}

int ygg_tls_hash(int hash_id, uint8_t *out, const uint8_t *data, size_t length)
{
    union {
        ygg_tls_sha1_ctx s1;
        ygg_tls_sha256_ctx s256;
        ygg_tls_sha512_ctx s512;
    } ctx;
    if (out == NULL || ygg_tls_hash_len(hash_id) == 0u)
        return -1;
    ygg_tls_hash_stream_init(hash_id, &ctx);
    if (length != 0u) {
        if (data == NULL)
            return -1;
        ygg_tls_hash_stream_update(hash_id, &ctx, data, length);
    }
    ygg_tls_hash_stream_final(hash_id, &ctx, out);
    return 0;
}

void ygg_tls_hmac(int hash_id, uint8_t *out, const uint8_t *key, size_t key_len,
                  const uint8_t *msg, size_t msg_len)
{
    size_t block_len = hash_id == YGG_TLS_HASH_SHA384 ||
                       hash_id == YGG_TLS_HASH_SHA512 ? 128u : 64u;
    size_t hlen = ygg_tls_hash_len(hash_id);
    uint8_t kblock[128];
    uint8_t pad[128];
    union {
        ygg_tls_sha1_ctx s1;
        ygg_tls_sha256_ctx s256;
        ygg_tls_sha512_ctx s512;
    } ctx;
    uint8_t inner[64];
    unsigned i;
    memset(kblock, 0, sizeof kblock);
    if (key_len > block_len) {
        uint8_t hashed[64];
        (void)ygg_tls_hash(hash_id, hashed, key, key_len);
        memcpy(kblock, hashed, hlen);
    } else if (key_len != 0u) {
        memcpy(kblock, key, key_len);
    }
    for (i = 0; i < block_len; i++)
        pad[i] = (uint8_t)(kblock[i] ^ 0x36u);
    ygg_tls_hash_stream_init(hash_id, &ctx);
    ygg_tls_hash_stream_update(hash_id, &ctx, pad, block_len);
    if (msg_len != 0u)
        ygg_tls_hash_stream_update(hash_id, &ctx, msg, msg_len);
    ygg_tls_hash_stream_final(hash_id, &ctx, inner);
    for (i = 0; i < block_len; i++)
        pad[i] = (uint8_t)(kblock[i] ^ 0x5cu);
    ygg_tls_hash_stream_init(hash_id, &ctx);
    ygg_tls_hash_stream_update(hash_id, &ctx, pad, block_len);
    ygg_tls_hash_stream_update(hash_id, &ctx, inner, hlen);
    ygg_tls_hash_stream_final(hash_id, &ctx, out);
    memset(kblock, 0, sizeof kblock);
    memset(pad, 0, sizeof pad);
}

/* ---------------- AES generic (128/192/256) ---------------- */

static const uint8_t ygg_tls_aes_inv_sbox[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,
    0x81,0xf3,0xd7,0xfb,0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,
    0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,0x54,0x7b,0x94,0x32,
    0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,
    0x6d,0x8b,0xd1,0x25,0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,
    0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,0x6c,0x70,0x48,0x50,
    0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,
    0xb8,0xb3,0x45,0x06,0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,
    0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,0x3a,0x91,0x11,0x41,
    0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,
    0x1c,0x75,0xdf,0x6e,0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,
    0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,0xfc,0x56,0x3e,0x4b,
    0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,
    0x27,0x80,0xec,0x5f,0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,
    0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,0xa0,0xe0,0x3b,0x4d,
    0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,
    0x55,0x21,0x0c,0x7d,
};

static int ygg_tls_aes_expand(uint8_t rk[240], const uint8_t *key,
                              size_t key_len)
{
    unsigned nk, rounds, words, i;
    uint8_t rcon = 1;
    if (key_len == 16u) {
        nk = 4; rounds = 10;
    } else if (key_len == 24u) {
        nk = 6; rounds = 12;
    } else if (key_len == 32u) {
        nk = 8; rounds = 14;
    } else {
        return -1;
    }
    words = 4u * (rounds + 1u);
    memcpy(rk, key, key_len);
    for (i = nk; i < words; i++) {
        uint8_t t[4];
        unsigned j;
        memcpy(t, rk + 4u * (i - 1u), 4);
        if ((i % nk) == 0u) {
            uint8_t tmp = t[0];
            t[0] = (uint8_t)(aes_sbox[t[1]] ^ rcon);
            t[1] = aes_sbox[t[2]];
            t[2] = aes_sbox[t[3]];
            t[3] = aes_sbox[tmp];
            rcon = xtime(rcon);
        } else if (nk > 6u && (i % nk) == 4u) {
            for (j = 0; j < 4u; j++)
                t[j] = aes_sbox[t[j]];
        }
        for (j = 0; j < 4u; j++)
            rk[4u * i + j] = (uint8_t)(rk[4u * (i - nk) + j] ^ t[j]);
    }
    return (int)rounds;
}

static void ygg_tls_aes_encrypt_rk(uint8_t out[16], const uint8_t rk[240],
                                   int rounds, const uint8_t in[16])
{
    uint8_t s[16];
    unsigned round, i;
    memcpy(s, in, 16);
    for (i = 0; i < 16u; i++)
        s[i] ^= rk[i];
    for (round = 1; round <= (unsigned)rounds; round++) {
        uint8_t t[16];
        for (i = 0; i < 16u; i++)
            t[i] = aes_sbox[s[i]];
        {
            uint8_t u[16];
            unsigned r, c;
            memcpy(u, t, 16);
            for (r = 0; r < 4u; r++)
                for (c = 0; c < 4u; c++)
                    t[r + 4u * c] = u[r + 4u * ((c + r) & 3u)];
        }
        if (round != (unsigned)rounds) {
            for (i = 0; i < 4u; i++) {
                uint8_t *c = t + 4u * i;
                uint8_t a0 = c[0], a1 = c[1], a2 = c[2], a3 = c[3];
                uint8_t r = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                c[0] ^= r ^ xtime((uint8_t)(a0 ^ a1));
                c[1] ^= r ^ xtime((uint8_t)(a1 ^ a2));
                c[2] ^= r ^ xtime((uint8_t)(a2 ^ a3));
                c[3] ^= r ^ xtime((uint8_t)(a3 ^ a0));
            }
        }
        for (i = 0; i < 16u; i++)
            s[i] = (uint8_t)(t[i] ^ rk[16u * round + i]);
    }
    memcpy(out, s, 16);
}

static uint8_t ygg_tls_gf8_mul(uint8_t a, uint8_t b)
{
    uint8_t r = 0;
    while (b != 0u) {
        if ((b & 1u) != 0u)
            r ^= a;
        a = xtime(a);
        b >>= 1;
    }
    return r;
}

static void ygg_tls_aes_decrypt_rk(uint8_t out[16], const uint8_t rk[240],
                                   int rounds, const uint8_t in[16])
{
    uint8_t s[16];
    unsigned round, i;
    memcpy(s, in, 16);
    for (i = 0; i < 16u; i++)
        s[i] ^= rk[16u * (unsigned)rounds + i];
    for (round = (unsigned)rounds - 1u; round >= 1u; round--) {
        uint8_t t[16];
        {
            uint8_t u[16];
            unsigned r, c;
            memcpy(u, s, 16);
            for (r = 0; r < 4u; r++)
                for (c = 0; c < 4u; c++)
                    t[r + 4u * c] = u[r + 4u * ((c + 4u - r) & 3u)];
        }
        for (i = 0; i < 16u; i++)
            t[i] = (uint8_t)(ygg_tls_aes_inv_sbox[t[i]] ^ rk[16u * round + i]);
        for (i = 0; i < 4u; i++) {
            uint8_t *c = t + 4u * i;
            uint8_t a0 = c[0], a1 = c[1], a2 = c[2], a3 = c[3];
            c[0] = (uint8_t)(ygg_tls_gf8_mul(a0, 14u) ^
                              ygg_tls_gf8_mul(a1, 11u) ^
                              ygg_tls_gf8_mul(a2, 13u) ^
                              ygg_tls_gf8_mul(a3, 9u));
            c[1] = (uint8_t)(ygg_tls_gf8_mul(a0, 9u) ^
                              ygg_tls_gf8_mul(a1, 14u) ^
                              ygg_tls_gf8_mul(a2, 11u) ^
                              ygg_tls_gf8_mul(a3, 13u));
            c[2] = (uint8_t)(ygg_tls_gf8_mul(a0, 13u) ^
                              ygg_tls_gf8_mul(a1, 9u) ^
                              ygg_tls_gf8_mul(a2, 14u) ^
                              ygg_tls_gf8_mul(a3, 11u));
            c[3] = (uint8_t)(ygg_tls_gf8_mul(a0, 11u) ^
                              ygg_tls_gf8_mul(a1, 13u) ^
                              ygg_tls_gf8_mul(a2, 9u) ^
                              ygg_tls_gf8_mul(a3, 14u));
        }
        memcpy(s, t, 16);
        if (round == 1u)
            break;
    }
    {
        uint8_t t[16];
        uint8_t u[16];
        unsigned r, c;
        memcpy(u, s, 16);
        for (r = 0; r < 4u; r++)
            for (c = 0; c < 4u; c++)
                t[r + 4u * c] = u[r + 4u * ((c + 4u - r) & 3u)];
        for (i = 0; i < 16u; i++)
            out[i] = (uint8_t)(ygg_tls_aes_inv_sbox[t[i]] ^ rk[i]);
    }
}

int ygg_tls_aes_ecb_encrypt_block(uint8_t out[16], const uint8_t *key,
                                  size_t key_len, const uint8_t in[16])
{
    uint8_t rk[240];
    int rounds = ygg_tls_aes_expand(rk, key, key_len);
    if (rounds < 0)
        return -1;
    ygg_tls_aes_encrypt_rk(out, rk, rounds, in);
    memset(rk, 0, sizeof rk);
    return 0;
}

int ygg_tls_aes_ecb_decrypt_block(uint8_t out[16], const uint8_t *key,
                                  size_t key_len, const uint8_t in[16])
{
    uint8_t rk[240];
    int rounds = ygg_tls_aes_expand(rk, key, key_len);
    if (rounds < 0)
        return -1;
    ygg_tls_aes_decrypt_rk(out, rk, rounds, in);
    memset(rk, 0, sizeof rk);
    return 0;
}

static void ygg_tls_gcm_derive_g(uint8_t j0[16], uint8_t s[16],
                                 const uint8_t rk[240], int rounds,
                                 const uint8_t nonce[12], const uint8_t *aad,
                                 size_t aad_length, const uint8_t *ct,
                                 size_t ct_length)
{
    uint8_t h[16], y[16], lenblk[16], zero[16];
    unsigned i;
    uint64_t al = (uint64_t)aad_length * 8u, cl = (uint64_t)ct_length * 8u;
    memset(zero, 0, 16);
    ygg_tls_aes_encrypt_rk(h, rk, rounds, zero);
    memcpy(j0, nonce, 12);
    j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
    memset(y, 0, 16);
    ghash_update(y, h, aad, aad_length);
    ghash_update(y, h, ct, ct_length);
    for (i = 0; i < 8u; i++) {
        lenblk[i] = (uint8_t)(al >> (56u - 8u * i));
        lenblk[8u + i] = (uint8_t)(cl >> (56u - 8u * i));
    }
    ghash_update(y, h, lenblk, 16u);
    memcpy(s, y, 16);
}

int ygg_tls_aesgcm_encrypt(uint8_t *out, const uint8_t *key, size_t key_len,
                           const uint8_t nonce[12], const uint8_t *aad,
                           size_t aad_length, const uint8_t *pt,
                           size_t pt_length)
{
    uint8_t rk[240], j0[16], s[16], ctr[16], ks[16];
    size_t off = 0;
    int rounds = ygg_tls_aes_expand(rk, key, key_len);
    if (rounds < 0)
        return -1;
    memcpy(ctr, nonce, 12);
    ctr[12] = 0; ctr[13] = 0; ctr[14] = 0; ctr[15] = 1;
    while (off < pt_length) {
        size_t take = pt_length - off;
        size_t i;
        if (take > 16u)
            take = 16u;
        gcm_ctr32_inc(ctr);
        ygg_tls_aes_encrypt_rk(ks, rk, rounds, ctr);
        for (i = 0; i < take; i++)
            out[off + i] = (uint8_t)(pt[off + i] ^ ks[i]);
        off += take;
    }
    ygg_tls_gcm_derive_g(j0, s, rk, rounds, nonce, aad, aad_length, out,
                         pt_length);
    ygg_tls_aes_encrypt_rk(ks, rk, rounds, j0);
    {
        unsigned i;
        for (i = 0; i < 16u; i++)
            out[pt_length + i] = (uint8_t)(s[i] ^ ks[i]);
    }
    memset(rk, 0, sizeof rk);
    memset(ks, 0, sizeof ks);
    return 0;
}

int ygg_tls_aesgcm_decrypt(uint8_t *out, const uint8_t *key, size_t key_len,
                           const uint8_t nonce[12], const uint8_t *aad,
                           size_t aad_length, const uint8_t *ct,
                           size_t ct_length)
{
    uint8_t rk[240], j0[16], s[16], tag[16];
    size_t pt_length;
    int rounds;
    if (ct_length < 16u)
        return -1;
    pt_length = ct_length - 16u;
    rounds = ygg_tls_aes_expand(rk, key, key_len);
    if (rounds < 0)
        return -1;
    ygg_tls_gcm_derive_g(j0, s, rk, rounds, nonce, aad, aad_length, ct,
                         pt_length);
    ygg_tls_aes_encrypt_rk(tag, rk, rounds, j0);
    {
        unsigned i;
        for (i = 0; i < 16u; i++)
            tag[i] ^= s[i];
    }
    if (!ct_eq(tag, ct + pt_length, 16u)) {
        memset(rk, 0, sizeof rk);
        return -1;
    }
    {
        uint8_t ctr[16], ks[16];
        size_t off = 0;
        memcpy(ctr, nonce, 12);
        ctr[12] = 0; ctr[13] = 0; ctr[14] = 0; ctr[15] = 1;
        while (off < pt_length) {
            size_t take = pt_length - off;
            size_t i;
            if (take > 16u)
                take = 16u;
            gcm_ctr32_inc(ctr);
            ygg_tls_aes_encrypt_rk(ks, rk, rounds, ctr);
            for (i = 0; i < take; i++)
                out[off + i] = (uint8_t)(ct[off + i] ^ ks[i]);
            off += take;
        }
    }
    memset(rk, 0, sizeof rk);
    return 0;
}

/* ---------------- bignum (fixed capacity, little-endian limbs) ---------------- */

#define YGG_TLS_BN_LIMBS 72

typedef struct {
    uint64_t w[YGG_TLS_BN_LIMBS];
    int n;
} ygg_tls_bn;

static void ygg_tls_bn_zero(ygg_tls_bn *a)
{
    memset(a->w, 0, sizeof a->w);
    a->n = 1;
}

static void ygg_tls_bn_norm(ygg_tls_bn *a)
{
    while (a->n > 1 && a->w[a->n - 1] == 0u)
        a->n--;
}

static int ygg_tls_bn_is_zero(const ygg_tls_bn *a)
{
    return a->n == 1 && a->w[0] == 0u;
}

static int ygg_tls_bn_bitlen(const ygg_tls_bn *a)
{
    int i = a->n - 1;
    uint64_t w;
    int bits = 0;
    while (i > 0 && a->w[i] == 0u)
        i--;
    w = (i >= 0) ? a->w[i] : 0u;
    while (w != 0u) {
        bits++;
        w >>= 1;
    }
    return i * 64 + bits;
}

static int ygg_tls_bn_bit(const ygg_tls_bn *a, int i)
{
    int limb = i / 64;
    if (limb >= a->n)
        return 0;
    return (int)((a->w[limb] >> (i % 64)) & 1u);
}

static int ygg_tls_bn_cmp(const ygg_tls_bn *a, const ygg_tls_bn *b)
{
    int i;
    ygg_tls_bn_norm((ygg_tls_bn *)a);
    ygg_tls_bn_norm((ygg_tls_bn *)b);
    if (a->n != b->n)
        return a->n < b->n ? -1 : 1;
    for (i = a->n - 1; i >= 0; i--) {
        if (a->w[i] != b->w[i])
            return a->w[i] < b->w[i] ? -1 : 1;
    }
    return 0;
}

static void ygg_tls_bn_from_be(ygg_tls_bn *a, const uint8_t *p, size_t len)
{
    size_t i;
    ygg_tls_bn_zero(a);
    if (len > (size_t)YGG_TLS_BN_LIMBS * 8u)
        len = (size_t)YGG_TLS_BN_LIMBS * 8u;
    for (i = 0; i < len; i++) {
        size_t from_end = len - 1u - i;
        a->w[from_end / 8u] |= (uint64_t)p[i] << (8u * (from_end % 8u));
    }
    a->n = (int)((len + 7u) / 8u);
    if (a->n < 1)
        a->n = 1;
    ygg_tls_bn_norm(a);
}

static int ygg_tls_bn_to_be(uint8_t *out, size_t outlen, const ygg_tls_bn *a)
{
    size_t i;
    ygg_tls_bn_norm((ygg_tls_bn *)a);
    if (ygg_tls_bn_bitlen(a) > (int)(outlen * 8u))
        return -1;
    memset(out, 0, outlen);
    for (i = 0; i < outlen; i++) {
        size_t from_end = outlen - 1u - i;
        size_t limb = from_end / 8u;
        uint64_t w = limb < (size_t)a->n ? a->w[limb] : 0u;
        out[i] = (uint8_t)(w >> (8u * (from_end % 8u)));
    }
    return 0;
}

/* Portable 64-bit carry arithmetic. __uint128_t is unavailable on
 * clang 32-bit targets (arm/i386 musl) and on some GCC ports
 * (mips32 Bootlin), which broke those CI builds, so add/sub/mul
 * are spelled out with 32-bit limbs instead. */
static uint64_t bn_add64(uint64_t a, uint64_t b, uint64_t carry_in,
                         uint64_t *out)
{
    uint64_t s = a + carry_in;
    uint64_t c1 = (uint64_t)(s < a);
    uint64_t r = s + b;
    *out = r;
    return (uint64_t)(r < s) | c1;
}

static uint64_t bn_sub64(uint64_t a, uint64_t b, uint64_t borrow_in,
                         uint64_t *out)
{
    uint64_t d = a - borrow_in;
    uint64_t b1 = (uint64_t)(d > a);
    uint64_t r = d - b;
    *out = r;
    return (uint64_t)(r > d) | b1;
}

/* Full 64x64 -> 128 product via 32-bit partial products. */
static void bn_mul64(uint64_t x, uint64_t y, uint64_t *lo, uint64_t *hi)
{
    uint64_t x0 = (uint32_t)x, x1 = x >> 32;
    uint64_t y0 = (uint32_t)y, y1 = y >> 32;
    uint64_t p00 = x0 * y0, p01 = x0 * y1, p10 = x1 * y0, p11 = x1 * y1;
    uint64_t l0 = (uint32_t)p00;
    uint64_t l1 = (p00 >> 32) + (uint32_t)p01 + (uint32_t)p10;
    uint64_t l2 = (p01 >> 32) + (p10 >> 32) + (uint32_t)p11 + (l1 >> 32);
    uint64_t l3 = (p11 >> 32) + (l2 >> 32);
    *lo = l0 | ((l1 & UINT64_C(0xffffffff)) << 32);
    *hi = (l2 & UINT64_C(0xffffffff)) | (l3 << 32);
}

static void ygg_tls_bn_add(ygg_tls_bn *r, const ygg_tls_bn *a,
                           const ygg_tls_bn *b)
{
    int maxn = a->n > b->n ? a->n : b->n;
    uint64_t carry = 0;
    int i;
    for (i = 0; i < maxn; i++) {
        uint64_t av = i < a->n ? a->w[i] : 0u;
        uint64_t bv = i < b->n ? b->w[i] : 0u;
        carry = bn_add64(av, bv, carry, &r->w[i]);
    }
    r->n = maxn;
    if (carry != 0u && r->n < YGG_TLS_BN_LIMBS)
        r->w[r->n++] = carry;
    ygg_tls_bn_norm(r);
}

static void ygg_tls_bn_sub(ygg_tls_bn *r, const ygg_tls_bn *a,
                           const ygg_tls_bn *b)
{
    uint64_t borrow = 0;
    int i;
    for (i = 0; i < a->n; i++) {
        uint64_t bv = i < b->n ? b->w[i] : 0u;
        borrow = bn_sub64(a->w[i], bv, borrow, &r->w[i]);
    }
    r->n = a->n;
    ygg_tls_bn_norm(r);
}

static void ygg_tls_bn_shl1(ygg_tls_bn *a)
{
    uint64_t carry = 0;
    int i;
    for (i = 0; i < a->n; i++) {
        uint64_t nc = a->w[i] >> 63;
        a->w[i] = (a->w[i] << 1) | carry;
        carry = nc;
    }
    if (carry != 0u && a->n < YGG_TLS_BN_LIMBS)
        a->w[a->n++] = carry;
    ygg_tls_bn_norm(a);
}

static void ygg_tls_bn_mul_full(uint64_t *out, const ygg_tls_bn *a,
                                const ygg_tls_bn *b)
{
    int i, j;
    memset(out, 0, sizeof(uint64_t) * 2u * (size_t)YGG_TLS_BN_LIMBS);
    for (i = 0; i < a->n; i++) {
        uint64_t carry = 0;
        for (j = 0; j < b->n; j++) {
            uint64_t lo, hi, t, s;
            bn_mul64(a->w[i], b->w[j], &lo, &hi);
            /* out += lo + carry: the carry out of this addition
             * can be 2, so add in two steps (bn_add64's 0/1
             * carry-out would be wrong here). */
            t = lo + out[i + j];
            s = t + carry;
            out[i + j] = s;
            carry = hi + (uint64_t)(t < lo) + (uint64_t)(s < t);
        }
        {
            size_t k = (size_t)(i + b->n);
            uint64_t c = carry;
            while (c != 0u) {
                c = bn_add64(out[k], 0u, c, &out[k]);
                k++;
            }
        }
    }
}

static int ygg_tls_bn_divmod(ygg_tls_bn *r, const uint64_t *a, int an,
                             const ygg_tls_bn *d)
{
    ygg_tls_bn rem;
    int total, i;
    if (ygg_tls_bn_is_zero(d))
        return -1;
    ygg_tls_bn_zero(&rem);
    total = an * 64;
    while (total > 0 &&
           (((a[(total - 1) / 64] >> ((total - 1) % 64)) & 1u) == 0u))
        total--;
    for (i = total - 1; i >= 0; i--) {
        ygg_tls_bn_shl1(&rem);
        rem.w[0] |= (a[i / 64] >> (i % 64)) & 1u;
        ygg_tls_bn_norm(&rem);
        if (ygg_tls_bn_cmp(&rem, d) >= 0)
            ygg_tls_bn_sub(&rem, &rem, d);
    }
    *r = rem;
    return 0;
}

static int ygg_tls_bn_reduce(ygg_tls_bn *r, const ygg_tls_bn *a,
                             const ygg_tls_bn *mod)
{
    ygg_tls_bn_norm((ygg_tls_bn *)a);
    if (ygg_tls_bn_cmp(a, mod) < 0) {
        *r = *a;
        return 0;
    }
    return ygg_tls_bn_divmod(r, a->w, a->n, mod);
}

static int ygg_tls_bn_modmul(ygg_tls_bn *r, const ygg_tls_bn *a,
                             const ygg_tls_bn *b, const ygg_tls_bn *mod)
{
    uint64_t prod[2 * YGG_TLS_BN_LIMBS];
    ygg_tls_bn_mul_full(prod, a, b);
    return ygg_tls_bn_divmod(r, prod, 2 * YGG_TLS_BN_LIMBS, mod);
}

static int ygg_tls_bn_modexp(ygg_tls_bn *r, const ygg_tls_bn *base,
                             const ygg_tls_bn *exp, const ygg_tls_bn *mod)
{
    ygg_tls_bn result, b;
    int i, top;
    if (ygg_tls_bn_is_zero(mod))
        return -1;
    ygg_tls_bn_zero(&result);
    result.w[0] = 1u;
    if (ygg_tls_bn_reduce(&b, base, mod) != 0)
        return -1;
    if (ygg_tls_bn_cmp(&result, mod) >= 0)
        ygg_tls_bn_sub(&result, &result, mod);
    top = ygg_tls_bn_bitlen(exp);
    for (i = top - 1; i >= 0; i--) {
        if (ygg_tls_bn_modmul(&result, &result, &result, mod) != 0)
            return -1;
        if (ygg_tls_bn_bit(exp, i) != 0) {
            if (ygg_tls_bn_modmul(&result, &result, &b, mod) != 0)
                return -1;
        }
    }
    *r = result;
    return 0;
}

static int ygg_tls_bn_modinv(ygg_tls_bn *r, const ygg_tls_bn *a,
                             const ygg_tls_bn *prime)
{
    ygg_tls_bn expm2, two;
    ygg_tls_bn_zero(&two);
    two.w[0] = 2u;
    if (ygg_tls_bn_cmp(prime, &two) <= 0)
        return -1;
    ygg_tls_bn_sub(&expm2, prime, &two);
    return ygg_tls_bn_modexp(r, a, &expm2, prime);
}

static void ygg_tls_bn_shr_bits(ygg_tls_bn *r, const ygg_tls_bn *a, int k)
{
    int limb = k / 64, bits = k % 64, i;
    ygg_tls_bn_zero(r);
    for (i = a->n - 1; i >= limb; i--) {
        uint64_t v = a->w[i] >> bits;
        if (bits != 0 && i + 1 < a->n)
            v |= a->w[i + 1] << (64 - bits);
        r->w[i - limb] = v;
    }
    r->n = a->n - limb;
    if (r->n < 1)
        r->n = 1;
    ygg_tls_bn_norm(r);
}

/* ---------------- NIST curves (a = -3) ---------------- */

typedef struct {
    ygg_tls_bn p;
    ygg_tls_bn n;
    ygg_tls_bn b;
    ygg_tls_bn gx;
    ygg_tls_bn gy;
    int size; /* bytes per coordinate */
} ygg_tls_ec_curve;

static const uint8_t ygg_tls_p256_p[] = {
    0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,};
static const uint8_t ygg_tls_p256_n[] = {
    0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xbc,0xe6,0xfa,0xad,0xa7,0x17,0x9e,0x84,
    0xf3,0xb9,0xca,0xc2,0xfc,0x63,0x25,0x51,};
static const uint8_t ygg_tls_p256_b[] = {
    0x5a,0xc6,0x35,0xd8,0xaa,0x3a,0x93,0xe7,0xb3,0xeb,0xbd,0x55,
    0x76,0x98,0x86,0xbc,0x65,0x1d,0x06,0xb0,0xcc,0x53,0xb0,0xf6,
    0x3b,0xce,0x3c,0x3e,0x27,0xd2,0x60,0x4b,};
static const uint8_t ygg_tls_p256_gx[] = {
    0x6b,0x17,0xd1,0xf2,0xe1,0x2c,0x42,0x47,0xf8,0xbc,0xe6,0xe5,
    0x63,0xa4,0x40,0xf2,0x77,0x03,0x7d,0x81,0x2d,0xeb,0x33,0xa0,
    0xf4,0xa1,0x39,0x45,0xd8,0x98,0xc2,0x96,};
static const uint8_t ygg_tls_p256_gy[] = {
    0x4f,0xe3,0x42,0xe2,0xfe,0x1a,0x7f,0x9b,0x8e,0xe7,0xeb,0x4a,
    0x7c,0x0f,0x9e,0x16,0x2b,0xce,0x33,0x57,0x6b,0x31,0x5e,0xce,
    0xcb,0xb6,0x40,0x68,0x37,0xbf,0x51,0xf5,};
static const uint8_t ygg_tls_p384_p[] = {
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfe,0xff,0xff,0xff,0xff,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff,};
static const uint8_t ygg_tls_p384_n[] = {
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xc7,0x63,0x4d,0x81,0xf4,0x37,0x2d,0xdf,0x58,0x1a,0x0d,0xb2,
    0x48,0xb0,0xa7,0x7a,0xec,0xec,0x19,0x6a,0xcc,0xc5,0x29,0x73,};
static const uint8_t ygg_tls_p384_b[] = {
    0xb3,0x31,0x2f,0xa7,0xe2,0x3e,0xe7,0xe4,0x98,0x8e,0x05,0x6b,
    0xe3,0xf8,0x2d,0x19,0x18,0x1d,0x9c,0x6e,0xfe,0x81,0x41,0x12,
    0x03,0x14,0x08,0x8f,0x50,0x13,0x87,0x5a,0xc6,0x56,0x39,0x8d,
    0x8a,0x2e,0xd1,0x9d,0x2a,0x85,0xc8,0xed,0xd3,0xec,0x2a,0xef,};
static const uint8_t ygg_tls_p384_gx[] = {
    0xaa,0x87,0xca,0x22,0xbe,0x8b,0x05,0x37,0x8e,0xb1,0xc7,0x1e,
    0xf3,0x20,0xad,0x74,0x6e,0x1d,0x3b,0x62,0x8b,0xa7,0x9b,0x98,
    0x59,0xf7,0x41,0xe0,0x82,0x54,0x2a,0x38,0x55,0x02,0xf2,0x5d,
    0xbf,0x55,0x29,0x6c,0x3a,0x54,0x5e,0x38,0x72,0x76,0x0a,0xb7,};
static const uint8_t ygg_tls_p384_gy[] = {
    0x36,0x17,0xde,0x4a,0x96,0x26,0x2c,0x6f,0x5d,0x9e,0x98,0xbf,
    0x92,0x92,0xdc,0x29,0xf8,0xf4,0x1d,0xbd,0x28,0x9a,0x14,0x7c,
    0xe9,0xda,0x31,0x13,0xb5,0xf0,0xb8,0xc0,0x0a,0x60,0xb1,0xce,
    0x1d,0x7e,0x81,0x9d,0x7a,0x43,0x1d,0x7c,0x90,0xea,0x0e,0x5f,};
static const uint8_t ygg_tls_p521_p[] = {
    0x01,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,};
static const uint8_t ygg_tls_p521_n[] = {
    0x01,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfa,0x51,0x86,
    0x87,0x83,0xbf,0x2f,0x96,0x6b,0x7f,0xcc,0x01,0x48,0xf7,0x09,
    0xa5,0xd0,0x3b,0xb5,0xc9,0xb8,0x89,0x9c,0x47,0xae,0xbb,0x6f,
    0xb7,0x1e,0x91,0x38,0x64,0x09,};
static const uint8_t ygg_tls_p521_b[] = {
    0x00,0x51,0x95,0x3e,0xb9,0x61,0x8e,0x1c,0x9a,0x1f,0x92,0x9a,
    0x21,0xa0,0xb6,0x85,0x40,0xee,0xa2,0xda,0x72,0x5b,0x99,0xb3,
    0x15,0xf3,0xb8,0xb4,0x89,0x91,0x8e,0xf1,0x09,0xe1,0x56,0x19,
    0x39,0x51,0xec,0x7e,0x93,0x7b,0x16,0x52,0xc0,0xbd,0x3b,0xb1,
    0xbf,0x07,0x35,0x73,0xdf,0x88,0x3d,0x2c,0x34,0xf1,0xef,0x45,
    0x1f,0xd4,0x6b,0x50,0x3f,0x00,};
static const uint8_t ygg_tls_p521_gx[] = {
    0x00,0xc6,0x85,0x8e,0x06,0xb7,0x04,0x04,0xe9,0xcd,0x9e,0x3e,
    0xcb,0x66,0x23,0x95,0xb4,0x42,0x9c,0x64,0x81,0x39,0x05,0x3f,
    0xb5,0x21,0xf8,0x28,0xaf,0x60,0x6b,0x4d,0x3d,0xba,0xa1,0x4b,
    0x5e,0x77,0xef,0xe7,0x59,0x28,0xfe,0x1d,0xc1,0x27,0xa2,0xff,
    0xa8,0xde,0x33,0x48,0xb3,0xc1,0x85,0x6a,0x42,0x9b,0xf9,0x7e,
    0x7e,0x31,0xc2,0xe5,0xbd,0x66,};
static const uint8_t ygg_tls_p521_gy[] = {
    0x01,0x18,0x39,0x29,0x6a,0x78,0x9a,0x3b,0xc0,0x04,0x5c,0x8a,
    0x5f,0xb4,0x2c,0x7d,0x1b,0xd9,0x98,0xf5,0x44,0x49,0x57,0x9b,
    0x44,0x68,0x17,0xaf,0xbd,0x17,0x27,0x3e,0x66,0x2c,0x97,0xee,
    0x72,0x99,0x5e,0xf4,0x26,0x40,0xc5,0x50,0xb9,0x01,0x3f,0xad,
    0x07,0x61,0x35,0x3c,0x70,0x86,0xa2,0x72,0xc2,0x40,0x88,0xbe,
    0x94,0x76,0x9f,0xd1,0x66,0x50,};

static int ygg_tls_ec_get_curve(int curve_id, ygg_tls_ec_curve *c)
{
    const uint8_t *p, *n, *b, *gx, *gy;
    size_t plen, nlen, blen, glen;
    if (curve_id == YGG_TLS_CURVE_P256) {
        p = ygg_tls_p256_p; n = ygg_tls_p256_n; b = ygg_tls_p256_b;
        gx = ygg_tls_p256_gx; gy = ygg_tls_p256_gy;
        plen = sizeof ygg_tls_p256_p; nlen = sizeof ygg_tls_p256_n;
        blen = sizeof ygg_tls_p256_b; glen = sizeof ygg_tls_p256_gx;
        c->size = 32;
    } else if (curve_id == YGG_TLS_CURVE_P384) {
        p = ygg_tls_p384_p; n = ygg_tls_p384_n; b = ygg_tls_p384_b;
        gx = ygg_tls_p384_gx; gy = ygg_tls_p384_gy;
        plen = sizeof ygg_tls_p384_p; nlen = sizeof ygg_tls_p384_n;
        blen = sizeof ygg_tls_p384_b; glen = sizeof ygg_tls_p384_gx;
        c->size = 48;
    } else if (curve_id == YGG_TLS_CURVE_P521) {
        p = ygg_tls_p521_p; n = ygg_tls_p521_n; b = ygg_tls_p521_b;
        gx = ygg_tls_p521_gx; gy = ygg_tls_p521_gy;
        plen = sizeof ygg_tls_p521_p; nlen = sizeof ygg_tls_p521_n;
        blen = sizeof ygg_tls_p521_b; glen = sizeof ygg_tls_p521_gx;
        c->size = 66;
    } else {
        return -1;
    }
    ygg_tls_bn_from_be(&c->p, p, plen);
    ygg_tls_bn_from_be(&c->n, n, nlen);
    ygg_tls_bn_from_be(&c->b, b, blen);
    ygg_tls_bn_from_be(&c->gx, gx, glen);
    ygg_tls_bn_from_be(&c->gy, gy, glen);
    return 0;
}

typedef struct {
    ygg_tls_bn x;
    ygg_tls_bn y;
    ygg_tls_bn z;
} ygg_tls_ec_point;

static void ygg_tls_ec_inf(ygg_tls_ec_point *pt)
{
    ygg_tls_bn_zero(&pt->x);
    ygg_tls_bn_zero(&pt->y);
    ygg_tls_bn_zero(&pt->z);
    pt->z.w[0] = 0u;
    pt->z.n = 1;
}

static int ygg_tls_ec_is_inf(const ygg_tls_ec_point *pt)
{
    return ygg_tls_bn_is_zero(&pt->z);
}

static void ygg_tls_ec_addm(ygg_tls_bn *r, const ygg_tls_bn *a,
                            const ygg_tls_bn *b, const ygg_tls_bn *p)
{
    ygg_tls_bn_add(r, a, b);
    if (ygg_tls_bn_cmp(r, p) >= 0)
        ygg_tls_bn_sub(r, r, p);
}

static void ygg_tls_ec_subm(ygg_tls_bn *r, const ygg_tls_bn *a,
                            const ygg_tls_bn *b, const ygg_tls_bn *p)
{
    if (ygg_tls_bn_cmp(a, b) >= 0) {
        ygg_tls_bn_sub(r, a, b);
    } else {
        ygg_tls_bn_add(r, a, p);
        ygg_tls_bn_sub(r, r, b);
    }
}

static int ygg_tls_ec_mulm(ygg_tls_bn *r, const ygg_tls_bn *a,
                           const ygg_tls_bn *b, const ygg_tls_bn *p)
{
    return ygg_tls_bn_modmul(r, a, b, p);
}

static void ygg_tls_ec_sqr(ygg_tls_bn *r, const ygg_tls_bn *a,
                           const ygg_tls_bn *p)
{
    (void)ygg_tls_bn_modmul(r, a, a, p);
}

static void ygg_tls_ec_jac_double(const ygg_tls_ec_curve *c,
                                  ygg_tls_ec_point *r,
                                  const ygg_tls_ec_point *p)
{
    ygg_tls_ec_point out;
    ygg_tls_bn delta, gamma, beta, alpha, t, b2, b4, b8, g2, g4, g8;
    ygg_tls_ec_sqr(&delta, &p->z, &c->p);
    ygg_tls_ec_sqr(&gamma, &p->y, &c->p);
    ygg_tls_ec_mulm(&beta, &p->x, &gamma, &c->p);
    ygg_tls_ec_subm(&t, &p->x, &delta, &c->p);
    ygg_tls_ec_addm(&alpha, &p->x, &delta, &c->p);
    ygg_tls_ec_mulm(&alpha, &t, &alpha, &c->p);
    /* alpha *= 3 */
    ygg_tls_ec_addm(&t, &alpha, &alpha, &c->p);
    ygg_tls_ec_addm(&alpha, &t, &alpha, &c->p);
    /* X3 = alpha^2 - 8*beta */
    ygg_tls_ec_sqr(&out.x, &alpha, &c->p);
    ygg_tls_ec_addm(&b2, &beta, &beta, &c->p);
    ygg_tls_ec_addm(&b4, &b2, &b2, &c->p);
    ygg_tls_ec_addm(&b8, &b4, &b4, &c->p);
    ygg_tls_ec_subm(&out.x, &out.x, &b8, &c->p);
    /* Y3 = alpha*(4*beta - X3) - 8*gamma^2 */
    ygg_tls_ec_subm(&t, &b4, &out.x, &c->p);
    ygg_tls_ec_mulm(&out.y, &alpha, &t, &c->p);
    ygg_tls_ec_sqr(&g2, &gamma, &c->p);
    ygg_tls_ec_addm(&g4, &g2, &g2, &c->p);
    ygg_tls_ec_addm(&g8, &g4, &g4, &c->p);
    ygg_tls_ec_addm(&g8, &g8, &g8, &c->p); /* 8*gamma^2 */
    ygg_tls_ec_subm(&out.y, &out.y, &g8, &c->p);
    /* Z3 = (Y+Z)^2 - gamma - delta */
    ygg_tls_ec_addm(&t, &p->y, &p->z, &c->p);
    ygg_tls_ec_sqr(&out.z, &t, &c->p);
    ygg_tls_ec_subm(&out.z, &out.z, &gamma, &c->p);
    ygg_tls_ec_subm(&out.z, &out.z, &delta, &c->p);
    *r = out;
}

static void ygg_tls_ec_jac_add(const ygg_tls_ec_curve *c, ygg_tls_ec_point *r,
                               const ygg_tls_ec_point *p1,
                               const ygg_tls_ec_point *p2)
{
    ygg_tls_ec_point in1 = *p1, in2 = *p2, out;
    ygg_tls_bn z1z1, z2z2, u1, u2, s1, s2, h, i2, j, rr, v, t;
    if (ygg_tls_ec_is_inf(&in1)) {
        *r = in2;
        return;
    }
    if (ygg_tls_ec_is_inf(&in2)) {
        *r = in1;
        return;
    }
    ygg_tls_ec_sqr(&z1z1, &in1.z, &c->p);
    ygg_tls_ec_sqr(&z2z2, &in2.z, &c->p);
    ygg_tls_ec_mulm(&u1, &in1.x, &z2z2, &c->p);
    ygg_tls_ec_mulm(&u2, &in2.x, &z1z1, &c->p);
    ygg_tls_ec_mulm(&s1, &in1.y, &z2z2, &c->p);
    ygg_tls_ec_mulm(&s1, &s1, &in2.z, &c->p);
    ygg_tls_ec_mulm(&s2, &in2.y, &z1z1, &c->p);
    ygg_tls_ec_mulm(&s2, &s2, &in1.z, &c->p);
    ygg_tls_ec_subm(&h, &u2, &u1, &c->p);
    if (ygg_tls_bn_is_zero(&h)) {
        if (ygg_tls_bn_cmp(&s1, &s2) != 0) {
            ygg_tls_ec_inf(&out);
            *r = out;
            return;
        }
        ygg_tls_ec_jac_double(c, r, &in1);
        return;
    }
    /* I = (2H)^2 */
    ygg_tls_ec_addm(&i2, &h, &h, &c->p);
    ygg_tls_ec_sqr(&i2, &i2, &c->p);
    /* J = H*I */
    ygg_tls_ec_mulm(&j, &h, &i2, &c->p);
    /* r = 2*(S2-S1) */
    ygg_tls_ec_subm(&rr, &s2, &s1, &c->p);
    ygg_tls_ec_addm(&rr, &rr, &rr, &c->p);
    /* V = U1*I */
    ygg_tls_ec_mulm(&v, &u1, &i2, &c->p);
    /* X3 = r^2 - J - 2V */
    ygg_tls_ec_sqr(&out.x, &rr, &c->p);
    ygg_tls_ec_subm(&out.x, &out.x, &j, &c->p);
    ygg_tls_ec_addm(&t, &v, &v, &c->p);
    ygg_tls_ec_subm(&out.x, &out.x, &t, &c->p);
    /* Y3 = r*(V-X3) - 2*S1*J */
    ygg_tls_ec_subm(&t, &v, &out.x, &c->p);
    ygg_tls_ec_mulm(&out.y, &rr, &t, &c->p);
    ygg_tls_ec_mulm(&t, &s1, &j, &c->p);
    ygg_tls_ec_addm(&t, &t, &t, &c->p);
    ygg_tls_ec_subm(&out.y, &out.y, &t, &c->p);
    /* Z3 = ((Z1+Z2)^2 - Z1Z1 - Z2Z2) * H */
    ygg_tls_ec_addm(&t, &in1.z, &in2.z, &c->p);
    ygg_tls_ec_sqr(&t, &t, &c->p);
    ygg_tls_ec_subm(&t, &t, &z1z1, &c->p);
    ygg_tls_ec_subm(&t, &t, &z2z2, &c->p);
    ygg_tls_ec_mulm(&out.z, &t, &h, &c->p);
    *r = out;
}

static int ygg_tls_ec_scalar_mul(const ygg_tls_ec_curve *c,
                                 ygg_tls_ec_point *r,
                                 const ygg_tls_ec_point *p,
                                 const ygg_tls_bn *k)
{
    ygg_tls_ec_point res;
    int i, top;
    ygg_tls_ec_inf(&res);
    top = ygg_tls_bn_bitlen(k);
    for (i = top - 1; i >= 0; i--) {
        ygg_tls_ec_jac_double(c, &res, &res);
        if (ygg_tls_bn_bit(k, i) != 0)
            ygg_tls_ec_jac_add(c, &res, &res, p);
    }
    *r = res;
    return 0;
}

static int ygg_tls_ec_affine(const ygg_tls_ec_curve *c,
                             const ygg_tls_ec_point *pt, ygg_tls_bn *x,
                             ygg_tls_bn *y)
{
    ygg_tls_bn zinv, zinv2;
    if (ygg_tls_ec_is_inf(pt))
        return -1;
    if (ygg_tls_bn_modinv(&zinv, &pt->z, &c->p) != 0)
        return -1;
    ygg_tls_ec_sqr(&zinv2, &zinv, &c->p);
    if (ygg_tls_ec_mulm(x, &pt->x, &zinv2, &c->p) != 0 ||
        ygg_tls_ec_mulm(&zinv2, &zinv2, &zinv, &c->p) != 0 ||
        ygg_tls_ec_mulm(y, &pt->y, &zinv2, &c->p) != 0)
        return -1;
    return 0;
}

static int ygg_tls_ec_point_from_bytes(const ygg_tls_ec_curve *c,
                                       const uint8_t *bytes, size_t len,
                                       ygg_tls_ec_point *pt)
{
    ygg_tls_bn lhs, rhs, t;
    if (len != (size_t)(1 + 2 * c->size) || bytes[0] != 0x04u)
        return -1;
    ygg_tls_bn_from_be(&pt->x, bytes + 1, (size_t)c->size);
    ygg_tls_bn_from_be(&pt->y, bytes + 1 + c->size, (size_t)c->size);
    if (ygg_tls_bn_cmp(&pt->x, &c->p) >= 0 ||
        ygg_tls_bn_cmp(&pt->y, &c->p) >= 0)
        return -1;
    /* y^2 ?= x^3 - 3x + b (mod p) */
    ygg_tls_ec_sqr(&lhs, &pt->y, &c->p);
    ygg_tls_ec_sqr(&rhs, &pt->x, &c->p);
    ygg_tls_ec_mulm(&rhs, &rhs, &pt->x, &c->p);
    ygg_tls_ec_addm(&t, &pt->x, &pt->x, &c->p);
    ygg_tls_ec_addm(&t, &t, &pt->x, &c->p); /* 3x */
    ygg_tls_ec_subm(&rhs, &rhs, &t, &c->p);
    ygg_tls_ec_addm(&rhs, &rhs, &c->b, &c->p);
    if (ygg_tls_bn_cmp(&lhs, &rhs) != 0)
        return -1;
    ygg_tls_bn_zero(&pt->z);
    pt->z.w[0] = 1u;
    pt->z.n = 1;
    return 0;
}

int ygg_tls_ec_make_keypair(int curve_id, const uint8_t *rand, size_t rand_len,
                            uint8_t *priv_out, uint8_t *pub_out)
{
    ygg_tls_ec_curve c;
    ygg_tls_bn scalar, nm1;
    ygg_tls_ec_point base, res;
    if (ygg_tls_ec_get_curve(curve_id, &c) != 0 || rand == NULL ||
        priv_out == NULL || pub_out == NULL)
        return -1;
    ygg_tls_bn_from_be(&scalar, rand, rand_len);
    ygg_tls_bn_zero(&nm1);
    nm1.w[0] = 1u;
    ygg_tls_bn_sub(&nm1, &c.n, &nm1);
    if (ygg_tls_bn_reduce(&scalar, &scalar, &nm1) != 0)
        return -1;
    {
        ygg_tls_bn one;
        ygg_tls_bn_zero(&one);
        one.w[0] = 1u;
        ygg_tls_bn_add(&scalar, &scalar, &one);
    }
    if (ygg_tls_bn_to_be(priv_out, (size_t)c.size, &scalar) != 0)
        return -1;
    ygg_tls_bn_from_be(&base.x, curve_id == YGG_TLS_CURVE_P256 ?
                       ygg_tls_p256_gx : curve_id == YGG_TLS_CURVE_P384 ?
                       ygg_tls_p384_gx : ygg_tls_p521_gx, (size_t)c.size);
    ygg_tls_bn_from_be(&base.y, curve_id == YGG_TLS_CURVE_P256 ?
                       ygg_tls_p256_gy : curve_id == YGG_TLS_CURVE_P384 ?
                       ygg_tls_p384_gy : ygg_tls_p521_gy, (size_t)c.size);
    ygg_tls_bn_zero(&base.z);
    base.z.w[0] = 1u;
    base.z.n = 1;
    (void)ygg_tls_ec_scalar_mul(&c, &res, &base, &scalar);
    {
        ygg_tls_bn x, y;
        if (ygg_tls_ec_affine(&c, &res, &x, &y) != 0)
            return -1;
        pub_out[0] = 0x04u;
        if (ygg_tls_bn_to_be(pub_out + 1, (size_t)c.size, &x) != 0 ||
            ygg_tls_bn_to_be(pub_out + 1 + c.size, (size_t)c.size, &y) != 0)
            return -1;
    }
    return 0;
}

int ygg_tls_ec_shared(int curve_id, const uint8_t *priv, size_t priv_len,
                      const uint8_t *pub_point, size_t pub_len,
                      uint8_t *shared_out)
{
    ygg_tls_ec_curve c;
    ygg_tls_bn scalar, x, y;
    ygg_tls_ec_point pt, res;
    if (ygg_tls_ec_get_curve(curve_id, &c) != 0 || priv == NULL ||
        pub_point == NULL || shared_out == NULL)
        return -1;
    if (ygg_tls_ec_point_from_bytes(&c, pub_point, pub_len, &pt) != 0)
        return -1;
    ygg_tls_bn_from_be(&scalar, priv, priv_len);
    if (ygg_tls_bn_is_zero(&scalar) || ygg_tls_bn_cmp(&scalar, &c.n) >= 0)
        return -1;
    (void)ygg_tls_ec_scalar_mul(&c, &res, &pt, &scalar);
    if (ygg_tls_ec_affine(&c, &res, &x, &y) != 0)
        return -1;
    return ygg_tls_bn_to_be(shared_out, (size_t)c.size, &x);
}

static int ygg_tls_der_read_len(const uint8_t **pp, const uint8_t *end,
                                size_t *len_out)
{
    const uint8_t *p = *pp;
    size_t len;
    if (p >= end)
        return -1;
    len = *p++;
    if ((len & 0x80u) != 0u) {
        unsigned nbytes = len & 0x7fu;
        unsigned i;
        if (nbytes == 0u || nbytes > 4u || (size_t)(end - p) < nbytes)
            return -1;
        len = 0;
        for (i = 0; i < nbytes; i++)
            len = (len << 8) | *p++;
    }
    if ((size_t)(end - p) < len)
        return -1;
    *len_out = len;
    *pp = p;
    return 0;
}

int ygg_tls_ecdsa_verify(int curve_id, const uint8_t *pub_point, size_t pub_len,
                         const uint8_t *digest, size_t digest_len,
                         const uint8_t *sig, size_t sig_len)
{
    ygg_tls_ec_curve c;
    ygg_tls_ec_point q, base, p1, p2, sum;
    ygg_tls_bn r, s, e, w, u1, u2, x, y;
    const uint8_t *p = sig, *end = sig + sig_len;
    size_t seq_len, int_len;
    if (ygg_tls_ec_get_curve(curve_id, &c) != 0 || pub_point == NULL ||
        digest == NULL || sig == NULL)
        return -1;
    if (ygg_tls_ec_point_from_bytes(&c, pub_point, pub_len, &q) != 0)
        return -1;
    if (p >= end || *p++ != 0x30u ||
        ygg_tls_der_read_len(&p, end, &seq_len) != 0)
        return -1;
    if (p >= end || *p++ != 0x02u ||
        ygg_tls_der_read_len(&p, end, &int_len) != 0 || int_len == 0u ||
        (size_t)(end - p) < int_len)
        return -1;
    ygg_tls_bn_from_be(&r, p, int_len);
    p += int_len;
    if (p >= end || *p++ != 0x02u ||
        ygg_tls_der_read_len(&p, end, &int_len) != 0 || int_len == 0u ||
        (size_t)(end - p) < int_len)
        return -1;
    ygg_tls_bn_from_be(&s, p, int_len);
    p += int_len;
    if (p != end)
        return -1;
    if (ygg_tls_bn_is_zero(&r) || ygg_tls_bn_cmp(&r, &c.n) >= 0 ||
        ygg_tls_bn_is_zero(&s) || ygg_tls_bn_cmp(&s, &c.n) >= 0)
        return -1;
    ygg_tls_bn_from_be(&e, digest, digest_len);
    {
        int nbits = ygg_tls_bn_bitlen(&c.n);
        int dbits = (int)(digest_len * 8u);
        if (dbits > nbits)
            ygg_tls_bn_shr_bits(&e, &e, dbits - nbits);
    }
    if (ygg_tls_bn_modinv(&w, &s, &c.n) != 0)
        return -1;
    if (ygg_tls_bn_modmul(&u1, &e, &w, &c.n) != 0 ||
        ygg_tls_bn_modmul(&u2, &r, &w, &c.n) != 0)
        return -1;
    ygg_tls_bn_from_be(&base.x, curve_id == YGG_TLS_CURVE_P256 ?
                       ygg_tls_p256_gx : curve_id == YGG_TLS_CURVE_P384 ?
                       ygg_tls_p384_gx : ygg_tls_p521_gx, (size_t)c.size);
    ygg_tls_bn_from_be(&base.y, curve_id == YGG_TLS_CURVE_P256 ?
                       ygg_tls_p256_gy : curve_id == YGG_TLS_CURVE_P384 ?
                       ygg_tls_p384_gy : ygg_tls_p521_gy, (size_t)c.size);
    ygg_tls_bn_zero(&base.z);
    base.z.w[0] = 1u;
    base.z.n = 1;
    (void)ygg_tls_ec_scalar_mul(&c, &p1, &base, &u1);
    (void)ygg_tls_ec_scalar_mul(&c, &p2, &q, &u2);
    ygg_tls_ec_jac_add(&c, &sum, &p1, &p2);
    if (ygg_tls_ec_affine(&c, &sum, &x, &y) != 0)
        return -1;
    if (ygg_tls_bn_reduce(&x, &x, &c.n) != 0)
        return -1;
    return ygg_tls_bn_cmp(&x, &r) == 0 ? 0 : -1;
}

/* ---------------- RSA verification ---------------- */

static int ygg_tls_mgf1(int hash_id, uint8_t *out, size_t outlen,
                        const uint8_t *seed, size_t seedlen)
{
    size_t done = 0;
    uint32_t counter = 0;
    size_t hlen = ygg_tls_hash_len(hash_id);
    uint8_t *buf = (uint8_t *)malloc(seedlen + 4u);
    if (buf == NULL)
        return -1;
    memcpy(buf, seed, seedlen);
    while (done < outlen) {
        uint8_t ctr[4];
        uint8_t block[64];
        size_t take = outlen - done;
        ctr[0] = (uint8_t)(counter >> 24);
        ctr[1] = (uint8_t)(counter >> 16);
        ctr[2] = (uint8_t)(counter >> 8);
        ctr[3] = (uint8_t)counter;
        memcpy(buf + seedlen, ctr, 4);
        if (ygg_tls_hash(hash_id, block, buf, seedlen + 4u) != 0) {
            free(buf);
            return -1;
        }
        if (take > hlen)
            take = hlen;
        memcpy(out + done, block, take);
        done += take;
        counter++;
    }
    free(buf);
    return 0;
}

int ygg_tls_rsa_verify(int hash_id, int pss, const uint8_t *n_bytes,
                       size_t n_len, const uint8_t *e_bytes, size_t e_len,
                       const uint8_t *digest, size_t digest_len,
                       const uint8_t *sig, size_t sig_len)
{
    ygg_tls_bn n, e, s, m;
    size_t hlen = ygg_tls_hash_len(hash_id);
    int nbits, k;
    if (n_bytes == NULL || e_bytes == NULL || digest == NULL || sig == NULL ||
        hlen == 0u || digest_len != hlen)
        return -1;
    ygg_tls_bn_from_be(&n, n_bytes, n_len);
    ygg_tls_bn_from_be(&e, e_bytes, e_len);
    ygg_tls_bn_from_be(&s, sig, sig_len);
    if (ygg_tls_bn_is_zero(&n) || ygg_tls_bn_cmp(&s, &n) >= 0)
        return -1;
    nbits = ygg_tls_bn_bitlen(&n);
    k = (nbits + 7) / 8;
    if (ygg_tls_bn_modexp(&m, &s, &e, &n) != 0)
        return -1;
    if (!pss) {
        static const uint8_t di_sha1[] = {
            0x30,0x21,0x30,0x09,0x06,0x05,0x2b,0x0e,0x03,0x02,0x1a,0x05,
            0x00,0x04,0x10};
        static const uint8_t di_sha256[] = {
            0x30,0x31,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,
            0x04,0x02,0x01,0x05,0x00,0x04,0x20};
        static const uint8_t di_sha384[] = {
            0x30,0x41,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,
            0x04,0x02,0x02,0x05,0x00,0x04,0x30};
        static const uint8_t di_sha512[] = {
            0x30,0x51,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,
            0x04,0x02,0x03,0x05,0x00,0x04,0x40};
        const uint8_t *di;
        size_t di_len;
        uint8_t *em;
        size_t i;
        int ok;
        switch (hash_id) {
        case YGG_TLS_HASH_SHA1: di = di_sha1; di_len = sizeof di_sha1; break;
        case YGG_TLS_HASH_SHA256: di = di_sha256; di_len = sizeof di_sha256; break;
        case YGG_TLS_HASH_SHA384: di = di_sha384; di_len = sizeof di_sha384; break;
        default: di = di_sha512; di_len = sizeof di_sha512; break;
        }
        if ((size_t)k < di_len + hlen + 11u)
            return -1;
        em = (uint8_t *)malloc((size_t)k);
        if (em == NULL)
            return -1;
        if (ygg_tls_bn_to_be(em, (size_t)k, &m) != 0) {
            free(em);
            return -1;
        }
        ok = em[0] == 0x00u && em[1] == 0x01u;
        for (i = 2u; i + di_len + hlen + 1u < (size_t)k; i++)
            if (em[i] != 0xffu)
                ok = 0;
        ok = ok && em[(size_t)k - di_len - hlen - 1u] == 0x00u &&
             memcmp(em + k - (int)di_len - (int)hlen, di, di_len) == 0 &&
             memcmp(em + k - (int)hlen, digest, hlen) == 0;
        free(em);
        return ok ? 0 : -1;
    } else {
        int embits = nbits - 1;
        int emlen = (embits + 7) / 8;
        uint8_t *em, *db;
        size_t i;
        int ok = 1;
        if (emlen < (int)(2u * hlen + 2u))
            return -1;
        em = (uint8_t *)malloc((size_t)emlen);
        db = (uint8_t *)malloc((size_t)emlen);
        if (em == NULL || db == NULL) {
            free(em);
            free(db);
            return -1;
        }
        if (ygg_tls_bn_to_be(em, (size_t)emlen, &m) != 0) {
            free(em);
            free(db);
            return -1;
        }
        if (em[emlen - 1] != 0xbcu)
            ok = 0;
        if (ygg_tls_mgf1(hash_id, db, (size_t)(emlen - (int)hlen - 1),
                         em + emlen - (int)hlen - 1, hlen) != 0)
            ok = 0;
        for (i = 0; i + hlen + 1u < (size_t)emlen; i++)
            db[i] = (uint8_t)(em[i] ^ db[i]);
        {
            int excess = 8 * emlen - embits;
            if (excess > 0) {
                /* RFC 8017 9.1.2: leftmost bits of maskedDB (em) must
                 * be zero; the unmasked db[0] keeps the mask's bits. */
                if ((em[0] & (uint8_t)(0xffu << (8 - excess))) != 0u)
                    ok = 0;
                db[0] &= (uint8_t)(0xffu >> excess);
            }
        }
        /* SaltLengthEqualsHash: PS(zeros) || 0x01 || salt(hlen) */
        {
            size_t ps_len = (size_t)emlen - hlen - hlen - 2u;
            /* emlen must be at least hlen salt + hlen hash + 2 */
            if ((int)ps_len < 0) {
                ok = 0;
            } else {
                for (i = 0; i < ps_len; i++)
                    if (db[i] != 0u)
                        ok = 0;
                if (db[ps_len] != 0x01u)
                    ok = 0;
                {
                    uint8_t mp[8 + 64 + 64];
                    uint8_t hp[64];
                    memset(mp, 0, 8);
                    memcpy(mp + 8, digest, hlen);
                    memcpy(mp + 8 + hlen, db + ps_len + 1u, hlen);
                    if (ygg_tls_hash(hash_id, hp, mp,
                                     8u + 2u * hlen) != 0 ||
                        memcmp(hp, em + emlen - (int)hlen - 1, hlen) != 0)
                        ok = 0;
                    memset(mp, 0, sizeof mp);
                }
            }
        }
        free(em);
        free(db);
        return ok ? 0 : -1;
    }
}
