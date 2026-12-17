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
