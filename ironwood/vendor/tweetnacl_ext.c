/* TweetNaCl extension unit.
 *
 * Compiling tweetnacl.c inside this translation unit gives access to its
 * internal (static) primitives: unpackneg, pack, add, scalarmult, gf ops.
 * This file is compiled INSTEAD of vendor/tweetnacl.c (see Makefile).
 *
 * Provides iw_tn_pubkey_valid(): a faithful port of Go
 * filippo.io/edwards25519-based types.IsPublicKeyValid:
 *   1. y-coordinate must be canonical (< p),
 *   2. point must decompress (on curve),
 *   3. re-encoding must round-trip (canonical encoding),
 *   4.8*P must not be the identity (rejects small-order points).
 */
#include <stdint.h>
#include "tweetnacl.c"

#include <string.h>

/* p =2^255 -19 as a little-endian byte string. */
static const uint8_t iw_p_bytes[32] = {
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f
};

int iw_tn_pubkey_valid(const uint8_t key[32])
{
    gf p[4];
    u8 t[32];
    int i;

    /* Step1: canonical y. Strip the sign bit (byte31 bit7) and require y < p.
     * (Edwards25519 field elements must be strictly less than p.) */
    {
        uint8_t y[32];
        memcpy(y, key, 32);
        y[31] &= 0x7f;
        /* y >= p  <=>  lexicographic compare against p (both32-byte LE). */
        if (memcmp(y, iw_p_bytes, 32) >= 0)
            return 0;
    }

    /* Step2: decompress. unpackneg fails if the point is not on the curve. */
    if (unpackneg(p, key))
        return 0;

    /* Step3: round-trip. unpackneg produces -P (negated x), so re-encoding
     * must match the input with only the sign bit flipped. Non-canonical
     * encodings and garbage y values fail here. */
    pack(t, p);
    for (i = 0; i < 31; i++) {
        if (t[i] != key[i])
            return 0;
    }
    if ((u8)(t[31] ^ 0x80) != key[31])
        return 0;

    /* Step4: reject small-order points:8*P == identity.
     * p currently holds -P; tripling the doubling gives -8P, and
     * -8P == identity iff8P == identity. */
    add(p, p);
    add(p, p);
    add(p, p);
    pack(t, p);
    {
        static const u8 id_enc[32] = {1}; /* compressed identity (0,1) */
        if (memcmp(t, id_enc, 32) == 0)
            return 0;
    }
    return 1;
}


/* Seeded Ed25519 key derivation for PKCS#8/Go-compatible configuration keys. */
int iw_tn_ed25519_keypair_from_seed(uint8_t pk[32], uint8_t sk[64],
                                      const uint8_t seed[32])
{
    u8 d[64];
    gf p[4];
    int i;
    if (pk == NULL || sk == NULL || seed == NULL)
        return -1;
    memcpy(sk, seed, 32);
    crypto_hash(d, seed, 32);
    d[0] &= 248;
    d[31] &= 127;
    d[31] |= 64;
    scalarbase(p, d);
    pack(pk, p);
    for (i = 0; i < 32; i++)
        sk[32 + i] = pk[i];
    return 0;
}

/* Convert Ed25519 identity keys to the Curve25519 representation used by
 * golang.org/x/crypto/nacl/box. */
int iw_tn_ed25519_public_to_curve25519(uint8_t out[32], const uint8_t ed[32])
{
    gf p[4], numerator, denominator, inverse, u;
    if (out == NULL || ed == NULL || !iw_tn_pubkey_valid(ed) ||
        unpackneg(p, ed) != 0)
        return -1;
    /* unpackneg gives affine Y in p[1] with projective Z = 1.
     * Montgomery u = (1 + y) / (1 - y). */
    A(numerator, p[2], p[1]);
    Z(denominator, p[2], p[1]);
    inv25519(inverse, denominator);
    M(u, numerator, inverse);
    pack25519(out, u);
    memset(p, 0, sizeof p);
    memset(numerator, 0, sizeof numerator);
    memset(denominator, 0, sizeof denominator);
    memset(inverse, 0, sizeof inverse);
    memset(u, 0, sizeof u);
    return 0;
}

int iw_tn_ed25519_private_to_curve25519(uint8_t out[32], const uint8_t ed[64])
{
    uint8_t digest[64];
    if (out == NULL || ed == NULL)
        return -1;
    if (crypto_hash(digest, ed, 32) != 0) {
        memset(digest, 0, sizeof digest);
        return -1;
    }
    memcpy(out, digest, 32);
    memset(digest, 0, sizeof digest);
    return 0;
}

/* NaCl box precomputation with Go's Curve25519 all-zero shared-secret check. */
int iw_tn_box_precompute(uint8_t out[32], const uint8_t remote[32],
                         const uint8_t local[32])
{
    uint8_t shared[32];
    uint8_t nonzero = 0;
    unsigned i;
    if (out == NULL || remote == NULL || local == NULL)
        return -1;
    if (crypto_scalarmult(shared, local, remote) != 0) {
        memset(shared, 0, sizeof shared);
        return -1;
    }
    for (i = 0; i < sizeof shared; i++)
        nonzero |= shared[i];
    if (nonzero == 0) {
        memset(shared, 0, sizeof shared);
        return -1;
    }
    crypto_core_hsalsa20(out, _0, shared, sigma);
    memset(shared, 0, sizeof shared);
    return 0;
}
