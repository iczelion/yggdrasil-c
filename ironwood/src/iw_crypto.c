/* ironwood-c: Ed25519 wrappers over TweetNaCl, Go crypto/ed25519 compatible. */
#include "ironwood/iw_crypto.h"
#include "ironwood/iw_wire.h"

#include <string.h>
#include <stdlib.h>

/* Provided by src/iw_random.c (matches TweetNaCl's extern declaration). */
void randombytes(unsigned char *x, unsigned long long n);

/* Deterministic seed expansion implemented beside TweetNaCl static primitives. */
int iw_tn_ed25519_keypair_from_seed(uint8_t pk[32], uint8_t sk[64],
                                      const uint8_t seed[32]);
int iw_tn_ed25519_public_to_curve25519(uint8_t out[32], const uint8_t ed[32]);
int iw_tn_ed25519_private_to_curve25519(uint8_t out[32], const uint8_t ed[64]);
int iw_tn_box_precompute(uint8_t out[32], const uint8_t remote[32],
                         const uint8_t local[32]);

/* TweetNaCl API: the header carries the full macro chain
 * (crypto_sign -> crypto_sign_ed25519 -> crypto_sign_ed25519_tweet);
 * the implementation is linked from vendor/tweetnacl_ext.c. */
#include "tweetnacl.h"

/* Order L as a little-endian byte string (from TweetNaCl's table). */
static const uint8_t iw_L[32] = {
    0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10
};

/* Strict S < L check (Go rejects malleable signatures; TweetNaCl does not). */
static int iw_s_is_reduced(const uint8_t s[32])
{
    int i;
    for (i = 31; i >= 0; i--) {
        if (s[i] < iw_L[i]) return 1;
        if (s[i] > iw_L[i]) return 0;
    }
    return 0; /* S == L is not reduced */
}

int iw_crypto_init(iw_crypto *c, const uint8_t *secret)
{
    memcpy(c->privateKey.b, secret, IW_PRIVKEY_SIZE);
    memcpy(c->publicKey.b, secret + IW_PUBKEY_SIZE, IW_PUBKEY_SIZE);
    if (!iw_pubkey_valid(c->publicKey.b))
        return IW_ERR_BAD_KEY;
    return 0;
}

int iw_crypto_from_seed(iw_crypto *c, const uint8_t seed[32])
{
    if (c == NULL || seed == NULL)
        return IW_ERR_BAD_KEY;
    if (iw_tn_ed25519_keypair_from_seed(c->publicKey.b,
                                         c->privateKey.b, seed) != 0)
        return IW_ERR_BAD_KEY;
    if (!iw_pubkey_valid(c->publicKey.b))
        return IW_ERR_BAD_KEY;
    return 0;
}

int iw_crypto_keygen(iw_crypto *c)
{
    /* TweetNaCl layout: sk = random seed || pk — identical to Go's. */
    crypto_sign_keypair(c->publicKey.b, c->privateKey.b);
    if (!iw_pubkey_valid(c->publicKey.b))
        return IW_ERR_BAD_KEY;
    return 0;
}

void iw_crypto_sign(const iw_privkey *key,
                    const uint8_t *msg, size_t len,
                    iw_signature *sig)
{
    /* crypto_sign writes sig||msg into sm; take the first64 bytes. */
    uint8_t stack[64 + 512];
    uint8_t *sm = stack;
    unsigned long long smlen = 0;
    int heap = 0;

    if (len + 64 > sizeof stack) {
        sm = (uint8_t *)malloc(len + 64); /* see note below */
        heap = 1;
    }
    if (!sm) {
        memset(sig->b, 0, IW_SIG_SIZE);
        return;
    }
    crypto_sign(sm, &smlen, msg, (unsigned long long)len, key->b);
    memcpy(sig->b, sm, IW_SIG_SIZE);
    if (heap)
        free(sm);
}

int iw_crypto_verify(const iw_pubkey *key,
                     const uint8_t *msg, size_t len,
                     const iw_signature *sig)
{
    uint8_t stack[64 + 512];
    uint8_t *sm = stack;
    uint8_t *tmp;
    unsigned long long mlen = 0;
    int ok;

    if (!iw_s_is_reduced(sig->b + 32))
        return 0;

    if (len + 64 > sizeof stack) {
        sm = (uint8_t *)malloc(len + 64);
        if (!sm)
            return 0;
    }
    memcpy(sm, sig->b, IW_SIG_SIZE);
    memcpy(sm + 64, msg, len);

    tmp = (uint8_t *)malloc(len + 64);
    if (!tmp) {
        if (sm != stack)
            free(sm);
        return 0;
    }
    ok = (crypto_sign_open(tmp, &mlen, sm,
                           (unsigned long long)(len + 64), key->b) == 0) &&
         (mlen == (unsigned long long)len);
    free(tmp);
    if (sm != stack)
        free(sm);
    return ok;
}

int iw_ed25519_public_to_curve25519(const iw_pubkey *ed_public,
                                    uint8_t curve_public[IW_CURVE25519_KEY_SIZE])
{
    if (ed_public == NULL || curve_public == NULL)
        return -1;
    /* Go e2c conversion never validates the key (IW2-21). */
    return iw_tn_ed25519_public_to_curve25519(curve_public, ed_public->b);
}

int iw_ed25519_private_to_curve25519(const iw_privkey *ed_private,
                                     uint8_t curve_private[IW_CURVE25519_KEY_SIZE])
{
    if (ed_private == NULL || curve_private == NULL)
        return -1;
    return iw_tn_ed25519_private_to_curve25519(curve_private, ed_private->b);
}

int iw_box_keypair(uint8_t public_key[IW_CURVE25519_KEY_SIZE],
                   uint8_t private_key[IW_CURVE25519_KEY_SIZE])
{
    if (public_key == NULL || private_key == NULL)
        return -1;
    return crypto_box_keypair(public_key, private_key);
}

int iw_box_precompute(uint8_t shared[IW_CURVE25519_KEY_SIZE],
                      const uint8_t remote_public[IW_CURVE25519_KEY_SIZE],
                      const uint8_t local_private[IW_CURVE25519_KEY_SIZE])
{
    if (shared == NULL || remote_public == NULL || local_private == NULL)
        return -1;
    return iw_tn_box_precompute(shared, remote_public, local_private);
}

/* Raw X25519 (RFC 7748) shared secret, Go curve25519.X25519 semantics:
 * no HSalsa20, error on all-zero output. TLS 1.3 key agreement needs
 * this, not the NaCl box precomputed key. */
int iw_box_scalarmult(uint8_t shared[IW_CURVE25519_KEY_SIZE],
                      const uint8_t remote_public[IW_CURVE25519_KEY_SIZE],
                      const uint8_t local_private[IW_CURVE25519_KEY_SIZE])
{
    uint8_t nonzero = 0;
    unsigned i;
    if (shared == NULL || remote_public == NULL || local_private == NULL)
        return -1;
    if (crypto_scalarmult(shared, local_private, remote_public) != 0) {
        memset(shared, 0, IW_CURVE25519_KEY_SIZE);
        return -1;
    }
    for (i = 0; i < IW_CURVE25519_KEY_SIZE; i++)
        nonzero |= shared[i];
    if (nonzero == 0) {
        memset(shared, 0, IW_CURVE25519_KEY_SIZE);
        return -1;
    }
    return 0;
}

int iw_box_seal_after(uint8_t *ciphertext, size_t ciphertext_capacity,
                      size_t *ciphertext_length, const uint8_t *plaintext,
                      size_t plaintext_length,
                      const uint8_t nonce[IW_BOX_NONCE_SIZE],
                      const uint8_t shared[IW_CURVE25519_KEY_SIZE])
{
    size_t padded_length, result_length;
    uint8_t *padded_plaintext, *padded_ciphertext;
    int result;
    if (ciphertext == NULL || ciphertext_length == NULL || nonce == NULL ||
        shared == NULL || (plaintext_length != 0 && plaintext == NULL) ||
        plaintext_length > SIZE_MAX - 32u)
        return -1;
    result_length = plaintext_length + IW_BOX_OVERHEAD;
    if (ciphertext_capacity < result_length)
        return -1;
    padded_length = plaintext_length + 32u;
    padded_plaintext = (uint8_t *)calloc(1, padded_length);
    padded_ciphertext = (uint8_t *)malloc(padded_length);
    if (padded_plaintext == NULL || padded_ciphertext == NULL) {
        free(padded_plaintext);
        free(padded_ciphertext);
        return -1;
    }
    if (plaintext_length != 0)
        memcpy(padded_plaintext + 32, plaintext, plaintext_length);
    result = crypto_box_afternm(padded_ciphertext, padded_plaintext,
                                (unsigned long long)padded_length, nonce, shared);
    if (result == 0) {
        memcpy(ciphertext, padded_ciphertext + 16, result_length);
        *ciphertext_length = result_length;
    }
    memset(padded_plaintext, 0, padded_length);
    memset(padded_ciphertext, 0, padded_length);
    free(padded_plaintext);
    free(padded_ciphertext);
    return result;
}

int iw_box_open_after(uint8_t *plaintext, size_t plaintext_capacity,
                      size_t *plaintext_length, const uint8_t *ciphertext,
                      size_t ciphertext_length,
                      const uint8_t nonce[IW_BOX_NONCE_SIZE],
                      const uint8_t shared[IW_CURVE25519_KEY_SIZE])
{
    size_t padded_length, result_length;
    uint8_t *padded_ciphertext, *padded_plaintext;
    int result;
    if (plaintext_length == NULL || ciphertext == NULL || nonce == NULL ||
        shared == NULL || ciphertext_length < IW_BOX_OVERHEAD ||
        ciphertext_length > SIZE_MAX - 16u)
        return -1;
    result_length = ciphertext_length - IW_BOX_OVERHEAD;
    if (result_length != 0 && plaintext == NULL)
        return -1;
    if (plaintext_capacity < result_length)
        return -1;
    padded_length = ciphertext_length + 16u;
    padded_ciphertext = (uint8_t *)calloc(1, padded_length);
    padded_plaintext = (uint8_t *)malloc(padded_length);
    if (padded_ciphertext == NULL || padded_plaintext == NULL) {
        free(padded_ciphertext);
        free(padded_plaintext);
        return -1;
    }
    memcpy(padded_ciphertext + 16, ciphertext, ciphertext_length);
    result = crypto_box_open_afternm(padded_plaintext, padded_ciphertext,
                                     (unsigned long long)padded_length,
                                     nonce, shared);
    if (result == 0) {
        if (result_length != 0)
            memcpy(plaintext, padded_plaintext + 32, result_length);
        *plaintext_length = result_length;
    }
    memset(padded_ciphertext, 0, padded_length);
    memset(padded_plaintext, 0, padded_length);
    free(padded_ciphertext);
    free(padded_plaintext);
    return result;
}

void iw_random_bytes(uint8_t *buf, size_t len)
{
    randombytes(buf, (unsigned long long)len);
}
