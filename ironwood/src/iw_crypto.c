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

void iw_random_bytes(uint8_t *buf, size_t len)
{
    randombytes(buf, (unsigned long long)len);
}
