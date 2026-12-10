/* ironwood-c: crypto layer over TweetNaCl (Ed25519 + X25519 + XSalsa20-Poly1305).
 * Key/signature layouts match Go crypto/ed25519 byte-for-byte. */
#ifndef IRONWOOD_IW_CRYPTO_H
#define IRONWOOD_IW_CRYPTO_H

#include <stdint.h>
#include <stddef.h>
#include "ironwood/iw_types.h"

typedef struct iw_crypto {
    iw_privkey privateKey;
    iw_pubkey  publicKey;
} iw_crypto;

/* Port of (*crypto).init: copy64-byte Go ed25519 private key, derive public
 * part, validate. Returns0 or IW_ERR_BAD_KEY. */
int iw_crypto_init(iw_crypto *c, const uint8_t *secret /*64*/);

/* Deterministic Go-compatible Ed25519 private key from a 32-byte seed. */
int iw_crypto_from_seed(iw_crypto *c, const uint8_t seed[32]);

/* Fresh keypair from the OS CSPRNG. Returns0 or IW_ERR_BAD_KEY. */
int iw_crypto_keygen(iw_crypto *c);

/* ed25519.Sign / Verify. iw_crypto_verify returns1 ok,0 bad.
 * S < L is enforced explicitly (Go/RFC8032 strictness; TweetNaCl alone
 * accepts malleable S). */
void iw_crypto_sign(const iw_privkey *key,
                    const uint8_t *msg, size_t len,
                    iw_signature *sig);
int  iw_crypto_verify(const iw_pubkey *key,
                      const uint8_t *msg, size_t len,
                      const iw_signature *sig);

/* CSPRNG for key generation (backing for TweetNaCl's randombytes). */
void iw_random_bytes(uint8_t *buf, size_t len);

#endif /* IRONWOOD_IW_CRYPTO_H */
