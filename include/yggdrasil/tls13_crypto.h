/* yggdrasil-c: cryptographic primitives for the TLS 1.3 link transport.
 * Self-contained (streaming SHA-256, HMAC, HKDF, ChaCha20-Poly1305,
 * AES-128-GCM) so the engine has no dependencies beyond libc; the hash
 * and cipher constructions follow FIPS 180-4, RFC 2104, RFC 5869,
 * RFC 8439 and NIST SP 800-38D. */
#ifndef YGGDRASIL_TLS13_CRYPTO_H
#define YGGDRASIL_TLS13_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/* ---- streaming SHA-256 ---- */
typedef struct ygg_tls_sha256_ctx {
    uint32_t h[8];
    uint8_t buf[64];
    uint64_t total;
} ygg_tls_sha256_ctx;

void ygg_tls_sha256_init(ygg_tls_sha256_ctx *ctx);
void ygg_tls_sha256_update(ygg_tls_sha256_ctx *ctx, const uint8_t *data,
                           size_t length);
void ygg_tls_sha256_final(ygg_tls_sha256_ctx *ctx, uint8_t out[32]);
void ygg_tls_sha256(uint8_t out[32], const uint8_t *data, size_t length);

/* ---- HMAC-SHA256 (RFC 2104) ---- */
void ygg_tls_hmac_sha256(uint8_t out[32], const uint8_t *key, size_t key_length,
                         const uint8_t *msg, size_t msg_length);

/* ---- HKDF-SHA256 (RFC 5869) ---- */
void ygg_tls_hkdf_extract(uint8_t out[32], const uint8_t *salt,
                          size_t salt_length, const uint8_t *ikm,
                          size_t ikm_length);
void ygg_tls_hkdf_expand(uint8_t *out, size_t out_length, const uint8_t prk[32],
                         const uint8_t *info, size_t info_length);

/* ---- raw stream ciphers / block cipher ---- */
void ygg_tls_chacha20_xor(uint8_t *out, const uint8_t *in, size_t length,
                          const uint8_t key[32], const uint8_t nonce[12],
                          uint32_t counter);
int ygg_tls_aes128_ecb_block(uint8_t out[16], const uint8_t key[16],
                             const uint8_t in[16]);

/* ---- AEAD (both over 16-byte tags) ---- */
int ygg_tls_chacha20poly1305_encrypt(uint8_t *out /* length + 16 */,
                                     const uint8_t key[32],
                                     const uint8_t nonce[12],
                                     const uint8_t *aad, size_t aad_length,
                                     const uint8_t *pt, size_t pt_length);
/* 0 ok, -1 authentication failure. */
int ygg_tls_chacha20poly1305_decrypt(uint8_t *out /* length - 16 */,
                                     const uint8_t key[32],
                                     const uint8_t nonce[12],
                                     const uint8_t *aad, size_t aad_length,
                                     const uint8_t *ct, size_t ct_length);
int ygg_tls_aes128gcm_encrypt(uint8_t *out /* length + 16 */,
                              const uint8_t key[16], const uint8_t nonce[12],
                              const uint8_t *aad, size_t aad_length,
                              const uint8_t *pt, size_t pt_length);
int ygg_tls_aes128gcm_decrypt(uint8_t *out /* length - 16 */,
                              const uint8_t key[16], const uint8_t nonce[12],
                              const uint8_t *aad, size_t aad_length,
                              const uint8_t *ct, size_t ct_length);

/* ---- TLS 1.2 additions (F-18): hash dispatch, generic AES/GCM ---- */
enum {
    YGG_TLS_HASH_SHA1 = 1,
    YGG_TLS_HASH_SHA256 = 2,
    YGG_TLS_HASH_SHA384 = 3,
    YGG_TLS_HASH_SHA512 = 4
};
enum {
    YGG_TLS_CURVE_P256 = 23,
    YGG_TLS_CURVE_P384 = 24,
    YGG_TLS_CURVE_P521 = 25
};
size_t ygg_tls_hash_len(int hash_id);
int ygg_tls_hash(int hash_id, uint8_t *out, const uint8_t *data, size_t length);
void ygg_tls_hmac(int hash_id, uint8_t *out, const uint8_t *key,
                  size_t key_length, const uint8_t *msg, size_t msg_length);
int ygg_tls_aes_ecb_encrypt_block(uint8_t out[16], const uint8_t *key,
                                  size_t key_len, const uint8_t in[16]);
int ygg_tls_aes_ecb_decrypt_block(uint8_t out[16], const uint8_t *key,
                                  size_t key_len, const uint8_t in[16]);
int ygg_tls_aesgcm_encrypt(uint8_t *out, const uint8_t *key, size_t key_len,
                           const uint8_t nonce[12], const uint8_t *aad,
                           size_t aad_length, const uint8_t *pt,
                           size_t pt_length);
int ygg_tls_aesgcm_decrypt(uint8_t *out, const uint8_t *key, size_t key_len,
                           const uint8_t nonce[12], const uint8_t *aad,
                           size_t aad_length, const uint8_t *ct,
                           size_t ct_length);
/* NIST P-256/384/521 key agreement / signatures (bignum, handshake-only).
 * make_keypair derives the scalar as (rand mod (n-1)) + 1 from caller
 * supplied randomness; pub_out is 0x04 || X || Y uncompressed. */
int ygg_tls_ec_make_keypair(int curve_id, const uint8_t *rand, size_t rand_len,
                            uint8_t *priv_out, uint8_t *pub_out);
int ygg_tls_ec_shared(int curve_id, const uint8_t *priv, size_t priv_len,
                      const uint8_t *pub_point, size_t pub_len,
                      uint8_t *shared_out);
int ygg_tls_ecdsa_verify(int curve_id, const uint8_t *pub_point, size_t pub_len,
                         const uint8_t *digest, size_t digest_len,
                         const uint8_t *sig, size_t sig_len);
/* RSA verification: digest must already match hash_id's length; pss!=0
 * selects RSA-PSS with SaltLengthEqualsHash (Go verifyHandshakeSignature),
 * otherwise PKCS#1 v1.5. n/e/sig are big-endian byte strings. */
int ygg_tls_rsa_verify(int hash_id, int pss, const uint8_t *n_bytes,
                       size_t n_len, const uint8_t *e_bytes, size_t e_len,
                       const uint8_t *digest, size_t digest_len,
                       const uint8_t *sig, size_t sig_len);

/* Poly1305 one-shot MAC (RFC 8439 §2.5), kept public for test vectors. */
void ygg_tls_poly1305(uint8_t tag[16], const uint8_t *msg, size_t msg_length,
                      const uint8_t key[32]);

#endif /* YGGDRASIL_TLS13_CRYPTO_H */
