/* RFC 8032 Ed25519 seed expansion, used to load PKCS#8 private keys. */
#include "ironwood/iw_crypto.h"

#include <stdio.h>
#include <string.h>

static int checks;
static int fails;

#define CHECK(expr, label) do { \
    checks++; \
    if (!(expr)) { \
        fails++; \
        printf("FAIL %s (line %d)\n", label, __LINE__); \
    } \
} while (0)

static int decode_hex(const char *s, uint8_t *out, size_t n)
{
    size_t i;
    if (strlen(s) != n * 2)
        return 0;
    for (i = 0; i < n; i++) {
        unsigned a, b;
        char ca = s[2 * i], cb = s[2 * i + 1];
        if (ca >= '0' && ca <= '9') a = (unsigned)(ca - '0');
        else if (ca >= 'a' && ca <= 'f') a = (unsigned)(ca - 'a' + 10);
        else if (ca >= 'A' && ca <= 'F') a = (unsigned)(ca - 'A' + 10);
        else return 0;
        if (cb >= '0' && cb <= '9') b = (unsigned)(cb - '0');
        else if (cb >= 'a' && cb <= 'f') b = (unsigned)(cb - 'a' + 10);
        else if (cb >= 'A' && cb <= 'F') b = (unsigned)(cb - 'A' + 10);
        else return 0;
        out[i] = (uint8_t)((a << 4) | b);
    }
    return 1;
}

int main(void)
{
    static const char seed_hex[] =
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    static const char public_hex[] =
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    uint8_t seed[32], expected[32];
    iw_crypto crypto;

    CHECK(decode_hex(seed_hex, seed, sizeof seed), "RFC seed decodes");
    CHECK(decode_hex(public_hex, expected, sizeof expected), "RFC public key decodes");
    CHECK(iw_crypto_from_seed(&crypto, seed) == 0, "seed expands successfully");
    CHECK(memcmp(crypto.publicKey.b, expected, sizeof expected) == 0,
          "seed produces RFC 8032 public key");
    CHECK(memcmp(crypto.privateKey.b, seed, sizeof seed) == 0,
          "private key begins with seed");
    CHECK(memcmp(crypto.privateKey.b + 32, expected, sizeof expected) == 0,
          "Go private-key layout stores public key suffix");
    CHECK(iw_crypto_from_seed(NULL, seed) == IW_ERR_BAD_KEY,
          "null output rejected");
    CHECK(iw_crypto_from_seed(&crypto, NULL) == IW_ERR_BAD_KEY,
          "null seed rejected");
    printf("keyseed_checks=%d keyseed_fails=%d\n", checks, fails);
    return fails != 0;
}
