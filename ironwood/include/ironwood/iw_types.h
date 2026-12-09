/* ironwood-c: port of github.com/Arceliar/ironwood types package.
 * Target: Windows XP x86, C99, built with w64devkit gcc. */
#ifndef IRONWOOD_IW_TYPES_H
#define IRONWOOD_IW_TYPES_H

#include <stdint.h>
#include <stddef.h>

/* Error codes: numeric values match the Go `types.Error` iota order. */
typedef enum iw_error {
    IW_ERR_UNDEFINED = 0,
    IW_ERR_ENCODE,
    IW_ERR_DECODE,
    IW_ERR_CLOSED,
    IW_ERR_TIMEOUT,
    IW_ERR_BAD_MESSAGE,
    IW_ERR_EMPTY_MESSAGE,
    IW_ERR_OVERSIZED_MESSAGE,
    IW_ERR_UNRECOGNIZED_MESSAGE,
    IW_ERR_PEER_NOT_FOUND,
    IW_ERR_BAD_ADDRESS,
    IW_ERR_BAD_KEY
} iw_error;

/* String names match the Go stringer output ("ErrEncode", ...). */
const char *iw_error_str(iw_error e);

#define IW_PUBKEY_SIZE  32
#define IW_PRIVKEY_SIZE 64   /* Go ed25519 layout: seed(32) || pub(32) */
#define IW_SIG_SIZE     64

typedef struct iw_pubkey   { uint8_t b[IW_PUBKEY_SIZE]; }  iw_pubkey;
typedef struct iw_privkey  { uint8_t b[IW_PRIVKEY_SIZE]; } iw_privkey;
typedef struct iw_signature{ uint8_t b[IW_SIG_SIZE]; }     iw_signature;

/* types.Addr: wrapper around an ed25519 public key. */
typedef struct iw_addr { uint8_t b[IW_PUBKEY_SIZE]; } iw_addr;

/* Byte-lexicographic equality/ordering, matching Go array comparison. */
int iw_pubkey_equal(const iw_pubkey *a, const iw_pubkey *b);
int iw_pubkey_less(const iw_pubkey *a, const iw_pubkey *b);

void iw_pubkey_to_addr(const iw_pubkey *k, iw_addr *a);
/* hex.EncodeToString semantics: lowercase, 64 chars + NUL (out must hold 65). */
void iw_addr_hex(const iw_addr *a, char *out);

/* Port of types.IsPublicKeyValid:
 * canonical decompression (edwards25519 SetBytes) + round-trip + reject
 * points with 8*P == identity (small order / torsion). */
int iw_pubkey_valid(const uint8_t key[IW_PUBKEY_SIZE]);

#endif /* IRONWOOD_IW_TYPES_H */
