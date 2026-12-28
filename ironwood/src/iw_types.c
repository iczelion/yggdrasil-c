/* ironwood-c: types implementation. */
#include "ironwood/iw_types.h"
#include "ironwood/iw_crypto.h"

#include <string.h>
#include <stdio.h>

/* From vendor/tweetnacl_ext.c (shares TweetNaCl's internals). */
int iw_tn_pubkey_valid(const uint8_t key[IW_PUBKEY_SIZE]);

const char *iw_error_str(iw_error e)
{
    switch (e) {
    case IW_ERR_UNDEFINED:          return "ErrUndefined";
    case IW_ERR_ENCODE:             return "ErrEncode";
    case IW_ERR_DECODE:             return "ErrDecode";
    case IW_ERR_CLOSED:             return "ErrClosed";
    case IW_ERR_TIMEOUT:            return "ErrTimeout";
    case IW_ERR_BAD_MESSAGE:        return "ErrBadMessage";
    case IW_ERR_EMPTY_MESSAGE:      return "ErrEmptyMessage";
    case IW_ERR_OVERSIZED_MESSAGE:  return "ErrOversizedMessage";
    case IW_ERR_UNRECOGNIZED_MESSAGE: return "ErrUnrecognizedMessage";
    case IW_ERR_PEER_NOT_FOUND:     return "ErrPeerNotFound";
    case IW_ERR_BAD_ADDRESS:        return "ErrBadAddress";
    case IW_ERR_BAD_KEY:            return "ErrBadKey";
    default:                        break;
    }
    /* Go stringer fallback: "Error(<n>)" (sprintf: snprintf is missing from
     * the XP-era msvcrt.dll exports; the output is bounded by construction).
     * IW-12: thread-local buffer (Go returns a fresh string). */
    {
        static _Thread_local char buf[32];
        sprintf(buf, "Error(%u)", (unsigned)e);
        return buf;
    }
}

int iw_pubkey_equal(const iw_pubkey *a, const iw_pubkey *b)
{
    return memcmp(a->b, b->b, IW_PUBKEY_SIZE) == 0;
}

int iw_pubkey_less(const iw_pubkey *a, const iw_pubkey *b)
{
    /* Go: byte-lexicographic over the array. */
    int c = memcmp(a->b, b->b, IW_PUBKEY_SIZE);
    return c < 0;
}

void iw_pubkey_to_addr(const iw_pubkey *k, iw_addr *a)
{
    memcpy(a->b, k->b, IW_PUBKEY_SIZE);
}

void iw_addr_hex(const iw_addr *a, char *out)
{
    static const char hex[] = "0123456789abcdef";
    int i;
    for (i = 0; i < IW_PUBKEY_SIZE; i++) {
        out[i * 2]     = hex[a->b[i] >> 4];
        out[i * 2 + 1] = hex[a->b[i] & 15];
    }
    out[IW_PUBKEY_SIZE * 2] = '\0';
}

int iw_pubkey_valid(const uint8_t key[IW_PUBKEY_SIZE])
{
    return iw_tn_pubkey_valid(key);
}
