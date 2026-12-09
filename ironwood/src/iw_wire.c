/* ironwood-c: wire primitives (uvarint = unsigned LEB128, Go semantics). */
#include "ironwood/iw_wire.h"

#include <string.h>

size_t iw_uvarint_size(uint64_t u)
{
    size_t n = 1;
    while (u >= 0x80) {
        u >>= 7;
        n++;
    }
    return n;
}

size_t iw_uvarint_encode(uint64_t u, uint8_t *out)
{
    size_t i = 0;
    while (u >= 0x80) {
        out[i] = (uint8_t)(u) | 0x80;
        u >>= 7;
        i++;
    }
    out[i] = (uint8_t)u;
    return i + 1;
}

int iw_uvarint_decode(uint64_t *out, const uint8_t *data, size_t len)
{
    /* Faithful port of encoding/binary.Uvarint. */
    uint64_t x = 0;
    unsigned s = 0;
    size_t i;
    for (i = 0; i < len; i++) {
        uint8_t b = data[i];
        if (i == 10) {                 /* MaxVarintLen64 */
            return -1;
        }
        if (b < 0x80) {
            if (i == 9 && b > 1) {     /* would overflow64 bits */
                return -1;
            }
            *out = x | ((uint64_t)b << s);
            return (int)(i + 1);
        }
        x |= ((uint64_t)(b & 0x7f)) << s;
        s += 7;
    }
    return 0;                          /* short buffer */
}

int iw_wire_chop_slice(uint8_t *out, size_t outlen,
                       const uint8_t **data, size_t *dlen)
{
    if (*dlen < outlen)
        return 0;
    memcpy(out, *data, outlen);
    *data += outlen;
    *dlen -= outlen;
    return 1;
}

int iw_wire_chop_bytes(const uint8_t **out, const uint8_t **data,
                       size_t *dlen, size_t size)
{
    if (*dlen < size)
        return 0;
    *out = *data;
    *data += size;
    *dlen -= size;
    return 1;
}

int iw_wire_chop_uint(uint64_t *out, const uint8_t **data, size_t *dlen)
{
    int n = iw_uvarint_decode(out, *data, *dlen);
    if (n <= 0)
        return 0;
    *data += n;
    *dlen -= (size_t)n;
    return 1;
}
