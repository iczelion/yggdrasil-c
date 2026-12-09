/* ironwood-c: wire primitives ported from network/wire.go.
 * Uvarints follow encoding/binary.Uvarint / PutUvarint (unsigned LEB128). */
#ifndef IRONWOOD_IW_WIRE_H
#define IRONWOOD_IW_WIRE_H

#include <stdint.h>
#include <stddef.h>

/* Number of bytes PutUvarint would write for u. */
size_t iw_uvarint_size(uint64_t u);

/* Encodes u into out (caller ensures capacity >= 10). Returns bytes written. */
size_t iw_uvarint_encode(uint64_t u, uint8_t *out);

/* Port of binary.Uvarint:
 *  >0 : value decoded, return = bytes consumed
 *   0 : buffer too short (empty)
 *  -1 : overflow (more than MaxVarintLen64 bytes or final byte too large)
 * Mirrors Go: returns -(i+1) style negatives for overflow; callers treat
 * any value <= 0 as failure, exactly like wire.go does (l <= 0). */
int iw_uvarint_decode(uint64_t *out, const uint8_t *data, size_t len);

/* wireChopSlice: copy outlen bytes from data into out, advancing the data
 * pointer and decreasing dlen. Returns 1 on success, 0 if not enough data. */
int iw_wire_chop_slice(uint8_t *out, size_t outlen,
                       const uint8_t **data, size_t *dlen);

/* wireChopBytes: advance *data by size, set *out to the taken bytes. */
int iw_wire_chop_bytes(const uint8_t **out, const uint8_t **data,
                       size_t *dlen, size_t size);

/* wireChopUint: decode one uvarint from *data and advance. */
int iw_wire_chop_uint(uint64_t *out, const uint8_t **data, size_t *dlen);

#endif /* IRONWOOD_IW_WIRE_H */
