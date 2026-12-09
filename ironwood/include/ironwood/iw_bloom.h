/* ironwood-c: bloom filter ported from network/bloomfilter.go.
 * Layout matches bits-and-blooms/bloom v3 with m=8192, k=8, plus the
 * ironwood wire encoding (flags0, flags1, big-endian keep-words). */
#ifndef IRONWOOD_IW_BLOOM_H
#define IRONWOOD_IW_BLOOM_H

#include <stdint.h>
#include <stddef.h>
#include "ironwood/iw_types.h"

#define IW_BLOOM_F 16                       /* flag bytes (each covers8 words) */
#define IW_BLOOM_U (IW_BLOOM_F * 8)         /* uint64 words:128 */
#define IW_BLOOM_B (IW_BLOOM_U * 8)         /* bytes:1024 */
#define IW_BLOOM_M (IW_BLOOM_B * 8)         /* bits:8192 */
#define IW_BLOOM_K 8                        /* hash functions per key */

typedef struct iw_bloom {
    uint64_t w[IW_BLOOM_U];
} iw_bloom;

void iw_bloom_init(iw_bloom *b);                    /* zeroed filter */
void iw_bloom_add_key(iw_bloom *b, const iw_pubkey *key);
void iw_bloom_add_filter(iw_bloom *b, const iw_bloom *other); /* OR-merge */
int  iw_bloom_test(const iw_bloom *b, const uint8_t *key, size_t len);
int  iw_bloom_equal(const iw_bloom *a, const iw_bloom *b);
void iw_bloom_copy(iw_bloom *dst, const iw_bloom *src);

/* Encoded size (Go bloom.size): flags0 + flags1 +8 per mixed word. */
size_t iw_bloom_size(const iw_bloom *b);

/* Encode into out (capacity >= iw_bloom_size). Returns bytes written,
 * or0 on failure (should not happen for sized buffers). */
size_t iw_bloom_encode(const iw_bloom *b, uint8_t *out);

/* Decode from data/len. Returns IW_ERR_DECODE on malformed input,0 on
 * success (trailing bytes are an error, matching Go). */
iw_error iw_bloom_decode(iw_bloom *b, const uint8_t *data, size_t len);

#endif /* IRONWOOD_IW_BLOOM_H */
