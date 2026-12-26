/* yggdrasil-c: port of yggdrasil 0.5.16 src/address — IPv6 <-> ed25519 key mapping. */
#ifndef YGGDRASIL_ADDR_H
#define YGGDRASIL_ADDR_H

#include <stdint.h>

#define YGG_ADDR_SIZE    16
#define YGG_SUBNET_SIZE 8

/* address =0x02 || ones(~key) || truncated ~key bits  (128 bit) */
void ygg_addr_for_key(const uint8_t key[32], uint8_t addr[YGG_ADDR_SIZE]);
/* subnet = address first8 bytes with bit0 of byte0 set (0x03 ...) */
void ygg_subnet_for_key(const uint8_t key[32], uint8_t snet[YGG_SUBNET_SIZE]);
/* partial key recovered from an address (unknown bits =1s) */
void ygg_addr_get_key(const uint8_t addr[YGG_ADDR_SIZE], uint8_t out[32]);
void ygg_subnet_get_key(const uint8_t snet[YGG_SUBNET_SIZE], uint8_t out[32]);

int ygg_addr_is_valid(const uint8_t addr[YGG_ADDR_SIZE]);
int ygg_subnet_is_valid(const uint8_t snet[YGG_SUBNET_SIZE]);
int ygg_addr_equal(const uint8_t a[YGG_ADDR_SIZE], const uint8_t b[YGG_ADDR_SIZE]);
int ygg_subnet_equal(const uint8_t a[YGG_SUBNET_SIZE], const uint8_t b[YGG_SUBNET_SIZE]);

/* yggdrasil keyXform: SubnetForKey(key).GetKey() — used for bloom xforms and
 * partial-key lookup matching. Works on full keys and on partial keys alike. */
void ygg_addr_bloom_xform(const uint8_t in[32], uint8_t out[32]);

/* textual IPv6 (inet_pton/inet_ntop style, XP-safe own implementation) */
int ygg_addr_parse(const char *s, uint8_t out[YGG_ADDR_SIZE]);   /*1 ok,0 bad */
void ygg_addr_format(const uint8_t addr[YGG_ADDR_SIZE], char out[46]);

#endif
