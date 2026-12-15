/* Portable BLAKE2b-512 (keyed and unkeyed), used by the Yggdrasil 0.5.x
 * signed TCP-link metadata handshake. */
#ifndef YGGDRASIL_BLAKE2B_H
#define YGGDRASIL_BLAKE2B_H
#include <stddef.h>
#include <stdint.h>
#define YGG_BLAKE2B512_SIZE 64u
#define YGG_BLAKE2B_MAX_KEY_SIZE 64u
int ygg_blake2b512(uint8_t out[YGG_BLAKE2B512_SIZE],
                   const uint8_t *message, size_t message_length,
                   const uint8_t *key, size_t key_length);
#endif
