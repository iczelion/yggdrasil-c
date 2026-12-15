/* SHA-256 helper used by Yggdrasil encrypted-session group authentication. */
#ifndef YGGDRASIL_SHA256_H
#define YGGDRASIL_SHA256_H
#include <stddef.h>
#include <stdint.h>
#define YGG_SHA256_SIZE 32u
int ygg_sha256(uint8_t out[YGG_SHA256_SIZE], const uint8_t *message,
               size_t message_length);
#endif
