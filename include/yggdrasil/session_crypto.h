/* Group-password preimage for Ironwood encrypted sessions. */
#ifndef YGGDRASIL_SESSION_CRYPTO_H
#define YGGDRASIL_SESSION_CRYPTO_H
#include <stddef.h>
#include <stdint.h>
#define YGG_SESSION_AUTH_SIZE 32u
typedef struct ygg_session_group_auth { uint8_t secret[32]; int enabled; } ygg_session_group_auth;
int ygg_session_group_auth_init(ygg_session_group_auth *auth,const uint8_t *password,size_t password_length);
const uint8_t *ygg_session_group_auth_preimage(const ygg_session_group_auth *auth,size_t *length_out);
#endif
