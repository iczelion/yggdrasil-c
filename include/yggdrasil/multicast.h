/* yggdrasil-c: multicast peer discovery (port of yggdrasil-go v0.5.15
 * src/multicast: advertisement.go + multicast.go). Beacons go to the
 * well-known group [ff02::114]:9001 on each configured interface; valid
 * beacons from other nodes trigger an automatic ygg_node_add_peer call. */
#ifndef YGGDRASIL_MULTICAST_H
#define YGGDRASIL_MULTICAST_H

#include "yggdrasil/config.h"
#include "yggdrasil/node.h"

typedef struct ygg_multicast ygg_multicast;

/* Beacon wire format (advertisement.go): u16be major | u16be minor |
 * pubkey[32] | u16be port | u16be hash_len | hash[hash_len]. */
#define YGG_MULTICAST_BEACON_MIN 40u
#define YGG_MULTICAST_GROUP_INIT \
    { 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x14 } /* ff02::114 */
#define YGG_MULTICAST_VERSION_MAJOR 0u /* core.ProtocolVersionMajor */
#define YGG_MULTICAST_VERSION_MINOR 5u /* core.ProtocolVersionMinor */

typedef struct ygg_multicast_beacon {
    unsigned int major;
    unsigned int minor;
    uint8_t public_key[32];
    unsigned int port;
    uint8_t hash[64];
    unsigned int hash_length;
} ygg_multicast_beacon;

/* 0 ok, -1 malformed. hash_length is bounded by sizeof hash (64). */
int ygg_multicast_beacon_decode(const uint8_t *data, size_t length,
                                ygg_multicast_beacon *out);
/* Returns the encoded length (40 + hash_length) or 0 when cap is too
 * small / hash_length is out of range. */
size_t ygg_multicast_beacon_encode(const ygg_multicast_beacon *beacon,
                                   uint8_t *out, size_t cap);
/* hash = BLAKE2b-512(key = group password, message = public key), the
 * Go blake2b.New512(password) + Write(pubkey) construction. */
void ygg_multicast_beacon_hash(uint8_t out[64], const uint8_t public_key[32],
                               const void *password, size_t password_length);

/* Regex-subset interface matcher (Go regexp subset: ^ $ . * + ? [...] with
 * \ escapes; no groups or alternation). Returns 1 on match. */
int ygg_multicast_match(const char *pattern, const char *text);

/* Interface selection rule (config MulticastInterfaces entry). */
typedef struct ygg_multicast_rule {
    const char *pattern;
    int beacon;
    int listen;
} ygg_multicast_rule;

/* Go 0.5.16 (e396fa8): rules are evaluated in configuration order; the
 * FIRST rule whose regex matches the interface name decides. A matching
 * rule with beacon=0 and listen=0 is an explicit disable of the
 * interface and stops the evaluation even if later rules match.
 * Returns the index of the deciding rule (0..count-1), or -1 when no rule
 * matches the interface. */
int ygg_multicast_select_rule(const ygg_multicast_rule *rules, size_t count,
                              const char *name, const char *alt_name);

/* Start discovery using the config's MulticastInterfaces entries. Empty
 * selection is a no-op success with *out set to NULL. */
ygg_node_result ygg_multicast_start(ygg_node *node, const ygg_config *config,
                                    ygg_multicast **out, ygg_node_error *error);
/* Stop threads and sockets. Idempotent; destroy frees. */
void ygg_multicast_stop(ygg_multicast *m);
void ygg_multicast_destroy(ygg_multicast *m);
/* Send beacons immediately (Go AnnounceNow). */
void ygg_multicast_announce_now(ygg_multicast *m);

/* Admin getmulticastinterfaces state, sorted by interface name. */
typedef struct ygg_multicast_ifstate {
    char name[64];
    char address[80]; /* "[fe80::x%zone]:port" of the listener, or "-" */
    int beacon;
    int listen;
    int password; /* 1 when a password is configured */
} ygg_multicast_ifstate;

size_t ygg_multicast_snapshot(ygg_multicast *m, ygg_multicast_ifstate *out,
                              size_t cap);

/* The running module of this process (admin query target), or NULL. */
ygg_multicast *ygg_multicast_active(void);

#endif /* YGGDRASIL_MULTICAST_H */
