/* Yggdrasil 0.5.16 NodeConfig schema for the C gateway. */
#ifndef YGGDRASIL_CONFIG_H
#define YGGDRASIL_CONFIG_H

#include <stddef.h>
#include <stdint.h>

#include "yggdrasil/hjson.h"

#define YGG_CONFIG_PRIVATE_KEY_SIZE 64u
#define YGG_CONFIG_PUBLIC_KEY_SIZE 32u

typedef struct ygg_config_string_list {
    char **items;
    size_t count;
    int is_null; /* explicit JSON null (Go: nil slice marshals as null) */
} ygg_config_string_list;

typedef struct ygg_config_interface_peers {
    char *interface_name;
    ygg_config_string_list peers; /* peers.is_null tracks an explicit null */
} ygg_config_interface_peers;

typedef struct ygg_config_multicast_interface {
    char *regex;
    int beacon;
    int listen;
    uint16_t port;
    uint64_t priority;
    char *password;
} ygg_config_multicast_interface;

typedef struct ygg_config {
    uint8_t private_key[YGG_CONFIG_PRIVATE_KEY_SIZE];
    int has_private_key;
    char *private_key_path;

    ygg_config_string_list peers;
    ygg_config_interface_peers *interface_peers;
    size_t interface_peers_count;
    ygg_config_string_list listen;
    char *admin_listen;
    ygg_config_multicast_interface *multicast_interfaces;
    size_t multicast_interfaces_count;
    ygg_config_string_list allowed_public_keys;
    int interface_peers_is_null;
    int multicast_interfaces_is_null;
    char *group_password;
    char *if_name;
    uint64_t if_mtu;
    /* C extension (not in Go 0.5.16; Go ignores unknown fields): TUN
     * backend selection on Windows, "auto" (default; wintun with
     * TAP-Windows fallback), "wintun" or "tap". NULL = "auto". Parsed
     * on input only - it is never emitted by -genconf/-normaliseconf so
     * the generated config stays byte-compatible with the Go release. */
    char *if_backend;
    int log_lookups;
    int node_info_privacy;
    int node_info_is_null;
    const ygg_hjson_value *node_info; /* borrowed from document */
    ygg_hjson_value *document;        /* owned by this config */
} ygg_config;

typedef struct ygg_config_error {
    size_t line;
    size_t column;
    char field[96];
    char message[512];
    /* 1 when the failure happened opening the config file (Go panic at
     * the os.Open site), 0 for read/parse/postprocess failures. */
    int stage;
} ygg_config_error;

/* Zero-initialize before first parse. parse_text replaces an existing config
 * only after the full input validates; ygg_config_free releases all storage. */
void ygg_config_init(ygg_config *config);
void ygg_config_free(ygg_config *config);

/* Defaults match yggdrasil-go 0.5.16 for Windows or generic Linux/POSIX. */
int ygg_config_init_defaults(ygg_config *config, ygg_config_error *error);

/* HJSON/JSON NodeConfig reader. Unknown fields are ignored; known fields are
 * type-checked. PrivateKeyPath overrides PrivateKey and reads Ed25519 PKCS#8. */
int ygg_config_parse_text(const char *input, size_t input_length,
                          ygg_config *out, ygg_config_error *error);
int ygg_config_load_file(const char *path, ygg_config *out,
                         ygg_config_error *error);

/* Serialize a configuration in yggdrasil-go -genconf shape (JSON, or HJSON
 * with comments and bare keys). Returns 1 on success; *length_out excludes
 * the terminating NUL. NodeInfo is emitted recursively. Field omission
 * follows Go encoding/json omitempty tags (PrivateKey/PrivateKeyPath/
 * AdminListen/LogLookups and multicast Port/Priority are omitted when
 * empty; nil slices/maps are null in JSON but []/{} in HJSON). Callers
 * mimic Go by clearing AdminListen (daemon) or setting it to "none"
 * (yggstack) and clearing the key when PrivateKeyPath is set before
 * calling these (has_private_key = 0 omits PrivateKey). */
int ygg_config_format_json(const ygg_config *config, char *out,
                           size_t capacity, size_t *length_out);
int ygg_config_format_hjson(const ygg_config *config, char *out,
                            size_t capacity, size_t *length_out);

/* PEM (PKCS#8) form of the configured private key, as produced by Go
 * -exportkey (x509.MarshalPKCS8PrivateKey + pem.EncodeToMemory). The
 * seed is the first 32 bytes of private_key. Returns 1 on success. */
int ygg_config_format_pem_private_key(const ygg_config *config, char *out,
                                      size_t capacity, size_t *length_out);

/* Go encoding/hex DecodeString semantics: validates every character
 * (first invalid byte wins), then odd length. On success copies up to
 * capacity decoded bytes and sets *length_out to the decoded length
 * (which may exceed capacity). On failure returns 0 and writes the Go
 * error text ("encoding/hex: ...") into errmsg. */
int ygg_config_hex_decode_go(const char *text, uint8_t *out,
                             size_t capacity, size_t *length_out,
                             char *errmsg, size_t errcap);

/* Set/clear string fields (frees the old value). Used by the CLI front
 * ends to mimic Go mutations (AdminListen="", AdminListen="none",
 * dropping PrivateKey when PrivateKeyPath is set, ...). */
void ygg_config_set_admin_listen(ygg_config *config, const char *value);
void ygg_config_clear_private_key(ygg_config *config);

#endif /* YGGDRASIL_CONFIG_H */
