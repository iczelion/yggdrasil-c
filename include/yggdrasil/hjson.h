/* Compact HJSON/JSON parser for Yggdrasil-compatible configuration files. */
#ifndef YGGDRASIL_HJSON_H
#define YGGDRASIL_HJSON_H

#include <stddef.h>
#include <stdint.h>

typedef enum ygg_hjson_type {
    YGG_HJSON_NULL = 0,
    YGG_HJSON_BOOL,
    YGG_HJSON_NUMBER,
    YGG_HJSON_STRING,
    YGG_HJSON_ARRAY,
    YGG_HJSON_OBJECT
} ygg_hjson_type;

typedef struct ygg_hjson_value ygg_hjson_value;

typedef struct ygg_hjson_member {
    char *key;
    size_t key_length;
    ygg_hjson_value *value;
} ygg_hjson_member;

struct ygg_hjson_value {
    ygg_hjson_type type;
    union {
        int boolean;
        struct { char *text; size_t length; } scalar; /* string or number */
        struct { ygg_hjson_value **items; size_t count; } array;
        struct { ygg_hjson_member *items; size_t count; } object;
    } as;
};

typedef struct ygg_hjson_error {
    size_t line;
    size_t column;
    char message[320];
} ygg_hjson_error;

#define YGG_HJSON_MAX_INPUT_BYTES (1024u * 1024u)
#define YGG_HJSON_MAX_DEPTH 64u
#define YGG_HJSON_MAX_NODES 65536u

/* Parse UTF-8 HJSON or strict JSON. Root braces may be omitted. On failure,
 * *out is NULL and error receives the first diagnostic. */
int ygg_hjson_parse(const char *input, size_t input_length,
                    ygg_hjson_value **out, ygg_hjson_error *error);
void ygg_hjson_free(ygg_hjson_value *value);

/* Exact-case, last-duplicate-wins lookup, matching ordinary JSON decoding. */
const ygg_hjson_value *ygg_hjson_object_get(const ygg_hjson_value *object,
                                             const char *key);

#endif /* YGGDRASIL_HJSON_H */
