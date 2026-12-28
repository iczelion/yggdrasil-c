/* JSON utilities for the admin API and NodeInfo wire encoding.
 * Scanner: one JSON value from a byte span, Go-encoding/json-style error
 * text. Writer: compact or 2-space-indented output matching Go's
 * json.Encoder (SetIndent("", "  ")). DOM serializer: ygg_hjson_value ->
 * compact JSON with object keys sorted like Go map marshaling. */
#ifndef YGGDRASIL_JSON_H
#define YGGDRASIL_JSON_H

#include <stddef.h>
#include <stdint.h>

#include "yggdrasil/hjson.h"

typedef enum ygg_json_type {
    YGG_JSON_NULL = 0,
    YGG_JSON_BOOL,
    YGG_JSON_NUMBER,
    YGG_JSON_STRING,
    YGG_JSON_ARRAY,
    YGG_JSON_OBJECT
} ygg_json_type;

typedef struct ygg_json_val {
    ygg_json_type type;
    const char *start; /* value span inside the input buffer */
    size_t length;
    int boolean;       /* YGG_JSON_BOOL */
} ygg_json_val;

typedef struct ygg_json_member {
    ygg_json_val key;   /* always YGG_JSON_STRING */
    ygg_json_val value;
} ygg_json_member;

/* Scan one JSON value from text[0..len). Returns 1 on success and sets
 * *val plus *consumed (bytes of input used, whitespace excluded). On
 * failure returns 0 and writes a Go-style diagnostic into err. */
int ygg_json_scan(const char *text, size_t len, ygg_json_val *val,
                  size_t *consumed, char *err, size_t errcap);

/* Object member iteration: index 0.. returns 1 and fills *out; 0 when
 * index is out of range (or val is not an object). */
int ygg_json_object_member(const ygg_json_val *obj, size_t index,
                           ygg_json_member *out);

/* Exact key lookup (Go json.Unmarshal field matching is case-insensitive;
 * callers that need exact match compare decoded keys themselves). Returns
 * the LAST duplicate member, like Go. 1 found, 0 absent. */
int ygg_json_object_find(const ygg_json_val *obj, const char *key,
                         ygg_json_val *out);

/* Decode a string value into out (NUL-terminated). Returns 1 ok,
 * 0 invalid/truncated. */
int ygg_json_string_decode(const ygg_json_val *str, char *out, size_t cap);

/* True when the value is the literal null. */
int ygg_json_is_null(const ygg_json_val *v);

/* ---- writer ---- */

typedef struct ygg_json_writer {
    char *buf;
    size_t len, cap;
    int pretty;  /* 2-space indent, Go json.Encoder style */
    int depth;
    int need_comma;
    int err;     /* sticky OOM flag */
    unsigned char kinds[64]; /* 0 = object, 1 = array per depth level */
} ygg_json_writer;

void ygg_json_writer_init(ygg_json_writer *w, int pretty);
void ygg_json_writer_free(ygg_json_writer *w);
/* Append raw bytes (used for pre-formatted fragments). */
void ygg_json_writer_raw(ygg_json_writer *w, const char *text, size_t len);
void ygg_json_obj_begin(ygg_json_writer *w);
void ygg_json_obj_end(ygg_json_writer *w);
void ygg_json_arr_begin(ygg_json_writer *w);
void ygg_json_arr_end(ygg_json_writer *w);
void ygg_json_key(ygg_json_writer *w, const char *key);
void ygg_json_str(ygg_json_writer *w, const char *s);
void ygg_json_strn(ygg_json_writer *w, const char *s, size_t n);
void ygg_json_bool(ygg_json_writer *w, int b);
void ygg_json_uint(ygg_json_writer *w, uint64_t v);
void ygg_json_int(ygg_json_writer *w, int64_t v);
/* Seconds from milliseconds: 2284 -> "2.284", 2000 -> "2" (Go float64
 * shortest form for whole values has no trailing ".0"). */
void ygg_json_secs_ms(ygg_json_writer *w, uint64_t ms);
void ygg_json_secs_ns(ygg_json_writer *w, uint64_t ns);
void ygg_json_null(ygg_json_writer *w);
/* key + string value convenience */
void ygg_json_kv_str(ygg_json_writer *w, const char *key, const char *val);
void ygg_json_kv_uint(ygg_json_writer *w, const char *key, uint64_t v);
void ygg_json_kv_bool(ygg_json_writer *w, const char *key, int b);
/* Emit raw JSON text as a key or as a value (whitespace re-indentation of
 * arbitrary input, like Go's json.RawMessage inside an encoder). */
void ygg_json_key_raw(ygg_json_writer *w, const char *text, size_t len);
void ygg_json_val_raw(ygg_json_writer *w, const char *text, size_t len);
/* Re-emit a scanned value with normalized whitespace but verbatim leaf
 * spans (echo of request fields). */
void ygg_json_echo(ygg_json_writer *w, const ygg_json_val *v);

/* Serialize an HJSON/JSON DOM as JSON with sorted object keys and Go string
 * escaping (used for NodeInfo payloads). Honors the writer's pretty mode.
 * Returns 0 on success. */
int ygg_hjson_to_json(const ygg_hjson_value *v, ygg_json_writer *w);

#endif /* YGGDRASIL_JSON_H */
