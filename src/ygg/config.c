/* yggdrasil-c: typed loader for yggdrasil-go 0.5.16 NodeConfig. */
#include "yggdrasil/config.h"
#include "ironwood/iw_crypto.h"

#include <errno.h>
#include <stdio.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <string.h>

#define CONFIG_FILE_MAX YGG_HJSON_MAX_INPUT_BYTES

static void error_clear(ygg_config_error *error)
{
    if (error != NULL)
        memset(error, 0, sizeof *error);
    if (error != NULL)
        error->stage = 0;
}

static void copy_truncated(char *target, size_t capacity, const char *source)
{
    size_t length;
    if (capacity == 0)
        return;
    if (source == NULL)
        source = "";
    length = strlen(source);
    if (length >= capacity)
        length = capacity - 1;
    memcpy(target, source, length);
    target[length] = '\0';
}

static void error_set(ygg_config_error *error, const char *field,
                      const char *message)
{
    if (error == NULL)
        return;
    error->line = 0;
    error->column = 0;
    copy_truncated(error->field, sizeof error->field, field);
    copy_truncated(error->message, sizeof error->message,
                   message == NULL ? "configuration error" : message);
}

static void error_set_field(ygg_config_error *error, const char *field)
{
    if (error != NULL)
        copy_truncated(error->field, sizeof error->field, field);
}

static char *duplicate_text(const char *text)
{
    size_t length;
    char *copy;
    if (text == NULL)
        text = "";
    length = strlen(text);
    if (length == (size_t)-1)
        return NULL;
    copy = (char *)malloc(length + 1);
    if (copy == NULL)
        return NULL;
    memcpy(copy, text, length + 1);
    return copy;
}

static char *duplicate_bytes(const char *text, size_t length)
{
    char *copy;
    if (text == NULL || memchr(text, '\0', length) != NULL ||
        length == (size_t)-1)
        return NULL;
    copy = (char *)malloc(length + 1);
    if (copy == NULL)
        return NULL;
    if (length != 0)
        memcpy(copy, text, length);
    copy[length] = '\0';
    return copy;
}

static int ascii_lower(int c)
{
    if (c >= 'A' && c <= 'Z')
        return c + ('a' - 'A');
    return c;
}

static int bytes_equal_ascii_case(const char *a, size_t a_length,
                                  const char *b)
{
    size_t i;
    size_t b_length = strlen(b);
    if (a_length != b_length)
        return 0;
    for (i = 0; i < a_length; i++) {
        if (ascii_lower((unsigned char)a[i]) !=
            ascii_lower((unsigned char)b[i]))
            return 0;
    }
    return 1;
}

static const ygg_hjson_value *object_get_field(const ygg_hjson_value *object,
                                               const char *field)
{
    size_t i;
    const ygg_hjson_value *found = NULL;
    if (object == NULL || object->type != YGG_HJSON_OBJECT)
        return NULL;
    for (i = 0; i < object->as.object.count; i++) {
        const ygg_hjson_member *member = &object->as.object.items[i];
        if (bytes_equal_ascii_case(member->key, member->key_length, field))
            found = member->value;
    }
    return found;
}


/* ---- Go hjson-go / encoding-json error compatibility helpers ---- */

static const char *go_errno_text(int e)
{
    switch (e) {
    case ENOENT: return "no such file or directory";
    case EACCES: return "permission denied";
    case EPERM: return "operation not permitted";
    case EISDIR: return "is a directory";
    case ENOTDIR: return "not a directory";
    case EINVAL: return "invalid argument";
    case ENAMETOOLONG: return "file name too long";
    case ELOOP: return "too many levels of symbolic links";
    case EMFILE: return "too many open files";
    case ENFILE: return "too many open files in system";
    case EFBIG: return "file too large";
    case ENOSPC: return "no space left on device";
    case EEXIST: return "file exists";
    case EIO: return "input/output error";
    default: break;
    }
    {
        static char buffer[128];
        const char *text = strerror(e);
        size_t i;
        for (i = 0; i < sizeof buffer - 1 && text[i] != '\0'; i++)
            buffer[i] = text[i];
        buffer[i] = '\0';
        if (buffer[0] >= 'A' && buffer[0] <= 'Z')
            buffer[0] = (char)(buffer[0] - 'A' + 'a');
        return buffer;
    }
}

static const char *hjson_type_word(const ygg_hjson_value *value)
{
    if (value == NULL)
        return "null";
    switch (value->type) {
    case YGG_HJSON_STRING: return "string";
    case YGG_HJSON_NUMBER: return "number";
    case YGG_HJSON_BOOL: return "bool";
    case YGG_HJSON_OBJECT: return "object";
    case YGG_HJSON_ARRAY: return "array";
    default: return "null";
    }
}

/* "json: cannot unmarshal <word> into <into>" (Go encoding/json wording,
 * as surfaced through hjson-go). */
static void error_cannot_unmarshal(ygg_config_error *error,
                                   const char *field,
                                   const ygg_hjson_value *value,
                                   const char *into)
{
    char message[512];
    (void)snprintf(message, sizeof message,
                   "json: cannot unmarshal %s into %s",
                   hjson_type_word(value), into);
    error_set(error, field, message);
}

/* "... cannot unmarshal number <literal> into ..." for numeric fields. */
static void error_cannot_unmarshal_number(ygg_config_error *error,
                                          const char *field,
                                          const ygg_hjson_value *value,
                                          const char *into)
{
    char message[512];
    (void)snprintf(message, sizeof message,
                   "json: cannot unmarshal number %.*s into %s",
                   (int)value->as.scalar.length,
                   value->as.scalar.text != NULL ? value->as.scalar.text : "",
                   into);
    error_set(error, field, message);
}

#define GO_EOF_OBJECT_MSG \
    "End of input while parsing an object (did you forget a closing '}'?)"
#define GO_EOF_ARRAY_MSG \
    "End of input while parsing an array (did you forget a closing ']'?)"

/* String fields: hjson-go quirk - a number/bool token where a string is
 * expected surfaces as the EOF-object error; array/object tokens surface
 * as encoding/json unmarshal type errors. `into` is the full Go
 * description, e.g. "Go struct field NodeConfig.IfName of type string". */
static int assign_string_field_desc(const ygg_hjson_value *object,
                                    const char *field, const char *into,
                                    char **target, ygg_config_error *error)
{
    const ygg_hjson_value *value = object_get_field(object, field);
    char *replacement;
    if (value == NULL || value->type == YGG_HJSON_NULL)
        return 1; /* encoding/json leaves non-pointer scalar defaults intact */
    if (value->type == YGG_HJSON_NUMBER || value->type == YGG_HJSON_BOOL) {
        error_set(error, field, GO_EOF_OBJECT_MSG);
        return 0;
    }
    if (value->type != YGG_HJSON_STRING) {
        error_cannot_unmarshal(error, field, value, into);
        return 0;
    }
    replacement = duplicate_bytes(value->as.scalar.text,
                                  value->as.scalar.length);
    if (replacement == NULL) {
        error_set(error, field,
                  value->as.scalar.length != 0 &&
                  memchr(value->as.scalar.text, '\0',
                         value->as.scalar.length) != NULL
                      ? "string contains a NUL byte"
                      : "out of memory");
        return 0;
    }
    free(*target);
    *target = replacement;
    return 1;
}

static int assign_bool_field_desc(const ygg_hjson_value *object,
                                  const char *field, const char *into,
                                  int *target, ygg_config_error *error)
{
    const ygg_hjson_value *value = object_get_field(object, field);
    if (value == NULL || value->type == YGG_HJSON_NULL)
        return 1;
    if (value->type != YGG_HJSON_BOOL) {
        error_cannot_unmarshal(error, field, value, into);
        return 0;
    }
    *target = value->as.boolean != 0;
    return 1;
}

/* Unsigned-int fields: wrong token kinds are plain cannot-unmarshal;
 * a number token that is not a plain non-negative decimal in range is
 * reported with its literal, as encoding/json does. */
static int parse_uint64_value_desc(const ygg_hjson_value *value,
                                   const char *field, const char *into,
                                   uint64_t maximum, uint64_t *out,
                                   ygg_config_error *error)
{
    char *end = NULL;
    unsigned long long parsed;
    size_t i;
    int valid = 1;
    if (value == NULL || value->type != YGG_HJSON_NUMBER) {
        error_cannot_unmarshal(error, field, value, into);
        return 0;
    }
    if (value->as.scalar.length == 0) {
        error_cannot_unmarshal_number(error, field, value, into);
        return 0;
    }
    for (i = 0; i < value->as.scalar.length; i++) {
        if (value->as.scalar.text[i] < '0' ||
            value->as.scalar.text[i] > '9') {
            valid = 0;
            break;
        }
    }
    if (!valid) {
        error_cannot_unmarshal_number(error, field, value, into);
        return 0;
    }
    errno = 0;
    parsed = strtoull(value->as.scalar.text, &end, 10);
    if (errno == ERANGE || end == value->as.scalar.text || *end != '\0' ||
        (uint64_t)parsed > maximum) {
        error_cannot_unmarshal_number(error, field, value, into);
        return 0;
    }
    *out = (uint64_t)parsed;
    return 1;
}

static int assign_uint_field_desc(const ygg_hjson_value *object,
                                  const char *field, const char *into,
                                  uint64_t maximum, uint64_t *target,
                                  ygg_config_error *error)
{
    const ygg_hjson_value *value = object_get_field(object, field);
    uint64_t parsed;
    if (value == NULL || value->type == YGG_HJSON_NULL)
        return 1;
    if (!parse_uint64_value_desc(value, field, into, maximum, &parsed,
                                 error))
        return 0;
    *target = parsed;
    return 1;
}

/* C-only IfBackend field: keep the original assign helper semantics. */
static int assign_string_field(const ygg_hjson_value *object,
                               const char *field, char **target,
                               ygg_config_error *error)
{
    return assign_string_field_desc(
        object, field,
        "Go struct field NodeConfig.IfBackend of type string", target,
        error);
}

static void string_list_free(ygg_config_string_list *list)
{
    size_t i;
    for (i = 0; i < list->count; i++)
        free(list->items[i]);
    free(list->items);
    list->items = NULL;
    list->count = 0;
}

/* []string fields. `into` describes the field for cannot-unmarshal
 * messages (e.g. "Go struct field NodeConfig.Peers of type []string");
 * `elem_into` is the element path prefix (e.g. "NodeConfig.Peers").
 * hjson-go quirk: number/bool/null elements surface as the EOF-array
 * error; object/array elements as cannot-unmarshal into <path>.<i>. */
static int string_list_parse(const ygg_hjson_value *value,
                             const char *field, const char *into,
                             const char *elem_into,
                             ygg_config_string_list *out,
                             ygg_config_error *error)
{
    ygg_config_string_list temp;
    size_t i;
    memset(&temp, 0, sizeof temp);
    if (value == NULL)
        return 1; /* field absent: keep the generated default */
    if (value->type == YGG_HJSON_NULL) {
        string_list_free(out);
        *out = temp;
        out->is_null = 1;
        return 1;
    }
    if (value->type != YGG_HJSON_ARRAY) {
        error_cannot_unmarshal(error, field, value, into);
        return 0;
    }
    if (value->as.array.count != 0) {
        temp.items = (char **)calloc(value->as.array.count, sizeof *temp.items);
        if (temp.items == NULL) {
            error_set(error, field, "out of memory");
            return 0;
        }
    }
    for (i = 0; i < value->as.array.count; i++) {
        const ygg_hjson_value *item = value->as.array.items[i];
        char indexed_field[256];
        (void)snprintf(indexed_field, sizeof indexed_field,
                       "%s[%lu]", field, (unsigned long)i);
        if (item->type == YGG_HJSON_STRING) {
            temp.items[i] = duplicate_bytes(item->as.scalar.text,
                                            item->as.scalar.length);
        } else if (item->type == YGG_HJSON_OBJECT ||
                   item->type == YGG_HJSON_ARRAY) {
            char into_buf[512];
            (void)snprintf(into_buf, sizeof into_buf, "%s.%lu of type string",
                           elem_into, (unsigned long)i);
            error_cannot_unmarshal(error, indexed_field, item, into_buf);
            temp.count = i;
            string_list_free(&temp);
            return 0;
        } else {
            error_set(error, indexed_field, GO_EOF_ARRAY_MSG);
            temp.count = i;
            string_list_free(&temp);
            return 0;
        }
        if (temp.items[i] == NULL) {
            error_set(error, field, "invalid string or out of memory");
            temp.count = i;
            string_list_free(&temp);
            return 0;
        }
        temp.count++;
    }
    string_list_free(out);
    *out = temp;
    return 1;
}

static void interface_peers_free(ygg_config_interface_peers *items,
                                 size_t count)
{
    size_t i;
    for (i = 0; i < count; i++) {
        free(items[i].interface_name);
        string_list_free(&items[i].peers);
    }
    free(items);
}

static int interface_peers_parse(const ygg_hjson_value *value,
                                 ygg_config *config,
                                 ygg_config_error *error)
{
    ygg_config_interface_peers *items = NULL;
    size_t count = 0;
    size_t i;
    if (value == NULL)
        return 1;
    if (value->type == YGG_HJSON_NULL) {
        interface_peers_free(config->interface_peers,
                             config->interface_peers_count);
        config->interface_peers = NULL;
        config->interface_peers_count = 0;
        config->interface_peers_is_null = 1;
        return 1;
    }
    if (value->type != YGG_HJSON_OBJECT) {
        error_cannot_unmarshal(error, "InterfacePeers", value,
            "Go struct field NodeConfig.InterfacePeers of type map[string][]string");
        return 0;
    }
    config->interface_peers_is_null = 0;
    if (value->as.object.count != 0) {
        items = (ygg_config_interface_peers *)calloc(value->as.object.count,
                                                     sizeof *items);
        if (items == NULL) {
            error_set(error, "InterfacePeers", "out of memory");
            return 0;
        }
    }
    for (i = 0; i < value->as.object.count; i++) {
        const ygg_hjson_member *member = &value->as.object.items[i];
        char *key_name = duplicate_bytes(member->key, member->key_length);
        char field[256];
        char into_value[512];
        char elem_into[512];
        size_t slot = count;
        size_t j;
        if (key_name == NULL) {
            error_set(error, "InterfacePeers", "invalid key or out of memory");
            interface_peers_free(items, count);
            return 0;
        }
        /* Go maps: a repeated interface name replaces the earlier value. */
        for (j = 0; j < count; j++) {
            if (strcmp(items[j].interface_name, key_name) == 0) {
                slot = j;
                string_list_free(&items[slot].peers);
                free(key_name);
                key_name = items[slot].interface_name;
                break;
            }
        }
        if (slot == count) {
            items[slot].interface_name = key_name;
            count++;
        }
        (void)snprintf(field, sizeof field, "InterfacePeers.%s",
                       items[slot].interface_name);
        (void)snprintf(into_value, sizeof into_value,
                       "Go struct field NodeConfig.InterfacePeers.%s of type []string",
                       items[slot].interface_name);
        (void)snprintf(elem_into, sizeof elem_into,
                       "NodeConfig.InterfacePeers.%s",
                       items[slot].interface_name);
        if (!string_list_parse(member->value, field, into_value, elem_into,
                               &items[slot].peers, error)) {
            interface_peers_free(items, count);
            return 0;
        }
    }
    interface_peers_free(config->interface_peers,
                         config->interface_peers_count);
    config->interface_peers = items;
    config->interface_peers_count = count;
    return 1;
}

static int parse_multicast_item(const ygg_hjson_value *value, size_t index,
                                ygg_config_multicast_interface *out,
                                ygg_config_error *error)
{
    char field[128];
    char into[256];
    uint64_t number;
    memset(out, 0, sizeof *out);
    /* Go ReadFrom unmarshals the file on top of GenerateConfig() and
     * encoding/json reuses pre-populated slice elements, so fields
     * absent from entry i inherit the generated default entry i
     * (zero values beyond the default count). Mirror that here:
     * assign_* helpers below only overwrite fields that are present. */
#if defined(__APPLE__)
    {
        static const char *const darwin_regexes[] = {"en.*", "bridge.*", "awdl0"};
        if (index < 3) {
            out->regex = duplicate_text(darwin_regexes[index]);
            out->beacon = index < 2 ? 1 : 0;
            out->listen = index < 2 ? 1 : 0;
        }
    }
#else
    if (index == 0) {
        out->regex = duplicate_text(".*");
        out->beacon = 1;
        out->listen = 1;
    }
#endif
    if (out->regex == NULL)
        out->regex = duplicate_text("");
    out->password = duplicate_text("");
    if (out->regex == NULL || out->password == NULL) {
        error_set(error, "MulticastInterfaces", "out of memory");
        free(out->regex);
        free(out->password);
        memset(out, 0, sizeof *out);
        return 0;
    }
    if (value->type == YGG_HJSON_NULL)
        return 1;
    if (value->type != YGG_HJSON_OBJECT) {
        (void)snprintf(field, sizeof field, "MulticastInterfaces[%lu]",
                       (unsigned long)index);
        (void)snprintf(into, sizeof into,
                       "NodeConfig.MulticastInterfaces.%lu of type config.MulticastInterfaceConfig",
                       (unsigned long)index);
        error_cannot_unmarshal(error, field, value, into);
        free(out->regex);
        free(out->password);
        memset(out, 0, sizeof *out);
        return 0;
    }
    (void)snprintf(field, sizeof field, "MulticastInterfaces[%lu].Regex",
                   (unsigned long)index);
    (void)snprintf(into, sizeof into,
                   "Go struct field NodeConfig.MulticastInterfaces.%lu.Regex of type string",
                   (unsigned long)index);
    if (!assign_string_field_desc(value, "Regex", into, &out->regex, error)) {
        error_set_field(error, field);
        goto fail;
    }
    (void)snprintf(field, sizeof field, "MulticastInterfaces[%lu].Password",
                   (unsigned long)index);
    (void)snprintf(into, sizeof into,
                   "Go struct field NodeConfig.MulticastInterfaces.%lu.Password of type string",
                   (unsigned long)index);
    if (!assign_string_field_desc(value, "Password", into, &out->password, error)) {
        error_set_field(error, field);
        goto fail;
    }
    (void)snprintf(field, sizeof field, "MulticastInterfaces[%lu].Beacon",
                   (unsigned long)index);
    (void)snprintf(into, sizeof into,
                   "Go struct field NodeConfig.MulticastInterfaces.%lu.Beacon of type bool",
                   (unsigned long)index);
    if (!assign_bool_field_desc(value, "Beacon", into, &out->beacon, error)) {
        error_set_field(error, field);
        goto fail;
    }
    (void)snprintf(field, sizeof field, "MulticastInterfaces[%lu].Listen",
                   (unsigned long)index);
    (void)snprintf(into, sizeof into,
                   "Go struct field NodeConfig.MulticastInterfaces.%lu.Listen of type bool",
                   (unsigned long)index);
    if (!assign_bool_field_desc(value, "Listen", into, &out->listen, error)) {
        error_set_field(error, field);
        goto fail;
    }
    {
        const ygg_hjson_value *port = object_get_field(value, "Port");
        if (port != NULL && port->type != YGG_HJSON_NULL) {
            (void)snprintf(into, sizeof into,
                           "Go struct field NodeConfig.MulticastInterfaces.%lu.Port of type uint16",
                           (unsigned long)index);
            if (!parse_uint64_value_desc(port, "MulticastInterfaces.Port",
                                         into, 65535u, &number, error))
                goto fail;
            out->port = (uint16_t)number;
        }
    }
    {
        const ygg_hjson_value *priority = object_get_field(value, "Priority");
        if (priority != NULL && priority->type != YGG_HJSON_NULL) {
            (void)snprintf(into, sizeof into,
                           "Go struct field NodeConfig.MulticastInterfaces.%lu.Priority of type uint64",
                           (unsigned long)index);
            if (!parse_uint64_value_desc(priority,
                                         "MulticastInterfaces.Priority",
                                         into, (uint64_t)-1, &number, error))
                goto fail;
            out->priority = number;
        }
    }
    return 1;

fail:
    free(out->regex);
    free(out->password);
    memset(out, 0, sizeof *out);
    return 0;
}

static void multicast_free(ygg_config_multicast_interface *items, size_t count)
{
    size_t i;
    for (i = 0; i < count; i++) {
        free(items[i].regex);
        free(items[i].password);
    }
    free(items);
}

static int multicast_parse(const ygg_hjson_value *value, ygg_config *config,
                           ygg_config_error *error)
{
    ygg_config_multicast_interface *items = NULL;
    size_t count;
    size_t i;
    if (value == NULL)
        return 1;
    if (value->type == YGG_HJSON_NULL) {
        multicast_free(config->multicast_interfaces,
                       config->multicast_interfaces_count);
        config->multicast_interfaces = NULL;
        config->multicast_interfaces_count = 0;
        config->multicast_interfaces_is_null = 1;
        return 1;
    }
    if (value->type != YGG_HJSON_ARRAY) {
        error_cannot_unmarshal(error, "MulticastInterfaces", value,
            "Go struct field NodeConfig.MulticastInterfaces of type []config.MulticastInterfaceConfig");
        return 0;
    }
    config->multicast_interfaces_is_null = 0;
    count = value->as.array.count;
    if (count != 0) {
        items = (ygg_config_multicast_interface *)calloc(count, sizeof *items);
        if (items == NULL) {
            error_set(error, "MulticastInterfaces", "out of memory");
            return 0;
        }
    }
    for (i = 0; i < count; i++) {
        if (!parse_multicast_item(value->as.array.items[i], i, &items[i], error)) {
            multicast_free(items, i + 1);
            return 0;
        }
    }
    multicast_free(config->multicast_interfaces,
                   config->multicast_interfaces_count);
    config->multicast_interfaces = items;
    config->multicast_interfaces_count = count;
    return 1;
}

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void go_hex_invalid_message(char *buffer, size_t capacity,
                                   unsigned char bad)
{
    if (bad >= 0x20u && bad != 0x7fu) {
        (void)snprintf(buffer, capacity,
                       "encoding/hex: invalid byte: U+%04X '%c'",
                       (unsigned)bad, (char)bad);
    } else {
        (void)snprintf(buffer, capacity,
                       "encoding/hex: invalid byte: U+%04X", (unsigned)bad);
    }
}

/* Go encoding/hex.DecodeString: every character is validated first
 * (the first invalid byte is reported), then an odd length is an
 * error. Decoded bytes beyond capacity are counted but not stored. */
int ygg_config_hex_decode_go(const char *text, uint8_t *out,
                             size_t capacity, size_t *length_out,
                             char *errmsg, size_t errcap)
{
    size_t length = strlen(text);
    size_t i;
    for (i = 0; i < length; i++) {
        if (hex_value(text[i]) < 0) {
            if (errmsg != NULL)
                go_hex_invalid_message(errmsg, errcap,
                                       (unsigned char)text[i]);
            return 0;
        }
    }
    if ((length & 1u) != 0) {
        if (errmsg != NULL)
            (void)snprintf(errmsg, errcap,
                           "encoding/hex: odd length hex string");
        return 0;
    }
    for (i = 0; i + 1 < length; i += 2) {
        if (out != NULL && i / 2 < capacity)
            out[i / 2] = (uint8_t)((hex_value(text[i]) << 4) |
                                   hex_value(text[i + 1]));
    }
    if (length_out != NULL)
        *length_out = length / 2;
    return 1;
}

static int parse_private_key_field(const ygg_hjson_value *object,
                                   ygg_config *config,
                                   int *inline_present,
                                   ygg_config_error *error)
{
    const ygg_hjson_value *value = object_get_field(object, "PrivateKey");
    char *text;
    char hex_error[128];
    size_t decoded = 0;
    *inline_present = 0;
    if (value == NULL || value->type == YGG_HJSON_NULL)
        return 1;
    if (value->type != YGG_HJSON_STRING) {
        error_cannot_unmarshal(error, "PrivateKey", value,
                               "Go value of type string");
        return 0;
    }
    if (value->as.scalar.length == 0)
        return 1;
    text = duplicate_bytes(value->as.scalar.text, value->as.scalar.length);
    if (text == NULL) {
        error_set(error, "PrivateKey", "out of memory");
        return 0;
    }
    if (!ygg_config_hex_decode_go(text, config->private_key,
                                  sizeof config->private_key, &decoded,
                                  hex_error, sizeof hex_error)) {
        error_set(error, "PrivateKey", hex_error);
        free(text);
        return 0;
    }
    free(text);
    if (decoded != YGG_CONFIG_PRIVATE_KEY_SIZE) {
        error_set(error, "PrivateKey", "invalid private key length");
        return 0;
    }
    *inline_present = 1;
    return 1;
}

static int read_file_limited(const char *path, size_t limit,
                             uint8_t **data_out, size_t *length_out,
                             const char *field, ygg_config_error *error)
{
    FILE *file;
    long file_size;
    uint8_t *data;
    size_t got;
    file = fopen(path, "rb");
    if (file == NULL) {
        char message[512];
        int e = errno;
        (void)snprintf(message, sizeof message, "open %s: %s", path,
                       go_errno_text(e));
        error_set(error, field, message);
        if (error != NULL && strcmp(field, "ConfigFile") == 0)
            error->stage = 1;
        return 0;
    }
    {
        struct stat st;
        if (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
            char message[512];
            fclose(file);
            (void)snprintf(message, sizeof message,
                           "read %s: is a directory", path);
            error_set(error, field, message);
            return 0;
        }
    }
    /* limit == 0 means unbounded (Go os.ReadFile). */
    if (fseek(file, 0, SEEK_END) != 0 || (file_size = ftell(file)) < 0 ||
        (limit != 0 && (unsigned long)file_size > limit) ||
        fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        error_set(error, field, "file is too large or cannot be read");
        return 0;
    }
    data = (uint8_t *)malloc((size_t)file_size + 1);
    if (data == NULL) {
        fclose(file);
        error_set(error, field, "out of memory");
        return 0;
    }
    got = fread(data, 1, (size_t)file_size, file);
    if (got != (size_t)file_size || ferror(file)) {
        char message[512];
        int e = errno;
        free(data);
        fclose(file);
        (void)snprintf(message, sizeof message, "read %s: %s", path,
                       go_errno_text(e));
        error_set(error, field, message);
        return 0;
    }
    fclose(file);
    data[got] = 0;
    *data_out = data;
    *length_out = got;
    return 1;
}

static const uint8_t *find_bytes(const uint8_t *data, size_t length,
                                 const char *needle, size_t needle_length)
{
    size_t i;
    if (needle_length == 0 || needle_length > length)
        return NULL;
    for (i = 0; i <= length - needle_length; i++) {
        if (memcmp(data + i, needle, needle_length) == 0)
            return data + i;
    }
    return NULL;
}

static int base64_digit(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int pem_base64_decode(const uint8_t *text, size_t length,
                             uint8_t **out, size_t *out_length)
{
    size_t nonspace = 0, i, n = 0;
    unsigned char *compact;
    uint8_t *decoded;
    for (i = 0; i < length; i++) {
        unsigned char c = text[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
            continue;
        nonspace++;
    }
    if (nonspace == 0) {
        *out = (uint8_t *)malloc(1);
        if (*out == NULL)
            return 0;
        *out_length = 0;
        return 1;
    }
    if ((nonspace & 3u) != 0)
        return 0;
    compact = (unsigned char *)malloc(nonspace);
    decoded = (uint8_t *)malloc((nonspace / 4u) * 3u);
    if (compact == NULL || decoded == NULL) {
        free(compact);
        free(decoded);
        return 0;
    }
    for (i = 0, n = 0; i < length; i++) {
        unsigned char c = text[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
            continue;
        compact[n++] = c;
    }
    n = 0;
    for (i = 0; i < nonspace; i += 4) {
        int a = base64_digit(compact[i]);
        int b = base64_digit(compact[i + 1]);
        int c = compact[i + 2] == '=' ? -2 : base64_digit(compact[i + 2]);
        int d = compact[i + 3] == '=' ? -2 : base64_digit(compact[i + 3]);
        int last = i + 4 == nonspace;
        if (a < 0 || b < 0 || c == -1 || d == -1 ||
            (c == -2 && d != -2) || ((c == -2 || d == -2) && !last)) {
            free(compact);
            free(decoded);
            return 0;
        }
        decoded[n++] = (uint8_t)((a << 2) | (b >> 4));
        if (c != -2) {
            decoded[n++] = (uint8_t)((b << 4) | (c >> 2));
            if (d != -2)
                decoded[n++] = (uint8_t)((c << 6) | d);
        }
    }
    free(compact);
    *out = decoded;
    *out_length = n;
    return 1;
}

static int der_tlv(const uint8_t *data, size_t length, size_t *position,
                   uint8_t tag, const uint8_t **value, size_t *value_length)
{
    size_t p = *position;
    size_t content_length;
    uint8_t first;
    unsigned count, i;
    if (p >= length || data[p++] != tag || p >= length)
        return 0;
    first = data[p++];
    if ((first & 0x80u) == 0) {
        content_length = first;
    } else {
        count = first & 0x7fu;
        if (count == 0 || count > sizeof(size_t) || count > length - p ||
            data[p] == 0)
            return 0;
        content_length = 0;
        for (i = 0; i < count; i++) {
            if (content_length > ((size_t)-1 >> 8))
                return 0;
            content_length = (content_length << 8) | data[p++];
        }
        if (content_length < 128)
            return 0; /* DER requires short form for short lengths. */
    }
    if (content_length > length - p)
        return 0;
    *value = data + p;
    *value_length = content_length;
    *position = p + content_length;
    return 1;
}

/* Format an encoding/asn1 "tags don't match" structure error the way
 * Go produces it for a simple single-byte tag + short/long length. */
static void asn1_mismatch_text(char *out, size_t cap, int expected,
                               const uint8_t *bytes, size_t length)
{
    unsigned cls = 0, tag = 0;
    int compound = 0;
    size_t hdr = 0, len_value = 0;
    if (length > 0) {
        uint8_t first = bytes[0];
        size_t i;
        cls = first >> 6;
        compound = (first >> 5) & 1u;
        tag = first & 0x1fu;
        hdr = 1;
        if (tag == 0x1fu) {
            tag = 0;
            while (hdr < length) {
                uint8_t b = bytes[hdr++];
                tag = (tag << 7) | (b & 0x7fu);
                if ((b & 0x80u) == 0)
                    break;
            }
        }
        if (hdr < length) {
            uint8_t lb = bytes[hdr++];
            if ((lb & 0x80u) == 0) {
                len_value = lb;
            } else if (lb != 0x80u) {
                unsigned count = lb & 0x7fu;
                unsigned k;
                for (k = 0; k < count && hdr < length; k++)
                    len_value = (len_value << 8) | bytes[hdr++];
            }
        }
    }
    (void)snprintf(out, cap,
        "asn1: structure error: tags don't match "
        "(%d vs {class:%u tag:%u length:%zu isCompound:%s}) "
        "{optional:false explicit:false application:false private:false "
        "defaultValue:<nil> tag:<nil> stringType:0 timeType:0 set:false "
        "omitEmpty:false}  @%zu",
        expected, cls, tag, len_value,
        compound ? "true" : "false", hdr);
}

static void oid_to_dotted(const uint8_t *oid, size_t length,
                          char *out, size_t cap)
{
    size_t used = 0, i = 0;
    uint64_t arc = 0;
    unsigned long first2[2];
    if (cap == 0)
        return;
    out[0] = '\0';
    if (length == 0)
        return;
    if (oid[0] < 40)
        first2[0] = 0, first2[1] = oid[0];
    else if (oid[0] < 80)
        first2[0] = 1, first2[1] = oid[0] - 40;
    else
        first2[0] = 2, first2[1] = oid[0] - 80;
    used += (size_t)snprintf(out + used, cap - used, "%lu.%lu",
                             first2[0], first2[1]);
    i = 1;
    while (i < length && used < cap) {
        arc = 0;
        while (i < length) {
            uint8_t b = oid[i++];
            arc = (arc << 7) | (b & 0x7fu);
            if ((b & 0x80u) == 0)
                break;
        }
        used += (size_t)snprintf(out + used, cap - used, ".%llu",
                                 (unsigned long long)arc);
    }
}

/* Parse a PKCS#8 Ed25519 private key, mirroring Go x509 error texts.
 * Returns 1 on success (seed filled); on failure returns 0 and msg
 * holds the Go error text UnmarshalPEMPrivateKey would surface. */
static int der_seq_starts_with_int(const uint8_t *bytes, size_t length)
{
    size_t pos = 0;
    const uint8_t *seq, *inner;
    size_t seq_length, inner_length;
    if (!der_tlv(bytes, length, &pos, 0x30, &seq, &seq_length) ||
        pos != length || seq_length == 0)
        return 0;
    pos = 0;
    return der_tlv(seq, seq_length, &pos, 0x02, &inner, &inner_length);
}

static int der_private_key_seed(const uint8_t *der, size_t der_length,
                                uint8_t seed[32], char *msg, size_t msgcap)
{
    static const uint8_t oid_ed25519[] = {0x2b, 0x65, 0x70};
    static const uint8_t oid_x25519[] = {0x2b, 0x65, 0x6e};
    static const uint8_t oid_rsa[] =
        {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01};
    static const uint8_t oid_ec[] =
        {0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01};
    size_t position = 0, outer_position = 0, algorithm_position = 0;
    const uint8_t *outer, *version, *algorithm, *oid, *private_octets;
    const uint8_t *inner;
    size_t outer_length, version_length, algorithm_length, oid_length;
    size_t private_length, inner_length;
    int has_params;
    (void)version;
    (void)version_length;
    if (msg != NULL && msgcap > 0)
        msg[0] = '\0';
    if (der_length == 0) {
        (void)snprintf(msg, msgcap,
            "failed to unmarshal PKCS8 key: asn1: syntax error: "
            "sequence truncated");
        return 0;
    }
    if (der[0] != 0x30) {
        char detail[512];
        asn1_mismatch_text(detail, sizeof detail, 16, der, der_length);
        (void)snprintf(msg, msgcap,
                       "failed to unmarshal PKCS8 key: %s", detail);
        return 0;
    }
    if (!der_tlv(der, der_length, &position, 0x30, &outer, &outer_length)) {
        (void)snprintf(msg, msgcap,
            "failed to unmarshal PKCS8 key: asn1: syntax error: "
            "data truncated");
        return 0;
    }
    /* Go asn1.Unmarshal into the pkcs8 struct tolerates trailing data
     * after the outer SEQUENCE and any INTEGER version value. */
    if (!der_tlv(outer, outer_length, &outer_position, 0x02,
                 &version, &version_length) ||
        !der_tlv(outer, outer_length, &outer_position, 0x30,
                 &algorithm, &algorithm_length) ||
        !der_tlv(algorithm, algorithm_length, &algorithm_position, 0x06,
                 &oid, &oid_length)) {
        (void)snprintf(msg, msgcap,
            "failed to unmarshal PKCS8 key: asn1: syntax error: "
            "sequence truncated");
        return 0;
    }
    has_params = algorithm_position != algorithm_length;
    if (!der_tlv(outer, outer_length, &outer_position, 0x04,
                 &private_octets, &private_length)) {
        (void)snprintf(msg, msgcap,
            "failed to unmarshal PKCS8 key: asn1: syntax error: "
            "sequence truncated");
        return 0;
    }
    if (oid_length == sizeof oid_ed25519 &&
        memcmp(oid, oid_ed25519, sizeof oid_ed25519) == 0) {
        size_t inner_pos = 0;
        if (has_params) {
            (void)snprintf(msg, msgcap,
                "failed to unmarshal PKCS8 key: x509: invalid Ed25519 "
                "private key parameters");
            return 0;
        }
        if (private_length == 0) {
            (void)snprintf(msg, msgcap,
                "failed to unmarshal PKCS8 key: x509: invalid Ed25519 "
                "private key: asn1: syntax error: sequence truncated");
            return 0;
        }
        if (private_octets[0] != 0x04) {
            char detail[512];
            asn1_mismatch_text(detail, sizeof detail, 4,
                               private_octets, private_length);
            (void)snprintf(msg, msgcap,
                "failed to unmarshal PKCS8 key: x509: invalid Ed25519 "
                "private key: %s", detail);
            return 0;
        }
        if (!der_tlv(private_octets, private_length, &inner_pos, 0x04,
                     &inner, &inner_length) ||
            inner_pos != private_length) {
            (void)snprintf(msg, msgcap,
                "failed to unmarshal PKCS8 key: x509: invalid Ed25519 "
                "private key: asn1: syntax error: sequence truncated");
            return 0;
        }
        if (inner_length != 32) {
            (void)snprintf(msg, msgcap,
                "failed to unmarshal PKCS8 key: x509: invalid Ed25519 "
                "private key length: %zu", inner_length);
            return 0;
        }
        memcpy(seed, inner, 32);
        return 1;
    }
    if (oid_length == sizeof oid_x25519 &&
        memcmp(oid, oid_x25519, sizeof oid_x25519) == 0) {
        (void)snprintf(msg, msgcap, "private key must be ed25519 key");
        return 0;
    }
    if (oid_length == sizeof oid_rsa &&
        memcmp(oid, oid_rsa, sizeof oid_rsa) == 0) {
        if (der_seq_starts_with_int(private_octets, private_length)) {
            (void)snprintf(msg, msgcap,
                           "private key must be ed25519 key");
        } else {
            (void)snprintf(msg, msgcap,
                "failed to unmarshal PKCS8 key: x509: failed to parse "
                "RSA private key embedded in PKCS#8: asn1: syntax "
                "error: sequence truncated");
        }
        return 0;
    }
    if (oid_length == sizeof oid_ec &&
        memcmp(oid, oid_ec, sizeof oid_ec) == 0) {
        if (der_seq_starts_with_int(private_octets, private_length)) {
            (void)snprintf(msg, msgcap,
                           "private key must be ed25519 key");
        } else {
            (void)snprintf(msg, msgcap,
                "failed to unmarshal PKCS8 key: x509: failed to parse "
                "EC private key embedded in PKCS#8: x509: failed to "
                "parse EC private key: asn1: syntax error: "
                "sequence truncated");
        }
        return 0;
    }
    {
        char dotted[1024];
        oid_to_dotted(oid, oid_length, dotted, sizeof dotted);
        (void)snprintf(msg, msgcap,
            "failed to unmarshal PKCS8 key: x509: PKCS#8 wrapping "
            "contained private key with unknown algorithm: %s", dotted);
    }
    return 0;
}

static int load_ed25519_pkcs8(const char *path, uint8_t private_key[64],
                              ygg_config_error *error)
{
    static const char begin_prefix[] = "-----BEGIN ";
    static const char type_suffix[] = "-----";
    static const char expected_type[] = "PRIVATE KEY";
    static const char end_marker[] = "-----END PRIVATE KEY-----";
    uint8_t *pem = NULL, *der = NULL;
    size_t pem_length = 0, der_length = 0;
    const uint8_t *begin, *type_start, *type_end, *body, *end;
    size_t type_length, body_offset;
    uint8_t seed[32];
    iw_crypto crypto;
    if (!read_file_limited(path, 0, &pem, &pem_length,
                           "PrivateKeyPath", error))
        return 0;
    begin = find_bytes(pem, pem_length, begin_prefix,
                       sizeof begin_prefix - 1);
    if (begin == NULL) {
        free(pem);
        error_set(error, "PrivateKeyPath", "failed to parse PEM file");
        return 0;
    }
    type_start = begin + sizeof begin_prefix - 1;
    type_end = find_bytes(type_start,
                          pem_length - (size_t)(type_start - pem),
                          type_suffix, sizeof type_suffix - 1);
    if (type_end == NULL) {
        free(pem);
        error_set(error, "PrivateKeyPath", "failed to parse PEM file");
        return 0;
    }
    type_length = (size_t)(type_end - type_start);
    if (type_length != sizeof expected_type - 1 ||
        memcmp(type_start, expected_type, sizeof expected_type - 1) != 0) {
        /* Go: fmt.Errorf("unexpected PEM type %q", p.Type) */
        char quoted[512];
        char message[640];
        size_t qi = 0, ti;
        for (ti = 0; ti < type_length && qi + 4 < sizeof quoted; ti++) {
            unsigned char ch = type_start[ti];
            if (ch == '"' || ch == '\\') {
                quoted[qi++] = '\\';
                quoted[qi++] = (char)ch;
            } else if (ch == '\n') {
                quoted[qi++] = '\\'; quoted[qi++] = 'n';
            } else if (ch == '\r') {
                quoted[qi++] = '\\'; quoted[qi++] = 'r';
            } else if (ch == '\t') {
                quoted[qi++] = '\\'; quoted[qi++] = 't';
            } else if (ch < 0x20 || ch >= 0x7f) {
                static const char hexd[] = "0123456789abcdef";
                quoted[qi++] = '\\'; quoted[qi++] = 'x';
                quoted[qi++] = hexd[ch >> 4];
                quoted[qi++] = hexd[ch & 0x0fu];
            } else {
                quoted[qi++] = (char)ch;
            }
        }
        quoted[qi] = '\0';
        free(pem);
        (void)snprintf(message, sizeof message,
                       "unexpected PEM type \"%s\"", quoted);
        error_set(error, "PrivateKeyPath", message);
        return 0;
    }
    body = type_end + sizeof type_suffix - 1;
    body_offset = (size_t)(body - pem);
    end = find_bytes(body, pem_length - body_offset,
                     end_marker, sizeof end_marker - 1);
    if (end == NULL) {
        free(pem);
        error_set(error, "PrivateKeyPath", "failed to parse PEM file");
        return 0;
    }
    if (!pem_base64_decode(body, (size_t)(end - body), &der, &der_length)) {
        free(pem);
        error_set(error, "PrivateKeyPath", "failed to parse PEM file");
        return 0;
    }
    free(pem);
    /* encoding/pem.Decode returns the first block and leaves any later bytes
     * unused; match that behavior rather than rejecting trailing file data. */
    {
        char key_msg[1200];
        if (!der_private_key_seed(der, der_length, seed,
                                  key_msg, sizeof key_msg)) {
            free(der);
            error_set(error, "PrivateKeyPath", key_msg);
            return 0;
        }
    }
    free(der);
    if (iw_crypto_from_seed(&crypto, seed) != 0) {
        memset(seed, 0, sizeof seed);
        error_set(error, "PrivateKeyPath", "failed to derive Ed25519 keypair");
        return 0;
    }
    memset(seed, 0, sizeof seed);
    memcpy(private_key, crypto.privateKey.b, 64);
    memset(&crypto, 0, sizeof crypto);
    return 1;
}

void ygg_config_init(ygg_config *config)
{
    if (config != NULL)
        memset(config, 0, sizeof *config);
}

void ygg_config_free(ygg_config *config)
{
    if (config == NULL)
        return;
    free(config->private_key_path);
    string_list_free(&config->peers);
    interface_peers_free(config->interface_peers,
                         config->interface_peers_count);
    string_list_free(&config->listen);
    free(config->admin_listen);
    multicast_free(config->multicast_interfaces,
                   config->multicast_interfaces_count);
    string_list_free(&config->allowed_public_keys);
    free(config->group_password);
    free(config->if_name);
    free(config->if_backend);
    ygg_hjson_free(config->document);
    memset(config, 0, sizeof *config);
}

int ygg_config_init_defaults(ygg_config *config, ygg_config_error *error)
{
    iw_crypto crypto;
    size_t multicast_count;
    size_t i;
    if (config == NULL) {
        error_set(error, "", "null configuration output");
        return 0;
    }
    ygg_config_init(config);
#if defined(_WIN32)
    config->admin_listen = duplicate_text("tcp://localhost:9001");
    config->if_name = duplicate_text("Yggdrasil");
    multicast_count = 1;
#elif defined(__APPLE__)
    config->admin_listen = duplicate_text("unix:///var/run/yggdrasil.sock");
    config->if_name = duplicate_text("auto");
    multicast_count = 3;
#elif defined(__FreeBSD__)
    /* Go defaults_freebsd.go: DefaultIfName /dev/tun0, MTU 32767. */
    config->admin_listen = duplicate_text("unix:///var/run/yggdrasil.sock");
    config->if_name = duplicate_text("/dev/tun0");
    multicast_count = 1;
#elif defined(__OpenBSD__)
    /* Go defaults_openbsd.go: DefaultIfName tun0, MTU 16384. */
    config->admin_listen = duplicate_text("unix:///var/run/yggdrasil.sock");
    config->if_name = duplicate_text("tun0");
    multicast_count = 1;
#elif defined(__linux__)
    config->admin_listen = duplicate_text("unix:///var/run/yggdrasil.sock");
    config->if_name = duplicate_text("auto");
    multicast_count = 1;
#else
    /* Go defaults_other.go (platforms without a dedicated file). */
    config->admin_listen = duplicate_text("tcp://localhost:9001");
    config->if_name = duplicate_text("none");
    multicast_count = 1;
#endif
    config->private_key_path = duplicate_text("");
    config->group_password = duplicate_text("");
#if defined(__FreeBSD__)
    config->if_mtu = 32767u;
#elif defined(__OpenBSD__)
    config->if_mtu = 16384u;
#else
    config->if_mtu = 65535u;
#endif
    config->node_info_is_null = 1;
    if (config->admin_listen == NULL || config->if_name == NULL ||
        config->private_key_path == NULL || config->group_password == NULL) {
        error_set(error, "", "out of memory");
        ygg_config_free(config);
        return 0;
    }
    config->multicast_interfaces = (ygg_config_multicast_interface *)
        calloc(multicast_count, sizeof *config->multicast_interfaces);
    if (config->multicast_interfaces == NULL) {
        error_set(error, "MulticastInterfaces", "out of memory");
        ygg_config_free(config);
        return 0;
    }
    config->multicast_interfaces_count = multicast_count;
    for (i = 0; i < multicast_count; i++) {
        ygg_config_multicast_interface *item = &config->multicast_interfaces[i];
#if defined(__APPLE__)
        static const char *const darwin_regexes[] = {"en.*", "bridge.*", "awdl0"};
        item->regex = duplicate_text(darwin_regexes[i]);
#else
        item->regex = duplicate_text(".*");
#endif
        item->password = duplicate_text("");
        if (item->regex == NULL || item->password == NULL) {
            error_set(error, "MulticastInterfaces", "out of memory");
            ygg_config_free(config);
            return 0;
        }
        item->beacon = 1;
        item->listen = 1;
#if defined(__APPLE__)
        if (i == 2) {
            item->beacon = 0;
            item->listen = 0;
        }
#endif
    }
    if (iw_crypto_keygen(&crypto) != 0) {
        error_set(error, "PrivateKey", "failed to generate default Ed25519 key");
        ygg_config_free(config);
        return 0;
    }
    memcpy(config->private_key, crypto.privateKey.b, 64);
    config->has_private_key = 1;
    memset(&crypto, 0, sizeof crypto);
    return 1;
}

static int apply_fields(const ygg_hjson_value *root, ygg_config *config,
                        ygg_config_error *error)
{
    int inline_private_key = 0;
    const ygg_hjson_value *value;
    iw_crypto crypto;

    if (!assign_string_field_desc(root, "PrivateKeyPath",
            "Go struct field NodeConfig.PrivateKeyPath of type string",
            &config->private_key_path, error) ||
        !string_list_parse(object_get_field(root, "Peers"), "Peers",
            "Go struct field NodeConfig.Peers of type []string",
            "NodeConfig.Peers", &config->peers, error) ||
        !interface_peers_parse(object_get_field(root, "InterfacePeers"),
                               config, error) ||
        !string_list_parse(object_get_field(root, "Listen"), "Listen",
            "Go struct field NodeConfig.Listen of type []string",
            "NodeConfig.Listen", &config->listen, error) ||
        !assign_string_field_desc(root, "AdminListen",
            "Go struct field NodeConfig.AdminListen of type string",
            &config->admin_listen, error) ||
        !multicast_parse(object_get_field(root, "MulticastInterfaces"),
                         config, error) ||
        !string_list_parse(object_get_field(root, "AllowedPublicKeys"),
            "AllowedPublicKeys",
            "Go struct field NodeConfig.AllowedPublicKeys of type []string",
            "NodeConfig.AllowedPublicKeys",
            &config->allowed_public_keys, error) ||
        !assign_string_field_desc(root, "GroupPassword",
            "Go struct field NodeConfig.GroupPassword of type string",
            &config->group_password, error) ||
        !assign_string_field_desc(root, "IfName",
            "Go struct field NodeConfig.IfName of type string",
            &config->if_name, error) ||
        !assign_uint_field_desc(root, "IfMTU",
            "Go struct field NodeConfig.IfMTU of type uint64",
            (uint64_t)-1, &config->if_mtu, error) ||
        !assign_bool_field_desc(root, "LogLookups",
            "Go struct field NodeConfig.LogLookups of type bool",
            &config->log_lookups, error) ||
        !assign_bool_field_desc(root, "NodeInfoPrivacy",
            "Go struct field NodeConfig.NodeInfoPrivacy of type bool",
            &config->node_info_privacy, error) ||
        !assign_string_field(root, "IfBackend", &config->if_backend, error))
        return 0;

    if (config->if_backend != NULL && config->if_backend[0] != '\0' &&
        strcmp(config->if_backend, "auto") != 0 &&
        strcmp(config->if_backend, "wintun") != 0 &&
        strcmp(config->if_backend, "tap") != 0) {
        error_set(error, "IfBackend", "expected \"auto\", \"wintun\" or \"tap\"");
        return 0;
    }

    value = object_get_field(root, "NodeInfo");
    if (value == NULL || value->type == YGG_HJSON_NULL) {
        config->node_info = NULL;
        config->node_info_is_null = 1;
    } else if (value->type == YGG_HJSON_OBJECT) {
        config->node_info = value;
        config->node_info_is_null = 0;
    } else {
        error_cannot_unmarshal(error, "NodeInfo", value,
            "Go struct field NodeConfig.NodeInfo of type map[string]interface {}");
        return 0;
    }

    /* Go post-processing: the inline hex key is decoded (and validated)
     * first; a key file, when configured, then overrides it. */
    if (!parse_private_key_field(root, config, &inline_private_key, error))
        return 0;
    if (inline_private_key) {
        if (iw_crypto_init(&crypto, config->private_key) != 0) {
            /* Go GenerateSelfSignedCertificate failure text (x509). */
            error_set(error, "PrivateKey",
                      "x509: signature returned by signer is invalid: "
                      "x509: Ed25519 verification failure");
            return 0;
        }
        memcpy(config->private_key, crypto.privateKey.b, 64);
        config->has_private_key = 1;
        memset(&crypto, 0, sizeof crypto);
    }
    if (config->private_key_path != NULL &&
        config->private_key_path[0] != '\0') {
        if (!load_ed25519_pkcs8(config->private_key_path,
                                config->private_key, error))
            return 0;
        config->has_private_key = 1;
    }
    return 1;
}

/* Go config.ReadFrom: a UTF-16LE/BE BOM config is transcoded to UTF-8
 * before HJSON parsing (x/text unicode.UTF16 with UseBOM). Lone
 * surrogates decode to U+FFFD here whereas Go's decoder errors; the
 * decoded text only feeds the HJSON parser either way. */
static char *config_utf16_to_utf8(const uint8_t *input, size_t length,
                                  int big_endian, size_t *out_length)
{
    char *out;
    size_t used = 0, i;
    out = (char *)malloc(length * 3u / 2u + 8u);
    if (out == NULL)
        return NULL;
    for (i = 2; i + 1 < length;) {
        uint32_t unit = big_endian
            ? ((uint32_t)input[i] << 8) | input[i + 1]
            : (uint32_t)input[i] | ((uint32_t)input[i + 1] << 8);
        uint32_t cp;
        i += 2;
        if (unit >= 0xD800u && unit <= 0xDBFFu) {
            uint32_t low = 0;
            if (i + 1 < length) {
                low = big_endian
                    ? ((uint32_t)input[i] << 8) | input[i + 1]
                    : (uint32_t)input[i] | ((uint32_t)input[i + 1] << 8);
            }
            if (low >= 0xDC00u && low <= 0xDFFFu) {
                cp = 0x10000u + ((unit - 0xD800u) << 10) +
                     (low - 0xDC00u);
                i += 2;
            } else {
                cp = 0xFFFDu;
            }
        } else if (unit >= 0xDC00u && unit <= 0xDFFFu) {
            cp = 0xFFFDu;
        } else {
            cp = unit;
        }
        if (cp < 0x80u) {
            out[used++] = (char)cp;
        } else if (cp < 0x800u) {
            out[used++] = (char)(0xC0u | (cp >> 6));
            out[used++] = (char)(0x80u | (cp & 0x3Fu));
        } else if (cp < 0x10000u) {
            out[used++] = (char)(0xE0u | (cp >> 12));
            out[used++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
            out[used++] = (char)(0x80u | (cp & 0x3Fu));
        } else {
            out[used++] = (char)(0xF0u | (cp >> 18));
            out[used++] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
            out[used++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
            out[used++] = (char)(0x80u | (cp & 0x3Fu));
        }
    }
    *out_length = used;
    return out;
}

int ygg_config_parse_text(const char *input, size_t input_length,
                          ygg_config *out, ygg_config_error *error)
{
    ygg_config temp;
    ygg_hjson_error parser_error;
    ygg_hjson_value *document = NULL;

    error_clear(error);
    if (out == NULL || (input_length != 0 && input == NULL)) {
        error_set(error, "", "invalid parse arguments");
        return 0;
    }
    ygg_config_init(&temp);
    if (!ygg_config_init_defaults(&temp, error))
        return 0;
    {
        int parse_ok;
        uint8_t *decoded = NULL;
        size_t decoded_length = 0;
        const uint8_t *effective = (const uint8_t *)input;
        size_t effective_length = input_length;
        if (effective != NULL && input_length >= 2 &&
            ((effective[0] == 0xFF && effective[1] == 0xFE) ||
             (effective[0] == 0xFE && effective[1] == 0xFF))) {
            decoded = (uint8_t *)config_utf16_to_utf8(
                effective, input_length, effective[0] == 0xFE,
                &decoded_length);
            if (decoded == NULL) {
                error_set(error, "", "out of memory");
                ygg_config_free(&temp);
                return 0;
            }
            effective = decoded;
            effective_length = decoded_length;
        }
        parse_ok = ygg_hjson_parse((const char *)effective,
                                   effective_length, &document,
                                   &parser_error);
        free(decoded);
        if (!parse_ok) {
        if (error != NULL) {
            error->line = parser_error.line;
            error->column = parser_error.column;
            (void)snprintf(error->field, sizeof error->field, "%s", "");
            (void)snprintf(error->message, sizeof error->message, "%s",
                           parser_error.message);
        }
            ygg_config_free(&temp);
            return 0;
        }
    }
    if (document->type == YGG_HJSON_NULL) {
        /* Go: a JSON null root unmarshals into the defaults untouched. */
        ygg_hjson_free(document);
        ygg_config_free(out);
        *out = temp;
        return 1;
    }
    if (document->type != YGG_HJSON_OBJECT) {
        error_cannot_unmarshal(error, "", document,
                               "Go value of type config.NodeConfig");
        ygg_hjson_free(document);
        ygg_config_free(&temp);
        return 0;
    }
    temp.document = document;
    if (!apply_fields(document, &temp, error)) {
        ygg_config_free(&temp);
        return 0;
    }
    ygg_config_free(out);
    *out = temp;
    return 1;
}

int ygg_config_load_file(const char *path, ygg_config *out,
                         ygg_config_error *error)
{
    uint8_t *data = NULL;
    size_t length = 0;
    int result;
    error_clear(error);
    if (path == NULL || out == NULL) {
        error_set(error, "", "invalid file-load arguments");
        return 0;
    }
    if (!read_file_limited(path, CONFIG_FILE_MAX, &data, &length,
                           "ConfigFile", error))
        return 0;
    result = ygg_config_parse_text((const char *)data, length, out, error);
    free(data);
    return result;
}


/* ---- configuration serialization (genconf) ---- */

typedef struct config_writer {
    char *out;
    size_t capacity;
    size_t length;
    int overflow;
} config_writer;

static void writer_init(config_writer *w, char *out, size_t capacity)
{
    w->out = out;
    w->capacity = capacity;
    w->length = 0;
    w->overflow = out == NULL || capacity == 0;
}

static void writer_puts(config_writer *w, const char *text)
{
    size_t n = strlen(text);
    if (w->overflow)
        return;
    if (w->length + n + 1u > w->capacity) {
        w->overflow = 1;
        return;
    }
    memcpy(w->out + w->length, text, n);
    w->length += n;
    w->out[w->length] = '\0';
}

static void writer_putc(config_writer *w, char c)
{
    char text[2];
    text[0] = c;
    text[1] = '\0';
    writer_puts(w, text);
}

static void writer_hex(config_writer *w, const uint8_t *data, size_t length)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < length; i++) {
        char text[3];
        text[0] = digits[(data[i] >> 4) & 15u];
        text[1] = digits[data[i] & 15u];
        text[2] = '\0';
        writer_puts(w, text);
    }
}

static void writer_indent(config_writer *w, int indent)
{
    int i;
    writer_putc(w, '\n');
    for (i = 0; i < indent; i++)
        writer_puts(w, "  ");
}

/* ---- Go-compatible serialization (encoding/json + hjson-go) ---- */

static void writer_putn(config_writer *w, const char *text, size_t length)
{
    size_t i;
    for (i = 0; i < length; i++)
        writer_putc(w, text[i]);
}

/* encoding/json string escaping (with HTML escaping, as MarshalIndent
 * does): <, >, & become \u003c etc.; invalid UTF-8 becomes \ufffd. */
static void writer_go_json_string(config_writer *w, const char *text,
                                  size_t length)
{
    size_t i = 0;
    writer_putc(w, '"');
    while (i < length) {
        unsigned char c = (unsigned char)text[i];
        if (c >= 0x80u) {
            size_t want = (c >= 0xf0u) ? 4 : (c >= 0xe0u) ? 3 : (c >= 0xc0u) ? 2 : 1;
            size_t j;
            int valid = want > 1 && i + want <= length;
            if (valid) {
                for (j = 1; j < want; j++) {
                    unsigned char cc = (unsigned char)text[i + j];
                    if ((cc & 0xc0u) != 0x80u) {
                        valid = 0;
                        break;
                    }
                }
            }
            if (valid && i + want == 3 && c == 0xe2u &&
                (unsigned char)text[i + 1] == 0x80u &&
                ((unsigned char)text[i + 2] == 0xa8u ||
                 (unsigned char)text[i + 2] == 0xa9u)) {
                writer_puts(w, (unsigned char)text[i + 2] == 0xa8u
                                   ? "\\u2028" : "\\u2029");
                i += 3;
            } else if (valid) {
                writer_putn(w, text + i, want);
                i += want;
            } else {
                writer_puts(w, "\\ufffd");
                i++;
            }
            continue;
        }
        i++;
        switch (c) {
        case '"': writer_puts(w, "\\\""); break;
        case '\\': writer_puts(w, "\\\\"); break;
        case '\n': writer_puts(w, "\\n"); break;
        case '\r': writer_puts(w, "\\r"); break;
        case '\t': writer_puts(w, "\\t"); break;
        case '<': writer_puts(w, "\\u003c"); break;
        case '>': writer_puts(w, "\\u003e"); break;
        case '&': writer_puts(w, "\\u0026"); break;
        default:
            if (c < 0x20u) {
                char escape[8];
                snprintf(escape, sizeof escape, "\\u%04x", (unsigned)c);
                writer_puts(w, escape);
            } else {
                writer_putc(w, (char)c);
            }
        }
    }
    writer_putc(w, '"');
}

static int hjson_is_space(unsigned char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' ||
           c == '\f';
}

static int hjson_needs_escape_byte(unsigned char c)
{
    return c == '"' || c == '\\' || c < 0x20u || (c >= 0x7fu && c <= 0x9fu);
}

static int hjson_string_is_number(const char *text, size_t length)
{
    size_t i = 0;
    size_t start, end;
    if (i < length && text[i] == '-')
        i++;
    start = i;
    while (i < length && text[i] >= '0' && text[i] <= '9')
        i++;
    end = i;
    if (end == start)
        return 0;
    if (i < length && text[i] == '.') {
        size_t fs, fe;
        i++;
        fs = i;
        while (i < length && text[i] >= '0' && text[i] <= '9')
            i++;
        fe = i;
        if (fe == fs)
            return 0;
    }
    if (i < length && (text[i] == 'e' || text[i] == 'E')) {
        size_t es;
        i++;
        if (i < length && (text[i] == '-' || text[i] == '+'))
            i++;
        es = i;
        while (i < length && text[i] >= '0' && text[i] <= '9')
            i++;
        if (i == es)
            return 0;
    }
    return i == length;
}

static int hjson_string_is_keyword(const char *text, size_t length)
{
    static const char *const keywords[] = {"true", "false", "null"};
    size_t k, i;
    for (k = 0; k < 3; k++) {
        size_t kw = strlen(keywords[k]);
        const char *rest;
        size_t rest_len;
        if (length < kw || memcmp(text, keywords[k], kw) != 0)
            continue;
        rest = text + kw;
        rest_len = length - kw;
        i = 0;
        while (i < rest_len && hjson_is_space((unsigned char)rest[i]))
            i++;
        if (i == rest_len)
            return 1;
        if (rest[i] == ',' || rest[i] == ']' || rest[i] == '}' ||
            rest[i] == '#')
            return 1;
        if (i + 1 < rest_len && rest[i] == '/' &&
            (rest[i + 1] == '/' || rest[i + 1] == '*'))
            return 1;
    }
    return 0;
}

static void writer_hjson_escaped(config_writer *w, const char *text,
                                 size_t length)
{
    size_t i;
    for (i = 0; i < length; i++) {
        unsigned char c = (unsigned char)text[i];
        switch (c) {
        case '\b': writer_puts(w, "\\b"); break;
        case '\t': writer_puts(w, "\\t"); break;
        case '\n': writer_puts(w, "\\n"); break;
        case '\f': writer_puts(w, "\\f"); break;
        case '\r': writer_puts(w, "\\r"); break;
        case '"': writer_puts(w, "\\\""); break;
        case '\\': writer_puts(w, "\\\\"); break;
        default:
            if (c < 0x20u || (c >= 0x7fu && c <= 0x9fu)) {
                char escape[8];
                snprintf(escape, sizeof escape, "\\u%04x", (unsigned)c);
                writer_puts(w, escape);
            } else {
                writer_putc(w, (char)c);
            }
        }
    }
}

/* hjson-go string emission (QuoteAlways=false, QuoteAmbiguousStrings=true). */
static void writer_hjson_string(config_writer *w, const char *text,
                                size_t length, int indent,
                                int after_separator)
{
    int needs_quotes = 0;
    int needs_escape = 0;
    int needs_escape_ml = 0;
    size_t i;
    if (length == 0) {
        writer_puts(w, "\"\"");
        return;
    }
    {
        unsigned char first = (unsigned char)text[0];
        unsigned char last = (unsigned char)text[length - 1];
        if (hjson_is_space(first) || first == '"' || first == '\'' ||
            first == '#' || first == '{' || first == '}' || first == '[' ||
            first == ']' || first == ':' || first == ',' ||
            (first == '/' && length > 1 &&
             (text[1] == '*' || text[1] == '/')))
            needs_quotes = 1;
        if (hjson_is_space(last))
            needs_quotes = 1;
    }
    for (i = 0; i < length; i++) {
        unsigned char c = (unsigned char)text[i];
        if (hjson_needs_escape_byte(c)) {
            needs_escape = 1;
            needs_quotes = 1;
        }
        if (c < 0x08u || (c >= 0x0bu && c < 0x20u) ||
            (c >= 0x7fu && c <= 0x9fu))
            needs_escape_ml = 1;
    }
    if (length >= 3) {
        for (i = 0; i + 2 < length; i++) {
            if (text[i] == '\'' && text[i + 1] == '\'' && text[i + 2] == '\'')
                needs_escape_ml = 1;
        }
    }
    {
        int all_space = 1;
        for (i = 0; i < length; i++) {
            if (!hjson_is_space((unsigned char)text[i])) {
                all_space = 0;
                break;
            }
        }
        if (all_space)
            needs_escape_ml = 1;
    }
    if (!needs_quotes &&
        (hjson_string_is_keyword(text, length) ||
         hjson_string_is_number(text, length)))
        needs_quotes = 1;
    if (!needs_quotes) {
        writer_putn(w, text, length);
        return;
    }
    if (!needs_escape) {
        writer_putc(w, '"');
        writer_putn(w, text, length);
        writer_putc(w, '"');
        return;
    }
    if (!needs_escape_ml) {
        /* hjson-go mlString: single-line values stay on the separator
         * line; multi-line values put the quotes and each line on their
         * own indented line (empty lines get no indentation). */
        int has_newline = memchr(text, '\n', length) != NULL;
        if (!has_newline) {
            writer_puts(w, "'''");
            writer_putn(w, text, length);
            writer_puts(w, "'''");
        } else {
            size_t pos = 0;
            if (after_separator && w->length > 0 &&
                w->out[w->length - 1] == ' ') {
                /* hjson-go drops the ": " separator space before a
                 * multi-line string value. */
                w->length--;
                w->out[w->length] = '\0';
            }
            writer_indent(w, indent + 1);
            writer_puts(w, "'''");
            while (pos <= length) {
                size_t line_start = pos;
                size_t line_end = pos;
                while (line_end < length && text[line_end] != '\n')
                    line_end++;
                if (line_end == line_start)
                    writer_putc(w, '\n');
                else {
                    writer_indent(w, indent + 1);
                    writer_putn(w, text + line_start,
                                line_end - line_start);
                }
                if (line_end >= length)
                    break;
                pos = line_end + 1;
            }
            writer_indent(w, indent + 1);
            writer_puts(w, "'''");
        }
        return;
    }
    writer_putc(w, '"');
    writer_hjson_escaped(w, text, length);
    writer_putc(w, '"');
}

/* hjson-go map/struct key names. */
static void writer_hjson_key(config_writer *w, const char *text,
                             size_t length)
{
    int needs_quotes = length == 0;
    size_t i;
    for (i = 0; i < length && !needs_quotes; i++) {
        unsigned char c = (unsigned char)text[i];
        if (c == ',' || c == '.' || c == '{' || c == '}' || c == '[' ||
            c == ']' || c == ':' || c == '#' || c == '"' || c == '\'' ||
            hjson_is_space(c) || hjson_needs_escape_byte(c))
            needs_quotes = 1;
    }
    if (!needs_quotes) {
        for (i = 0; i + 1 < length; i++) {
            if (text[i] == '/' && (text[i + 1] == '/' || text[i + 1] == '*')) {
                needs_quotes = 1;
                break;
            }
        }
    }
    if (!needs_quotes) {
        writer_putn(w, text, length);
        return;
    }
    writer_putc(w, '"');
    writer_hjson_escaped(w, text, length);
    writer_putc(w, '"');
}

/* Shortest round-trip decimal digits for a double, Go-style:
 * digits[] holds the significant digits (no sign, no point) and
 * *exp10 is the exponent of the first digit. */
static int shortest_digits(double value, char *digits, int *exp10)
{
    char buffer[64];
    int precision;
    if (value == 0.0) {
        digits[0] = '0';
        digits[1] = '\0';
        *exp10 = 0;
        return 1;
    }
    for (precision = 0; precision <= 17; precision++) {
        char *epos;
        int exponent;
        double parsed;
        (void)snprintf(buffer, sizeof buffer, "%.*e", precision, value);
        parsed = strtod(buffer, NULL);
        if (parsed != value)
            continue;
        epos = strchr(buffer, 'e');
        if (epos == NULL)
            return 0;
        exponent = atoi(epos + 1);
        {
            size_t di = 0;
            char *p;
            for (p = buffer; p < epos; p++) {
                if (*p >= '0' && *p <= '9')
                    digits[di++] = *p;
            }
            while (di > 1 && digits[di - 1] == '0')
                di--;
            digits[di] = '\0';
        }
        *exp10 = exponent;
        return 1;
    }
    return 0;
}

static void format_float_f(char *out, size_t capacity, const char *digits,
                           int exp10, int negative)
{
    size_t len = strlen(digits);
    char *w = out;
    char *end = out + capacity - 1;
    size_t i;
    if (negative && w < end)
        *w++ = '-';
    if (exp10 >= (int)len - 1) {
        for (i = 0; i < len && w < end; i++)
            *w++ = digits[i];
        for (i = len - 1; i < (size_t)exp10 && w < end; i++)
            *w++ = '0';
    } else if (exp10 >= 0) {
        for (i = 0; i <= (size_t)exp10 && w < end; i++)
            *w++ = digits[i];
        if (w < end)
            *w++ = '.';
        for (i = (size_t)exp10 + 1; i < len && w < end; i++)
            *w++ = digits[i];
    } else {
        if (w < end)
            *w++ = '0';
        if (w < end)
            *w++ = '.';
        for (i = 0; i < (size_t)(-exp10 - 1) && w < end; i++)
            *w++ = '0';
        for (i = 0; i < len && w < end; i++)
            *w++ = digits[i];
    }
    *w = '\0';
}

static void format_float_e(char *out, size_t capacity, const char *digits,
                           int exp10, int negative, int json_style)
{
    size_t len = strlen(digits);
    char *w = out;
    char *end = out + capacity - 1;
    size_t i;
    char number[16];
    if (negative && w < end)
        *w++ = '-';
    if (w < end)
        *w++ = digits[0];
    if (len > 1) {
        if (w < end)
            *w++ = '.';
        for (i = 1; i < len && w < end; i++)
            *w++ = digits[i];
    }
    if (w < end)
        *w++ = 'e';
    if (exp10 < 0) {
        if (w < end)
            *w++ = '-';
    } else if (w < end) {
        *w++ = '+';
    }
    if (json_style)
        (void)snprintf(number, sizeof number, "%d", exp10 < 0 ? -exp10 : exp10);
    else
        (void)snprintf(number, sizeof number, "%02d", exp10 < 0 ? -exp10 : exp10);
    for (i = 0; number[i] != '\0' && w < end; i++)
        *w++ = number[i];
    *w = '\0';
}

static void writer_go_number(config_writer *w, const char *text,
                             size_t length, int hjson)
{
    char copy[128];
    char digits[32];
    char rendered_f[96];
    double value;
    int exp10 = 0;
    int negative;
    if (length >= sizeof copy) {
        writer_putn(w, text, length);
        return;
    }
    memcpy(copy, text, length);
    copy[length] = '\0';
    value = strtod(copy, NULL);
    if (value == 0.0) {
        writer_puts(w, hjson ? "0" : (copy[0] == '-' ? "-0" : "0"));
        return;
    }
    negative = value < 0.0;
    if (!shortest_digits(negative ? -value : value, digits, &exp10)) {
        writer_putn(w, text, length);
        return;
    }
    format_float_f(rendered_f, sizeof rendered_f, digits, exp10, negative);
    if (hjson) {
        char rendered_e[96];
        format_float_e(rendered_e, sizeof rendered_e, digits, exp10,
                       negative, 0);
        writer_puts(w, strlen(rendered_e) < strlen(rendered_f)
                           ? rendered_e : rendered_f);
    } else {
        double magnitude = negative ? -value : value;
        if (magnitude < 1e-6 || magnitude >= 1e21) {
            char rendered_e[96];
            format_float_e(rendered_e, sizeof rendered_e, digits, exp10,
                           negative, 1);
            writer_puts(w, rendered_e);
        } else {
            writer_puts(w, rendered_f);
        }
    }
}

static void writer_value(config_writer *w, const ygg_hjson_value *value,
                         int indent, int hjson, int after_separator);

static void emit_generic_member(config_writer *w,
                                const ygg_hjson_member *member, int indent,
                                int hjson);

static void writer_members_sorted(config_writer *w,
                                  const ygg_hjson_value *object,
                                  int indent, int hjson)
{
    size_t count = object->as.object.count;
    size_t *order;
    size_t i, j;
    if (count == 0)
        return;
    order = (size_t *)malloc(count * sizeof *order);
    if (order == NULL)
        return;
    for (i = 0; i < count; i++)
        order[i] = i;
    /* sortAlpha: plain byte-wise string order, last duplicate wins. */
    for (i = 0; i < count; i++) {
        for (j = i + 1; j < count; j++) {
            const ygg_hjson_member *a = &object->as.object.items[order[i]];
            const ygg_hjson_member *b = &object->as.object.items[order[j]];
            size_t common = a->key_length < b->key_length
                                ? a->key_length : b->key_length;
            int cmp = memcmp(a->key, b->key, common);
            if (cmp == 0)
                cmp = a->key_length < b->key_length ? -1
                        : a->key_length > b->key_length ? 1 : 0;
            if (cmp > 0) {
                size_t swap = order[i];
                order[i] = order[j];
                order[j] = swap;
            }
        }
    }
    (void)indent;
    for (i = 0; i < count; i++) {
        const ygg_hjson_member *member = &object->as.object.items[order[i]];
        int duplicate = 0;
        size_t k;
        for (k = i + 1; k < count; k++) {
            const ygg_hjson_member *later =
                &object->as.object.items[order[k]];
            if (later->key_length == member->key_length &&
                memcmp(later->key, member->key, member->key_length) == 0) {
                duplicate = 1;
                break;
            }
        }
        if (duplicate)
            continue;
        emit_generic_member(w, member, indent, hjson);
        /* separator handling is done by the caller loop below */
        {
            int last = 1;
            for (k = i + 1; k < count; k++) {
                const ygg_hjson_member *later =
                    &object->as.object.items[order[k]];
                int dup2 = 0;
                size_t m;
                for (m = k + 1; m < count; m++) {
                    const ygg_hjson_member *ll =
                        &object->as.object.items[order[m]];
                    if (ll->key_length == later->key_length &&
                        memcmp(ll->key, later->key, later->key_length) == 0) {
                        dup2 = 1;
                        break;
                    }
                }
                if (!dup2) {
                    last = 0;
                    break;
                }
            }
            if (!last) {
                if (!hjson)
                    writer_putc(w, ',');
                writer_indent(w, indent);
            }
        }
    }
    free(order);
}

static void emit_generic_member(config_writer *w,
                                const ygg_hjson_member *member, int indent,
                                int hjson)
{
    if (hjson)
        writer_hjson_key(w, member->key, member->key_length);
    else
        writer_go_json_string(w, member->key, member->key_length);
    writer_puts(w, ": ");
    writer_value(w, member->value, indent, hjson, 1);
}

static void writer_value(config_writer *w, const ygg_hjson_value *value,
                         int indent, int hjson, int after_separator)
{
    size_t i;
    if (value == NULL) {
        writer_puts(w, "null");
        return;
    }
    switch (value->type) {
    case YGG_HJSON_NULL:
        writer_puts(w, "null");
        break;
    case YGG_HJSON_BOOL:
        writer_puts(w, value->as.boolean ? "true" : "false");
        break;
    case YGG_HJSON_NUMBER:
        writer_go_number(w, value->as.scalar.text, value->as.scalar.length,
                         hjson);
        break;
    case YGG_HJSON_STRING:
        if (hjson)
            writer_hjson_string(w, value->as.scalar.text,
                                value->as.scalar.length, indent,
                                after_separator);
        else
            writer_go_json_string(w, value->as.scalar.text,
                                  value->as.scalar.length);
        break;
    case YGG_HJSON_ARRAY:
        if (value->as.array.count == 0) {
            writer_puts(w, "[]");
            break;
        }
        writer_putc(w, '[');
        for (i = 0; i < value->as.array.count; i++) {
            if (i > 0 && !hjson)
                writer_putc(w, ',');
            writer_indent(w, indent + 1);
            writer_value(w, value->as.array.items[i], indent + 1, hjson, 0);
        }
        writer_indent(w, indent);
        writer_putc(w, ']');
        break;
    case YGG_HJSON_OBJECT:
        if (value->as.object.count == 0) {
            writer_puts(w, "{}");
            break;
        }
        writer_putc(w, '{');
        writer_indent(w, indent + 1);
        writer_members_sorted(w, value, indent + 1, hjson);
        writer_indent(w, indent);
        writer_putc(w, '}');
        break;
    default:
        writer_puts(w, "null");
        break;
    }
}

static void writer_string_list_go(config_writer *w,
                                  const ygg_config_string_list *list,
                                  int indent, int hjson)
{
    size_t i;
    if (list->is_null && !hjson) {
        writer_puts(w, "null");
        return;
    }
    if (list->count == 0) {
        writer_puts(w, "[]");
        return;
    }
    writer_putc(w, '[');
    for (i = 0; i < list->count; i++) {
        if (i > 0 && !hjson)
            writer_putc(w, ',');
        writer_indent(w, indent + 1);
        if (hjson)
            writer_hjson_string(w, list->items[i], strlen(list->items[i]),
                                indent + 1, 0);
        else
            writer_go_json_string(w, list->items[i], strlen(list->items[i]));
    }
    writer_indent(w, indent);
    writer_putc(w, ']');
}

typedef struct config_field_emitter {
    config_writer *w;
    int hjson;
    int first;
    int previous_commented;
} config_field_emitter;

static void emitter_begin(config_field_emitter *e, const char *key,
                          const char *comment)
{
    if (!e->first) {
        if (!e->hjson)
            writer_putc(e->w, ',');
        if (e->hjson && e->previous_commented)
            writer_putc(e->w, '\n');
    }
    writer_indent(e->w, 1);
    if (e->hjson && comment != NULL) {
        const char *p = comment;
        for (;;) {
            const char *nl = strchr(p, '\n');
            writer_puts(e->w, "# ");
            if (nl != NULL) {
                size_t line_length = (size_t)(nl - p);
                size_t k;
                for (k = 0; k < line_length; k++)
                    writer_putc(e->w, p[k]);
                writer_indent(e->w, 1);
                p = nl + 1;
            } else {
                writer_puts(e->w, p);
                writer_indent(e->w, 1);
                break;
            }
        }
    }
    if (e->hjson)
        writer_hjson_key(e->w, key, strlen(key));
    else
        writer_go_json_string(e->w, key, strlen(key));
    writer_puts(e->w, ": ");
    e->first = 0;
    e->previous_commented = e->hjson && comment != NULL;
}

static const char COMMENT_PRIVATE_KEY[] =
    "Your private key. DO NOT share this with anyone!";
static const char COMMENT_PRIVATE_KEY_PATH[] =
    "The path to your private key file in PEM format.";
static const char COMMENT_PEERS[] =
    "List of outbound peer connection strings (e.g. tls://a.b.c.d:e or\n"
    "socks://a.b.c.d:e/f.g.h.i:j). Connection strings can contain options,\n"
    "see https://yggdrasil-network.github.io/configurationref.html#peers.\n"
    "Yggdrasil has no concept of bootstrap nodes - all network traffic\n"
    "will transit peer connections. Therefore make sure to only peer with\n"
    "nearby nodes that have good connectivity and low latency. Avoid adding\n"
    "peers to this list from distant countries as this will worsen your\n"
    "node's connectivity and performance considerably.";
static const char COMMENT_INTERFACE_PEERS[] =
    "List of connection strings for outbound peer connections in URI format,\n"
    "arranged by source interface, e.g. { \"eth0\": [ \"tls://a.b.c.d:e\" ] }.\n"
    "You should only use this option if your machine is multi-homed and you\n"
    "want to establish outbound peer connections on different interfaces.\n"
    "Otherwise you should use \"Peers\".";
static const char COMMENT_LISTEN[] =
    "Listen addresses for incoming connections. You will need to add\n"
    "listeners in order to accept incoming peerings from non-local nodes.\n"
    "This is not required if you wish to establish outbound peerings only.\n"
    "Multicast peer discovery will work regardless of any listeners set\n"
    "here. Each listener should be specified in URI format as above, e.g.\n"
    "tls://0.0.0.0:0 or tls://[::]:0 to listen on all interfaces.";
static const char COMMENT_ADMIN_LISTEN[] =
    "Listen address for admin connections. Default is to listen for local\n"
    "connections either on TCP/9001 or a UNIX socket depending on your\n"
    "platform. Use this value for yggdrasilctl -endpoint=X. To disable\n"
    "the admin socket, use the value \"none\" instead.";
static const char COMMENT_MULTICAST[] =
    "Configuration for which interfaces multicast peer discovery should be\n"
    "enabled on. Regex is a regular expression which is matched against an\n"
    "interface name, and interfaces use the first configuration that they\n"
    "match against. Beacon controls whether or not your node advertises its\n"
    "presence to others, whereas Listen controls whether or not your node\n"
    "listens out for and tries to connect to other advertising nodes. See\n"
    "https://yggdrasil-network.github.io/configurationref.html#multicastinterfaces\n"
    "for more supported options.";
static const char COMMENT_ALLOWED_PUBLIC_KEYS[] =
    "List of peer public keys to allow incoming peering connections\n"
    "from. If left empty/undefined then all connections will be allowed\n"
    "by default. This does not affect outgoing peerings, nor does it\n"
    "affect link-local peers discovered via multicast.\n"
    "WARNING: THIS IS NOT A FIREWALL and DOES NOT limit who can reach\n"
    "open ports or services running on your machine, for that see the\n"
    "GroupPassword option below.";
static const char COMMENT_GROUP_PASSWORD[] =
    "Traffic is only allowed to/from nodes with the same group password.\n"
    "If you want to form a private sub-network or ensure that other public\n"
    "users cannot connect to your machines, choose a strong group password\n"
    "and then configure the same password only with other group members.\n"
    "If left empty or not specified, public connectivity will be permitted.\n"
    "If specified, you WILL NOT be able to reach public services or hosts.\n"
    "This option DOES NOT affect peering connections or traffic routing.";
static const char COMMENT_IF_NAME[] =
    "Local network interface name for TUN adapter, or \"auto\" to select\n"
    "an interface automatically, or \"none\" to run without TUN.";
static const char COMMENT_IF_MTU[] =
    "Maximum Transmission Unit (MTU) size for your local TUN interface.\n"
    "Default is the largest supported size for your platform. The lowest\n"
    "possible value is 1280.";
static const char COMMENT_NODEINFO_PRIVACY[] =
    "By default, nodeinfo contains some defaults including the platform,\n"
    "architecture and Yggdrasil version. These can help when surveying\n"
    "the network and diagnosing network routing problems. Enabling\n"
    "nodeinfo privacy prevents this, so that only items specified in\n"
    "\"NodeInfo\" are sent back if specified.";
static const char COMMENT_NODEINFO[] =
    "Optional nodeinfo. This must be a { \"key\": \"value\", ... } map\n"
    "or set as null. This is entirely optional but, if set, is visible\n"
    "to the whole network on request.";

static void writer_config_string(config_writer *w, const char *text,
                                 int indent, int hjson)
{
    if (hjson)
        writer_hjson_string(w, text, strlen(text), indent, 1);
    else
        writer_go_json_string(w, text, strlen(text));
}

static void writer_config_key(config_writer *w, const char *key, int hjson)
{
    if (hjson)
        writer_hjson_key(w, key, strlen(key));
    else
        writer_go_json_string(w, key, strlen(key));
    writer_puts(w, ": ");
}

/* One multicast field at indent level 3. Emits a leading comma in JSON
 * mode when comma != 0 (i.e. not the first field). */
static void writer_multicast_field(config_writer *w, const char *key,
                                   int comma, int hjson)
{
    if (comma && !hjson)
        writer_putc(w, ',');
    writer_indent(w, 3);
    writer_config_key(w, key, hjson);
}

static int config_format(const ygg_config *config, char *out, size_t capacity,
                         size_t *length_out, int hjson)
{
    config_writer w;
    config_field_emitter fe;
    char number[24];
    size_t i;

    if (config == NULL || out == NULL || capacity == 0)
        return 0;
    writer_init(&w, out, capacity);
    fe.w = &w;
    fe.hjson = hjson;
    fe.first = 1;
    fe.previous_commented = 0;
    writer_putc(&w, '{');

    if (config->has_private_key &&
        (config->private_key_path == NULL ||
         config->private_key_path[0] == '\0')) {
        emitter_begin(&fe, "PrivateKey", COMMENT_PRIVATE_KEY);
        if (hjson) {
            char hex_text[129];
            size_t n = 0;
            size_t k;
            static const char hexdigits[] = "0123456789abcdef";
            for (k = 0; k < sizeof config->private_key; k++) {
                hex_text[n++] = hexdigits[config->private_key[k] >> 4];
                hex_text[n++] = hexdigits[config->private_key[k] & 15u];
            }
            hex_text[n] = '\0';
            writer_hjson_string(&w, hex_text, n, 1, 1);
        } else {
            writer_putc(&w, '"');
            writer_hex(&w, config->private_key, sizeof config->private_key);
            writer_putc(&w, '"');
        }
    }
    if (config->private_key_path != NULL &&
        config->private_key_path[0] != '\0') {
        emitter_begin(&fe, "PrivateKeyPath", COMMENT_PRIVATE_KEY_PATH);
        writer_config_string(&w, config->private_key_path, 1, hjson);
    }

    emitter_begin(&fe, "Peers", COMMENT_PEERS);
    writer_string_list_go(&w, &config->peers, 1, hjson);

    emitter_begin(&fe, "InterfacePeers", COMMENT_INTERFACE_PEERS);
    if (config->interface_peers_is_null && !hjson) {
        writer_puts(&w, "null");
    } else if (config->interface_peers_count == 0) {
        writer_puts(&w, "{}");
    } else {
        size_t *order = (size_t *)malloc(
            config->interface_peers_count * sizeof *order);
        size_t inner;
        if (order == NULL)
            return 0;
        for (inner = 0; inner < config->interface_peers_count; inner++)
            order[inner] = inner;
        for (inner = 0; inner < config->interface_peers_count; inner++) {
            size_t j;
            for (j = inner + 1; j < config->interface_peers_count; j++) {
                if (strcmp(config->interface_peers[order[inner]].interface_name,
                           config->interface_peers[order[j]].interface_name) > 0) {
                    size_t swap = order[inner];
                    order[inner] = order[j];
                    order[j] = swap;
                }
            }
        }
        writer_putc(&w, '{');
        for (inner = 0; inner < config->interface_peers_count; inner++) {
            const ygg_config_interface_peers *entry =
                &config->interface_peers[order[inner]];
            if (inner > 0 && !hjson)
                writer_putc(&w, ',');
            writer_indent(&w, 2);
            if (hjson)
                writer_hjson_key(&w, entry->interface_name,
                                 strlen(entry->interface_name));
            else
                writer_go_json_string(&w, entry->interface_name,
                                      strlen(entry->interface_name));
            writer_puts(&w, ": ");
            writer_string_list_go(&w, &entry->peers, 2, hjson);
        }
        free(order);
        writer_indent(&w, 1);
        writer_putc(&w, '}');
    }

    emitter_begin(&fe, "Listen", COMMENT_LISTEN);
    writer_string_list_go(&w, &config->listen, 1, hjson);

    if (config->admin_listen != NULL && config->admin_listen[0] != '\0') {
        emitter_begin(&fe, "AdminListen", COMMENT_ADMIN_LISTEN);
        writer_config_string(&w, config->admin_listen, 1, hjson);
    }

    emitter_begin(&fe, "MulticastInterfaces", COMMENT_MULTICAST);
    if (config->multicast_interfaces_is_null && !hjson) {
        writer_puts(&w, "null");
    } else if (config->multicast_interfaces_count == 0) {
        writer_puts(&w, "[]");
    } else {
        writer_putc(&w, '[');
        for (i = 0; i < config->multicast_interfaces_count; i++) {
            const ygg_config_multicast_interface *item =
                &config->multicast_interfaces[i];
            int have_field = 0;
            if (i > 0 && !hjson)
                writer_putc(&w, ',');
            writer_indent(&w, 2);
            writer_putc(&w, '{');
            writer_multicast_field(&w, "Regex", 0, hjson);
            writer_config_string(&w, item->regex, 3, hjson);
            have_field = 1;
            writer_multicast_field(&w, "Beacon", have_field, hjson);
            writer_puts(&w, item->beacon ? "true" : "false");
            writer_multicast_field(&w, "Listen", 1, hjson);
            writer_puts(&w, item->listen ? "true" : "false");
            if (item->port != 0) {
                writer_multicast_field(&w, "Port", 1, hjson);
                snprintf(number, sizeof number, "%u", (unsigned)item->port);
                writer_puts(&w, number);
            }
            if (item->priority != 0) {
                writer_multicast_field(&w, "Priority", 1, hjson);
                snprintf(number, sizeof number, "%llu",
                         (unsigned long long)item->priority);
                writer_puts(&w, number);
            }
            writer_multicast_field(&w, "Password", 1, hjson);
            writer_config_string(&w, item->password, 3, hjson);
            writer_indent(&w, 2);
            writer_putc(&w, '}');
        }
        writer_indent(&w, 1);
        writer_putc(&w, ']');
    }

    emitter_begin(&fe, "AllowedPublicKeys", COMMENT_ALLOWED_PUBLIC_KEYS);
    writer_string_list_go(&w, &config->allowed_public_keys, 1, hjson);

    emitter_begin(&fe, "GroupPassword", COMMENT_GROUP_PASSWORD);
    writer_config_string(&w, config->group_password, 1, hjson);

    emitter_begin(&fe, "IfName", COMMENT_IF_NAME);
    writer_config_string(&w, config->if_name, 1, hjson);

    emitter_begin(&fe, "IfMTU", COMMENT_IF_MTU);
    snprintf(number, sizeof number, "%llu",
             (unsigned long long)config->if_mtu);
    writer_puts(&w, number);

    if (config->log_lookups) {
        emitter_begin(&fe, "LogLookups", NULL);
        writer_puts(&w, "true");
    }

    emitter_begin(&fe, "NodeInfoPrivacy", COMMENT_NODEINFO_PRIVACY);
    writer_puts(&w, config->node_info_privacy ? "true" : "false");

    emitter_begin(&fe, "NodeInfo", COMMENT_NODEINFO);
    if (config->node_info_is_null || config->node_info == NULL) {
        writer_puts(&w, hjson ? "{}" : "null");
    } else {
        writer_value(&w, config->node_info, 1, hjson, 1);
    }

    writer_indent(&w, 0);
    writer_putc(&w, '}');
    writer_putc(&w, '\n');
    if (w.overflow)
        return 0;
    if (length_out != NULL)
        *length_out = w.length;
    return 1;
}

int ygg_config_format_json(const ygg_config *config, char *out,
                           size_t capacity, size_t *length_out)
{
    return config_format(config, out, capacity, length_out, 0);
}

int ygg_config_format_hjson(const ygg_config *config, char *out,
                            size_t capacity, size_t *length_out)
{
    return config_format(config, out, capacity, length_out, 1);
}

/* ---- Go -exportkey (PKCS#8 PEM) and CLI mutation helpers ---- */

static const char base64_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int ygg_config_format_pem_private_key(const ygg_config *config, char *out,
                                      size_t capacity, size_t *length_out)
{
    /* x509.MarshalPKCS8PrivateKey for Ed25519:
     *   30 2e 02 01 00 30 05 06 03 2b6570 04 22 04 20 || seed */
    static const uint8_t der_prefix[] = {
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05,
        0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20
    };
    uint8_t der[sizeof der_prefix + 32];
    config_writer w;
    size_t i;
    if (config == NULL || out == NULL || capacity == 0)
        return 0;
    memcpy(der, der_prefix, sizeof der_prefix);
    memcpy(der + sizeof der_prefix, config->private_key, 32);
    writer_init(&w, out, capacity);
    writer_puts(&w, "-----BEGIN PRIVATE KEY-----\n");
    for (i = 0; i < sizeof der; i += 48) {
        size_t chunk = sizeof der - i < 48 ? sizeof der - i : 48;
        size_t j;
        for (j = 0; j < chunk; j += 3) {
            uint32_t triple = (uint32_t)der[i + j] << 16;
            size_t remaining = chunk - j;
            if (remaining > 1)
                triple |= (uint32_t)der[i + j + 1] << 8;
            if (remaining > 2)
                triple |= der[i + j + 2];
            {
                char encoded[5];
                encoded[0] = base64_alphabet[(triple >> 18) & 63u];
                encoded[1] = base64_alphabet[(triple >> 12) & 63u];
                encoded[2] = remaining > 1
                                 ? base64_alphabet[(triple >> 6) & 63u] : '=';
                encoded[3] = remaining > 2
                                 ? base64_alphabet[triple & 63u] : '=';
                encoded[4] = '\0';
                writer_puts(&w, encoded);
            }
        }
        writer_putc(&w, '\n');
    }
    writer_puts(&w, "-----END PRIVATE KEY-----\n");
    if (w.overflow)
        return 0;
    if (length_out != NULL)
        *length_out = w.length;
    return 1;
}

void ygg_config_set_admin_listen(ygg_config *config, const char *value)
{
    char *replacement;
    if (config == NULL)
        return;
    replacement = duplicate_text(value != NULL ? value : "");
    if (replacement == NULL)
        return;
    free(config->admin_listen);
    config->admin_listen = replacement;
}

void ygg_config_clear_private_key(ygg_config *config)
{
    if (config == NULL)
        return;
    memset(config->private_key, 0, sizeof config->private_key);
    config->has_private_key = 0;
}
