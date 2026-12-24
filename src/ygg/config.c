/* yggdrasil-c: typed loader for yggdrasil-go 0.5.15 NodeConfig. */
#include "yggdrasil/config.h"
#include "ironwood/iw_crypto.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CONFIG_FILE_MAX YGG_HJSON_MAX_INPUT_BYTES
#define PEM_FILE_MAX 65536u

static void error_clear(ygg_config_error *error)
{
    if (error != NULL)
        memset(error, 0, sizeof *error);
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

static int get_string_value(const ygg_hjson_value *value, const char *field,
                            char **out, ygg_config_error *error)
{
    char *text;
    if (value == NULL || value->type != YGG_HJSON_STRING) {
        error_set(error, field, "expected a string");
        return 0;
    }
    text = duplicate_bytes(value->as.scalar.text, value->as.scalar.length);
    if (text == NULL) {
        error_set(error, field,
                  value->as.scalar.length != 0 &&
                  memchr(value->as.scalar.text, '\0', value->as.scalar.length) != NULL
                      ? "string contains a NUL byte"
                      : "out of memory");
        return 0;
    }
    *out = text;
    return 1;
}

static int assign_string_field(const ygg_hjson_value *object,
                               const char *field, char **target,
                               ygg_config_error *error)
{
    const ygg_hjson_value *value = object_get_field(object, field);
    char *replacement;
    if (value == NULL || value->type == YGG_HJSON_NULL)
        return 1; /* encoding/json leaves non-pointer scalar defaults intact */
    if (!get_string_value(value, field, &replacement, error))
        return 0;
    free(*target);
    *target = replacement;
    return 1;
}

static int assign_bool_field(const ygg_hjson_value *object,
                             const char *field, int *target,
                             ygg_config_error *error)
{
    const ygg_hjson_value *value = object_get_field(object, field);
    if (value == NULL || value->type == YGG_HJSON_NULL)
        return 1;
    if (value->type != YGG_HJSON_BOOL) {
        error_set(error, field, "expected a boolean");
        return 0;
    }
    *target = value->as.boolean != 0;
    return 1;
}

static int parse_uint64_value(const ygg_hjson_value *value, const char *field,
                              uint64_t maximum, uint64_t *out,
                              ygg_config_error *error)
{
    char *end = NULL;
    unsigned long long parsed;
    size_t i;
    if (value == NULL || value->type != YGG_HJSON_NUMBER) {
        error_set(error, field, "expected an unsigned integer");
        return 0;
    }
    if (value->as.scalar.length == 0 ||
        value->as.scalar.text[0] == '-') {
        error_set(error, field, "expected a non-negative integer");
        return 0;
    }
    for (i = 0; i < value->as.scalar.length; i++) {
        if (value->as.scalar.text[i] < '0' ||
            value->as.scalar.text[i] > '9') {
            error_set(error, field, "expected an unsigned integer");
            return 0;
        }
    }
    errno = 0;
    parsed = strtoull(value->as.scalar.text, &end, 10);
    if (errno == ERANGE || end == value->as.scalar.text || *end != '\0' ||
        (uint64_t)parsed > maximum) {
        error_set(error, field, "integer is outside the supported range");
        return 0;
    }
    *out = (uint64_t)parsed;
    return 1;
}

static int assign_uint_field(const ygg_hjson_value *object,
                             const char *field, uint64_t maximum,
                             uint64_t *target, ygg_config_error *error)
{
    const ygg_hjson_value *value = object_get_field(object, field);
    uint64_t parsed;
    if (value == NULL || value->type == YGG_HJSON_NULL)
        return 1;
    if (!parse_uint64_value(value, field, maximum, &parsed, error))
        return 0;
    *target = parsed;
    return 1;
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

static int string_list_parse(const ygg_hjson_value *value,
                             const char *field,
                             ygg_config_string_list *out,
                             ygg_config_error *error)
{
    ygg_config_string_list temp;
    size_t i;
    memset(&temp, 0, sizeof temp);
    if (value == NULL || value->type == YGG_HJSON_NULL) {
        string_list_free(out);
        *out = temp;
        return 1;
    }
    if (value->type != YGG_HJSON_ARRAY) {
        error_set(error, field, "expected an array of strings");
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
        if (item->type == YGG_HJSON_NULL) {
            temp.items[i] = duplicate_text("");
        } else if (item->type == YGG_HJSON_STRING) {
            temp.items[i] = duplicate_bytes(item->as.scalar.text,
                                            item->as.scalar.length);
        } else {
            char indexed_field[128];
            (void)snprintf(indexed_field, sizeof indexed_field,
                           "%s[%lu]", field, (unsigned long)i);
            error_set(error, indexed_field, "expected a string");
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
        return 1;
    }
    if (value->type != YGG_HJSON_OBJECT) {
        error_set(error, "InterfacePeers", "expected an object of string arrays");
        return 0;
    }
    count = value->as.object.count;
    if (count != 0) {
        items = (ygg_config_interface_peers *)calloc(count, sizeof *items);
        if (items == NULL) {
            error_set(error, "InterfacePeers", "out of memory");
            return 0;
        }
    }
    for (i = 0; i < count; i++) {
        const ygg_hjson_member *member = &value->as.object.items[i];
        char field[128];
        items[i].interface_name = duplicate_bytes(member->key,
                                                  member->key_length);
        if (items[i].interface_name == NULL) {
            error_set(error, "InterfacePeers", "invalid key or out of memory");
            interface_peers_free(items, i);
            return 0;
        }
        (void)snprintf(field, sizeof field, "InterfacePeers.%s",
                       items[i].interface_name);
        if (!string_list_parse(member->value, field, &items[i].peers, error)) {
            interface_peers_free(items, i + 1);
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
    uint64_t number;
    memset(out, 0, sizeof *out);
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
        error_set(error, field, "expected an object");
        free(out->regex);
        free(out->password);
        memset(out, 0, sizeof *out);
        return 0;
    }
    (void)snprintf(field, sizeof field, "MulticastInterfaces[%lu].Regex",
                   (unsigned long)index);
    if (!assign_string_field(value, "Regex", &out->regex, error)) {
        error_set_field(error, field);
        goto fail;
    }
    (void)snprintf(field, sizeof field, "MulticastInterfaces[%lu].Password",
                   (unsigned long)index);
    if (!assign_string_field(value, "Password", &out->password, error)) {
        error_set_field(error, field);
        goto fail;
    }
    (void)snprintf(field, sizeof field, "MulticastInterfaces[%lu].Beacon",
                   (unsigned long)index);
    if (!assign_bool_field(value, "Beacon", &out->beacon, error)) {
        error_set_field(error, field);
        goto fail;
    }
    (void)snprintf(field, sizeof field, "MulticastInterfaces[%lu].Listen",
                   (unsigned long)index);
    if (!assign_bool_field(value, "Listen", &out->listen, error)) {
        error_set_field(error, field);
        goto fail;
    }
    {
        const ygg_hjson_value *port = object_get_field(value, "Port");
        if (port != NULL && port->type != YGG_HJSON_NULL) {
            if (!parse_uint64_value(port, "MulticastInterfaces.Port",
                                    65535u, &number, error))
                goto fail;
            out->port = (uint16_t)number;
        }
    }
    {
        const ygg_hjson_value *priority = object_get_field(value, "Priority");
        if (priority != NULL && priority->type != YGG_HJSON_NULL) {
            if (!parse_uint64_value(priority, "MulticastInterfaces.Priority",
                                    (uint64_t)-1, &number, error))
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
        return 1;
    }
    if (value->type != YGG_HJSON_ARRAY) {
        error_set(error, "MulticastInterfaces", "expected an array");
        return 0;
    }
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

static int parse_private_key_field(const ygg_hjson_value *object,
                                   ygg_config *config,
                                   int *inline_present,
                                   ygg_config_error *error)
{
    const ygg_hjson_value *value = object_get_field(object, "PrivateKey");
    size_t i;
    if (value == NULL || value->type == YGG_HJSON_NULL)
        return 1;
    if (value->type != YGG_HJSON_STRING) {
        error_set(error, "PrivateKey", "expected a hexadecimal string");
        return 0;
    }
    if (value->as.scalar.length == 0) {
        *inline_present = 0;
        return 1;
    }
    if (value->as.scalar.length != YGG_CONFIG_PRIVATE_KEY_SIZE * 2u) {
        error_set(error, "PrivateKey", "Ed25519 private key must be 64 bytes (128 hex digits)");
        return 0;
    }
    for (i = 0; i < YGG_CONFIG_PRIVATE_KEY_SIZE; i++) {
        int high = hex_value(value->as.scalar.text[2 * i]);
        int low = hex_value(value->as.scalar.text[2 * i + 1]);
        if (high < 0 || low < 0) {
            error_set(error, "PrivateKey", "private key contains non-hexadecimal characters");
            return 0;
        }
        config->private_key[i] = (uint8_t)((high << 4) | low);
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
        char message[192];
        (void)snprintf(message, sizeof message, "cannot open file: %s",
                       strerror(errno));
        error_set(error, field, message);
        return 0;
    }
    if (fseek(file, 0, SEEK_END) != 0 || (file_size = ftell(file)) < 0 ||
        (unsigned long)file_size > limit || fseek(file, 0, SEEK_SET) != 0) {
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
        free(data);
        fclose(file);
        error_set(error, field, "failed to read file");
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
    if (nonspace == 0 || (nonspace & 3u) != 0)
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

static int der_private_key_seed(const uint8_t *der, size_t der_length,
                                uint8_t seed[32])
{
    static const uint8_t ed25519_oid[] = {0x2b, 0x65, 0x70};
    size_t position = 0, outer_position = 0, algorithm_position = 0;
    const uint8_t *outer, *version, *algorithm, *oid, *private_octets, *inner;
    size_t outer_length, version_length, algorithm_length, oid_length;
    size_t private_length, inner_length;

    if (!der_tlv(der, der_length, &position, 0x30, &outer, &outer_length) ||
        position != der_length)
        return 0;
    if (!der_tlv(outer, outer_length, &outer_position, 0x02,
                 &version, &version_length) ||
        version_length != 1 || version[0] != 0)
        return 0;
    if (!der_tlv(outer, outer_length, &outer_position, 0x30,
                 &algorithm, &algorithm_length))
        return 0;
    if (!der_tlv(algorithm, algorithm_length, &algorithm_position, 0x06,
                 &oid, &oid_length) ||
        oid_length != sizeof ed25519_oid ||
        memcmp(oid, ed25519_oid, sizeof ed25519_oid) != 0 ||
        algorithm_position != algorithm_length)
        return 0;
    if (!der_tlv(outer, outer_length, &outer_position, 0x04,
                 &private_octets, &private_length) ||
        outer_position != outer_length)
        return 0;
    if (private_length == 32) {
        memcpy(seed, private_octets, 32);
        return 1;
    }
    position = 0;
    if (!der_tlv(private_octets, private_length, &position, 0x04,
                 &inner, &inner_length) ||
        inner_length != 32 || position != private_length)
        return 0;
    memcpy(seed, inner, 32);
    return 1;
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
    if (!read_file_limited(path, PEM_FILE_MAX, &pem, &pem_length,
                           "PrivateKeyPath", error))
        return 0;
    begin = find_bytes(pem, pem_length, begin_prefix,
                       sizeof begin_prefix - 1);
    if (begin == NULL) {
        free(pem);
        error_set(error, "PrivateKeyPath", "PEM block not found");
        return 0;
    }
    type_start = begin + sizeof begin_prefix - 1;
    type_end = find_bytes(type_start,
                          pem_length - (size_t)(type_start - pem),
                          type_suffix, sizeof type_suffix - 1);
    if (type_end == NULL) {
        free(pem);
        error_set(error, "PrivateKeyPath", "invalid PEM block header");
        return 0;
    }
    type_length = (size_t)(type_end - type_start);
    if (type_length != sizeof expected_type - 1 ||
        memcmp(type_start, expected_type, sizeof expected_type - 1) != 0) {
        free(pem);
        error_set(error, "PrivateKeyPath", "unexpected PEM type (expected PRIVATE KEY)");
        return 0;
    }
    body = type_end + sizeof type_suffix - 1;
    body_offset = (size_t)(body - pem);
    end = find_bytes(body, pem_length - body_offset,
                     end_marker, sizeof end_marker - 1);
    if (end == NULL) {
        free(pem);
        error_set(error, "PrivateKeyPath", "PEM block is unterminated");
        return 0;
    }
    if (!pem_base64_decode(body, (size_t)(end - body), &der, &der_length)) {
        free(pem);
        error_set(error, "PrivateKeyPath", "invalid PEM base64 data");
        return 0;
    }
    free(pem);
    /* encoding/pem.Decode returns the first block and leaves any later bytes
     * unused; match that behavior rather than rejecting trailing file data. */
    if (!der_private_key_seed(der, der_length, seed)) {
        free(der);
        error_set(error, "PrivateKeyPath", "unsupported or invalid Ed25519 PKCS#8 key");
        return 0;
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
#else
    config->admin_listen = duplicate_text("unix:///var/run/yggdrasil.sock");
    config->if_name = duplicate_text("auto");
    multicast_count = 1;
#endif
    config->private_key_path = duplicate_text("");
    config->group_password = duplicate_text("");
    config->if_mtu = 65535u;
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

    if (!parse_private_key_field(root, config, &inline_private_key, error))
        return 0;
    if (!assign_string_field(root, "PrivateKeyPath",
                             &config->private_key_path, error) ||
        !string_list_parse(object_get_field(root, "Peers"), "Peers",
                           &config->peers, error) ||
        !interface_peers_parse(object_get_field(root, "InterfacePeers"),
                               config, error) ||
        !string_list_parse(object_get_field(root, "Listen"), "Listen",
                           &config->listen, error) ||
        !assign_string_field(root, "AdminListen", &config->admin_listen, error) ||
        !multicast_parse(object_get_field(root, "MulticastInterfaces"),
                         config, error) ||
        !string_list_parse(object_get_field(root, "AllowedPublicKeys"),
                           "AllowedPublicKeys", &config->allowed_public_keys,
                           error) ||
        !assign_string_field(root, "GroupPassword", &config->group_password,
                             error) ||
        !assign_string_field(root, "IfName", &config->if_name, error) ||
        !assign_bool_field(root, "LogLookups", &config->log_lookups, error) ||
        !assign_bool_field(root, "NodeInfoPrivacy", &config->node_info_privacy,
                           error) ||
        !assign_uint_field(root, "IfMTU", (uint64_t)-1, &config->if_mtu,
                           error) ||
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
        error_set(error, "NodeInfo", "expected an object or null");
        return 0;
    }

    if (config->private_key_path != NULL &&
        config->private_key_path[0] != '\0') {
        if (!load_ed25519_pkcs8(config->private_key_path,
                                config->private_key, error))
            return 0;
        config->has_private_key = 1;
    } else if (inline_private_key) {
        if (iw_crypto_init(&crypto, config->private_key) != 0) {
            error_set(error, "PrivateKey", "invalid Ed25519 private key");
            return 0;
        }
        memcpy(config->private_key, crypto.privateKey.b, 64);
        config->has_private_key = 1;
        memset(&crypto, 0, sizeof crypto);
    }
    return 1;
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
    if (!ygg_hjson_parse(input, input_length, &document, &parser_error)) {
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
    if (document->type != YGG_HJSON_OBJECT) {
        ygg_hjson_free(document);
        error_set(error, "", "configuration root must be an object");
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

static void writer_json_string(config_writer *w, const char *text)
{
    const unsigned char *p;
    writer_putc(w, '"');
    if (text != NULL) {
        for (p = (const unsigned char *)text; *p != '\0'; p++) {
            switch (*p) {
            case '"': writer_puts(w, "\\\""); break;
            case '\\': writer_puts(w, "\\\\"); break;
            case '\n': writer_puts(w, "\\n"); break;
            case '\r': writer_puts(w, "\\r"); break;
            case '\t': writer_puts(w, "\\t"); break;
            default:
                if (*p < 0x20u) {
                    char escape[8];
                    snprintf(escape, sizeof escape, "\\u%04x", (unsigned)*p);
                    writer_puts(w, escape);
                } else {
                    writer_putc(w, (char)*p);
                }
            }
        }
    }
    writer_putc(w, '"');
}

static void writer_indent(config_writer *w, int indent)
{
    int i;
    writer_putc(w, '\n');
    for (i = 0; i < indent; i++)
        writer_puts(w, "  ");
}

static void writer_hjson_value(config_writer *w, const ygg_hjson_value *value,
                               int indent)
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
        writer_puts(w, value->as.scalar.text);
        break;
    case YGG_HJSON_STRING:
        writer_json_string(w, value->as.scalar.text);
        break;
    case YGG_HJSON_ARRAY:
        if (value->as.array.count == 0) {
            writer_puts(w, "[]");
            break;
        }
        writer_putc(w, '[');
        for (i = 0; i < value->as.array.count; i++) {
            writer_indent(w, indent + 1);
            writer_hjson_value(w, value->as.array.items[i], indent + 1);
            if (i + 1 < value->as.array.count)
                writer_putc(w, ',');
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
        for (i = 0; i < value->as.object.count; i++) {
            writer_indent(w, indent + 1);
            writer_json_string(w, value->as.object.items[i].key);
            writer_puts(w, ": ");
            writer_hjson_value(w, value->as.object.items[i].value, indent + 1);
            if (i + 1 < value->as.object.count)
                writer_putc(w, ',');
        }
        writer_indent(w, indent);
        writer_putc(w, '}');
        break;
    }
}

static void writer_string_list(config_writer *w,
                               const ygg_config_string_list *list,
                               int indent)
{
    size_t i;
    if (list->count == 0) {
        writer_puts(w, "[]");
        return;
    }
    writer_putc(w, '[');
    for (i = 0; i < list->count; i++) {
        writer_indent(w, indent + 1);
        writer_json_string(w, list->items[i]);
        if (i + 1 < list->count)
            writer_putc(w, ',');
    }
    writer_indent(w, indent);
    writer_putc(w, ']');
}

static void writer_key(config_writer *w, const char *key, int hjson)
{
    if (hjson)
        writer_puts(w, key);
    else
        writer_json_string(w, key);
    writer_puts(w, ": ");
}

static int config_format(const ygg_config *config, char *out, size_t capacity,
                         size_t *length_out, int hjson)
{
    config_writer w;
    size_t i;

    if (config == NULL || out == NULL || capacity == 0)
        return 0;
    writer_init(&w, out, capacity);
    if (hjson)
        writer_puts(&w,
            "// Generated by yggdrasil-c (HJSON form).\n"
            "// Edit with care; PrivateKey is the node's Ed25519 identity.\n");
    writer_putc(&w, '{');
    writer_indent(&w, 1);
    writer_key(&w, "PrivateKey", hjson);
    writer_putc(&w, '"');
    writer_hex(&w, config->private_key, sizeof config->private_key);
    writer_putc(&w, '"');
    writer_putc(&w, ',');
    writer_indent(&w, 1);
    writer_key(&w, "Peers", hjson);
    writer_string_list(&w, &config->peers, 1);
    writer_putc(&w, ',');
    writer_indent(&w, 1);
    writer_key(&w, "InterfacePeers", hjson);
    if (config->interface_peers_count == 0) {
        writer_puts(&w, "{}");
    } else {
        writer_putc(&w, '{');
        for (i = 0; i < config->interface_peers_count; i++) {
            writer_indent(&w, 2);
            writer_json_string(&w, config->interface_peers[i].interface_name);
            writer_puts(&w, ": ");
            writer_string_list(&w, &config->interface_peers[i].peers, 2);
            if (i + 1 < config->interface_peers_count)
                writer_putc(&w, ',');
        }
        writer_indent(&w, 1);
        writer_putc(&w, '}');
    }
    writer_putc(&w, ',');
    writer_indent(&w, 1);
    writer_key(&w, "Listen", hjson);
    writer_string_list(&w, &config->listen, 1);
    writer_putc(&w, ',');
    writer_indent(&w, 1);
    writer_key(&w, "AdminListen", hjson);
    writer_json_string(&w, config->admin_listen);
    writer_putc(&w, ',');
    writer_indent(&w, 1);
    writer_key(&w, "MulticastInterfaces", hjson);
    if (config->multicast_interfaces_count == 0) {
        writer_puts(&w, "[]");
    } else {
        writer_putc(&w, '[');
        for (i = 0; i < config->multicast_interfaces_count; i++) {
            const ygg_config_multicast_interface *item =
                &config->multicast_interfaces[i];
            char number[24];
            writer_indent(&w, 2);
            writer_putc(&w, '{');
            writer_indent(&w, 3);
            writer_key(&w, "Regex", hjson);
            writer_json_string(&w, item->regex);
            writer_putc(&w, ',');
            writer_indent(&w, 3);
            writer_key(&w, "Beacon", hjson);
            writer_puts(&w, item->beacon ? "true" : "false");
            writer_putc(&w, ',');
            writer_indent(&w, 3);
            writer_key(&w, "Listen", hjson);
            writer_puts(&w, item->listen ? "true" : "false");
            writer_putc(&w, ',');
            writer_indent(&w, 3);
            writer_key(&w, "Port", hjson);
            snprintf(number, sizeof number, "%u", (unsigned)item->port);
            writer_puts(&w, number);
            writer_putc(&w, ',');
            writer_indent(&w, 3);
            writer_key(&w, "Priority", hjson);
            snprintf(number, sizeof number, "%llu",
                     (unsigned long long)item->priority);
            writer_puts(&w, number);
            writer_putc(&w, ',');
            writer_indent(&w, 3);
            writer_key(&w, "Password", hjson);
            writer_json_string(&w, item->password);
            writer_indent(&w, 2);
            writer_putc(&w, '}');
            if (i + 1 < config->multicast_interfaces_count)
                writer_putc(&w, ',');
        }
        writer_indent(&w, 1);
        writer_putc(&w, ']');
    }
    writer_putc(&w, ',');
    writer_indent(&w, 1);
    writer_key(&w, "AllowedPublicKeys", hjson);
    writer_string_list(&w, &config->allowed_public_keys, 1);
    writer_putc(&w, ',');
    writer_indent(&w, 1);
    writer_key(&w, "GroupPassword", hjson);
    writer_json_string(&w, config->group_password);
    writer_putc(&w, ',');
    writer_indent(&w, 1);
    writer_key(&w, "IfName", hjson);
    writer_json_string(&w, config->if_name);
    writer_putc(&w, ',');
    writer_indent(&w, 1);
    writer_key(&w, "IfMTU", hjson);
    {
        char number[24];
        snprintf(number, sizeof number, "%llu",
                 (unsigned long long)config->if_mtu);
        writer_puts(&w, number);
    }
    writer_putc(&w, ',');
    writer_indent(&w, 1);
    writer_key(&w, "LogLookups", hjson);
    writer_puts(&w, config->log_lookups ? "true" : "false");
    writer_putc(&w, ',');
    writer_indent(&w, 1);
    writer_key(&w, "NodeInfoPrivacy", hjson);
    writer_puts(&w, config->node_info_privacy ? "true" : "false");
    writer_putc(&w, ',');
    writer_indent(&w, 1);
    writer_key(&w, "NodeInfo", hjson);
    if (config->node_info_is_null || config->node_info == NULL)
        writer_puts(&w, "null");
    else
        writer_hjson_value(&w, config->node_info, 1);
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
