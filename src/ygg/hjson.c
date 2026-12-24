/* Self-contained HJSON reader. The grammar follows the Hjson syntax used by
 * yggdrasil-go 0.5.15: JSON, comments, bare keys/values, optional commas,
 * optional root braces, single/double quoted and triple-quoted strings. */
#include "yggdrasil/hjson.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct hjson_parser {
    const char *input;
    size_t length;
    size_t position;
    size_t line;
    size_t column;
    size_t nodes;
    ygg_hjson_error *error;
    int failed;
} hjson_parser;

typedef struct hjson_buffer {
    char *data;
    size_t length;
    size_t capacity;
} hjson_buffer;

static char parser_peek(const hjson_parser *p)
{
    return p->position < p->length ? p->input[p->position] : '\0';
}

static char parser_peek_at(const hjson_parser *p, size_t offset)
{
    size_t at = p->position + offset;
    return at < p->length ? p->input[at] : '\0';
}

static void parser_advance(hjson_parser *p)
{
    if (p->position >= p->length)
        return;
    if (p->input[p->position] == '\n') {
        p->line++;
        p->column = 1;
    } else {
        p->column++;
    }
    p->position++;
}

static void parser_error(hjson_parser *p, const char *message)
{
    if (p->failed)
        return;
    p->failed = 1;
    if (p->error != NULL) {
        p->error->line = p->line;
        p->error->column = p->column;
        (void)snprintf(p->error->message, sizeof p->error->message,
                       "%s", message);
    }
}

static int buffer_reserve(hjson_parser *p, hjson_buffer *b, size_t extra)
{
    size_t need;
    size_t next;
    char *grown;
    if (extra > (size_t)-1 - b->length - 1) {
        parser_error(p, "string too large");
        return 0;
    }
    need = b->length + extra + 1;
    if (need <= b->capacity)
        return 1;
    next = b->capacity == 0 ? 32 : b->capacity;
    while (next < need) {
        if (next > (size_t)-1 / 2) {
            next = need;
            break;
        }
        next *= 2;
    }
    grown = (char *)realloc(b->data, next);
    if (grown == NULL) {
        parser_error(p, "out of memory");
        return 0;
    }
    b->data = grown;
    b->capacity = next;
    return 1;
}

static int buffer_append(hjson_parser *p, hjson_buffer *b,
                         const char *bytes, size_t length)
{
    if (!buffer_reserve(p, b, length))
        return 0;
    if (length != 0)
        memcpy(b->data + b->length, bytes, length);
    b->length += length;
    b->data[b->length] = '\0';
    return 1;
}

static int buffer_append_byte(hjson_parser *p, hjson_buffer *b, char c)
{
    return buffer_append(p, b, &c, 1);
}

static ygg_hjson_value *value_new(hjson_parser *p, ygg_hjson_type type)
{
    ygg_hjson_value *value;
    if (p->nodes >= YGG_HJSON_MAX_NODES) {
        parser_error(p, "too many values");
        return NULL;
    }
    value = (ygg_hjson_value *)calloc(1, sizeof *value);
    if (value == NULL) {
        parser_error(p, "out of memory");
        return NULL;
    }
    value->type = type;
    p->nodes++;
    return value;
}

void ygg_hjson_free(ygg_hjson_value *value)
{
    size_t i;
    if (value == NULL)
        return;
    switch (value->type) {
    case YGG_HJSON_STRING:
    case YGG_HJSON_NUMBER:
        free(value->as.scalar.text);
        break;
    case YGG_HJSON_ARRAY:
        for (i = 0; i < value->as.array.count; i++)
            ygg_hjson_free(value->as.array.items[i]);
        free(value->as.array.items);
        break;
    case YGG_HJSON_OBJECT:
        for (i = 0; i < value->as.object.count; i++) {
            free(value->as.object.items[i].key);
            ygg_hjson_free(value->as.object.items[i].value);
        }
        free(value->as.object.items);
        break;
    case YGG_HJSON_NULL:
    case YGG_HJSON_BOOL:
    default:
        break;
    }
    free(value);
}

const ygg_hjson_value *ygg_hjson_object_get(const ygg_hjson_value *object,
                                             const char *key)
{
    size_t i;
    size_t length;
    const ygg_hjson_value *found = NULL;
    if (object == NULL || key == NULL || object->type != YGG_HJSON_OBJECT)
        return NULL;
    length = strlen(key);
    for (i = 0; i < object->as.object.count; i++) {
        const ygg_hjson_member *member = &object->as.object.items[i];
        if (member->key_length == length &&
            memcmp(member->key, key, length) == 0)
            found = member->value;
    }
    return found;
}

static int parser_skip_space_comments(hjson_parser *p)
{
    int consumed_newline = 0;
    for (;;) {
        char c = parser_peek(p);
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ',') {
            if (c == '\n')
                consumed_newline = 1;
            parser_advance(p);
            continue;
        }
        if (c == '#' || (c == '/' && parser_peek_at(p, 1) == '/')) {
            if (c == '/') {
                parser_advance(p);
                parser_advance(p);
            } else {
                parser_advance(p);
            }
            while (parser_peek(p) != '\0' && parser_peek(p) != '\n')
                parser_advance(p);
            continue;
        }
        if (c == '/' && parser_peek_at(p, 1) == '*') {
            parser_advance(p);
            parser_advance(p);
            while (parser_peek(p) != '\0' &&
                   !(parser_peek(p) == '*' && parser_peek_at(p, 1) == '/'))
                parser_advance(p);
            if (parser_peek(p) == '\0') {
                parser_error(p, "unterminated block comment");
                return consumed_newline;
            }
            parser_advance(p);
            parser_advance(p);
            continue;
        }
        break;
    }
    return consumed_newline;
}

static int append_codepoint(hjson_parser *p, hjson_buffer *b, uint32_t cp)
{
    char bytes[4];
    size_t n;
    if (cp <= 0x7fu) {
        bytes[0] = (char)cp;
        n = 1;
    } else if (cp <= 0x7ffu) {
        bytes[0] = (char)(0xc0u | (cp >> 6));
        bytes[1] = (char)(0x80u | (cp & 0x3fu));
        n = 2;
    } else if (cp <= 0xffffu) {
        if (cp >= 0xd800u && cp <= 0xdfffu) {
            parser_error(p, "invalid Unicode surrogate");
            return 0;
        }
        bytes[0] = (char)(0xe0u | (cp >> 12));
        bytes[1] = (char)(0x80u | ((cp >> 6) & 0x3fu));
        bytes[2] = (char)(0x80u | (cp & 0x3fu));
        n = 3;
    } else if (cp <= 0x10ffffu) {
        bytes[0] = (char)(0xf0u | (cp >> 18));
        bytes[1] = (char)(0x80u | ((cp >> 12) & 0x3fu));
        bytes[2] = (char)(0x80u | ((cp >> 6) & 0x3fu));
        bytes[3] = (char)(0x80u | (cp & 0x3fu));
        n = 4;
    } else {
        parser_error(p, "invalid Unicode code point");
        return 0;
    }
    return buffer_append(p, b, bytes, n);
}

static int read_hex4(hjson_parser *p, uint32_t *out)
{
    unsigned i;
    uint32_t value = 0;
    for (i = 0; i < 4; i++) {
        char c = parser_peek(p);
        unsigned digit;
        if (c >= '0' && c <= '9') digit = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') digit = (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') digit = (unsigned)(c - 'A' + 10);
        else {
            parser_error(p, "invalid Unicode escape");
            return 0;
        }
        value = (value << 4) | digit;
        parser_advance(p);
    }
    *out = value;
    return 1;
}

static int parse_escape(hjson_parser *p, hjson_buffer *b, char quote)
{
    char c;
    uint32_t cp;
    parser_advance(p); /* backslash */
    c = parser_peek(p);
    if (c == '\0') {
        parser_error(p, "unterminated escape sequence");
        return 0;
    }
    parser_advance(p);
    switch (c) {
    case '"': return buffer_append_byte(p, b, '"');
    case '\'': return buffer_append_byte(p, b, '\'');
    case '\\': return buffer_append_byte(p, b, '\\');
    case '/': return buffer_append_byte(p, b, '/');
    case 'b': return buffer_append_byte(p, b, '\b');
    case 'f': return buffer_append_byte(p, b, '\f');
    case 'n': return buffer_append_byte(p, b, '\n');
    case 'r': return buffer_append_byte(p, b, '\r');
    case 't': return buffer_append_byte(p, b, '\t');
    case 'u':
        if (!read_hex4(p, &cp))
            return 0;
        if (cp >= 0xd800u && cp <= 0xdbffu) {
            uint32_t low;
            if (parser_peek(p) != '\\' || parser_peek_at(p, 1) != 'u') {
                parser_error(p, "missing low surrogate");
                return 0;
            }
            parser_advance(p);
            parser_advance(p);
            if (!read_hex4(p, &low))
                return 0;
            if (low < 0xdc00u || low > 0xdfffu) {
                parser_error(p, "invalid low surrogate");
                return 0;
            }
            cp = 0x10000u + ((cp - 0xd800u) << 10) + (low - 0xdc00u);
        } else if (cp >= 0xdc00u && cp <= 0xdfffu) {
            parser_error(p, "unexpected low surrogate");
            return 0;
        }
        return append_codepoint(p, b, cp);
    default:
        if (c == quote) /* HJSON single-quote extension */
            return buffer_append_byte(p, b, c);
        parser_error(p, "invalid escape sequence");
        return 0;
    }
}

static ygg_hjson_value *value_string_take(hjson_parser *p, hjson_buffer *b)
{
    ygg_hjson_value *value = value_new(p, YGG_HJSON_STRING);
    if (value == NULL) {
        free(b->data);
        return NULL;
    }
    if (b->data == NULL) {
        b->data = (char *)calloc(1, 1);
        if (b->data == NULL) {
            free(value);
            parser_error(p, "out of memory");
            return NULL;
        }
    }
    value->as.scalar.text = b->data;
    value->as.scalar.length = b->length;
    b->data = NULL;
    b->length = b->capacity = 0;
    return value;
}

static ygg_hjson_value *parse_multiline_string(hjson_parser *p, char quote)
{
    hjson_buffer buffer = {0};
    size_t content_start, content_end, close_line_start, close_indent = 0;
    size_t delimiter_position;
    size_t i, line_start;

    parser_advance(p); parser_advance(p); parser_advance(p);
    while (parser_peek(p) == ' ' || parser_peek(p) == '\t' ||
           parser_peek(p) == '\r')
        parser_advance(p);
    if (parser_peek(p) != '\n') {
        parser_error(p, "multiline string opener must end its line");
        return NULL;
    }
    parser_advance(p);
    content_start = p->position;

    i = p->position;
    while (i + 2 < p->length &&
           !(p->input[i] == quote && p->input[i + 1] == quote &&
             p->input[i + 2] == quote))
        i++;
    if (i + 2 >= p->length) {
        parser_error(p, "unterminated multiline string");
        return NULL;
    }
    delimiter_position = i;
    content_end = delimiter_position;
    close_line_start = content_end;
    while (close_line_start > content_start &&
           p->input[close_line_start - 1] != '\n' &&
           p->input[close_line_start - 1] != '\r')
        close_line_start--;
    for (i = close_line_start; i < content_end; i++) {
        if (p->input[i] == ' ')
            close_indent++;
        else if (p->input[i] == '\t')
            close_indent += 4;
        else {
            close_indent = 0;
            close_line_start = content_end;
            break;
        }
    }
    if (close_line_start == content_end)
        close_indent = 0;
    if (close_indent != 0)
        content_end = close_line_start; /* exclude the closing quotes' indent */

    /* Omit the newline immediately before the closing delimiter. */
    if (content_end > content_start && p->input[content_end - 1] == '\n') {
        content_end--;
        if (content_end > content_start && p->input[content_end - 1] == '\r')
            content_end--;
    } else if (content_end > content_start && p->input[content_end - 1] == '\r') {
        content_end--;
    }

    line_start = content_start;
    while (line_start < content_end) {
        size_t line_end = line_start;
        size_t remove = 0;
        while (line_end < content_end && p->input[line_end] != '\n' &&
               p->input[line_end] != '\r')
            line_end++;
        while (remove < close_indent && line_start + remove < line_end &&
               (p->input[line_start + remove] == ' ' ||
                p->input[line_start + remove] == '\t')) {
            size_t width = p->input[line_start + remove] == '\t' ? 4 : 1;
            if (remove + width > close_indent)
                break;
            remove += width;
        }
        if (!buffer_append(p, &buffer, p->input + line_start + remove,
                           line_end - line_start - remove)) {
            free(buffer.data);
            return NULL;
        }
        if (line_end < content_end) {
            if (p->input[line_end] == '\r' && line_end + 1 < content_end &&
                p->input[line_end + 1] == '\n')
                line_end++;
            if (!buffer_append_byte(p, &buffer, '\n')) {
                free(buffer.data);
                return NULL;
            }
        }
        line_start = line_end + 1;
    }

    while (p->position < delimiter_position + 3)
        parser_advance(p);
    return value_string_take(p, &buffer);
}

static ygg_hjson_value *parse_quoted_string(hjson_parser *p)
{
    hjson_buffer buffer = {0};
    char quote = parser_peek(p);
    ygg_hjson_value *value;

    if ((quote == '\'' || quote == '"') &&
        parser_peek_at(p, 1) == quote && parser_peek_at(p, 2) == quote)
        return parse_multiline_string(p, quote);

    parser_advance(p);
    while (p->position < p->length) {
        char c = parser_peek(p);
        if (c == quote) {
            parser_advance(p);
            value = value_string_take(p, &buffer);
            return value;
        }
        if (c == '\\') {
            if (!parse_escape(p, &buffer, quote)) {
                free(buffer.data);
                return NULL;
            }
            continue;
        }
        if ((unsigned char)c < 0x20u) {
            parser_error(p, "control character in quoted string");
            free(buffer.data);
            return NULL;
        }
        if (!buffer_append_byte(p, &buffer, c)) {
            free(buffer.data);
            return NULL;
        }
        parser_advance(p);
    }
    parser_error(p, "unterminated quoted string");
    free(buffer.data);
    return NULL;
}

static int is_number_lexeme(const char *s, size_t length)
{
    size_t i = 0;
    if (length == 0)
        return 0;
    if (s[i] == '-') {
        i++;
        if (i == length)
            return 0;
    }
    if (s[i] == '0') {
        i++;
        if (i < length && s[i] >= '0' && s[i] <= '9')
            return 0;
    } else {
        if (s[i] < '1' || s[i] > '9')
            return 0;
        while (i < length && s[i] >= '0' && s[i] <= '9')
            i++;
    }
    if (i < length && s[i] == '.') {
        i++;
        if (i == length || s[i] < '0' || s[i] > '9')
            return 0;
        while (i < length && s[i] >= '0' && s[i] <= '9')
            i++;
    }
    if (i < length && (s[i] == 'e' || s[i] == 'E')) {
        i++;
        if (i < length && (s[i] == '+' || s[i] == '-'))
            i++;
        if (i == length || s[i] < '0' || s[i] > '9')
            return 0;
        while (i < length && s[i] >= '0' && s[i] <= '9')
            i++;
    }
    return i == length;
}

static int value_boundary(char c)
{
    return c == '\0' || c == '\n' || c == '\r' || c == ',' ||
           c == ']' || c == '}' || c == ' ' || c == '\t' || c == '#' ||
           (c == '/' );
}

static ygg_hjson_value *parse_unquoted(hjson_parser *p)
{
    size_t start = p->position;
    size_t end;
    hjson_buffer buffer = {0};
    ygg_hjson_value *value;

    if (parser_peek(p) == '\0' || parser_peek(p) == ',' ||
        parser_peek(p) == ']' || parser_peek(p) == '}' ||
        parser_peek(p) == '{' || parser_peek(p) == '[' ||
        parser_peek(p) == ':' || parser_peek(p) == '"' ||
        parser_peek(p) == '\'' || parser_peek(p) == '#' ||
        (parser_peek(p) == '/' &&
         (parser_peek_at(p, 1) == '/' || parser_peek_at(p, 1) == '*'))) {
        parser_error(p, "expected a value");
        return NULL;
    }
    while (p->position < p->length) {
        char c = parser_peek(p);
        if (c == '\n' || c == '\r' || c == ',')
            break;
        if ((c == ']' || c == '}') && value_boundary(parser_peek_at(p, 1)))
            break;
        parser_advance(p);
    }
    end = p->position;
    while (end > start && (p->input[end - 1] == ' ' || p->input[end - 1] == '\t'))
        end--;
    if (end == start) {
        parser_error(p, "empty unquoted string");
        return NULL;
    }

    {
        size_t token_end = start;
        size_t rest;
        int comment_after = 0;
        size_t token_length;
        while (token_end < end && p->input[token_end] != ' ' &&
               p->input[token_end] != '\t')
            token_end++;
        token_length = token_end - start;
        rest = token_end;
        while (rest < end && (p->input[rest] == ' ' || p->input[rest] == '\t'))
            rest++;
        if (rest == end || p->input[rest] == '#' ||
            (p->input[rest] == '/' && rest + 1 < end &&
             (p->input[rest + 1] == '/' || p->input[rest + 1] == '*')))
            comment_after = 1;

        if (comment_after &&
            ((token_length == 4 && memcmp(p->input + start, "true", 4) == 0) ||
             (token_length == 5 && memcmp(p->input + start, "false", 5) == 0) ||
             (token_length == 4 && memcmp(p->input + start, "null", 4) == 0))) {
            if (token_length == 4 && memcmp(p->input + start, "null", 4) == 0)
                return value_new(p, YGG_HJSON_NULL);
            value = value_new(p, YGG_HJSON_BOOL);
            if (value != NULL)
                value->as.boolean = p->input[start] == 't';
            return value;
        }
        if (comment_after && is_number_lexeme(p->input + start, token_length)) {
            value = value_new(p, YGG_HJSON_NUMBER);
            if (value == NULL)
                return NULL;
            value->as.scalar.text = (char *)malloc(token_length + 1);
            if (value->as.scalar.text == NULL) {
                free(value);
                parser_error(p, "out of memory");
                return NULL;
            }
            memcpy(value->as.scalar.text, p->input + start, token_length);
            value->as.scalar.text[token_length] = '\0';
            value->as.scalar.length = token_length;
            return value;
        }
    }
    if (!buffer_append(p, &buffer, p->input + start, end - start)) {
        free(buffer.data);
        return NULL;
    }
    return value_string_take(p, &buffer);
}

static ygg_hjson_value *parse_value(hjson_parser *p, size_t depth);

static int array_append(hjson_parser *p, ygg_hjson_value *array,
                        ygg_hjson_value *item)
{
    size_t count = array->as.array.count;
    ygg_hjson_value **grown;
    if (count >= YGG_HJSON_MAX_NODES) {
        parser_error(p, "array is too large");
        return 0;
    }
    grown = (ygg_hjson_value **)realloc(array->as.array.items,
                                        (count + 1) * sizeof *grown);
    if (grown == NULL) {
        parser_error(p, "out of memory");
        return 0;
    }
    array->as.array.items = grown;
    array->as.array.items[count] = item;
    array->as.array.count++;
    return 1;
}

static ygg_hjson_value *parse_array(hjson_parser *p, size_t depth)
{
    ygg_hjson_value *array = value_new(p, YGG_HJSON_ARRAY);
    if (array == NULL)
        return NULL;
    parser_advance(p); /* [ */
    for (;;) {
        ygg_hjson_value *item;
        (void)parser_skip_space_comments(p);
        if (p->failed)
            break;
        if (parser_peek(p) == ']') {
            parser_advance(p);
            return array;
        }
        if (parser_peek(p) == '\0') {
            parser_error(p, "unterminated array");
            break;
        }
        item = parse_value(p, depth + 1);
        if (item == NULL)
            break;
        if (!array_append(p, array, item)) {
            ygg_hjson_free(item);
            break;
        }
        /* Commas are optional. A closing bracket or newline-separated next
         * value is handled by the next loop iteration. */
    }
    ygg_hjson_free(array);
    return NULL;
}

static char *parse_key(hjson_parser *p, size_t *key_length)
{
    hjson_buffer buffer = {0};
    size_t start;
    size_t end;
    char *key;
    if (parser_peek(p) == '"' || parser_peek(p) == '\'') {
        ygg_hjson_value *str = parse_quoted_string(p);
        if (str == NULL)
            return NULL;
        key = str->as.scalar.text;
        *key_length = str->as.scalar.length;
        str->as.scalar.text = NULL;
        ygg_hjson_free(str);
        return key;
    }
    start = p->position;
    while (p->position < p->length && parser_peek(p) != ':' &&
           parser_peek(p) != '\n' && parser_peek(p) != '\r' &&
           parser_peek(p) != '{' && parser_peek(p) != '}' &&
           parser_peek(p) != '[' && parser_peek(p) != ']' &&
           parser_peek(p) != ',')
        parser_advance(p);
    end = p->position;
    while (end > start && (p->input[end - 1] == ' ' || p->input[end - 1] == '\t'))
        end--;
    while (start < end && (p->input[start] == ' ' || p->input[start] == '\t'))
        start++;
    if (end == start || parser_peek(p) != ':') {
        parser_error(p, "expected object key followed by ':'");
        return NULL;
    }
    if (!buffer_append(p, &buffer, p->input + start, end - start)) {
        free(buffer.data);
        return NULL;
    }
    *key_length = buffer.length;
    key = buffer.data;
    return key;
}

static int object_append(hjson_parser *p, ygg_hjson_value *object,
                         char *key, size_t key_length,
                         ygg_hjson_value *child)
{
    size_t count = object->as.object.count;
    ygg_hjson_member *grown;
    if (count >= YGG_HJSON_MAX_NODES) {
        parser_error(p, "object is too large");
        return 0;
    }
    grown = (ygg_hjson_member *)realloc(object->as.object.items,
                                        (count + 1) * sizeof *grown);
    if (grown == NULL) {
        parser_error(p, "out of memory");
        return 0;
    }
    object->as.object.items = grown;
    object->as.object.items[count].key = key;
    object->as.object.items[count].key_length = key_length;
    object->as.object.items[count].value = child;
    object->as.object.count++;
    return 1;
}

static ygg_hjson_value *parse_object(hjson_parser *p, size_t depth,
                                     int root, int explicit_braces)
{
    ygg_hjson_value *object = value_new(p, YGG_HJSON_OBJECT);
    if (object == NULL)
        return NULL;
    if (explicit_braces)
        parser_advance(p); /* { */

    for (;;) {
        char *key;
        size_t key_length = 0;
        ygg_hjson_value *child;
        (void)parser_skip_space_comments(p);
        if (p->failed)
            break;
        if (explicit_braces && parser_peek(p) == '}') {
            parser_advance(p);
            return object;
        }
        if (parser_peek(p) == '\0') {
            if (root && !explicit_braces)
                return object;
            parser_error(p, "unterminated object");
            break;
        }
        key = parse_key(p, &key_length);
        if (key == NULL)
            break;
        parser_advance(p); /* colon */
        (void)parser_skip_space_comments(p);
        if (p->failed) {
            free(key);
            break;
        }
        child = parse_value(p, depth + 1);
        if (child == NULL) {
            free(key);
            break;
        }
        if (!object_append(p, object, key, key_length, child)) {
            free(key);
            ygg_hjson_free(child);
            break;
        }
    }
    ygg_hjson_free(object);
    return NULL;
}

static ygg_hjson_value *parse_value(hjson_parser *p, size_t depth)
{
    char c;
    if (depth > YGG_HJSON_MAX_DEPTH) {
        parser_error(p, "maximum nesting depth exceeded");
        return NULL;
    }
    (void)parser_skip_space_comments(p);
    if (p->failed)
        return NULL;
    c = parser_peek(p);
    if (c == '{')
        return parse_object(p, depth, 0, 1);
    if (c == '[')
        return parse_array(p, depth);
    if (c == '"' || c == '\'')
        return parse_quoted_string(p);
    return parse_unquoted(p);
}

int ygg_hjson_parse(const char *input, size_t input_length,
                    ygg_hjson_value **out, ygg_hjson_error *error)
{
    hjson_parser parser;
    ygg_hjson_value *root;
    if (out == NULL || (input_length != 0 && input == NULL))
        return 0;
    *out = NULL;
    if (error != NULL) {
        memset(error, 0, sizeof *error);
        error->line = 1;
        error->column = 1;
    }
    if (input_length > YGG_HJSON_MAX_INPUT_BYTES) {
        if (error != NULL)
            (void)snprintf(error->message, sizeof error->message,
                           "configuration exceeds %u bytes",
                           (unsigned)YGG_HJSON_MAX_INPUT_BYTES);
        return 0;
    }
    if (input == NULL && input_length == 0)
        input = "";
    memset(&parser, 0, sizeof parser);
    parser.input = input;
    parser.length = input_length;
    parser.line = 1;
    parser.column = 1;
    parser.error = error;
    while (parser.position < parser.length) {
        if (parser.input[parser.position] == '\0') {
            parser_error(&parser, "embedded NUL byte");
            return 0;
        }
        parser.position++;
    }
    parser.position = 0;
    parser.line = 1;
    parser.column = 1;
    (void)parser_skip_space_comments(&parser);
    if (parser.failed)
        return 0;
    if (parser_peek(&parser) == '{') {
        root = parse_object(&parser, 0, 1, 1);
    } else if (parser_peek(&parser) == '[') {
        /* hjson-go rootValue(): a root-level array is accepted. */
        root = parse_array(&parser, 0);
    } else {
        /* hjson-go rootValue(): try a brace-less root object first; on a
         * syntax error reset and retry the input as a single JSON value
         * (true/false/null/number/"string"). */
        size_t save_pos = parser.position;
        size_t save_line = parser.line;
        size_t save_col = parser.column;
        root = parse_object(&parser, 0, 1, 0);
        if (root == NULL) {
            parser.position = save_pos;
            parser.line = save_line;
            parser.column = save_col;
            parser.failed = 0;
            if (parser.error != NULL) {
                memset(parser.error, 0, sizeof *parser.error);
                parser.error->line = 1;
                parser.error->column = 1;
            }
            (void)parser_skip_space_comments(&parser);
            root = parse_value(&parser, 0);
        }
    }
    if (root == NULL)
        return 0;
    (void)parser_skip_space_comments(&parser);
    if (parser.failed || parser.position != parser.length) {
        if (!parser.failed)
            parser_error(&parser, "trailing data after root value");
        ygg_hjson_free(root);
        return 0;
    }
    *out = root;
    return 1;
}
