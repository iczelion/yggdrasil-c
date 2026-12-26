/* Self-contained HJSON reader. The grammar follows the Hjson syntax used by
 * yggdrasil-go 0.5.16: JSON, comments, bare keys/values, optional commas,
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

/* hjson-go errAt(): renders "<msg> at line L,C >>> <20 bytes>" where
 * the snippet starts at go_at-col and go_at is the index just past the
 * offending character. Positions past the end yield the bare message. */
static void parser_error_at(hjson_parser *p, const char *message,
                            size_t go_at)
{
    if (p->failed)
        return;
    p->failed = 1;
    if (p->error == NULL)
        return;
    if (go_at == 0 || go_at > p->length) {
        p->error->line = p->line;
        p->error->column = p->column;
        (void)snprintf(p->error->message, sizeof p->error->message,
                       "%s", message);
        return;
    }
    {
        size_t i = go_at - 1;
        size_t col = 0;
        size_t line = 1;
        size_t j;
        size_t start, end;
        while (i > 0 && p->input[i] != '\n') {
            col++;
            i--;
        }
        for (j = i; j > 0; j--) {
            if (p->input[j] == '\n')
                line++;
        }
        start = go_at - col;
        end = start + 20;
        if (end > p->length)
            end = p->length;
        p->error->line = line;
        p->error->column = col;
        (void)snprintf(p->error->message, sizeof p->error->message,
                       "%s at line %lu,%lu >>> %.*s", message,
                       (unsigned long)line, (unsigned long)col,
                       (int)(end - start), p->input + start);
    }
}

static int hjson_is_punctuator(char c)
{
    return c == '{' || c == '}' || c == '[' || c == ']' || c == ',' ||
           c == ':';
}

#define GO_EOF_OBJECT_MSG \
    "End of input while parsing an object (did you forget a closing '}'?)"
#define GO_EOF_ARRAY_MSG \
    "End of input while parsing an array (did you forget a closing ']'?)"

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
            if (parser_peek(p) == '\0')
                return consumed_newline; /* Go: comment runs to EOF */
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
        if (cp >= 0xd800u && cp <= 0xdfffu)
            cp = 0xfffdu;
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
        cp = 0xfffdu;
        bytes[0] = (char)(0xe0u | (cp >> 12));
        bytes[1] = (char)(0x80u | ((cp >> 6) & 0x3fu));
        bytes[2] = (char)(0x80u | (cp & 0x3fu));
        n = 3;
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
            char msg[40];
            (void)snprintf(msg, sizeof msg, "Bad \\u char %c", c);
            parser_error_at(p, msg, p->position + 1);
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
    (void)quote;
    parser_advance(p); /* backslash */
    c = parser_peek(p);
    if (c == '\0') {
        parser_error(p, "Bad string");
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
        /* hjson-go does not combine surrogate pairs; WriteRune turns
         * each lone surrogate into U+FFFD. */
        if (cp >= 0xd800u && cp <= 0xdfffu)
            cp = 0xfffdu;
        return append_codepoint(p, b, cp);
    default: {
        char msg[40];
        (void)snprintf(msg, sizeof msg, "Bad escape \\%c", c);
        parser_error_at(p, msg, p->position);
        return 0;
    }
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
    if (parser_peek(p) == '\n')
        parser_advance(p);
    /* Go also accepts content starting on the opener line. */
    content_start = p->position;

    i = p->position;
    while (i + 2 < p->length &&
           !(p->input[i] == quote && p->input[i + 1] == quote &&
             p->input[i + 2] == quote))
        i++;
    if (i + 2 >= p->length) {
        parser_error(p, "Bad multiline string");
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
        if (c == '\n' || c == '\r') {
            parser_error_at(p, "Bad string containing newline",
                            p->position + 1);
            free(buffer.data);
            return NULL;
        }
        if (!buffer_append_byte(p, &buffer, c)) {
            free(buffer.data);
            return NULL;
        }
        parser_advance(p);
    }
    parser_error(p, "Bad string");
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

static int token_is_go_number(const char *text, size_t length)
{
    char copy[128];
    double value;
    if (!is_number_lexeme(text, length))
        return 0;
    if (length >= sizeof copy)
        return 1;
    memcpy(copy, text, length);
    copy[length] = '\0';
    value = strtod(copy, NULL);
    /* Go tryParseNumber rejects overflow to +/-Inf */
    return value >= -1.7976931348623157e308 &&
           value <= 1.7976931348623157e308;
}

/* hjson-go readTfnns(): a quoteless token ends at EOL/EOF, or at a
 * ,}]# terminator only when the token-so-far is true/false/null or a
 * number; otherwise the terminator is swallowed into the token and
 * scanning continues (which usually ends in an EOF error in the
 * enclosing object/array). */
static ygg_hjson_value *parse_unquoted(hjson_parser *p)
{
    hjson_buffer buffer = {0};
    ygg_hjson_value *value;
    char first = parser_peek(p);
    if (hjson_is_punctuator(first)) {
        char msg[160];
        (void)snprintf(msg, sizeof msg,
            "Found a punctuator character '%c' when expecting a quoteless string (check your syntax)",
            first);
        parser_error_at(p, msg, p->position + 1);
        return NULL;
    }
    for (;;) {
        char c = parser_peek(p);
        int is_eol = (c == '\0' || c == '\n' || c == '\r');
        int is_term = is_eol || c == ',' || c == '}' || c == ']' ||
                      c == '#' ||
                      (c == '/' && (parser_peek_at(p, 1) == '/' ||
                                    parser_peek_at(p, 1) == '*'));
        if (is_term) {
            size_t end = buffer.length;
            while (end > 0 && (buffer.data[end - 1] == ' ' ||
                               buffer.data[end - 1] == '\t'))
                end--;
            if ((end == 4 && memcmp(buffer.data, "true", 4) == 0) ||
                (end == 5 && memcmp(buffer.data, "false", 5) == 0) ||
                (end == 4 && memcmp(buffer.data, "null", 4) == 0)) {
                int is_null = end == 4 && memcmp(buffer.data, "null", 4) == 0;
                int is_true = end == 4 && memcmp(buffer.data, "true", 4) == 0;
                free(buffer.data);
                value = value_new(p, is_null ? YGG_HJSON_NULL
                                             : YGG_HJSON_BOOL);
                if (value != NULL && !is_null)
                    value->as.boolean = is_true;
                return value;
            }
            if (buffer.length > 0 && token_is_go_number(buffer.data, end)) {
                value = value_new(p, YGG_HJSON_NUMBER);
                if (value == NULL) {
                    free(buffer.data);
                    return NULL;
                }
                value->as.scalar.text = (char *)malloc(end + 1);
                if (value->as.scalar.text == NULL) {
                    free(value);
                    free(buffer.data);
                    parser_error(p, "out of memory");
                    return NULL;
                }
                memcpy(value->as.scalar.text, buffer.data, end);
                value->as.scalar.text[end] = '\0';
                value->as.scalar.length = end;
                free(buffer.data);
                return value;
            }
            if (is_eol) {
                if (buffer.data != NULL) {
                    buffer.length = end;
                    buffer.data[end] = '\0';
                }
                return value_string_take(p, &buffer);
            }
            /* swallow the terminator into the token and keep going */
            if (!buffer_append_byte(p, &buffer, c)) {
                free(buffer.data);
                return NULL;
            }
            parser_advance(p);
            continue;
        }
        if (!buffer_append_byte(p, &buffer, c)) {
            free(buffer.data);
            return NULL;
        }
        parser_advance(p);
    }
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
            parser_error(p, GO_EOF_ARRAY_MSG);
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
    long space = -1;
    if (parser_peek(p) == '"' || parser_peek(p) == '\'') {
        ygg_hjson_value *str = parse_quoted_string(p);
        char *key;
        if (str == NULL)
            return NULL;
        key = str->as.scalar.text;
        *key_length = str->as.scalar.length;
        str->as.scalar.text = NULL;
        ygg_hjson_free(str);
        return key;
    }
    start = p->position;
    for (;;) {
        char c = parser_peek(p);
        if (c == ':') {
            if (buffer.length == 0) {
                parser_error_at(p,
                    "Found ':' but no key name (for an empty key name use quotes)",
                    p->position + 1);
                free(buffer.data);
                return NULL;
            }
            if (space >= 0 && (size_t)space != buffer.length) {
                parser_error_at(p,
                    "Found whitespace in your key name (use quotes to include)",
                    start + 1 + (size_t)space);
                free(buffer.data);
                return NULL;
            }
            break;
        } else if (c == '\0') {
            parser_error(p,
                "Found EOF while looking for a key name (check your syntax)");
            free(buffer.data);
            return NULL;
        } else if (c <= ' ') {
            if (space < 0)
                space = (long)buffer.length;
            parser_advance(p);
        } else if (hjson_is_punctuator(c)) {
            char msg[192];
            (void)snprintf(msg, sizeof msg,
                "Found '%c' where a key name was expected (check your syntax or use quotes if the key name includes {}[],: or whitespace)",
                c);
            parser_error_at(p, msg, p->position + 1);
            free(buffer.data);
            return NULL;
        } else {
            if (!buffer_append_byte(p, &buffer, c)) {
                free(buffer.data);
                return NULL;
            }
            parser_advance(p);
        }
    }
    if (buffer.data == NULL) {
        buffer.data = (char *)calloc(1, 1);
        if (buffer.data == NULL) {
            parser_error(p, "out of memory");
            return NULL;
        }
    }
    *key_length = buffer.length;
    return buffer.data;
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
            parser_error(p, GO_EOF_OBJECT_MSG);
            break;
        }
        key = parse_key(p, &key_length);
        if (key == NULL)
            break;
        (void)parser_skip_space_comments(p);
        if (p->failed) {
            free(key);
            break;
        }
        if (parser_peek(p) != ':') {
            if (parser_peek(p) == '\0') {
                parser_error(p, "Expected ':' instead of ''");
            } else {
                char msg[64];
                (void)snprintf(msg, sizeof msg,
                               "Expected ':' instead of '%c'", parser_peek(p));
                parser_error_at(p, msg, p->position + 1);
            }
            free(key);
            break;
        }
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
        parser_error_at(p, "Exceeded max depth (10000)", p->position + 1);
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
            parser_error_at(&parser,
                            "Syntax error, found trailing characters",
                            parser.position + 1);
        ygg_hjson_free(root);
        return 0;
    }
    *out = root;
    return 1;
}
