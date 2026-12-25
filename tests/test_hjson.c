/* HJSON parser tests including the scalar forms emitted by hjson-go. */
#include "yggdrasil/hjson.h"

#include <stdio.h>
#include <string.h>

static int checks;
static int fails;

#define CHECK(expr, label) do { \
    checks++; \
    if (!(expr)) { \
        fails++; \
        printf("FAIL %s (line %d)\n", label, __LINE__); \
    } \
} while (0)

static const ygg_hjson_value *get(const ygg_hjson_value *object,
                                 const char *key, ygg_hjson_type type)
{
    const ygg_hjson_value *value = ygg_hjson_object_get(object, key);
    if (value == NULL || value->type != type)
        return NULL;
    return value;
}

static int string_is(const ygg_hjson_value *value, const char *expected)
{
    size_t length = strlen(expected);
    return value != NULL && value->type == YGG_HJSON_STRING &&
           value->as.scalar.length == length &&
           memcmp(value->as.scalar.text, expected, length) == 0;
}

static void test_upstream_shaped_config(void)
{
    static const char input[] =
        "{\n"
        "  # Generated-style comments and bare scalars.\n"
        "  PrivateKey: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
        "  Peers: [\n"
        "    tls://1.2.3.4:1234\n"
        "    wss://example.net:443/path\n"
        "  ]\n"
        "  InterfacePeers: {\n"
        "    eth0: [\n"
        "      tcp://[::1]:1234\n"
        "    ]\n"
        "  }\n"
        "  Listen: []\n"
        "  AdminListen: tcp://localhost:9001\n"
        "  MulticastInterfaces: [\n"
        "    {\n"
        "      Regex: .*\n"
        "      Beacon: true\n"
        "      Listen: true\n"
        "      Password: \"\"\n"
        "    }\n"
        "  ]\n"
        "  AllowedPublicKeys: []\n"
        "  GroupPassword: \"\"\n"
        "  IfName: Yggdrasil\n"
        "  IfMTU: 65535\n"
        "  LogLookups: false # inline scalar comment\n"
        "  NodeInfoPrivacy: false\n"
        "  NodeInfo: {\n"
        "    n: 2\n"
        "    name: router #1\n"
        "    quote: a \"b\"\n"
        "    enabled: true\n"
        "    extra: null\n"
        "    values: [1, 2, 3,]\n"
        "  }\n"
        "  WindowsPath: \"C:\\\\Program Files\\\\Yggdrasil\\\\node.pem\"\n"
        "  Multiline: '''\n"
        "    First line.\n"
        "    Second line.\n"
        "    '''\n"
        "}\n";
    ygg_hjson_value *root = NULL;
    ygg_hjson_error error;
    const ygg_hjson_value *value;
    const ygg_hjson_value *array;
    const ygg_hjson_value *object;

    CHECK(ygg_hjson_parse(input, sizeof input - 1, &root, &error),
          "upstream-shaped HJSON parses");
    if (root == NULL) {
        printf("parse error at %lu:%lu: %s\n",
               (unsigned long)error.line, (unsigned long)error.column,
               error.message);
        return;
    }
    CHECK(root->type == YGG_HJSON_OBJECT, "root is object");
    CHECK(string_is(get(root, "PrivateKey", YGG_HJSON_STRING),
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
          "bare private key retained");
    CHECK(string_is(get(root, "AdminListen", YGG_HJSON_STRING),
                    "tcp://localhost:9001"), "bare listener URI retained");
    CHECK(string_is(get(root, "WindowsPath", YGG_HJSON_STRING),
                    "C:\\Program Files\\Yggdrasil\\node.pem"),
          "quoted backslashes decoded");
    array = get(root, "Peers", YGG_HJSON_ARRAY);
    CHECK(array != NULL && array->as.array.count == 2, "bare peer URI array parsed");
    if (array != NULL && array->as.array.count == 2) {
        CHECK(string_is(array->as.array.items[0], "tls://1.2.3.4:1234"),
              "first peer URI");
        CHECK(string_is(array->as.array.items[1], "wss://example.net:443/path"),
              "second peer URI");
    }
    object = get(root, "InterfacePeers", YGG_HJSON_OBJECT);
    value = object == NULL ? NULL : ygg_hjson_object_get(object, "eth0");
    CHECK(value != NULL && value->type == YGG_HJSON_ARRAY &&
          value->as.array.count == 1, "interface peer map parsed");
    if (value != NULL && value->type == YGG_HJSON_ARRAY && value->as.array.count == 1)
        CHECK(string_is(value->as.array.items[0], "tcp://[::1]:1234"),
              "IPv6 URI with brackets parsed");
    object = get(root, "NodeInfo", YGG_HJSON_OBJECT);
    CHECK(object != NULL, "NodeInfo arbitrary object parsed");
    if (object != NULL) {
        value = ygg_hjson_object_get(object, "name");
        CHECK(string_is(value, "router #1"), "hash inside bare string is retained");
        value = ygg_hjson_object_get(object, "quote");
        CHECK(string_is(value, "a \"b\""), "quotes inside bare string retained");
        value = get(object, "n", YGG_HJSON_NUMBER);
        CHECK(value != NULL && strcmp(value->as.scalar.text, "2") == 0,
              "number value parsed");
        value = get(object, "enabled", YGG_HJSON_BOOL);
        CHECK(value != NULL && value->as.boolean, "boolean value parsed");
        CHECK(get(object, "extra", YGG_HJSON_NULL) != NULL, "null parsed");
        array = get(object, "values", YGG_HJSON_ARRAY);
        CHECK(array != NULL && array->as.array.count == 3,
              "comma-separated array and trailing comma parsed");
    }
    CHECK(string_is(get(root, "Multiline", YGG_HJSON_STRING),
                    "First line.\nSecond line."),
          "multiline string dedented and newline normalized");
    ygg_hjson_free(root);
}

static void test_json_and_rootless_hjson(void)
{
    static const char json[] =
        "{\"Name\":\"caf\\u00e9\",\"emoji\":\"\\ud83d\\ude00\","
        "\"items\":[true,false,null,1.25e2],\"nested\":{\"x\":\"y\"}}";
    static const char rootless[] =
        "# root braces omitted\n"
        "First: one\n"
        "Second: two\n"
        "Block: /* comment */ yes\n"
        "Last: [\n"
        "  1\n"
        "  2\n"
        "]\n";
    ygg_hjson_value *root = NULL;
    ygg_hjson_error error;
    const ygg_hjson_value *value;

    CHECK(ygg_hjson_parse(json, sizeof json - 1, &root, &error),
          "strict JSON is accepted");
    if (root != NULL) {
        value = get(root, "Name", YGG_HJSON_STRING);
        CHECK(string_is(value, "caf\xc3\xa9"), "Unicode escape decoded");
        value = get(root, "emoji", YGG_HJSON_STRING);
        /* hjson-go does not combine surrogate pairs: each becomes U+FFFD */
        CHECK(string_is(value, "\xef\xbf\xbd\xef\xbf\xbd"), "Go surrogate handling");
        value = get(root, "items", YGG_HJSON_ARRAY);
        CHECK(value != NULL && value->as.array.count == 4,
              "JSON array types parsed");
        ygg_hjson_free(root);
    }

    root = NULL;
    CHECK(ygg_hjson_parse(rootless, sizeof rootless - 1, &root, &error),
          "rootless HJSON and comment syntax accepted");
    if (root != NULL) {
        CHECK(root->type == YGG_HJSON_OBJECT && root->as.object.count == 4,
              "rootless object members parsed");
        CHECK(string_is(get(root, "Block", YGG_HJSON_STRING), "yes"),
              "block comment ignored before value");
        ygg_hjson_free(root);
    }
}

static void test_duplicate_and_quoted_keys(void)
{
    static const char input[] =
        "{\n"
        "  repeated: first\n"
        "  \"repeated\": second\n"
        "  \"key with spaces\": 'single quoted'\n"
        "  value: '''\n"
        "    line one\n"
        "    line two\n"
        "    '''\n"
        "}\n";
    ygg_hjson_value *root = NULL;
    ygg_hjson_error error;
    CHECK(ygg_hjson_parse(input, sizeof input - 1, &root, &error),
          "quoted keys, duplicate keys, single quotes parse");
    if (root != NULL) {
        CHECK(root->as.object.count == 4, "duplicate key is retained in AST");
        CHECK(string_is(ygg_hjson_object_get(root, "repeated"), "second"),
              "duplicate key lookup uses last value");
        CHECK(string_is(ygg_hjson_object_get(root, "key with spaces"),
                        "single quoted"), "single-quoted string parsed");
        CHECK(string_is(ygg_hjson_object_get(root, "value"),
                        "line one\nline two"), "multiline dedent works");
        ygg_hjson_free(root);
    }
}

static void test_errors(void)
{
    static const char *bad[] = {
        "{a: [1, 2}",
        "{a: \"unterminated}",
        "{a: \"bad\\q\"}",
        "{a: '''\nnot closed\n}",
        "{a: 1} trailing",
        "{a: 1 /* unterminated",
        "{a: \"raw\nnewline\"}"
    };
    size_t i;
    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        ygg_hjson_value *root = NULL;
        ygg_hjson_error error;
        { int parsed = ygg_hjson_parse(bad[i], strlen(bad[i]), &root, &error);
          if (parsed) printf("BAD_ACCEPTED[%lu]: %s\n", (unsigned long)i, bad[i]);
          CHECK(!parsed, "malformed HJSON rejected"); }
        CHECK(root == NULL, "failed parse returns no partial root");
        CHECK(error.message[0] != '\0', "parse error includes diagnostic");
    }
    {
        const char embedded_nul[] = {'{', 'a', ':', '1', '\0', '}'};
        ygg_hjson_value *root = NULL;
        ygg_hjson_error error;
        CHECK(!ygg_hjson_parse(embedded_nul, sizeof embedded_nul,
                               &root, &error), "embedded NUL rejected");
    }
}

int main(void)
{
    test_upstream_shaped_config();
    test_json_and_rootless_hjson();
    test_duplicate_and_quoted_keys();
    test_errors();
    printf("hjson_checks=%d hjson_fails=%d\n", checks, fails);
    return fails != 0;
}
