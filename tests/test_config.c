/* Yggdrasil 0.5.15 configuration schema and defaults tests. */
#include "yggdrasil/config.h"
#include "ironwood/iw_crypto.h"

#include <stdio.h>
#include <stdlib.h>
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

#define PARSE(text, config, error) \
    ygg_config_parse_text((text), sizeof(text) - 1, (config), (error))

static int parse_ok(const char *text, ygg_config *config, const char *label)
{
    ygg_config_error error;
    int result = ygg_config_parse_text(text, strlen(text), config, &error);
    if (!result)
        printf("FAIL %s: field=%s message=%s line=%lu col=%lu\n", label,
               error.field, error.message, (unsigned long)error.line,
               (unsigned long)error.column);
    return result;
}

static int parse_bad(const char *text, const char *expected_field)
{
    ygg_config config;
    ygg_config_error error;
    int result;
    ygg_config_init(&config);
    result = ygg_config_parse_text(text, strlen(text), &config, &error);
    if (result || strcmp(error.field, expected_field) != 0)
        printf("FAIL expected error field %s, got result=%d field=%s message=%s\n",
               expected_field, result, error.field, error.message);
    ygg_config_free(&config);
    return !result && strcmp(error.field, expected_field) == 0;
}

static int decode_hex(const char *s, uint8_t *out, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        unsigned a, b;
        char ca = s[2 * i], cb = s[2 * i + 1];
        if (ca >= '0' && ca <= '9') a = (unsigned)(ca - '0');
        else if (ca >= 'a' && ca <= 'f') a = (unsigned)(ca - 'a' + 10);
        else return 0;
        if (cb >= '0' && cb <= '9') b = (unsigned)(cb - '0');
        else if (cb >= 'a' && cb <= 'f') b = (unsigned)(cb - 'a' + 10);
        else return 0;
        out[i] = (uint8_t)((a << 4) | b);
    }
    return 1;
}

static char *read_fixture(const char *path)
{
    FILE *file = fopen(path, "rb");
    long n;
    char *data;
    if (file == NULL)
        return NULL;
    if (fseek(file, 0, SEEK_END) != 0 || (n = ftell(file)) < 0 ||
        fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return NULL;
    }
    data = (char *)malloc((size_t)n + 1);
    if (data == NULL) {
        fclose(file);
        return NULL;
    }
    if (fread(data, 1, (size_t)n, file) != (size_t)n) {
        free(data);
        fclose(file);
        return NULL;
    }
    data[n] = '\0';
    fclose(file);
    return data;
}

int main(void)
{
    static const char seed_hex[] =
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    static const char public_hex[] =
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    static const char inline_private[] =
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    static const char different_inline_private[] =
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
    ygg_config config;
    ygg_config_error error;
    iw_crypto crypto;
    uint8_t seed[32], public_key[32];
    char *fixture;
    size_t fixture_length;

    ygg_config_init(&config);
    CHECK(parse_ok("{}", &config, "empty JSON config"), "empty JSON config loads");
#if defined(_WIN32)
    CHECK(strcmp(config.admin_listen, "tcp://localhost:9001") == 0,
          "Windows AdminListen default");
    CHECK(strcmp(config.if_name, "Yggdrasil") == 0,
          "Windows IfName default");
#else
    CHECK(strcmp(config.admin_listen, "unix:///var/run/yggdrasil.sock") == 0,
          "POSIX AdminListen default");
    CHECK(strcmp(config.if_name, "auto") == 0,
          "POSIX IfName default");
#endif
    CHECK(config.if_mtu == 65535u, "IfMTU default");
    CHECK(config.log_lookups == 0, "LogLookups default");
    CHECK(config.node_info_privacy == 0, "NodeInfoPrivacy default");
    CHECK(config.node_info_is_null && config.node_info == NULL,
          "NodeInfo default is null");
    CHECK(config.has_private_key, "default key generated");
    CHECK(config.private_key_path != NULL && config.private_key_path[0] == '\0',
          "PrivateKeyPath default is empty");
    CHECK(config.peers.count == 0 && config.interface_peers_count == 0 &&
          config.listen.count == 0 && config.allowed_public_keys.count == 0,
          "default peer/listen/key lists are empty");
    CHECK(config.group_password != NULL && config.group_password[0] == '\0',
          "GroupPassword default is empty");
#if defined(__APPLE__)
    CHECK(config.multicast_interfaces_count == 3,
          "Darwin multicast defaults include three interfaces");
#else
    CHECK(config.multicast_interfaces_count == 1,
          "default multicast interface present");
#endif
    if (config.multicast_interfaces_count >= 1) {
#if defined(__APPLE__)
        CHECK(strcmp(config.multicast_interfaces[0].regex, "en.*") == 0,
              "default multicast regex");
#else
        CHECK(strcmp(config.multicast_interfaces[0].regex, ".*") == 0,
              "default multicast regex");
#endif
        CHECK(config.multicast_interfaces[0].beacon == 1,
              "default multicast Beacon");
        CHECK(config.multicast_interfaces[0].listen == 1,
              "default multicast Listen");
        CHECK(config.multicast_interfaces[0].port == 0,
              "default multicast Port");
        CHECK(config.multicast_interfaces[0].priority == 0,
              "default multicast Priority");
    }
    ygg_config_free(&config);

    fixture = read_fixture("tests/fixtures/genconf-0.5.15.hjson");
    CHECK(fixture != NULL, "upstream-shaped HJSON fixture found");
    if (fixture != NULL) {
        fixture_length = strlen(fixture);
        CHECK(ygg_config_parse_text(fixture, fixture_length, &config, &error),
              "upstream-shaped HJSON fixture loads");
        if (config.document != NULL) {
            CHECK(config.has_private_key, "fixture inline private key loaded");
            CHECK(config.peers.count == 2, "fixture Peers array loaded");
            CHECK(config.interface_peers_count == 1,
                  "fixture InterfacePeers map loaded");
            CHECK(config.listen.count == 1, "fixture Listen array loaded");
            CHECK(strcmp(config.admin_listen, "tcp://localhost:9001") == 0,
                  "fixture AdminListen loaded");
            CHECK(config.multicast_interfaces_count == 1,
                  "fixture multicast object loaded");
            CHECK(config.allowed_public_keys.count == 0,
                  "fixture AllowedPublicKeys empty array loaded");
            CHECK(strcmp(config.if_name, "Yggdrasil") == 0,
                  "fixture IfName loaded");
            CHECK(config.if_mtu == 65535u, "fixture IfMTU loaded");
            CHECK(config.node_info_is_null, "fixture null NodeInfo loaded");
            if (config.interface_peers_count == 1) {
                CHECK(strcmp(config.interface_peers[0].interface_name,
                             "Ethernet 1") == 0,
                      "InterfacePeers interface name retained");
                CHECK(config.interface_peers[0].peers.count == 1 &&
                      strcmp(config.interface_peers[0].peers.items[0],
                             "tcp://lan-peer.example:12345") == 0,
                      "InterfacePeers peer URI retained");
            }
            ygg_config_free(&config);
        }
        CHECK(ygg_config_load_file("tests/fixtures/genconf-0.5.15.hjson",
                                   &config, &error),
              "fixture also loads through file API");
        if (config.document != NULL)
            ygg_config_free(&config);
        free(fixture);
    }

    {
        char text[256];
        snprintf(text, sizeof text, "{\"PRIVATEKEY\":\"%s\",\"IfMTU\":1280}",
                 inline_private);
        CHECK(parse_ok(text, &config, "case-insensitive keys"),
              "field names case-insensitive like encoding/json");
        CHECK(config.if_mtu == 1280, "explicit IfMTU parsed");
        CHECK(decode_hex(seed_hex, seed, sizeof seed), "seed hex decodes");
        CHECK(decode_hex(public_hex, public_key, sizeof public_key),
              "public key hex decodes");
        CHECK(iw_crypto_from_seed(&crypto, seed) == 0,
              "test expected key derives");
        CHECK(memcmp(config.private_key, crypto.privateKey.b, 64) == 0,
              "inline key preserved in Go private key layout");
        CHECK(memcmp(crypto.publicKey.b, public_key, 32) == 0,
              "test private key public half is canonical");
        ygg_config_free(&config);
    }

    CHECK(parse_ok("{\"FutureField\": {x: 1}, \"IfMTU\": 1400}",
                   &config, "unknown field ignored"),
          "unknown field is ignored");
    CHECK(config.if_mtu == 1400, "known field alongside unknown field loads");
    {
        static const char invalid_replacement[] = "{\"IfMTU\": \"bad\"}";
        CHECK(!ygg_config_parse_text(invalid_replacement,
                                     sizeof invalid_replacement - 1,
                                     &config, &error),
              "failed parse does not replace prior config");
    }
    CHECK(config.if_mtu == 1400,
          "prior config remains intact after parse failure");
    ygg_config_free(&config);

    CHECK(parse_ok("{\"NodeInfo\": {name: \"edge\", count: 3, enabled: true}, \"AllowedPublicKeys\": [\"aabb\"], \"MulticastInterfaces\": [{\"Regex\": \"eth.*\", \"Beacon\": false, \"Listen\": true, \"Port\": 9001, \"Priority\": 42, \"Password\": \"group\"}]}",
                   &config, "NodeInfo and extended fields"),
          "arbitrary NodeInfo and extended fields parse");
    CHECK(!config.node_info_is_null && config.node_info != NULL &&
          config.node_info->type == YGG_HJSON_OBJECT,
          "NodeInfo object is retained");
    CHECK(config.allowed_public_keys.count == 1 &&
          strcmp(config.allowed_public_keys.items[0], "aabb") == 0,
          "non-empty AllowedPublicKeys parsed");
    CHECK(config.multicast_interfaces_count == 1 &&
          config.multicast_interfaces[0].port == 9001 &&
          config.multicast_interfaces[0].priority == 42 &&
          !config.multicast_interfaces[0].beacon &&
          config.multicast_interfaces[0].listen &&
          strcmp(config.multicast_interfaces[0].regex, "eth.*") == 0 &&
          strcmp(config.multicast_interfaces[0].password, "group") == 0,
          "all multicast option types parsed");
    ygg_config_free(&config);

    CHECK(parse_bad("{\"IfMTU\": \"65535\"}", "IfMTU"),
          "wrong scalar type rejected");
    CHECK(parse_bad("{\"Peers\": [\"tcp://ok\", 123]}", "Peers[1]"),
          "wrong array element type rejected");
    CHECK(parse_bad("{\"MulticastInterfaces\": [{\"Beacon\": \"yes\"}]}",
                    "MulticastInterfaces[0].Beacon"),
          "wrong nested boolean type rejected");
    CHECK(parse_bad("{\"NodeInfo\": [\"not\", \"object\"]}", "NodeInfo"),
          "NodeInfo must be object or null");
    CHECK(parse_bad("{\"PrivateKey\": \"00\"}", "PrivateKey"),
          "bad inline key length rejected");
    CHECK(parse_bad("{\"IfMTU\": -1}", "IfMTU"),
          "negative unsigned IfMTU rejected");
    CHECK(parse_bad("{\"MulticastInterfaces\": [{\"Port\": 65536}]}",
                    "MulticastInterfaces.Port"),
          "out-of-range multicast port rejected");

    /* A fixed RFC 8032 PKCS#8 Ed25519 key, proving PrivateKeyPath wins even
     * when an inline PrivateKey contains another valid key. */
#if defined(_WIN32)
    {
        const char *key_path = "test_ed25519_key.pem";
#else
    {
        const char *key_path = "/tmp/ygg-test-ed25519-key.pem";
#endif
        static const char pem[] =
            "-----BEGIN PRIVATE KEY-----\n"
            "MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g\n"
            "-----END PRIVATE KEY-----\n"
            "trailing data is ignored just like Go's pem.Decode\n";
        FILE *key_file = fopen(key_path, "wb");
        CHECK(key_file != NULL, "temporary PKCS#8 key file created");
        if (key_file != NULL) {
            CHECK(fwrite(pem, 1, sizeof pem - 1, key_file) == sizeof pem - 1,
                  "temporary PKCS#8 key written");
            fclose(key_file);
            {
                char text[512];
                snprintf(text, sizeof text,
                         "{\"PrivateKey\":\"%s\",\"PrivateKeyPath\":\"%s\"}",
                         different_inline_private, key_path);
                CHECK(parse_ok(text, &config, "PrivateKeyPath precedence"),
                      "PrivateKeyPath successfully loads PKCS#8");
                if (config.document != NULL) {
                    CHECK(config.has_private_key, "path key is present");
                    CHECK(memcmp(config.private_key, crypto.privateKey.b, 64) == 0,
                          "path key overrides inline private key");
                    ygg_config_free(&config);
                }
            }
#if defined(_WIN32)
            remove(key_path);
#else
            remove(key_path);
#endif
        }
    }

    /* IfBackend: C extension for the TUN backend on Windows
     * ("auto"/"wintun"/"tap"); input-only, never emitted in generated
     * configs so those stay byte-compatible with the Go release. */
    CHECK(parse_ok("{}", &config, "empty config for IfBackend default"),
          "empty config loads for IfBackend check");
    CHECK(config.if_backend == NULL, "IfBackend default is NULL (auto)");
    ygg_config_free(&config);
    CHECK(parse_ok("{\"IfBackend\":\"wintun\"}", &config, "IfBackend wintun"),
          "IfBackend=wintun accepted");
    CHECK(config.if_backend != NULL && strcmp(config.if_backend, "wintun") == 0,
          "IfBackend=wintun stored");
    {
        char out[65536];
        size_t outlen = 0;
        CHECK(ygg_config_format_json(&config, out, sizeof out, &outlen),
              "config formats as JSON");
        CHECK(strstr(out, "IfBackend") == NULL,
              "IfBackend is not emitted in JSON output");
        CHECK(ygg_config_format_hjson(&config, out, sizeof out, &outlen),
              "config formats as HJSON");
        CHECK(strstr(out, "IfBackend") == NULL,
              "IfBackend is not emitted in HJSON output");
    }
    ygg_config_free(&config);
    CHECK(parse_ok("{\"IfBackend\":\"tap\"}", &config, "IfBackend tap"),
          "IfBackend=tap accepted");
    CHECK(config.if_backend != NULL && strcmp(config.if_backend, "tap") == 0,
          "IfBackend=tap stored");
    ygg_config_free(&config);
    CHECK(parse_ok("{\"IfBackend\":\"auto\"}", &config, "IfBackend auto"),
          "IfBackend=auto accepted");
    CHECK(config.if_backend != NULL && strcmp(config.if_backend, "auto") == 0,
          "IfBackend=auto stored");
    ygg_config_free(&config);
    CHECK(parse_bad("{\"IfBackend\":\"kernel\"}", "IfBackend"),
          "invalid IfBackend value rejected");
    CHECK(parse_bad("{\"IfBackend\":42}", "IfBackend"),
          "non-string IfBackend rejected");

    printf("config_checks=%d config_fails=%d\n", checks, fails);
    return fails != 0;
}
