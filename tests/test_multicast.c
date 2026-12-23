/* Unit tests for the multicast discovery module: beacon codec
 * (advertisement.go), BLAKE2b-512 hash construction, and the regex-subset
 * interface matcher. */
#include "yggdrasil/multicast.h"
#include "yggdrasil/blake2b.h"

#include <stdio.h>
#include <string.h>

static int g_checks = 0;
static int g_failures = 0;

static void check(int condition, const char *what)
{
    g_checks++;
    if (!condition) {
        g_failures++;
        fprintf(stderr, "FAIL: %s\n", what);
    }
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return -1;
}

static void parse_hex(const char *hex, uint8_t *out, size_t length)
{
    size_t i;
    for (i = 0; i < length; i++)
        out[i] = (uint8_t)((hex_nibble(hex[i * 2]) << 4) |
                           hex_nibble(hex[i * 2 + 1]));
}

static void test_beacon_codec(void)
{
    ygg_multicast_beacon in, out;
    uint8_t buffer[YGG_MULTICAST_BEACON_MIN + 64];
    size_t length, i;

    memset(&in, 0, sizeof in);
    in.major = YGG_MULTICAST_VERSION_MAJOR;
    in.minor = YGG_MULTICAST_VERSION_MINOR;
    for (i = 0; i < 32; i++)
        in.public_key[i] = (uint8_t)(i * 7);
    in.port = 41001;
    in.hash_length = 64;
    for (i = 0; i < 64; i++)
        in.hash[i] = (uint8_t)(255 - i);

    length = ygg_multicast_beacon_encode(&in, buffer, sizeof buffer);
    check(length == YGG_MULTICAST_BEACON_MIN + 64, "encode length 104");
    check(buffer[0] == 0 && buffer[1] == 0, "major be 0");
    check(buffer[2] == 0 && buffer[3] == 5, "minor be 5");
    check(buffer[36] == 0xA0 && buffer[37] == 0x29, "port be 41001");
    check(buffer[38] == 0 && buffer[39] == 64, "hash_len be 64");

    memset(&out, 0, sizeof out);
    check(ygg_multicast_beacon_decode(buffer, length, &out) == 0,
          "decode round trip");
    check(out.major == 0 && out.minor == 5, "round trip version");
    check(out.port == 41001, "round trip port");
    check(out.hash_length == 64, "round trip hash length");
    check(memcmp(out.public_key, in.public_key, 32) == 0,
          "round trip public key");
    check(memcmp(out.hash, in.hash, 64) == 0, "round trip hash");

    /* zero-length hash is valid framing */
    in.hash_length = 0;
    length = ygg_multicast_beacon_encode(&in, buffer, sizeof buffer);
    check(length == YGG_MULTICAST_BEACON_MIN, "encode length 40 (empty hash)");
    check(ygg_multicast_beacon_decode(buffer, length, &out) == 0,
          "decode empty hash");
    check(out.hash_length == 0, "empty hash length");

    /* malformed inputs */
    check(ygg_multicast_beacon_decode(buffer, YGG_MULTICAST_BEACON_MIN - 1,
                                      &out) == -1,
          "reject short header");
    check(ygg_multicast_beacon_decode(NULL, 104, &out) == -1,
          "reject null data");
    check(ygg_multicast_beacon_decode(buffer, 104, NULL) == -1,
          "reject null output");
    /* declared hash length beyond the buffer */
    in.hash_length = 64;
    length = ygg_multicast_beacon_encode(&in, buffer, sizeof buffer);
    check(ygg_multicast_beacon_decode(buffer, length - 1, &out) == -1,
          "reject truncated hash");
    /* hash length beyond 64 must not encode */
    in.hash_length = 65;
    check(ygg_multicast_beacon_encode(&in, buffer, sizeof buffer) == 0,
          "reject oversized hash encode");
    buffer[38] = 0;
    buffer[39] = 65;
    check(ygg_multicast_beacon_decode(buffer, YGG_MULTICAST_BEACON_MIN + 65,
                                      &out) == -1,
          "reject oversized hash decode");
}

static void test_group_addr(void)
{
    /* Regression: the group must be ff02::114 (a 16-bit id), not ff02::14. */
    static const uint8_t expected[16] = {
        0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x14
    };
    static const uint8_t group[16] = YGG_MULTICAST_GROUP_INIT;
    check(memcmp(group, expected, 16) == 0, "group is ff02::114");
}

static void test_beacon_hash(void)
{
    /* BLAKE2b-512("abc") from RFC 7693 Appendix A (unkeyed path). */
    static const char kabc[] =
        "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fd"
        "bffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd"
        "4009923";
    uint8_t expected[64], out[64], other[64];
    uint8_t pubkey[32];
    size_t i;

    check(ygg_blake2b512(out, (const uint8_t *)"abc", 3, NULL, 0) == 0,
          "blake2b call");
    parse_hex(kabc, expected, 64);
    check(memcmp(out, expected, 64) == 0, "BLAKE2b-512(abc) KAT");

    for (i = 0; i < 32; i++)
        pubkey[i] = (uint8_t)i;
    ygg_multicast_beacon_hash(out, pubkey, "secret", 6);
    ygg_multicast_beacon_hash(other, pubkey, "Secret", 6);
    check(memcmp(out, other, 64) != 0, "hash depends on password");
    ygg_multicast_beacon_hash(other, pubkey, "secret", 6);
    check(memcmp(out, other, 64) == 0, "hash is deterministic");
    /* empty password must equal the unkeyed hash of the key material */
    ygg_multicast_beacon_hash(out, pubkey, "", 0);
    check(ygg_blake2b512(other, pubkey, 32, NULL, 0) == 0,
          "blake2b unkeyed pubkey");
    check(memcmp(out, other, 64) == 0, "empty password = unkeyed hash");
    /* Go golden vectors (multicast.go): blake2b.New512([]byte(password))
     * then hasher.Write(pubkey) then hasher.Sum(nil), pubkey = 0x00..0x1f. */
    {
        static const char kempty[] =
            "5c52920a7263e39d57920ca0cb752ac6d79a04fef8a7a216a1ecb7115c"
            "e06d89fd7d735bd6f4272555dba22c2d1c96e6352322c62c5630fde0f4"
            "777a76c3de2c";
        static const char ksecret[] =
            "af475c3b6d03e3797c6b30dba451c58572647ae9f72c1589dbc81bac8d"
            "dfb853b479e2cea199cde323c59659a4df01d91e33d9db7ee7243275b6"
            "f049ac299212";
        static const char hexdigits[] = "0123456789abcdef";
        char got[129];
        size_t k;
        ygg_multicast_beacon_hash(out, pubkey, "", 0);
        for (k = 0; k < 64; k++) {
            got[2 * k] = hexdigits[out[k] >> 4];
            got[2 * k + 1] = hexdigits[out[k] & 15];
        }
        got[128] = 0;
        check(strcmp(got, kempty) == 0, "empty password matches Go vector");
        ygg_multicast_beacon_hash(out, pubkey, "secret", 6);
        for (k = 0; k < 64; k++) {
            got[2 * k] = hexdigits[out[k] >> 4];
            got[2 * k + 1] = hexdigits[out[k] & 15];
        }
        check(strcmp(got, ksecret) == 0, "password hash matches Go vector");
    }
}

static void test_matcher(void)
{
    check(ygg_multicast_match(".*", "anything") == 1, "'.*' matches word");
    check(ygg_multicast_match(".*", "") == 1, "'.*' matches empty");
    check(ygg_multicast_match("eth.*", "eth0") == 1, "'eth.*' matches eth0");
    check(ygg_multicast_match("eth.*", "ether") == 1, "'eth.*' matches ether");
    check(ygg_multicast_match("eth.*", "wlan0") == 0, "'eth.*' rejects wlan0");
    check(ygg_multicast_match("en[0-9]*", "en") == 1, "class: 'en'");
    check(ygg_multicast_match("en[0-9]*", "en0") == 1, "class: en0");
    check(ygg_multicast_match("en[0-9]*", "en12") == 1, "class: en12");
    check(ygg_multicast_match("en[0-9]*", "eth0") == 0, "class: reject eth0");
    check(ygg_multicast_match("^WLAN.*", "WLAN 2") == 1, "anchor: WLAN 2");
    check(ygg_multicast_match("^WLAN.*", "XWLAN") == 0, "anchor: reject XWLAN");
    check(ygg_multicast_match(".*Connection.*", "Local Area Connection") == 1,
          "spaces and substring");
    check(ygg_multicast_match("a+", "aaa") == 1, "'a+' matches aaa");
    check(ygg_multicast_match("a+", "b") == 0, "'a+' rejects b");
    check(ygg_multicast_match("ab?c", "ac") == 1, "'ab?c' matches ac");
    check(ygg_multicast_match("ab?c", "abc") == 1, "'ab?c' matches abc");
    check(ygg_multicast_match("x$", "ax") == 1, "end anchor hit");
    check(ygg_multicast_match("x$", "xa") == 0, "end anchor miss");
    check(ygg_multicast_match("a\\.b", "a.b") == 1, "escaped dot hit");
    check(ygg_multicast_match("a\\.b", "axb") == 0, "escaped dot miss");
    check(ygg_multicast_match("[^a]x", "bx") == 1, "negated class hit");
    check(ygg_multicast_match("[^a]x", "ax") == 0, "negated class miss");
    check(ygg_multicast_match("", "") == 1, "empty pattern matches empty");
}

/* Go 0.5.16 (e396fa8): interface selection rules are evaluated in
 * configuration order and the FIRST matching rule decides; a matching
 * rule with beacon=0 and listen=0 is an explicit disable. */
static void test_rule_selection(void)
{
    ygg_multicast_rule rules[2];
    int sel;

    rules[0].pattern = "eth.*"; rules[0].beacon = 1; rules[0].listen = 1;
    rules[1].pattern = ".*";    rules[1].beacon = 1; rules[1].listen = 1;
    sel = ygg_multicast_select_rule(rules, 2, "eth0", "");
    check(sel == 0, "first match wins: eth0 selects rule 0 over '.*'");
    sel = ygg_multicast_select_rule(rules, 2, "wlan0", "");
    check(sel == 1, "later rule decides when earlier ones do not match");

    rules[0].pattern = "eth.*"; rules[0].beacon = 0; rules[0].listen = 0;
    rules[1].pattern = ".*";    rules[1].beacon = 1; rules[1].listen = 1;
    sel = ygg_multicast_select_rule(rules, 2, "eth0", "");
    check(sel == 0, "explicit disable: first matching rule decides");
    check(sel >= 0 && !rules[sel].beacon && !rules[sel].listen,
          "explicit disable: deciding rule disables interface despite '.*'");

    rules[0].pattern = "wlan.*"; rules[0].beacon = 1; rules[0].listen = 1;
    sel = ygg_multicast_select_rule(rules, 1, "eth0", "");
    check(sel == -1, "no matching rule returns -1");

    rules[0].pattern = "Local.*"; rules[0].beacon = 1; rules[0].listen = 1;
    sel = ygg_multicast_select_rule(rules, 1, "Ethernet",
                                    "Local Area Connection");
    check(sel == 0, "alt name participates in rule matching");
    sel = ygg_multicast_select_rule(rules, 1, "Ethernet", NULL);
    check(sel == -1, "NULL alt name tolerated, no match");
}

int main(void)
{
    test_group_addr();
    test_beacon_codec();
    test_beacon_hash();
    test_matcher();
    test_rule_selection();
    if (g_failures != 0) {
        fprintf(stderr, "test_multicast: %d/%d checks FAILED\n", g_failures,
                g_checks);
        return 1;
    }
    printf("test_multicast: %d checks passed\n", g_checks);
    return 0;
}
