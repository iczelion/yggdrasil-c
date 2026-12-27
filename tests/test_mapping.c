/* Mapping spec parser tests: vectors ported from yggstack-go
 * src/types/mapping_test.go (TestParseMappingString) plus edge cases
 * derived from mapping.go's parseMappingString. */
#include "yggstack/mapping.h"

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

static void expect_valid(const char *spec, const char *first, long long fport,
                         const char *second, long long sport)
{
    go_mapping m;
    char err[256];
    int ok;
    memset(&m, 0, sizeof m);
    err[0] = '\0';
    ok = go_parse_mapping(spec, &m, err, sizeof err);
    checks++;
    if (!ok || strcmp(m.first_addr, first) != 0 ||
        m.first_port != fport || strcmp(m.second_addr, second) != 0 ||
        m.second_port != sport) {
        fails++;
        printf("FAIL valid '%s': ok=%d got (%s,%lld,%s,%lld) err='%s'\n",
               spec, ok, m.first_addr, m.first_port, m.second_addr,
               m.second_port, err);
    }
}

static void expect_invalid(const char *spec, const char *err_part)
{
    go_mapping m;
    char err[256];
    int ok;
    memset(&m, 0, sizeof m);
    err[0] = '\0';
    ok = go_parse_mapping(spec, &m, err, sizeof err);
    checks++;
    if (ok || strstr(err, err_part) == NULL) {
        fails++;
        printf("FAIL invalid '%s': ok=%d err='%s' (want '%s')\n",
               spec, ok, err, err_part);
    }
}

int main(void)
{
    /* --- Go mapping_test.go valid vectors (verbatim) --- */
    expect_valid("1234", "", 1234, "", 1234);
    expect_valid("1234:4321", "", 1234, "", 4321);
    expect_valid("1234:192.168.1.1:4321", "", 1234, "192.168.1.1", 4321);
    expect_valid("192.168.1.2:1234:192.168.1.1:4321",
                 "192.168.1.2", 1234, "192.168.1.1", 4321);
    expect_valid(":1234:192.168.1.1:4321", "", 1234, "192.168.1.1", 4321);
    expect_valid("1234:[2000::1]:4321", "", 1234, "2000::1", 4321);
    expect_valid("[2001::1]:1234:[2000::1]:4321",
                 "2001::1", 1234, "2000::1", 4321);

    /* --- Go mapping_test.go invalid vectors (verbatim) --- */
    expect_invalid("a", "Malformed mapping spec");
    expect_invalid("1234:a", "Malformed mapping spec");
    expect_invalid("0", "Ports must not be zero");
    expect_invalid("1234:192.168.1.1:a", "Malformed mapping spec");

    /* --- edge cases from mapping.go semantics --- */
    expect_invalid("", "Malformed mapping spec");
    expect_invalid("1234:0", "Ports must not be zero");
    expect_invalid("0:1234", "Ports must not be zero");
    expect_invalid("1234:", "Malformed mapping spec");
    expect_invalid(" 1234", "Malformed mapping spec");
    expect_invalid("1234 ", "Malformed mapping spec");
    /* strconv.Atoi accepts a sign and has no port-range check */
    expect_valid("-1", "", -1, "", -1);
    expect_valid("+1234", "", 1234, "", 1234);
    expect_valid("65536", "", 65536, "", 65536);
    expect_valid("9223372036854775807", "", 9223372036854775807LL,
                 "", 9223372036854775807LL);
    expect_valid("-9223372036854775808", "",
                 -9223372036854775807LL - 1LL, "",
                 -9223372036854775807LL - 1LL);
    expect_invalid("9223372036854775808", "Malformed mapping spec");
    expect_invalid("99999999999999999999", "Malformed mapping spec");
    /* >4 tokens, no brackets: reverse-walk takes plain labels */
    expect_valid("1:2:3:4:5", "2", 3, "4", 5);
    /* bracketed v6 both sides with extra leading tokens is malformed in
     * Go only when the port token is not numeric; here a plain 6-token
     * bracketed form parses exactly as in Go */
    expect_valid("[2001::1]:1234:[2000::1]:4321",
                 "2001::1", 1234, "2000::1", 4321);

    /* --- go_parse_ip spot checks (shared CLI helper) --- */
    {
        int kind = ADDR_NONE;
        uint32_t v4 = 0;
        uint8_t v6[16];
        CHECK(go_parse_ip("192.168.1.1", &kind, &v4, v6) == 1 &&
              kind == ADDR_V4 && v4 == 0xC0A80101u, "parse ipv4");
        CHECK(go_parse_ip("2000::1", &kind, &v4, v6) == 1 &&
              kind == ADDR_V6 && v6[0] == 0x20 && v6[15] == 1,
              "parse ipv6");
        CHECK(go_parse_ip("999.1.1.1", &kind, &v4, v6) == 0,
              "reject ipv4 octet >255");
        CHECK(go_parse_ip("010.0.0.1", &kind, &v4, v6) == 0,
              "reject ipv4 leading zero");
        CHECK(go_parse_ip("hello", &kind, &v4, v6) == 0, "reject garbage");
        CHECK(go_parse_ip("", &kind, &v4, v6) == 0, "reject empty");
    }

    printf("mapping_checks=%d mapping_fails=%d\n", checks, fails);
    return fails != 0;
}
