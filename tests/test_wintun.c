/* yggdrasil-c: unit tests for the wintun backend helpers (Я-2.9 TUN,
 * wintun.dll for Windows 7+). The device functions are Windows-only and
 * exercised by the live test on a Windows 7 machine; everything here is
 * platform-independent. */
#include "yggdrasil/wintun.h"
#include "yggdrasil/addr.h"

#include <stdio.h>
#include <string.h>

static int failures;

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);            \
            failures++;                                                       \
        }                                                                     \
    } while (0)

static void test_normalize_ifname(void)
{
    char out[64];
    /* defaults and "auto" -> "Yggdrasil" (Go 0.5.16 DefaultIfName) */
    CHECK(ygg_wintun_normalize_ifname(NULL, out, sizeof out) == 1);
    CHECK(strcmp(out, "Yggdrasil") == 0);
    CHECK(ygg_wintun_normalize_ifname("", out, sizeof out) == 1);
    CHECK(strcmp(out, "Yggdrasil") == 0);
    CHECK(ygg_wintun_normalize_ifname("auto", out, sizeof out) == 1);
    CHECK(strcmp(out, "Yggdrasil") == 0);
    /* disabled TUN (Go parity) */
    CHECK(ygg_wintun_normalize_ifname("none", out, sizeof out) == 0);
    CHECK(ygg_wintun_normalize_ifname("dummy", out, sizeof out) == 0);
    /* explicit names pass through */
    CHECK(ygg_wintun_normalize_ifname("MyTap", out, sizeof out) == 1);
    CHECK(strcmp(out, "MyTap") == 0);
    /* buffer too small / null output */
    CHECK(ygg_wintun_normalize_ifname("auto", out, 4) == -1);
    CHECK(ygg_wintun_normalize_ifname("Yggdrasil", NULL, 10) == -1);
    CHECK(ygg_wintun_normalize_ifname("VeryLongInterfaceName1234567890",
                                      out, 8) == -1);
}

static void test_clamp_mtu(void)
{
    /* Go 0.5.16 Windows defaults: DefaultIfMTU = MaximumIfMTU = 65535 */
    CHECK(ygg_wintun_clamp_mtu(0) == 65535u);
    CHECK(ygg_wintun_clamp_mtu(1) == 1280u);      /* minimum 1280 */
    CHECK(ygg_wintun_clamp_mtu(1279) == 1280u);
    CHECK(ygg_wintun_clamp_mtu(1280) == 1280u);
    CHECK(ygg_wintun_clamp_mtu(1500) == 1500u);
    CHECK(ygg_wintun_clamp_mtu(65535) == 65535u);
    CHECK(ygg_wintun_clamp_mtu(65536) == 65535u); /* maximum 65535 */
    CHECK(ygg_wintun_clamp_mtu(1u << 20) == 65535u);
}

static void test_format_address(void)
{
    uint8_t addr[16];
    char out[64];
    /* yggdrasil-go 0.5.16 assigns address/7 on Windows (covers 200::/8
     * addresses and 300::/8 subnets in one on-link prefix) */
    CHECK(ygg_addr_parse("201:5c3a:ebd2:16ba:6e8f:8136:f594:88e6", addr) == 1);
    CHECK(ygg_wintun_format_address(addr, 7, out, sizeof out) == 0);
    CHECK(strcmp(out, "201:5c3a:ebd2:16ba:6e8f:8136:f594:88e6/7") == 0);
    /* subnet-side address also formats (300::/8 is inside the /7) */
    CHECK(ygg_addr_parse("301:5c3a:ebd2:16ba::1", addr) == 1);
    CHECK(ygg_wintun_format_address(addr, 7, out, sizeof out) == 0);
    CHECK(strcmp(out, "301:5c3a:ebd2:16ba::1/7") == 0);
    /* prefix 64 as used by the TAP backend still formats */
    CHECK(ygg_wintun_format_address(addr, 64, out, sizeof out) == 0);
    CHECK(strcmp(out, "301:5c3a:ebd2:16ba::1/64") == 0);
    /* errors */
    CHECK(ygg_wintun_format_address(addr, 7, out, 8) == -1);
    CHECK(ygg_wintun_format_address(NULL, 7, out, sizeof out) == -1);
    CHECK(ygg_wintun_format_address(addr, 129, out, sizeof out) == -1);
    CHECK(ygg_wintun_format_address(addr, 7, NULL, 10) == -1);
}

static void test_requested_guid(void)
{
    /* {8f59971a-7872-4aa6-b2eb-061fc4e9d0a7} — the fixed GUID requested
     * by yggdrasil-go 0.5.16 tun_windows.go (GUID struct layout) */
    static const uint8_t expect[16] = {
        0x1a, 0x97, 0x59, 0x8f, 0x72, 0x78, 0xa6, 0x4a,
        0xb2, 0xeb, 0x06, 0x1f, 0xc4, 0xe9, 0xd0, 0xa7};
    uint8_t guid[16];
    ygg_wintun_requested_guid(guid);
    CHECK(memcmp(guid, expect, sizeof expect) == 0);
}

static void test_profile_name_matches(void)
{
    /* NLA profile hygiene: which NetworkList profile names belong to the
     * adapter "Yggdrasil" (Windows 7 wintun numbering bug, DEV-PC) */
    CHECK(ygg_wintun_profile_name_matches("Yggdrasil", "Yggdrasil") == 1);
    CHECK(ygg_wintun_profile_name_matches("Yggdrasil", "Yggdrasil 2") == 1);
    CHECK(ygg_wintun_profile_name_matches("Yggdrasil", "Yggdrasil  18") == 1);
    CHECK(ygg_wintun_profile_name_matches("Yggdrasil", "Yggdrasil 13") == 1);
    CHECK(ygg_wintun_profile_name_matches("Yggdrasil", "Yggdrasil (8)") == 1);
    CHECK(ygg_wintun_profile_name_matches("Yggdrasil", "yggdrasil") == 1);
    CHECK(ygg_wintun_profile_name_matches("Yggdrasil", "YGGDRASIL 2") == 1);
    /* everything else is left alone (LAN profiles, other names) */
    CHECK(ygg_wintun_profile_name_matches("Yggdrasil", "Сеть") == 0);
    CHECK(ygg_wintun_profile_name_matches("Yggdrasil", "Сеть  2") == 0);
    CHECK(ygg_wintun_profile_name_matches("Yggdrasil", "YggdrasilX") == 0);
    CHECK(ygg_wintun_profile_name_matches("Yggdrasil", "Yggdrasil2") == 0);
    CHECK(ygg_wintun_profile_name_matches("Yggdrasil", "Yggdrasil 2a") == 0);
    CHECK(ygg_wintun_profile_name_matches("Yggdrasil", "YggdrasilHome") == 0);
    CHECK(ygg_wintun_profile_name_matches("Yggdrasil", "") == 0);
    CHECK(ygg_wintun_profile_name_matches("Yggdrasil", "Yggdrasil ") == 0);
    /* custom interface names work the same way */
    CHECK(ygg_wintun_profile_name_matches("MyTap", "MyTap") == 1);
    CHECK(ygg_wintun_profile_name_matches("MyTap", "MyTap 3") == 1);
    CHECK(ygg_wintun_profile_name_matches("MyTap", "Yggdrasil 3") == 0);
    /* invalid arguments */
    CHECK(ygg_wintun_profile_name_matches(NULL, "Yggdrasil") == 0);
    CHECK(ygg_wintun_profile_name_matches("Yggdrasil", NULL) == 0);
    CHECK(ygg_wintun_profile_name_matches("", "Yggdrasil") == 0);
    CHECK(ygg_wintun_profile_name_matches("", "") == 0);
}

static void test_availability_probe(void)
{
    /* On this build host the probe must answer deterministically: 0 on
     * non-Windows, 0 or 1 on Windows depending on wintun.dll presence. */
    int available = ygg_wintun_available();
    CHECK(available == 0 || available == 1);
#ifndef _WIN32
    CHECK(available == 0);
#endif
}

int main(void)
{
    test_normalize_ifname();
    test_clamp_mtu();
    test_format_address();
    test_requested_guid();
    test_profile_name_matches();
    test_availability_probe();
    if (failures == 0) {
        printf("test_ygg_wintun: all checks passed\n");
        return 0;
    }
    printf("test_ygg_wintun: %d check(s) FAILED\n", failures);
    return 1;
}
