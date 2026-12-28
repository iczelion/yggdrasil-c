/* yggdrasil-c TAP backend tests: pure Ethernet frame helpers. */
#include "yggdrasil/tuntap.h"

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

int main(void)
{
    uint8_t dst[6] = {0x00u, 0xffu, 0x6du, 0x04u, 0x5du, 0xc9u};
    uint8_t src[6] = {0x00u, 0xffu, 0x6du, 0x04u, 0x5du, 0xc9u};
    uint8_t payload[64];
    uint8_t frame[128];
    uint8_t small[16];
    size_t written = 0;
    size_t offset = 0;
    uint16_t ethertype = 0;
    size_t i;

    for (i = 0; i < sizeof payload; i++)
        payload[i] = (uint8_t)(i * 7u + 3u);

    CHECK(ygg_tuntap_wrap_ethernet(frame, sizeof frame, dst, src, payload,
                                   sizeof payload, &written) == 0,
          "wrap ok");
    CHECK(written == 14u + sizeof payload, "wrap length");
    CHECK(memcmp(frame, dst, 6) == 0, "dst mac");
    CHECK(memcmp(frame + 6, src, 6) == 0, "src mac");
    CHECK(frame[12] == 0x86u && frame[13] == 0xDDu, "ethertype 86dd");
    CHECK(memcmp(frame + 14, payload, sizeof payload) == 0, "payload kept");

    CHECK(ygg_tuntap_unwrap_ethernet(frame, written, &ethertype, &offset) == 0,
          "unwrap ok");
    CHECK(ethertype == 0x86DDu, "unwrapped ethertype");
    CHECK(offset == 14u, "payload offset");

    CHECK(ygg_tuntap_unwrap_ethernet(small, 13u, &ethertype, &offset) != 0,
          "short frame rejected");
    CHECK(ygg_tuntap_unwrap_ethernet(NULL, 64u, &ethertype, &offset) != 0,
          "null frame rejected");
    CHECK(ygg_tuntap_wrap_ethernet(small, sizeof small, dst, src, payload,
                                   sizeof payload, &written) != 0,
          "small capacity rejected");
    CHECK(ygg_tuntap_wrap_ethernet(frame, sizeof frame, dst, src, payload, 0,
                                   &written) != 0,
          "empty payload rejected");

    {
        uint8_t addr[16] = {0};
        char err[64];
        err[0] = '\0';
        CHECK(ygg_tuntap_configure(NULL, addr, NULL, err, sizeof err) != 0,
              "configure with null tuntap rejected");
        CHECK(ygg_tuntap_configure(NULL, NULL, NULL, NULL, 0) != 0,
              "configure null args rejected");
    }

    printf("tuntap_checks=%d tuntap_fails=%d\n", checks, fails);
    return fails == 0 ? 0 : 1;
}
