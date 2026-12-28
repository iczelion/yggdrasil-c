/* ironwood-c: deterministic mutation harness for the wire decoders.
 *
 * Mirrors Go's ironwood fuzz targets (network/fuzz_test.go):
 *   FuzzTrafficDecode, FuzzRouterAnnounceDecode, FuzzRouterSigResDecode,
 *   FuzzPathLookupDecode, FuzzPathNotifyDecode, FuzzPathBrokenDecode,
 *   FuzzBloomDecode, FuzzPeerHandlePacket (dispatch),
 *   FuzzAnnounceCheck, FuzzTrafficRoundtrip, FuzzAnnounceRoundtrip.
 * Two Go targets have no public C entry point and are NOT covered here:
 * FuzzSessionInitDecrypt (session_decrypt_init_packet is static and
 * needs a live sessionconn) and the notify check inside dispatch
 * (notify_check is static in iw_pathfinder.c). See DIFF-MAP IW-07.
 *
 * A crash (segfault/abort sanitizer report) is the failure signal, as
 * with Go's fuzzer panics; roundtrip instability exits with code 2 and
 * dumps the offending input. Runs are deterministic: same seed =>
 * same inputs, so failures replay exactly.
 *
 * Usage: test_fuzz [seed] [iters-per-target] [target]
 *   seed   decimal or 0x-hex, default 0x1f07f17
 *   target one of: all traffic announce sigres lookup notify broken
 *          bloom sigreq dispatch announcecheck roundtrip-traffic
 *          roundtrip-announce
 * Build/run: make -C ironwood fuzz
 * ASan/UBSan: make -C ironwood fuzz CFLAGS="-std=c23 -O1 -g -Wall -Wextra -fsanitize=address,undefined -Iinclude -Ivendor"
 */
#include "ironwood/iw_wiremsg.h"
#include "ironwood/iw_bloom.h"
#include "ironwood/iw_router.h"
#include "ironwood/iw_wire.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- deterministic PRNG (splitmix64) ---- */
static uint64_t rng_state;

static uint64_t rng_next(void)
{
    uint64_t z = (rng_state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static size_t rng_below(size_t n)
{
    return n == 0 ? 0 : (size_t)(rng_next() % n);
}

/* ---- mutator ---- */
#define FUZZ_MAX_LEN 4096u
static uint8_t fuzz_buf[FUZZ_MAX_LEN];
static uint8_t fuzz_work[FUZZ_MAX_LEN * 2];

/* One mutation step on fuzz_work (length *len_io). */
static void mutate(size_t *len_io)
{
    size_t len = *len_io;
    size_t op = rng_below(8);
    size_t i, n;

    switch (op) {
    case 0: /* flip 1-8 bits */
        if (len == 0)
            break;
        n = 1 + rng_below(8);
        for (i = 0; i < n; i++)
            fuzz_work[rng_below(len)] ^= (uint8_t)(1u << rng_below(8));
        break;
    case 1: /* overwrite 1-16 bytes with random values */
        if (len == 0)
            break;
        n = 1 + rng_below(16);
        for (i = 0; i < n; i++)
            fuzz_work[rng_below(len)] = (uint8_t)rng_next();
        break;
    case 2: /* truncate */
        if (len > 0)
            len = rng_below(len + 1);
        break;
    case 3: /* extend with random bytes */
        n = rng_below(64);
        if (len + n > FUZZ_MAX_LEN)
            n = FUZZ_MAX_LEN > len ? FUZZ_MAX_LEN - len : 0;
        for (i = 0; i < n; i++)
            fuzz_work[len + i] = (uint8_t)rng_next();
        len += n;
        break;
    case 4: /* copy a slice over another position (splice) */
        if (len < 2)
            break;
        {
            size_t src = rng_below(len);
            size_t dst = rng_below(len);
            n = 1 + rng_below(len - src < 32 ? len - src : 32);
            memmove(fuzz_work + dst, fuzz_work + src, n);
        }
        break;
    case 5: /* fill a run with a constant */
        if (len == 0)
            break;
        {
            static const uint8_t constants[] = {0x00, 0xff, 0xab, 0x01};
            uint8_t c = constants[rng_below(4)];
            size_t at = rng_below(len);
            n = 1 + rng_below(32);
            if (at + n > len)
                n = len - at;
            memset(fuzz_work + at, c, n);
        }
        break;
    case 6: /* arithmetic tweak on a few bytes */
        if (len == 0)
            break;
        n = 1 + rng_below(4);
        for (i = 0; i < n; i++) {
            size_t at = rng_below(len);
            fuzz_work[at] = (uint8_t)(fuzz_work[at] +
                                      (int)(rng_next() % 33) - 16);
        }
        break;
    default: /* fresh random buffer */
        len = rng_below(320);
        for (i = 0; i < len; i++)
            fuzz_work[i] = (uint8_t)rng_next();
        break;
    }
    *len_io = len;
}

/* Seed one target run: copy seed, apply 1-4 mutations. */
static size_t next_input(const uint8_t *seed, size_t seed_len)
{
    size_t len = seed_len;
    int steps = 1 + (int)rng_below(4);
    int s;
    memcpy(fuzz_work, seed, seed_len);
    for (s = 0; s < steps; s++)
        mutate(&len);
    return len;
}

/* ---- Go seed corpora (network/fuzz_test.go) ---- */
static size_t make_traffic_seed(uint8_t *out)
{
    size_t n = 0;
    memset(out + n, 0, 1); n++;             /* path terminator */
    memset(out + n, 0, 1); n++;             /* from terminator */
    memset(out + n, 0xab, 32); n += 32;     /* source */
    memset(out + n, 0xcd, 32); n += 32;     /* dest */
    out[n++] = 0;                           /* uvarint watermark */
    return n;
}

static size_t make_announce_seed(uint8_t *out)
{
    size_t n = 0;
    memset(out + n, 0x01, 32); n += 32;     /* key */
    memset(out + n, 0x02, 32); n += 32;     /* parent */
    out[n++] = 1;                           /* seq uvarint */
    out[n++] = 1;                           /* nonce uvarint */
    out[n++] = 0;                           /* port uvarint */
    memset(out + n, 0x03, 64); n += 64;     /* psig */
    memset(out + n, 0x04, 64); n += 64;     /* sig */
    return n;
}

static void dump_hex(const char *label, const uint8_t *data, size_t len)
{
    size_t i;
    fprintf(stderr, "%s (%zu bytes): ", label, len);
    for (i = 0; i < len; i++)
        fprintf(stderr, "%02x", data[i]);
    fprintf(stderr, "\n");
}

/* ---- targets ---- */
static uint64_t run_decode(const char *name, const uint8_t *seed,
                           size_t seed_len, size_t iters)
{
    uint64_t ok = 0;
    size_t it;
    for (it = 0; it < iters; it++) {
        size_t len = next_input(seed, seed_len);
        const uint8_t *data = fuzz_work;
        iw_error err = IW_ERR_UNDEFINED;
        if (strcmp(name, "traffic") == 0) {
            iw_traffic m;
            memset(&m, 0, sizeof m);
            err = iw_traffic_decode(&m, data, len);
            iw_traffic_free(&m);
        } else if (strcmp(name, "announce") == 0) {
            iw_announce m;
            memset(&m, 0, sizeof m);
            err = iw_announce_decode(&m, data, len);
        } else if (strcmp(name, "sigres") == 0) {
            iw_sig_res m;
            memset(&m, 0, sizeof m);
            err = iw_sig_res_decode(&m, data, len);
        } else if (strcmp(name, "sigreq") == 0) {
            iw_sig_req m;
            memset(&m, 0, sizeof m);
            err = iw_sig_req_decode(&m, data, len);
        } else if (strcmp(name, "lookup") == 0) {
            iw_path_lookup m;
            memset(&m, 0, sizeof m);
            err = iw_lookup_decode(&m, data, len);
            iw_lookup_free(&m);
        } else if (strcmp(name, "notify") == 0) {
            iw_path_notify m;
            memset(&m, 0, sizeof m);
            err = iw_notify_decode(&m, data, len);
            iw_notify_free(&m);
        } else if (strcmp(name, "broken") == 0) {
            iw_path_broken m;
            memset(&m, 0, sizeof m);
            err = iw_broken_decode(&m, data, len);
            iw_broken_free(&m);
        } else if (strcmp(name, "bloom") == 0) {
            iw_bloom m;
            memset(&m, 0, sizeof m);
            err = iw_bloom_decode(&m, data, len);
        } else {
            fprintf(stderr, "unknown decode target %s\n", name);
            exit(2);
        }
        if (err == IW_ERR_UNDEFINED)
            ok++;
    }
    printf("%-16s iters=%zu decode_ok=%llu\n", name, iters,
           (unsigned long long)ok);
    return ok;
}

/* FuzzPeerHandlePacket dispatch (Go): first byte is the wire type. */
static uint64_t run_dispatch(size_t iters)
{
    static const uint8_t seeds[][1] = {{0}};
    uint64_t ok = 0;
    size_t it;
    /* Base material: valid announce/traffic bodies behind type bytes. */
    uint8_t base[FUZZ_MAX_LEN];
    size_t base_len = 0;
    (void)seeds;
    {
        uint8_t body[FUZZ_MAX_LEN];
        size_t blen = make_announce_seed(body);
        base[base_len++] = IW_WT_ANNOUNCE;
        memcpy(base + base_len, body, blen);
        base_len += blen;
        blen = make_traffic_seed(body);
        base[base_len++] = IW_WT_TRAFFIC;
        memcpy(base + base_len, body, blen);
        base_len += blen;
    }
    for (it = 0; it < iters; it++) {
        size_t len = next_input(base, base_len);
        const uint8_t *body;
        iw_error err = IW_ERR_UNDEFINED;
        if (len == 0)
            continue;
        body = fuzz_work + 1;
        switch (fuzz_work[0]) {
        case IW_WT_DUMMY:
        case IW_WT_KEEPALIVE:
            break;
        case IW_WT_SIG_REQ: {
            iw_sig_req m;
            memset(&m, 0, sizeof m);
            err = iw_sig_req_decode(&m, body, len - 1);
            break;
        }
        case IW_WT_SIG_RES: {
            iw_sig_res m;
            memset(&m, 0, sizeof m);
            err = iw_sig_res_decode(&m, body, len - 1);
            break;
        }
        case IW_WT_ANNOUNCE: {
            iw_announce m;
            memset(&m, 0, sizeof m);
            err = iw_announce_decode(&m, body, len - 1);
            if (err == IW_ERR_UNDEFINED)
                (void)iw_announce_check(&m);
            break;
        }
        case IW_WT_BLOOM: {
            iw_bloom m;
            memset(&m, 0, sizeof m);
            err = iw_bloom_decode(&m, body, len - 1);
            break;
        }
        case IW_WT_PATH_LOOKUP: {
            iw_path_lookup m;
            memset(&m, 0, sizeof m);
            err = iw_lookup_decode(&m, body, len - 1);
            iw_lookup_free(&m);
            break;
        }
        case IW_WT_PATH_NOTIFY: {
            iw_path_notify m;
            memset(&m, 0, sizeof m);
            err = iw_notify_decode(&m, body, len - 1);
            iw_notify_free(&m);
            /* Go also calls pn.check(); C's notify_check is static. */
            break;
        }
        case IW_WT_PATH_BROKEN: {
            iw_path_broken m;
            memset(&m, 0, sizeof m);
            err = iw_broken_decode(&m, body, len - 1);
            iw_broken_free(&m);
            break;
        }
        case IW_WT_TRAFFIC: {
            iw_traffic m;
            memset(&m, 0, sizeof m);
            err = iw_traffic_decode(&m, body, len - 1);
            iw_traffic_free(&m);
            break;
        }
        default:
            break;
        }
        if (err == IW_ERR_UNDEFINED)
            ok++;
    }
    printf("%-16s iters=%zu decode_ok=%llu\n", "dispatch", iters,
           (unsigned long long)ok);
    return ok;
}

/* FuzzAnnounceCheck (Go): syntactically valid announce, key=parent
 * replaced by a fixed keypair, then check() (ed25519 verify path). */
static uint64_t run_announce_check(const uint8_t *seed, size_t seed_len,
                                   size_t iters)
{
    uint64_t decoded = 0, checked = 0;
    size_t it;
    for (it = 0; it < iters; it++) {
        size_t len = next_input(seed, seed_len);
        iw_announce m;
        memset(&m, 0, sizeof m);
        if (iw_announce_decode(&m, fuzz_work, len) != IW_ERR_UNDEFINED)
            continue;
        decoded++;
        memset(m.key, 0x01, 32);
        memset(m.parent, 0x01, 32);
        if (iw_announce_check(&m) != 0)
            checked++;
    }
    printf("%-16s iters=%zu decoded=%llu check_ok=%llu\n",
           "announcecheck", iters, (unsigned long long)decoded,
           (unsigned long long)checked);
    return decoded;
}

/* Roundtrip stability (Go FuzzTrafficRoundtrip/FuzzAnnounceRoundtrip):
 * decode -> encode -> decode -> encode must be byte-identical. */
static uint64_t run_roundtrip_traffic(const uint8_t *seed, size_t seed_len,
                                      size_t iters)
{
    uint64_t ok = 0;
    size_t it;
    for (it = 0; it < iters; it++) {
        size_t len = next_input(seed, seed_len);
        size_t in_len = len;
        iw_traffic first, second;
        uint8_t out1[FUZZ_MAX_LEN], out2[FUZZ_MAX_LEN];
        size_t n1, n2;
        memcpy(fuzz_buf, fuzz_work, len);
        memset(&first, 0, sizeof first);
        if (iw_traffic_decode(&first, fuzz_buf, len) != IW_ERR_UNDEFINED)
            continue;
        n1 = iw_traffic_encode(&first, out1);
        if (n1 == 0 || n1 > sizeof out1) {
            dump_hex("FAIL traffic encode size", fuzz_buf, in_len);
            exit(2);
        }
        memset(&second, 0, sizeof second);
        if (iw_traffic_decode(&second, out1, n1) != IW_ERR_UNDEFINED) {
            dump_hex("FAIL traffic re-decode input", fuzz_buf, in_len);
            dump_hex("FAIL traffic re-decode bytes", out1, n1);
            exit(2);
        }
        n2 = iw_traffic_encode(&second, out2);
        iw_traffic_free(&first);
        iw_traffic_free(&second);
        if (n2 != n1 || memcmp(out1, out2, n1) != 0) {
            dump_hex("FAIL traffic roundtrip first", out1, n1);
            dump_hex("FAIL traffic roundtrip second", out2, n2);
            exit(2);
        }
        ok++;
    }
    printf("%-16s iters=%zu roundtripped=%llu\n", "roundtrip-traffic",
           iters, (unsigned long long)ok);
    return ok;
}

static uint64_t run_roundtrip_announce(const uint8_t *seed, size_t seed_len,
                                       size_t iters)
{
    uint64_t ok = 0;
    size_t it;
    for (it = 0; it < iters; it++) {
        size_t len = next_input(seed, seed_len);
        size_t in_len = len;
        iw_announce first, second;
        uint8_t out1[FUZZ_MAX_LEN], out2[FUZZ_MAX_LEN];
        size_t n1, n2;
        memcpy(fuzz_buf, fuzz_work, len);
        memset(&first, 0, sizeof first);
        if (iw_announce_decode(&first, fuzz_buf, len) != IW_ERR_UNDEFINED)
            continue;
        n1 = iw_announce_encode(&first, out1);
        if (n1 == 0 || n1 > sizeof out1) {
            dump_hex("FAIL announce encode size", fuzz_buf, in_len);
            exit(2);
        }
        memset(&second, 0, sizeof second);
        if (iw_announce_decode(&second, out1, n1) != IW_ERR_UNDEFINED) {
            dump_hex("FAIL announce re-decode input", fuzz_buf, in_len);
            dump_hex("FAIL announce re-decode bytes", out1, n1);
            exit(2);
        }
        n2 = iw_announce_encode(&second, out2);
        if (n2 != n1 || memcmp(out1, out2, n1) != 0) {
            dump_hex("FAIL announce roundtrip first", out1, n1);
            dump_hex("FAIL announce roundtrip second", out2, n2);
            exit(2);
        }
        ok++;
    }
    printf("%-16s iters=%zu roundtripped=%llu\n", "roundtrip-announce",
           iters, (unsigned long long)ok);
    return ok;
}

int main(int argc, char **argv)
{
    uint64_t seed = 0x1f07f17ULL;
    size_t iters = 25000;
    const char *only = NULL;
    uint8_t traffic_seed[128], announce_seed[256], bloom_seed[512];
    size_t traffic_len, announce_len, bloom_len;
    iw_bloom b;

    if (argc > 1)
        seed = strtoull(argv[1], NULL, 0);
    if (argc > 2)
        iters = (size_t)strtoul(argv[2], NULL, 0);
    if (argc > 3)
        only = argv[3];
    rng_state = seed;

    traffic_len = make_traffic_seed(traffic_seed);
    announce_len = make_announce_seed(announce_seed);
    iw_bloom_init(&b);
    bloom_len = iw_bloom_encode(&b, bloom_seed);

    printf("test_fuzz seed=0x%llx iters-per-target=%zu target=%s\n",
           (unsigned long long)seed, iters, only != NULL ? only : "all");

#define WANT(name) (only == NULL || strcmp(only, name) == 0)
    if (WANT("traffic"))
        run_decode("traffic", traffic_seed, traffic_len, iters);
    if (WANT("announce"))
        run_decode("announce", announce_seed, announce_len, iters);
    if (WANT("sigres"))
        run_decode("sigres", announce_seed, announce_len, iters);
    if (WANT("sigreq"))
        run_decode("sigreq", announce_seed, announce_len, iters);
    if (WANT("lookup"))
        run_decode("lookup", traffic_seed, traffic_len, iters);
    if (WANT("notify"))
        run_decode("notify", traffic_seed, traffic_len, iters);
    if (WANT("broken"))
        run_decode("broken", traffic_seed, traffic_len, iters);
    if (WANT("bloom"))
        run_decode("bloom", bloom_seed, bloom_len, iters);
    if (WANT("dispatch"))
        run_dispatch(iters);
    if (WANT("announcecheck"))
        run_announce_check(announce_seed, announce_len, iters);
    if (WANT("roundtrip-traffic"))
        run_roundtrip_traffic(traffic_seed, traffic_len, iters);
    if (WANT("roundtrip-announce"))
        run_roundtrip_announce(announce_seed, announce_len, iters);
#undef WANT

    printf("test_fuzz: PASS\n");
    return 0;
}
