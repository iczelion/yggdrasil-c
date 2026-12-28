/* genkeys-c — C port of cmd/genkeys (yggdrasil-go).
 *
 * Generates Ed25519 key pairs until killed and prints each new
 * "better" key, where better means a lexicographically smaller
 * public key (which tends to yield a higher-compressing NodeID).
 * Output format mirrors the Go tool exactly:
 *
 *   Threads: N
 *   ----- <elapsed> --- <total> keys tried
 *   Priv: <128 hex>
 *   Pub: <64 hex>
 *   IP: <node address>
 *
 * Like the Go tool, arguments are ignored and the process only
 * stops on SIGINT/SIGTERM.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ironwood/iw_crypto.h"
#include "ironwood/iw_platform.h"
#include "yggdrasil/addr.h"

#if defined(_WIN32)
#include <windows.h>
#else
#include <unistd.h>
#endif

typedef struct genkeys_state {
    iw_mutex *lock;
    uint8_t best_pub[32];
    int have_best;
    uint64_t total_keys;
    uint64_t start_ns;
} genkeys_state;

static int pub_better(const uint8_t old_pub[32], const uint8_t new_pub[32])
{
    int i;
    for (i = 0; i < 32; i++) {
        if (new_pub[i] < old_pub[i])
            return 1;
        if (new_pub[i] > old_pub[i])
            return 0;
    }
    return 0;
}

/* Go time.Duration.String() for a non-negative nanosecond count. */
static void format_duration(char *out, size_t cap, uint64_t ns)
{
    uint64_t h;
    if (ns == 0) {
        snprintf(out, cap, "0s");
        return;
    }
    h = ns / 3600000000000ull;
    uint64_t m = (ns / 60000000000ull) % 60;
    uint64_t s = (ns / 1000000000ull) % 60;
    uint64_t frac = ns % 1000000000ull;
    char fbuf[16];

    if (h > 0) {
        snprintf(out, cap, "%lluh%llum%llu", (unsigned long long)h,
                 (unsigned long long)m, (unsigned long long)s);
        if (frac != 0) {
            snprintf(fbuf, sizeof fbuf, "%09llu", (unsigned long long)frac);
            while (fbuf[strlen(fbuf) - 1] == '0')
                fbuf[strlen(fbuf) - 1] = '\0';
            strncat(out, ".", cap - strlen(out) - 1);
            strncat(out, fbuf, cap - strlen(out) - 1);
        }
        strncat(out, "s", cap - strlen(out) - 1);
        return;
    }
    if (m > 0) {
        snprintf(out, cap, "%llum%llu", (unsigned long long)m,
                 (unsigned long long)s);
        if (frac != 0) {
            snprintf(fbuf, sizeof fbuf, "%09llu", (unsigned long long)frac);
            while (fbuf[strlen(fbuf) - 1] == '0')
                fbuf[strlen(fbuf) - 1] = '\0';
            strncat(out, ".", cap - strlen(out) - 1);
            strncat(out, fbuf, cap - strlen(out) - 1);
        }
        strncat(out, "s", cap - strlen(out) - 1);
        return;
    }
    if (s > 0) {
        snprintf(out, cap, "%llu", (unsigned long long)s);
        if (frac != 0) {
            snprintf(fbuf, sizeof fbuf, "%09llu", (unsigned long long)frac);
            while (fbuf[strlen(fbuf) - 1] == '0')
                fbuf[strlen(fbuf) - 1] = '\0';
            strncat(out, ".", cap - strlen(out) - 1);
            strncat(out, fbuf, cap - strlen(out) - 1);
        }
        strncat(out, "s", cap - strlen(out) - 1);
        return;
    }
    /* Sub-second: largest unit that keeps a nonzero integer part. */
    if (ns >= 1000000) {
        uint64_t v = ns / 1000000, f = (ns % 1000000) * 1000ull;
        if (f != 0) {
            snprintf(fbuf, sizeof fbuf, "%09llu", (unsigned long long)f);
            while (fbuf[strlen(fbuf) - 1] == '0')
                fbuf[strlen(fbuf) - 1] = '\0';
            snprintf(out, cap, "%llu.%sms", (unsigned long long)v, fbuf);
        } else {
            snprintf(out, cap, "%llums", (unsigned long long)v);
        }
        return;
    }
    if (ns >= 1000) {
        uint64_t v = ns / 1000, f = (ns % 1000) * 1000000ull;
        if (f != 0) {
            snprintf(fbuf, sizeof fbuf, "%09llu", (unsigned long long)f);
            while (fbuf[strlen(fbuf) - 1] == '0')
                fbuf[strlen(fbuf) - 1] = '\0';
            /* Go prints µs (U+00B5 MICRO SIGN, UTF-8 c2 b5). */
            snprintf(out, cap, "%llu.%s\xc2\xb5s", (unsigned long long)v, fbuf);
        } else {
            snprintf(out, cap, "%llu\xc2\xb5s", (unsigned long long)v);
        }
        return;
    }
    snprintf(out, cap, "%lluns", (unsigned long long)ns);
}

static void hex_encode(const uint8_t *in, size_t len, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < len; i++) {
        out[2 * i] = digits[in[i] >> 4];
        out[2 * i + 1] = digits[in[i] & 15];
    }
    out[2 * len] = '\0';
}

static void *worker_main(void *arg)
{
    genkeys_state *st = (genkeys_state *)arg;
    uint8_t best[32];
    uint64_t count = 0;

    memset(best, 0xff, sizeof best);
    for (;;) {
        iw_crypto crypto;
        uint8_t seed[32];
        char priv_hex[129], pub_hex[65], dur[64], ip_text[46];
        uint8_t addr[YGG_ADDR_SIZE];

        iw_random_bytes(seed, sizeof seed);
        if (iw_crypto_from_seed(&crypto, seed) != 0)
            continue;
        count++;
        if (!pub_better(best, crypto.publicKey.b))
            continue;
        memcpy(best, crypto.publicKey.b, sizeof best);
        iw_mutex_lock(st->lock);
        if (!st->have_best || pub_better(st->best_pub, best)) {
            st->have_best = 1;
            st->total_keys += count;
            memcpy(st->best_pub, best, sizeof st->best_pub);
            format_duration(dur, sizeof dur,
                            iw_now_ns() - st->start_ns);
            hex_encode(crypto.privateKey.b, 64, priv_hex);
            hex_encode(crypto.publicKey.b, 32, pub_hex);
            ygg_addr_for_key(crypto.publicKey.b, addr);
            ygg_addr_format(addr, ip_text);
            printf("----- %s --- %llu keys tried\n", dur,
                   (unsigned long long)st->total_keys);
            printf("Priv: %s\n", priv_hex);
            printf("Pub: %s\n", pub_hex);
            printf("IP: %s\n", ip_text);
            fflush(stdout);
        }
        count = 0;
        iw_mutex_unlock(st->lock);
    }
    return NULL;
}

static unsigned cpu_count(void)
{
#if defined(_WIN32)
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return si.dwNumberOfProcessors > 0 ? si.dwNumberOfProcessors : 1;
#else
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (unsigned)n : 1;
#endif
}

int main(int argc, char **argv)
{
    genkeys_state st;
    unsigned threads, i;

    (void)argc;
    (void)argv;
    memset(&st, 0, sizeof st);
    st.lock = iw_mutex_create();
    if (st.lock == NULL)
        return 1;
    threads = cpu_count();
    if (threads == 0)
        threads = 1;
    printf("Threads: %u\n", threads);
    fflush(stdout);
    st.start_ns = iw_now_ns();
    for (i = 0; i < threads; i++) {
        if (iw_thread_create(worker_main, &st) == NULL) {
            fprintf(stderr, "failed to start worker thread\n");
            return 1;
        }
    }
    for (;;)
        iw_sleep_ms(3600000);
    return 0;
}
