/* ironwood-c: CSPRNG backend for Windows (XP and later).
 * CryptGenRandom is exported by advapi32 since Windows XP - the lowest
 * common denominator we target. No other OS headers leak into this file. */
#if defined(_WIN32)

#include <windows.h>
#include <wincrypt.h>
#include <stddef.h>
#include <stdlib.h>

/* Signature must match TweetNaCl's extern declaration.
 * IW-01 (DIFF-MAP): fail-stop on CSPRNG failure (see POSIX backend);
 * never emit zero-filled key material. */
void randombytes(unsigned char *x, unsigned long long n)
{
    HCRYPTPROV h = 0;

    if (!CryptAcquireContextA(&h, NULL, NULL, PROV_RSA_FULL,
                              CRYPT_VERIFYCONTEXT))
        abort();
    while (n > 0) {
        DWORD chunk = (n > 0x40000000u) ? 0x40000000u : (DWORD)n;
        if (!CryptGenRandom(h, chunk, x)) {
            CryptReleaseContext(h, 0);
            abort();
        }
        x += chunk;
        n -= chunk;
    }
    CryptReleaseContext(h, 0);
}

#endif /* _WIN32 */
