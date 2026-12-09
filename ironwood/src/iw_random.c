/* ironwood-c: randombytes for TweetNaCl, backed by the Windows CSP.
 * CryptGenRandom exists since Windows XP (PROV_RSA_FULL, no keyset needed),
 * so this stays compatible with the XP x86 target. */
#include <windows.h>
#include <wincrypt.h>

#include <stddef.h>

void randombytes(unsigned char *x, unsigned long long n)
{
    HCRYPTPROV h = 0;

    if (!CryptAcquireContextA(&h, NULL, NULL, PROV_RSA_FULL,
                              CRYPT_VERIFYCONTEXT)) {
        /* Cannot fail open: zero the buffer so callers never see
         * uninitialized key material, then give up. */
        ZeroMemory(x, (SIZE_T)n);
        return;
    }
    while (n > 0) {
        DWORD chunk = (n > 0x40000000u) ? 0x40000000u : (DWORD)n;
        if (!CryptGenRandom(h, chunk, x)) {
            ZeroMemory(x, (SIZE_T)n);
            break;
        }
        x += chunk;
        n -= chunk;
    }
    CryptReleaseContext(h, 0);
}
