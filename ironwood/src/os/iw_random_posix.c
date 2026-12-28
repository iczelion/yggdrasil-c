/* ironwood-c: CSPRNG backend for POSIX systems (Linux, macOS, OpenWRT,
 * *BSD). /dev/urandom exists on all of them, works with musl and glibc
 * alike, and needs no libraries beyond libc. */
#if !defined(_WIN32)

#include <fcntl.h>
#include <unistd.h>
#include <stddef.h>
#include <stdlib.h>
#include <errno.h>

/* Signature must match TweetNaCl's extern declaration.
 * IW-01 (DIFF-MAP): Go's box.GenerateKey propagates a crypto/rand error.
 * TweetNaCl's void API cannot, so a CSPRNG failure is fail-stop (abort)
 * rather than zero-filled or partially uninitialised key material. */
void randombytes(unsigned char *x, unsigned long long n)
{
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0)
        abort();
    while (n > 0) {
        ssize_t r = read(fd, x, (size_t)n);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            close(fd);
            abort();
        }
        x += r;
        n -= (unsigned long long)r;
    }
    close(fd);
}

#endif /* !_WIN32 */
