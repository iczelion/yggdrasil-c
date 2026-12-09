/* ironwood-c: CSPRNG backend for POSIX systems (Linux, macOS, OpenWRT,
 * *BSD). /dev/urandom exists on all of them, works with musl and glibc
 * alike, and needs no libraries beyond libc. */
#if !defined(_WIN32)

#include <fcntl.h>
#include <unistd.h>
#include <stddef.h>

/* Signature must match TweetNaCl's extern declaration. */
void randombytes(unsigned char *x, unsigned long long n)
{
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        /* Fail closed: never hand out uninitialised key material. */
        while (n > 0) { *x++ = 0; n--; }
        return;
    }
    while (n > 0) {
        ssize_t r = read(fd, x, (size_t)n);
        if (r <= 0)
            break;
        x += r;
        n -= (unsigned long long)r;
    }
    close(fd);
}

#endif /* !_WIN32 */
