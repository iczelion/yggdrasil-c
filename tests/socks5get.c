/* socks5get: minimal SOCKS5 CONNECT client (no auth) for the multi-hop
 * SOCKS5 live test (contract item C6).
 *
 * Connects to a SOCKS5 proxy (the C node's -socks endpoint) at HOST:PORT,
 * requests a CONNECT to the IPv6 literal TARGET6 on TCPPORT, and prints
 * the first bytes received from the target (e.g. an SSH banner).
 *
 * usage: socks5get HOST PORT TARGET6 TCPPORT
 * exit:  0 banner read, 1 connect/protocol failure, 2 usage/parse error
 *
 * build (from the repo root, mingw on Windows XP):
 *   gcc -O1 -w -I include -o socks5get.exe tests\socks5get.c src\ygg\addr.c -lws2_32
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include "yggdrasil/addr.h"

static int readn(SOCKET s, unsigned char *b, int n)
{
    int got = 0;
    while (got < n) {
        int r = recv(s, (char *)b + got, n - got, 0);
        if (r <= 0) return -1;
        got += r;
    }
    return 0;
}

int main(int argc, char **argv)
{
    WSADATA wsa;
    SOCKET s;
    struct sockaddr_in sa;
    unsigned char req[64], tgt[16], buf[256];
    int port, tport, i;
    DWORD tmo = 8000;
    if (argc != 5) {
        fprintf(stderr, "usage: socks5get HOST PORT TARGET6 TCPPORT\n");
        return 2;
    }
    if (WSAStartup(MAKEWORD(2,2), &wsa) != 0) return 2;
    s = socket(AF_INET, SOCK_STREAM, 0);
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = inet_addr(argv[1]);
    port = atoi(argv[2]);
    sa.sin_port = htons((unsigned short)port);
    if (connect(s, (struct sockaddr *)&sa, sizeof sa) != 0) {
        printf("PROXY_CONNECT_FAIL\n"); return 1;
    }
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tmo, sizeof tmo);
    /* greeting: VER=5 NMETHODS=1 NOAUTH */
    req[0]=5; req[1]=1; req[2]=0;
    send(s, (const char *)req, 3, 0);
    if (readn(s, buf, 2) != 0 || buf[0] != 5) { printf("GREET_FAIL\n"); return 1; }
    if (buf[1] != 0) { printf("AUTH_FAIL\n"); return 1; }
    /* parse target IPv6 literal (ygg_addr_parse: no inet_pton on XP) */
    if (!ygg_addr_parse(argv[3], tgt)) { printf("TARGET_PARSE_FAIL\n"); return 2; }
    tport = atoi(argv[4]);
    req[0]=5; req[1]=1; req[2]=0; req[3]=4; /* ATYP=IPv6 */
    memcpy(req+4, tgt, 16);
    req[20]=(unsigned char)(tport>>8); req[21]=(unsigned char)(tport&255);
    send(s, (const char *)req, 22, 0);
    if (readn(s, buf, 4) != 0 || buf[1] != 0) {
        printf("CONNECT_FAIL rep=%d\n", buf[1]); return 1;
    }
    /* consume the bound address */
    if (buf[3]==1) { if (readn(s, buf, 6) != 0) return 1; }
    else if (buf[3]==4) { if (readn(s, buf, 18) != 0) return 1; }
    else { printf("BAD_ATYP\n"); return 1; }
    /* read the banner */
    {
        int n = recv(s, (char *)buf, sizeof buf - 1, 0);
        if (n <= 0) { printf("NO_BANNER\n"); return 1; }
        buf[n] = 0;
        for (i = 0; i < n; i++)
            if (buf[i] == '\r' || buf[i] == '\n') { buf[i] = 0; break; }
        printf("BANNER: %s\n", (char *)buf);
    }
    closesocket(s);
    WSACleanup();
    return 0;
}
