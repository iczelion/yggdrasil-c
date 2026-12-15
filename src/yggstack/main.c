/* yggstack-c: standalone YggStack-compatible gateway CLI.
 * SOCKS5 and TCP forwards live here, not in the yggdrasil-c node core. */
#include "yggstack/yggstack.h"
#include "yggstack/tcp_forward.h"
#include "yggdrasil/addr.h"
#include "yggdrasil/config.h"
#include "ironwood/iw_conn.h"
#include "ironwood/iw_types.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netdb.h>
#include <sys/socket.h>
#include <netinet/in.h>
#endif

#define CLI_MAX_FORWARDS 16u

typedef struct cli_forward {
    ygg_tcp_forward_spec spec;
} cli_forward;

static yggstack *g_stack;

static void request_stop(int signal_number)
{
    (void)signal_number;
    if (g_stack != NULL)
        yggstack_request_stop(g_stack);
}

static void print_usage(FILE *stream, const char *program)
{
    fprintf(stream,
        "Usage: %s [-useconffile FILE] [-socks IPv4:PORT]\n"
        "       %s -genconf [-json]\n"
        "       %s --help\n\n"
        "Run the C YggStack gateway: Yggdrasil node core plus the project\n"
        "IPv6/TCP stack and SOCKS5 proxy (no TUN/TAP).\n"
        "  -useconffile FILE   Yggdrasil 0.5.x NodeConfig (alias: --config)\n"
        "  -autoconf           ephemeral identity and defaults, no config file\n"
        "  -genconf            write a generated NodeConfig (HJSON; -json for JSON)\n"
        "  -socks IPv4:PORT    SOCKS5 listener (alias: --socks5-bind)\n"
        "  -remote-tcp P:HOST:PORT\n"
        "                      expose Yggdrasil TCP port P, relay to HOST:PORT\n"
        "  -local-tcp HOST:PORT:[YGG-IPv6]:P\n"
        "                      listen on HOST:PORT, relay to [YGG-IPv6]:P\n"
        "Static Peers and Listen accept standard Yggdrasil TCP URIs:\n"
        "  tcp://HOST:PORT[?key=HEX&priority=N&password=TEXT&maxbackoff=4m]\n"
        "The old #<64-hex-key> suffix remains a C-only pin extension.\n",
        program, program, program);
}

static int parse_port(const char *text, uint16_t *port_out)
{
    char *end = NULL;
    unsigned long value;
    if (text == NULL || *text == '\0' || port_out == NULL)
        return 0;
    value = strtoul(text, &end, 10);
    if (end == text || *end != '\0' || value > 65535u)
        return 0;
    *port_out = (uint16_t)value;
    return 1;
}

static int resolve_ipv4(const char *host, uint32_t *host_order_out)
{
    struct addrinfo hints;
    struct addrinfo *results = NULL;
    struct addrinfo *item;
    int result;
    if (host == NULL || host_order_out == NULL || *host == '\0')
        return 0;
    if (strcmp(host, "*") == 0 || strcmp(host, "0.0.0.0") == 0) {
        *host_order_out = 0;
        return 1;
    }
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    result = getaddrinfo(host, NULL, &hints, &results);
    if (result != 0)
        return 0;
    for (item = results; item != NULL; item = item->ai_next) {
        if (item->ai_family == AF_INET && item->ai_addr != NULL) {
            const struct sockaddr_in *address =
                (const struct sockaddr_in *)item->ai_addr;
            *host_order_out = ntohl(address->sin_addr.s_addr);
            freeaddrinfo(results);
            return 1;
        }
    }
    freeaddrinfo(results);
    return 0;
}

static int parse_host_port(const char *text, uint32_t *ipv4_out,
                           uint16_t *port_out)
{
    const char *colon;
    char host[256];
    size_t host_length;
    if (text == NULL)
        return 0;
    colon = strrchr(text, ':');
    if (colon == NULL || colon == text || colon[1] == '\0')
        return 0;
    host_length = (size_t)(colon - text);
    if (host_length >= sizeof host)
        return 0;
    memcpy(host, text, host_length);
    host[host_length] = '\0';
    return parse_port(colon + 1, port_out) && resolve_ipv4(host, ipv4_out);
}

/* Parse "HOST:PORT" limited to the first `length` bytes. */
static int parse_host_port_prefix(const char *text, size_t length,
                                  uint32_t *ipv4_out, uint16_t *port_out)
{
    char buffer[320];
    if (length == 0 || length >= sizeof buffer)
        return 0;
    memcpy(buffer, text, length);
    buffer[length] = '\0';
    return parse_host_port(buffer, ipv4_out, port_out);
}

/* -remote-tcp P:HOST:PORT (YggStack syntax). */
static int parse_remote_tcp(const char *text, ygg_tcp_forward_spec *spec)
{
    const char *colon = strchr(text, ':');
    char ygg_port_text[16];
    size_t length;
    if (colon == NULL || colon == text)
        return 0;
    length = (size_t)(colon - text);
    if (length >= sizeof ygg_port_text)
        return 0;
    memcpy(ygg_port_text, text, length);
    ygg_port_text[length] = '\0';
    memset(spec, 0, sizeof *spec);
    spec->remote = 1;
    return parse_port(ygg_port_text, &spec->ygg_port) &&
           spec->ygg_port != 0 &&
           parse_host_port(colon + 1, &spec->host_ipv4_host_order,
                           &spec->host_port);
}

/* -local-tcp HOST:PORT:[YGG-IPv6]:P (target brackets required). */
static int parse_local_tcp(const char *text, ygg_tcp_forward_spec *spec)
{
    const char *last_colon = strrchr(text, ':');
    const char *close_bracket;
    const char *open_bracket;
    char target[46];
    size_t target_length;
    if (last_colon == NULL || last_colon == text)
        return 0;
    close_bracket = last_colon - 1;
    if (*close_bracket != ']')
        return 0;
    open_bracket = close_bracket;
    while (open_bracket > text && *open_bracket != '[')
        open_bracket--;
    if (*open_bracket != '[' || open_bracket == text ||
        *(open_bracket - 1) != ':')
        return 0;
    target_length = (size_t)(close_bracket - open_bracket - 1);
    if (target_length == 0 || target_length >= sizeof target)
        return 0;
    memcpy(target, open_bracket + 1, target_length);
    target[target_length] = '\0';
    memset(spec, 0, sizeof *spec);
    spec->remote = 0;
    return parse_port(last_colon + 1, &spec->ygg_port) &&
           spec->ygg_port != 0 &&
           ygg_addr_parse(target, spec->ygg_target) &&
           parse_host_port_prefix(text, (size_t)(open_bracket - 1 - text),
                                  &spec->listen_ipv4_host_order,
                                  &spec->listen_port);
}

int main(int argc, char **argv)
{
    ygg_config config;
    ygg_config_error config_error;
    yggstack_error stack_error;
    const char *config_path = NULL;
    int genconf = 0, genconf_json = 0, autoconf = 0;
    int socks_enabled = 0;
    uint32_t socks_ipv4 = 0x7f000001u;
    uint16_t socks_port = 1080u;
    cli_forward forwards[CLI_MAX_FORWARDS];
    size_t forward_count = 0;
    char address_text[46];
    char public_key_hex[65];
    iw_addr public_key_address;
    int exit_code = 1;
    int i;

    memset(forwards, 0, sizeof forwards);
    if (iw_tcp_init() != 0) {
        fprintf(stderr, "could not initialize host TCP sockets\n");
        return 2;
    }
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(stdout, argv[0]);
            return 0;
        }
        if (strcmp(argv[i], "-json") == 0) {
            genconf_json = 1;
            continue;
        }
        if (strcmp(argv[i], "-genconf") == 0) {
            genconf = 1;
            continue;
        }
        if (strcmp(argv[i], "-autoconf") == 0) {
            autoconf = 1;
            continue;
        }
        if ((strcmp(argv[i], "-useconffile") == 0 ||
             strcmp(argv[i], "--config") == 0 ||
             strcmp(argv[i], "-c") == 0) && i + 1 < argc) {
            config_path = argv[++i];
            continue;
        }
        if ((strcmp(argv[i], "-socks") == 0 ||
             strcmp(argv[i], "--socks5-bind") == 0) && i + 1 < argc) {
            if (!parse_host_port(argv[++i], &socks_ipv4, &socks_port)) {
                fprintf(stderr, "invalid -socks value\n");
                return 2;
            }
            socks_enabled = 1;
            continue;
        }
        if (strcmp(argv[i], "-remote-tcp") == 0 && i + 1 < argc) {
            if (forward_count >= CLI_MAX_FORWARDS ||
                !parse_remote_tcp(argv[++i], &forwards[forward_count].spec)) {
                fprintf(stderr, "invalid -remote-tcp value "
                                "(expected P:HOST:PORT)\n");
                return 2;
            }
            forward_count++;
            continue;
        }
        if (strcmp(argv[i], "-local-tcp") == 0 && i + 1 < argc) {
            if (forward_count >= CLI_MAX_FORWARDS ||
                !parse_local_tcp(argv[++i], &forwards[forward_count].spec)) {
                fprintf(stderr, "invalid -local-tcp value "
                                "(expected HOST:PORT:[YGG-IPv6]:P)\n");
                return 2;
            }
            forward_count++;
            continue;
        }
        fprintf(stderr, "unknown or incomplete option: %s\n", argv[i]);
        print_usage(stderr, argv[0]);
        return 2;
    }

    ygg_config_init(&config);
    if (autoconf) {
        if (!ygg_config_init_defaults(&config, &config_error)) {
            fprintf(stderr, "config defaults failed: %s\n",
                    config_error.message);
            return 2;
        }
    } else if (config_path != NULL) {
        if (!ygg_config_load_file(config_path, &config, &config_error)) {
            fprintf(stderr, "config error %s: %s\n",
                    config_error.field, config_error.message);
            return 2;
        }
    } else if (!ygg_config_init_defaults(&config, &config_error)) {
        fprintf(stderr, "config defaults failed: %s\n", config_error.message);
        return 2;
    }

    if (genconf) {
        char *buffer = (char *)malloc(65536);
        size_t length = 0;
        int ok;
        if (buffer == NULL)
            return 2;
        ok = genconf_json ?
             ygg_config_format_json(&config, buffer, 65536, &length) :
             ygg_config_format_hjson(&config, buffer, 65536, &length);
        if (!ok) {
            fprintf(stderr, "could not format generated config\n");
            free(buffer);
            ygg_config_free(&config);
            return 2;
        }
        fwrite(buffer, 1, length, stdout);
        free(buffer);
        ygg_config_free(&config);
        return 0;
    }

    if (yggstack_create(&config, &g_stack, &stack_error) != YGGSTACK_OK) {
        fprintf(stderr, "config error %s: %s\n",
                stack_error.field, stack_error.message);
        goto cleanup;
    }
    if (socks_enabled)
        (void)yggstack_set_socks(g_stack, socks_ipv4, socks_port);
    for (i = 0; i < (int)forward_count; i++) {
        ygg_tcp_forward_spec *spec = &forwards[i].spec;
        yggstack_result result = spec->remote ?
            yggstack_add_remote_tcp(g_stack, spec->ygg_port,
                                    spec->host_ipv4_host_order,
                                    spec->host_port) :
            yggstack_add_local_tcp(g_stack, spec->listen_ipv4_host_order,
                                   spec->listen_port, spec->ygg_target,
                                   spec->ygg_port);
        if (result != YGGSTACK_OK) {
            fprintf(stderr, "could not register TCP forward %d\n", i);
            goto cleanup;
        }
    }
    if (yggstack_start(g_stack, &stack_error) != YGGSTACK_OK) {
        fprintf(stderr, "startup error %s: %s\n",
                stack_error.field, stack_error.message);
        goto cleanup;
    }

    ygg_addr_format(yggstack_address(g_stack), address_text);
    iw_pubkey_to_addr((const iw_pubkey *)yggstack_public_key(g_stack),
                      &public_key_address);
    iw_addr_hex(&public_key_address, public_key_hex);
    fprintf(stdout, "Yggdrasil C gateway address: %s\n", address_text);
    fprintf(stdout, "Ironwood public key: %s\n", public_key_hex);
    fprintf(stderr,
            "notice: TCP link handshake, Ironwood routing, encrypted sessions, "
            "and GroupPassword authentication are enabled\n");
    for (i = 0; i < (int)forward_count; i++) {
        ygg_tcp_forward_spec *spec = &forwards[i].spec;
        if (spec->remote) {
            fprintf(stdout,
                    "remote-tcp serving Yggdrasil TCP port %u -> "
                    "%u.%u.%u.%u:%u\n",
                    (unsigned)spec->ygg_port,
                    (unsigned)((spec->host_ipv4_host_order >> 24) & 255u),
                    (unsigned)((spec->host_ipv4_host_order >> 16) & 255u),
                    (unsigned)((spec->host_ipv4_host_order >> 8) & 255u),
                    (unsigned)(spec->host_ipv4_host_order & 255u),
                    (unsigned)spec->host_port);
        } else {
            char target_text[46];
            ygg_addr_format(spec->ygg_target, target_text);
            fprintf(stdout,
                    "local-tcp listening at %u.%u.%u.%u:%u -> [%s]:%u\n",
                    (unsigned)((spec->listen_ipv4_host_order >> 24) & 255u),
                    (unsigned)((spec->listen_ipv4_host_order >> 16) & 255u),
                    (unsigned)((spec->listen_ipv4_host_order >> 8) & 255u),
                    (unsigned)(spec->listen_ipv4_host_order & 255u),
                    (unsigned)yggstack_local_tcp_port(g_stack, (size_t)i),
                    target_text, (unsigned)spec->ygg_port);
        }
    }
    if (socks_enabled)
        fprintf(stdout, "SOCKS5 TCP listening at %u.%u.%u.%u:%u\n",
                (unsigned)((socks_ipv4 >> 24) & 255u),
                (unsigned)((socks_ipv4 >> 16) & 255u),
                (unsigned)((socks_ipv4 >> 8) & 255u),
                (unsigned)(socks_ipv4 & 255u),
                (unsigned)yggstack_socks_port(g_stack));
    if (config.peers.count == 0 && config.listen.count == 0)
        fprintf(stderr, "warning: no static network peers are configured\n");
    fprintf(stdout, "Press Ctrl+C to stop.\n");
    (void)fflush(stdout);
    (void)signal(SIGINT, request_stop);
#ifdef SIGTERM
    (void)signal(SIGTERM, request_stop);
#endif
    exit_code = 0;
    while (!yggstack_stopping(g_stack)) {
        if (yggstack_run_once(g_stack, 20u) != YGGSTACK_OK) {
            fprintf(stderr, "gateway event loop failed\n");
            exit_code = 1;
            break;
        }
    }

cleanup:
    if (g_stack != NULL) {
        yggstack_destroy(g_stack);
        g_stack = NULL;
    }
    ygg_config_free(&config);
    return exit_code;
}
