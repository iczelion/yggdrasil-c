/* yggstack-c: standalone YggStack-compatible gateway CLI.
 * SOCKS5 and TCP forwards live here, not in the yggdrasil-c node core. */
#include "yggstack/yggstack.h"
#include "yggstack/tcp_forward.h"
#include "yggstack/udp_forward.h"
#include "yggdrasil/addr.h"
#include "yggdrasil/config.h"
#include "yggdrasil/admin.h"
#include "yggdrasil/node.h"
#include "ironwood/iw_conn.h"
#include "ironwood/iw_types.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <netdb.h>
#include <sys/socket.h>
#include <netinet/in.h>
#endif

#define CLI_MAX_FORWARDS 16u

typedef struct cli_forward {
    ygg_tcp_forward_spec spec;
    ygg_udp_forward_spec uspec;
    int udp;
    size_t manager_index;
} cli_forward;

typedef struct local_parts {
    uint32_t listen_ipv4;
    uint16_t listen_port;
    uint8_t target[16];
    uint16_t target_port;
} local_parts;

static yggstack *g_stack;
static ygg_admin_server *g_admin;

static int yggstack_main_run(int argc, char **argv);
#ifdef _WIN32
static volatile LONG g_svc_stop_requested;
#endif

static void request_stop(int signal_number)
{
    fprintf(stderr,
            "yggstack-c: signal %d received, requesting graceful stop\n",
            (int)signal_number);
    (void)fflush(stderr);
    if (g_stack != NULL)
        yggstack_request_stop(g_stack);
}

/* Go's flag package treats -h, --h, -help and --help (optionally with
 * =value) identically: print defaults to stderr and exit 0. Mirror that. */
static int is_help_arg(const char *arg)
{
    const char *name;
    size_t len;
    if (arg == NULL || arg[0] != '-') {
        return 0;
    }
    name = arg + 1;
    if (name[0] == '-') {
        name++;
    }
    if (name[0] == '\0') {
        return 0;
    }
    len = strcspn(name, "=");
    return (len == 1 && name[0] == 'h') ||
           (len == 4 && memcmp(name, "help", 4) == 0);
}

static void print_usage(FILE *stream, const char *program)
{
    /* Byte-for-byte yggstack (Go) flag.PrintDefaults output. */
    fprintf(stream,
        "Usage of %s:\n"
        "  -address\n"
        "    \tuse in combination with either -useconf or -useconffile, outputs your IPv6 address\n"
        "  -autoconf\n"
        "    \tautomatic mode (dynamic IP, peer with IPv6 neighbors)\n"
        "  -exportkey\n"
        "    \tuse in combination with either -useconf or -useconffile, outputs your private key in PEM format\n"
        "  -genconf\n"
        "    \tprint a new config to stdout\n"
        "  -json\n"
        "    \tprint configuration from -genconf or -normaliseconf as JSON instead of HJSON\n"
        "  -local-tcp value\n"
        "    \tTCP ports to forward to the remote Yggdradil node, e.g. 22:[a:b:c:d]:22, 127.0.0.1:22:[a:b:c:d]:22\n"
        "  -local-udp value\n"
        "    \tUDP ports to forward to the remote Yggdrasil node, e.g. 22:[a:b:c:d]:2022, 127.0.0.1:[a:b:c:d]:22\n"
        "  -loglevel string\n"
        "    \tloglevel to enable (default \"info\")\n"
        "  -logto string\n"
        "    \tfile path to log to, \"syslog\" or \"stdout\" (default \"stdout\")\n"
        "  -nameserver string\n"
        "    \tthe Yggdrasil IPv6 address to use as a DNS server for SOCKS\n"
        "  -normaliseconf\n"
        "    \tuse in combination with either -useconf or -useconffile, outputs your configuration normalised\n"
        "  -publickey\n"
        "    \tuse in combination with either -useconf or -useconffile, outputs your public key\n"
        "  -remote-tcp value\n"
        "    \tTCP ports to expose to the network, e.g. 22, 2022:22, 22:192.168.1.1:2022\n"
        "  -remote-udp value\n"
        "    \tUDP ports to expose to the network, e.g. 22, 2022:22, 22:192.168.1.1:2022\n"
        "  -socks string\n"
        "    \taddress to listen on for SOCKS, i.e. :1080; or UNIX socket file path, i.e. /tmp/yggstack.sock\n"
        "  -subnet\n"
        "    \tuse in combination with either -useconf or -useconffile, outputs your IPv6 subnet\n"
        "  -useconf\n"
        "    \tread HJSON/JSON config from stdin\n"
        "  -useconffile string\n"
        "    \tread HJSON/JSON config from specified file path\n"
        "  -version\n"
        "    \tprints the version of this build\n",
        program);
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

/* -local-tcp/-local-udp HOST:PORT:TARGET:PORT. The target is a Yggdrasil
 * IPv6 literal, bracketed or bare (yggstack 1.0.7 form); the local side may
 * also be bracketed ([::1]:PORT). Parsing is unambiguous from both ends. */
static int parse_local_parts(const char *text, local_parts *out)
{
    const char *last_colon = strrchr(text, ':');
    const char *before_target;
    char target[46];
    char local[320];
    size_t target_length, local_length;
    if (last_colon == NULL || last_colon == text)
        return 0;
    memset(out, 0, sizeof *out);
    if (!parse_port(last_colon + 1, &out->target_port) || out->target_port == 0)
        return 0;
    before_target = last_colon; /* points at the ':' before the target port */
    if (before_target > text && *(before_target - 1) == ']') {
        /* bracketed target: ...:[YGG-IPv6]:PORT */
        const char *close_bracket = before_target - 1;
        const char *open_bracket = close_bracket;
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
        local_length = (size_t)(open_bracket - 1 - text);
    } else {
        /* bare target literal; local = HOST:PORT or [V6]:PORT from the left */
        const char *separator;
        if (*text == '[') {
            const char *close_bracket = strchr(text, ']');
            if (close_bracket == NULL || close_bracket[1] != ':')
                return 0;
            separator = close_bracket + 1;
        } else {
            separator = strchr(text, ':');
            if (separator == NULL || separator == text)
                return 0;
            separator = strchr(separator + 1, ':');
            if (separator == NULL)
                return 0;
        }
        if (separator + 1 >= before_target)
            return 0;
        local_length = (size_t)(separator - text);
        target_length = (size_t)(before_target - separator - 1);
        if (target_length == 0 || target_length >= sizeof target)
            return 0;
        memcpy(target, separator + 1, target_length);
        target[target_length] = '\0';
    }
    if (local_length == 0 || local_length >= sizeof local)
        return 0;
    memcpy(local, text, local_length);
    local[local_length] = '\0';
    return parse_host_port(local, &out->listen_ipv4, &out->listen_port) &&
           ygg_addr_parse(target, out->target);
}

/* [YGG-IPv6]:PORT or bare YGG-IPv6:PORT (yggstack -nameserver form). */
static int parse_ygg_endpoint(const char *text, uint8_t address[16],
                              uint16_t *port_out)
{
    char target[46];
    size_t length;
    if (*text == '[') {
        const char *close_bracket = strchr(text, ']');
        if (close_bracket == NULL || close_bracket[1] != ':')
            return 0;
        length = (size_t)(close_bracket - text - 1);
        if (length == 0 || length >= sizeof target)
            return 0;
        memcpy(target, text + 1, length);
        target[length] = '\0';
        return ygg_addr_parse(target, address) &&
               parse_port(close_bracket + 2, port_out) && *port_out != 0;
    }
    {
        const char *last_colon = strrchr(text, ':');
        if (last_colon == NULL || last_colon == text)
            return 0;
        length = (size_t)(last_colon - text);
        if (length == 0 || length >= sizeof target)
            return 0;
        memcpy(target, text, length);
        target[length] = '\0';
        return ygg_addr_parse(target, address) &&
               parse_port(last_colon + 1, port_out) && *port_out != 0;
    }
}

static int yggstack_main_run(int argc, char **argv)
{
    ygg_config config;
    ygg_config_error config_error;
    yggstack_error stack_error;
    const char *config_path = NULL;
    int genconf = 0, genconf_json = 0, autoconf = 0;
    int socks_enabled = 0;
    uint32_t socks_ipv4 = 0x7f000001u;
    uint16_t socks_port = 1080u;
    int nameserver_set = 0;
    uint8_t nameserver_addr[16];
    uint16_t nameserver_port = 0;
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
        if (is_help_arg(argv[i])) {
            print_usage(stderr, argv[0]);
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
        if (strcmp(argv[i], "-nameserver") == 0 && i + 1 < argc) {
            if (!parse_ygg_endpoint(argv[++i], nameserver_addr,
                                    &nameserver_port)) {
                fprintf(stderr, "invalid -nameserver value "
                                "(expected [YGG-IPv6]:PORT)\n");
                return 2;
            }
            nameserver_set = 1;
            continue;
        }
        if ((strcmp(argv[i], "-remote-tcp") == 0 ||
             strcmp(argv[i], "-remote-udp") == 0) && i + 1 < argc) {
            const char *option = argv[i];
            ygg_tcp_forward_spec spec;
            cli_forward *entry;
            if (forward_count >= CLI_MAX_FORWARDS ||
                !parse_remote_tcp(argv[++i], &spec)) {
                fprintf(stderr, "invalid %s value "
                                "(expected P:HOST:PORT)\n", option);
                return 2;
            }
            entry = &forwards[forward_count];
            entry->udp = strcmp(option, "-remote-udp") == 0;
            if (entry->udp) {
                entry->uspec.remote = 1;
                entry->uspec.host_ipv4_host_order = spec.host_ipv4_host_order;
                entry->uspec.host_port = spec.host_port;
                entry->uspec.ygg_port = spec.ygg_port;
            } else {
                entry->spec = spec;
            }
            forward_count++;
            continue;
        }
        if ((strcmp(argv[i], "-local-tcp") == 0 ||
             strcmp(argv[i], "-local-udp") == 0) && i + 1 < argc) {
            const char *option = argv[i];
            local_parts parts;
            cli_forward *entry;
            if (forward_count >= CLI_MAX_FORWARDS ||
                !parse_local_parts(argv[++i], &parts)) {
                fprintf(stderr, "invalid %s value "
                                "(expected HOST:PORT:TARGET:PORT)\n", option);
                return 2;
            }
            entry = &forwards[forward_count];
            entry->udp = strcmp(option, "-local-udp") == 0;
            if (entry->udp) {
                entry->uspec.remote = 0;
                entry->uspec.listen_ipv4_host_order = parts.listen_ipv4;
                entry->uspec.listen_port = parts.listen_port;
                memcpy(entry->uspec.ygg_target, parts.target, 16);
                entry->uspec.ygg_port = parts.target_port;
            } else {
                entry->spec.remote = 0;
                entry->spec.listen_ipv4_host_order = parts.listen_ipv4;
                entry->spec.listen_port = parts.listen_port;
                memcpy(entry->spec.ygg_target, parts.target, 16);
                entry->spec.ygg_port = parts.target_port;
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
    size_t tcp_index = 0, udp_index = 0;
    if (nameserver_set &&
        yggstack_set_nameserver(g_stack, nameserver_addr, nameserver_port) !=
            YGGSTACK_OK) {
        fprintf(stderr, "could not set DNS nameserver\n");
        goto cleanup;
    }
    for (i = 0; i < (int)forward_count; i++) {
        cli_forward *entry = &forwards[i];
        yggstack_result result;
        entry->manager_index = entry->udp ? udp_index++ : tcp_index++;
        if (entry->udp) {
            result = entry->uspec.remote ?
                yggstack_add_remote_udp(g_stack, entry->uspec.ygg_port,
                                        entry->uspec.host_ipv4_host_order,
                                        entry->uspec.host_port) :
                yggstack_add_local_udp(g_stack,
                                       entry->uspec.listen_ipv4_host_order,
                                       entry->uspec.listen_port,
                                       entry->uspec.ygg_target,
                                       entry->uspec.ygg_port);
        } else {
            result = entry->spec.remote ?
                yggstack_add_remote_tcp(g_stack, entry->spec.ygg_port,
                                        entry->spec.host_ipv4_host_order,
                                        entry->spec.host_port) :
                yggstack_add_local_tcp(g_stack,
                                       entry->spec.listen_ipv4_host_order,
                                       entry->spec.listen_port,
                                       entry->spec.ygg_target,
                                       entry->spec.ygg_port);
        }
        if (result != YGGSTACK_OK) {
            fprintf(stderr, "could not register forward %d\n", i);
            goto cleanup;
        }
    }
    if (yggstack_start(g_stack, &stack_error) != YGGSTACK_OK) {
        fprintf(stderr, "startup error %s: %s\n",
                stack_error.field, stack_error.message);
        goto cleanup;
    }
    if (ygg_admin_server_start(yggstack_get_node(g_stack), config.admin_listen,
                               &g_admin) != 0) {
        fprintf(stderr, "AdminListen is configured but the admin socket "
                        "could not start\n");
        exit_code = 1;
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
        cli_forward *entry = &forwards[i];
        if (entry->udp) {
            ygg_udp_forward_spec *spec = &entry->uspec;
            if (spec->remote) {
                fprintf(stdout,
                        "remote-udp serving Yggdrasil UDP port %u -> "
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
                        "local-udp listening at %u.%u.%u.%u:%u -> [%s]:%u\n",
                        (unsigned)((spec->listen_ipv4_host_order >> 24) & 255u),
                        (unsigned)((spec->listen_ipv4_host_order >> 16) & 255u),
                        (unsigned)((spec->listen_ipv4_host_order >> 8) & 255u),
                        (unsigned)(spec->listen_ipv4_host_order & 255u),
                        (unsigned)yggstack_local_udp_port(g_stack,
                                                          entry->manager_index),
                        target_text, (unsigned)spec->ygg_port);
            }
        } else {
            ygg_tcp_forward_spec *spec = &entry->spec;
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
                        (unsigned)yggstack_local_tcp_port(g_stack,
                                                          entry->manager_index),
                        target_text, (unsigned)spec->ygg_port);
            }
        }
    }
    if (socks_enabled && !nameserver_set) {
        fprintf(stderr, "DNS nameserver is not set!\n");
        fprintf(stderr,
                "SOCKS server will not be able to resolve hostnames other "
                "than .pk.ygg !\n");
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
#ifdef _WIN32
        if (g_svc_stop_requested != 0L && g_stack != NULL)
            yggstack_request_stop(g_stack);
#endif
        if (yggstack_run_once(g_stack, 20u) != YGGSTACK_OK) {
            fprintf(stderr, "gateway event loop failed\n");
            exit_code = 1;
            break;
        }
    }

cleanup:
    fprintf(stderr, "stop: cleanup begin\n");
    (void)fflush(stderr);
    ygg_admin_server_stop(g_admin);
    fprintf(stderr, "stop: admin done\n");
    (void)fflush(stderr);
    g_admin = NULL;
    if (g_stack != NULL) {
        yggstack_destroy(g_stack);
        g_stack = NULL;
    }
    fprintf(stderr, "stop: destroy done exit=%d\n", exit_code);
    (void)fflush(stderr);
    ygg_config_free(&config);
    return exit_code;
}

#ifdef _WIN32
/* Windows service mode: speak the SCM protocol so "net start yggstackd"
 * works with an exe-direct binPath. Started interactively, the dispatcher
 * fails with ERROR_FAILED_SERVICE_CONTROLLER_CONNECT and we run as a
 * console program exactly as before. */

static int g_svc_argc;
static char **g_svc_argv;
static SERVICE_STATUS_HANDLE g_svc_status_handle;
static SERVICE_STATUS g_svc_status;

static void svc_report(DWORD state, DWORD win32_exit, DWORD specific_exit,
                       DWORD wait_hint)
{
    static DWORD checkpoint = 1u;
    g_svc_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_svc_status.dwCurrentState = state;
    g_svc_status.dwWin32ExitCode = win32_exit;
    g_svc_status.dwServiceSpecificExitCode = specific_exit;
    g_svc_status.dwControlsAccepted =
        (state == SERVICE_START_PENDING)
            ? 0u
            : (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN);
    g_svc_status.dwWaitHint = wait_hint;
    g_svc_status.dwCheckPoint =
        (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING)
            ? checkpoint++
            : 0u;
    if (g_svc_status_handle != NULL)
        SetServiceStatus(g_svc_status_handle, &g_svc_status);
}

static void WINAPI svc_control_handler(DWORD control)
{
    if (control != SERVICE_CONTROL_STOP && control != SERVICE_CONTROL_SHUTDOWN)
        return;
    svc_report(SERVICE_STOP_PENDING, NO_ERROR, 0u, 15000u);
    InterlockedExchange(&g_svc_stop_requested, 1L);
    if (g_stack != NULL)
        yggstack_request_stop(g_stack);
}

static void WINAPI svc_service_main(DWORD argc, LPSTR *argv)
{
    int exit_code;
    (void)argc;
    (void)argv;
    g_svc_status_handle =
        RegisterServiceCtrlHandlerA("yggstackd", svc_control_handler);
    if (g_svc_status_handle == 0)
        return;
    svc_report(SERVICE_START_PENDING, NO_ERROR, 0u, 15000u);
    if (freopen("C:\\yggstack\\yggstackd.log", "a", stdout) == NULL)
        (void)freopen("NUL", "w", stdout);
    if (freopen("C:\\yggstack\\yggstackd.log", "a", stderr) == NULL)
        (void)freopen("NUL", "w", stderr);
    svc_report(SERVICE_RUNNING, NO_ERROR, 0u, 0u);
    exit_code = yggstack_main_run(g_svc_argc, g_svc_argv);
    fflush(stdout);
    fflush(stderr);
    if (exit_code == 0)
        svc_report(SERVICE_STOPPED, NO_ERROR, 0u, 0u);
    else
        svc_report(SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR,
                   (DWORD)exit_code, 0u);
}
#endif /* _WIN32 */

int main(int argc, char **argv)
{
#ifdef _WIN32
    static char svc_name[] = "yggstackd";
    SERVICE_TABLE_ENTRYA dispatch_table[] = {
        { svc_name, svc_service_main },
        { NULL, NULL }
    };
    g_svc_argc = argc;
    g_svc_argv = argv;
    if (StartServiceCtrlDispatcherA(dispatch_table))
        return 0;
    if (GetLastError() != ERROR_FAILED_SERVICE_CONTROLLER_CONNECT)
        fprintf(stderr,
                "warning: StartServiceCtrlDispatcher failed (%lu)\n",
                (unsigned long)GetLastError());
#endif
    return yggstack_main_run(argc, argv);
}
