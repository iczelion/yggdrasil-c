/* yggdrasil-c: CLI runtime for the Yggdrasil node core (no SOCKS gateway).
 * The SOCKS5/forward gateway is yggstack-c; this binary owns the peer
 * transport, sessions, and routing. */
#include "yggdrasil/node.h"
#include "yggdrasil/admin.h"
#include "yggdrasil/addr.h"
#include "yggdrasil/hostudp.h"
#include "yggdrasil/multicast.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static ygg_node *g_node;
static ygg_admin_server *g_admin;
static ygg_hostudp *g_hostudp;
static ygg_multicast *g_multicast;
static char g_hostudp_host[64];
static unsigned int g_hostudp_port;

static void request_stop(int signal_number)
{
    (void)signal_number;
    if (g_node != NULL)
        ygg_node_request_stop(g_node);
}

static void print_usage(FILE *stream, const char *program)
{
    fprintf(stream,
        "Usage: %s [--config FILE] [-host-udp HOST:PORT] [-genconf [-json]]\n"
        "       %s --help\n\n"
        "Run the Yggdrasil C node core. The gateway (SOCKS5 and TCP\n"
        "forwards) lives in yggstack-c. -genconf writes a generated\n"
        "NodeConfig (HJSON; add -json for JSON). Static Peers and Listen\n"
        "accept standard Yggdrasil TCP URIs:\n"
        "  tcp://HOST:PORT[?key=HEX&priority=N&password=TEXT&maxbackoff=4m]\n"
        "The old #<64-hex-key> suffix remains a C-only pin extension.\n"
        "-host-udp HOST:PORT enables the host UDP endpoint: each datagram\n"
        "carries one raw IPv6 packet (a TUN-less Core.ReadFrom consumer).\n"
        "A zero-length datagram attaches the sending socket as the host\n"
        "application that receives all mesh->host packets.\n",
        program, program);
}

static void log_path_notify(void *context, const uint8_t key[32],
                            int newly_added)
{
    uint8_t address[16];
    char address_text[46];
    (void)context;
    ygg_hostudp_path_notify(g_hostudp);
    if (!newly_added)
        return;
    ygg_addr_for_key(key, address);
    ygg_addr_format(address, address_text);
    fprintf(stderr, "PathNotify learned IPv6 route %s\n", address_text);
}

int main(int argc, char **argv)
{
    ygg_config config;
    ygg_config_error config_error;
    ygg_node_error node_error;
    const char *config_path = NULL;
    int genconf = 0, genconf_json = 0;
    char address_text[46];
    char public_key_hex[65];
    iw_addr public_key_address;
    int exit_code = 1;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(stdout, argv[0]);
            return 0;
        }
        if (strcmp(argv[i], "-genconf") == 0) {
            genconf = 1;
            continue;
        }
        if (strcmp(argv[i], "-json") == 0) {
            genconf_json = 1;
            continue;
        }
        if ((strcmp(argv[i], "--config") == 0 ||
             strcmp(argv[i], "-c") == 0) && i + 1 < argc) {
            config_path = argv[++i];
            continue;
        }
        if (strcmp(argv[i], "-host-udp") == 0 && i + 1 < argc) {
            const char *spec = argv[++i];
            const char *colon = strrchr(spec, ':');
            size_t host_length;
            if (colon == NULL || colon == spec || colon[1] == '\0') {
                fprintf(stderr, "-host-udp expects HOST:PORT\n");
                return 2;
            }
            host_length = (size_t)(colon - spec);
            if (host_length >= sizeof g_hostudp_host) {
                fprintf(stderr, "-host-udp HOST is too long\n");
                return 2;
            }
            memcpy(g_hostudp_host, spec, host_length);
            g_hostudp_host[host_length] = '\0';
            g_hostudp_port = (unsigned int)strtoul(colon + 1, NULL, 10);
            if (g_hostudp_port == 0 || g_hostudp_port > 65535u) {
                fprintf(stderr, "-host-udp PORT is out of range\n");
                return 2;
            }
            continue;
        }
        fprintf(stderr, "unknown or incomplete option: %s\n", argv[i]);
        print_usage(stderr, argv[0]);
        return 2;
    }

    ygg_config_init(&config);
    if (config_path != NULL) {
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

    if (ygg_node_create(&config, &g_node, &node_error) != YGG_NODE_OK) {
        fprintf(stderr, "config error %s: %s\n",
                node_error.field, node_error.message);
        goto cleanup;
    }
    ygg_node_set_path_notify(g_node, log_path_notify, NULL);
    /* Go 0.5.16 parity: when the TUN is up the operating system owns our
     * yggdrasil address completely, so TCP/UDP to it (ssh, HTTP, ...) is
     * delivered into the TUN instead of being kept for a local gateway. */
    ygg_node_set_tun_local_delivery(g_node, 1);
    if (ygg_node_start(g_node, &node_error) != YGG_NODE_OK) {
        fprintf(stderr, "startup error %s: %s\n",
                node_error.field, node_error.message);
        goto cleanup;
    }
    if (ygg_admin_server_start(g_node, config.admin_listen, &g_admin) != 0) {
        fprintf(stderr, "AdminListen is configured but the admin socket "
                        "could not start\n");
        exit_code = 1;
        goto cleanup;
    }
    if (g_hostudp_port != 0) {
        ygg_hostudp_error hostudp_error;
        g_hostudp = ygg_hostudp_create(g_node, g_hostudp_host,
                                       (uint16_t)g_hostudp_port, &hostudp_error);
        if (g_hostudp == NULL) {
            fprintf(stderr, "host UDP endpoint error %s: %s\n",
                    hostudp_error.field, hostudp_error.message);
            exit_code = 1;
            goto cleanup;
        }
        fprintf(stdout, "Host UDP endpoint: %s:%u (one raw IPv6 packet per "
                        "datagram; empty datagram attaches the host app)\n",
                g_hostudp_host, (unsigned int)ygg_hostudp_port(g_hostudp));
    }
    if (config.multicast_interfaces_count > 0) {
        if (ygg_multicast_start(g_node, &config, &g_multicast,
                                &node_error) != YGG_NODE_OK) {
            fprintf(stderr, "multicast error %s: %s\n",
                    node_error.field, node_error.message);
            g_multicast = NULL;
        }
    }

    ygg_addr_format(ygg_node_address(g_node), address_text);
    iw_pubkey_to_addr(ygg_node_public_key(g_node), &public_key_address);
    iw_addr_hex(&public_key_address, public_key_hex);
    fprintf(stdout, "Yggdrasil C node address: %s\n", address_text);
    fprintf(stdout, "Ironwood public key: %s\n", public_key_hex);
    if (g_hostudp != NULL)
        fprintf(stderr,
                "notice: TCP link handshake, Ironwood routing, and encrypted "
                "sessions are enabled; packets reach the host UDP endpoint "
                "(no TUN)\n");
    else
        fprintf(stderr,
                "notice: TCP link handshake, Ironwood routing, and encrypted "
                "sessions are enabled; this node has no TUN or gateway\n");
    if (config.peers.count == 0 && config.listen.count == 0)
        fprintf(stderr, "warning: no static network peers are configured\n");
    fprintf(stdout, "Press Ctrl+C to stop.\n");
    (void)fflush(stdout);
    (void)signal(SIGINT, request_stop);
#ifdef SIGTERM
    (void)signal(SIGTERM, request_stop);
#endif
    exit_code = 0;
    while (!ygg_node_stopping(g_node)) {
        uint8_t packet[65536];
        uint8_t from_key[32];
        int length = ygg_node_read_packet(g_node, packet, sizeof packet,
                                          from_key, 20u);
        if (length == -1)
            break;
        if (length == -2) {
            fprintf(stderr, "node packet read failed\n");
            exit_code = 1;
            break;
        }
        if (length > 0 && g_hostudp != NULL) {
            /* Deliver Core.ReadFrom output to the attached host application;
             * without a host UDP endpoint the packet is dropped (no TUN). */
            (void)ygg_hostudp_deliver(g_hostudp, from_key, packet,
                                      (size_t)length);
        }
        if (g_hostudp != NULL)
            (void)ygg_hostudp_pump(g_hostudp);
        /* Drain frames the operating system sent into the TAP device (no-op
         * without a TUN/TAP interface). */
        (void)ygg_node_tun_pump(g_node);
    }

cleanup:
    ygg_multicast_destroy(g_multicast);
    g_multicast = NULL;
    ygg_hostudp_destroy(g_hostudp);
    g_hostudp = NULL;
    ygg_admin_server_stop(g_admin);
    g_admin = NULL;
    if (g_node != NULL) {
        ygg_node_destroy(g_node);
        g_node = NULL;
    }
    ygg_config_free(&config);
    return exit_code;
}
