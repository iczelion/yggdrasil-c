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

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

static ygg_node *g_node;
static ygg_admin_server *g_admin;
static ygg_hostudp *g_hostudp;
static ygg_multicast *g_multicast;
static char g_hostudp_host[64];
static unsigned int g_hostudp_port;
static int g_stop_requested; /* set by signals, console and SCM control */
static int g_is_service;     /* 1 = started by the Windows Service Manager */

#ifdef _WIN32
static const ygg_config *g_service_config;
static DWORD g_service_exit_code;
static SERVICE_STATUS_HANDLE g_service_status_handle;
static SERVICE_STATUS g_service_status;
#endif

static void request_stop(int signal_number)
{
    (void)signal_number;
    g_stop_requested = 1;
    if (g_node != NULL)
        ygg_node_request_stop(g_node);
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
    /* Byte-for-byte yggdrasil-go 0.5.16 flag.PrintDefaults output. */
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
        "  -loglevel string\n"
        "    \tloglevel to enable (default \"info\")\n"
        "  -logto string\n"
        "    \tfile path to log to, \"syslog\" or \"stdout\" (default \"stdout\")\n"
        "  -normaliseconf\n"
        "    \tuse in combination with either -useconf or -useconffile, outputs your configuration normalised\n"
        "  -notifyfd int\n"
        "    \twrite a newline to this file-descriptor to indicate readiness to a service manager (default -1)\n"
        "  -publickey\n"
        "    \tuse in combination with either -useconf or -useconffile, outputs your public key\n"
        "  -subnet\n"
        "    \tuse in combination with either -useconf or -useconffile, outputs your IPv6 subnet\n"
        "  -useconf\n"
        "    \tread HJSON/JSON config from stdin\n"
        "  -useconffile string\n"
        "    \tread HJSON/JSON config from specified file path\n"
        "  -user string\n"
        "    \tuser (and, optionally, group) to set UID/GID to\n"
        "  -version\n"
        "    \tprints the version of this build\n",
        program);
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

#ifdef _WIN32
static BOOL WINAPI console_ctrl_handler(DWORD ctrl_type);
#endif

/* Run the node until a stop request arrives (signal, console control or
 * a Windows Service Control Manager Stop/Shutdown command). Frees the
 * configuration; returns the process exit code. */
static int run_node(ygg_config *config)
{
    ygg_node_error node_error;
    char address_text[46];
    char public_key_hex[65];
    iw_addr public_key_address;
    int exit_code = 1;

    if (ygg_node_create(config, &g_node, &node_error) != YGG_NODE_OK) {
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
    if (ygg_admin_server_start(g_node, config->admin_listen, &g_admin) != 0) {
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
    if (config->multicast_interfaces_count > 0) {
        if (ygg_multicast_start(g_node, config, &g_multicast,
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
    if (config->peers.count == 0 && config->listen.count == 0)
        fprintf(stderr, "warning: no static network peers are configured\n");
    if (!g_is_service)
        fprintf(stdout, "Press Ctrl+C to stop.\n");
    (void)fflush(stdout);
    (void)signal(SIGINT, request_stop);
#ifdef SIGTERM
    (void)signal(SIGTERM, request_stop);
#endif
#ifdef _WIN32
    if (!g_is_service)
        (void)SetConsoleCtrlHandler(console_ctrl_handler, TRUE);
#endif
    exit_code = 0;
    while (!ygg_node_stopping(g_node) && !g_stop_requested) {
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
    ygg_config_free(config);
    return exit_code;
}

#ifdef _WIN32
/* Console control events (Go os.Interrupt parity): Ctrl+C/Ctrl+Break and
 * console close, logoff or shutdown stop the node cleanly; the cleanup
 * path removes the TUN/TAP interface from the system. */
static BOOL WINAPI console_ctrl_handler(DWORD ctrl_type)
{
    switch (ctrl_type) {
    case CTRL_C_EVENT:
    case CTRL_BREAK_EVENT:
    case CTRL_CLOSE_EVENT:
    case CTRL_LOGOFF_EVENT:
    case CTRL_SHUTDOWN_EVENT:
        g_stop_requested = 1;
        if (g_node != NULL)
            ygg_node_request_stop(g_node);
        return TRUE;
    default:
        return FALSE;
    }
}

/* Report the service state to the Windows Service Control Manager. */
static void service_report_state(DWORD state, DWORD win32_exit,
                                 DWORD wait_hint)
{
    static DWORD checkpoint = 1;
    if (g_service_status_handle == NULL)
        return;
    g_service_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_service_status.dwCurrentState = state;
    g_service_status.dwWin32ExitCode = win32_exit;
    g_service_status.dwWaitHint = wait_hint;
    if (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING) {
        g_service_status.dwCheckPoint = checkpoint++;
        g_service_status.dwControlsAccepted = 0;
    } else {
        g_service_status.dwCheckPoint = 0;
        g_service_status.dwControlsAccepted =
            (state == SERVICE_RUNNING)
                ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)
                : 0;
    }
    (void)SetServiceStatus(g_service_status_handle, &g_service_status);
}

/* Service control handler (kardianos/minwinsvc parity, as used by
 * yggdrasil-go 0.5.16): Stop and Shutdown report StopPending and request
 * a clean node shutdown; the TUN/TAP interface is removed on the way out. */
static DWORD WINAPI service_ctrl_handler(DWORD control, DWORD event_type,
                                         LPVOID event_data, LPVOID context)
{
    (void)event_type;
    (void)event_data;
    (void)context;
    switch (control) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
        fprintf(stderr, "Shutting down service ...\n");
        (void)fflush(stderr);
        service_report_state(SERVICE_STOP_PENDING, NO_ERROR, 10000);
        g_stop_requested = 1;
        if (g_node != NULL)
            ygg_node_request_stop(g_node);
        return NO_ERROR;
    case SERVICE_CONTROL_INTERROGATE:
        service_report_state(g_service_status.dwCurrentState, NO_ERROR, 0);
        return NO_ERROR;
    default:
        return NO_ERROR;
    }
}

/* ServiceMain: argv[0] is the service name as registered with the SCM
 * (yggdrasil-go passes an empty name to StartServiceCtrlDispatcher, which
 * lets the SCM supply it). Report Running right away like minwinsvc, run
 * the node, report Stopped with the node's exit code. */
static VOID WINAPI service_main(DWORD argc, LPSTR *argv)
{
    const char *service_name = "";
    if (argc > 0 && argv != NULL && argv[0] != NULL && argv[0][0] != '\0')
        service_name = argv[0];
    g_is_service = 1;
    g_service_status_handle =
        RegisterServiceCtrlHandlerExA(service_name, service_ctrl_handler,
                                      NULL);
    if (g_service_status_handle == NULL) {
        g_service_exit_code = 1;
        return;
    }
    memset(&g_service_status, 0, sizeof g_service_status);
    service_report_state(SERVICE_START_PENDING, NO_ERROR, 3000);
    service_report_state(SERVICE_RUNNING, NO_ERROR, 0);
    g_service_exit_code = (DWORD)run_node(g_service_config);
    service_report_state(SERVICE_STOPPED, g_service_exit_code, 0);
}
#endif /* _WIN32 */

int main(int argc, char **argv)
{
    ygg_config config;
    ygg_config_error config_error;
    const char *config_path = NULL;
    const char *logto_path = NULL;
    int genconf = 0, genconf_json = 0;
    int show_address = 0, show_subnet = 0;
    int i;

    for (i = 1; i < argc; i++) {
        if (is_help_arg(argv[i])) {
            print_usage(stderr, argv[0]);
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
        if (strcmp(argv[i], "-address") == 0) {
            show_address = 1;
            continue;
        }
        if (strcmp(argv[i], "-subnet") == 0) {
            show_subnet = 1;
            continue;
        }
        if ((strcmp(argv[i], "--config") == 0 ||
             strcmp(argv[i], "-useconffile") == 0 ||
             strcmp(argv[i], "-c") == 0) && i + 1 < argc) {
            config_path = argv[++i];
            continue;
        }
        if (strcmp(argv[i], "-logto") == 0 && i + 1 < argc) {
            logto_path = argv[++i];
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

    if (genconf) {
        /* -genconf writes the configuration to stdout and is unaffected by
         * -logto (yggdrasil-go prints it outside the logger). */
        char *buffer;
        size_t length = 0;
        int ok;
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
        buffer = (char *)malloc(65536);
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

    if (show_address || show_subnet) {
        /* yggdrasil-go parity: print the node address (or its /7 subnet)
         * derived from the config identity and exit; used by the OpenWrt
         * netifd proto to register the interface address/prefix. */
        uint8_t address[16];
        char address_text[46];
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
        if (!config.has_private_key) {
            fprintf(stderr, "config has no PrivateKey\n");
            ygg_config_free(&config);
            return 2;
        }
        /* private_key[64] layout: signing key || public key (bytes 32..63) */
        ygg_addr_for_key(config.private_key + 32, address);
        if (show_subnet) {
            memset(address + 1, 0, sizeof address - 1);
            address[0] &= 0xfeu; /* keep the top 7 bits: 200::/7 or 300::/7 */
        }
        ygg_addr_format(address, address_text);
        if (show_subnet)
            printf("%s/7\n", address_text);
        else
            printf("%s\n", address_text);
        ygg_config_free(&config);
        return 0;
    }

    if (logto_path != NULL && strcmp(logto_path, "stdout") != 0) {
        /* yggdrasil-go -logto FILE: append the daemon output to the file.
         * Needed for Windows service operation, where there is no console. */
        if (freopen(logto_path, "a", stdout) == NULL ||
            freopen(logto_path, "a", stderr) == NULL) {
            fprintf(stderr, "could not open log file %s\n", logto_path);
            return 2;
        }
    }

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

#ifdef _WIN32
    {
        /* yggdrasil-go parity (kardianos/minwinsvc): when the process was
         * started by the Windows Service Control Manager, connect to it and
         * run as a service; Stop/Shutdown commands shut the node down
         * cleanly (the TUN/TAP interface is removed from the system). */
        SERVICE_TABLE_ENTRYA table[2];
        table[0].lpServiceName = (LPSTR)"";
        table[0].lpServiceProc = service_main;
        table[1].lpServiceName = NULL;
        table[1].lpServiceProc = NULL;
        g_service_config = &config;
        if (StartServiceCtrlDispatcherA(table))
            return (int)g_service_exit_code;
        /* ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: interactive run. */
    }
#endif
    return run_node(&config);
}
