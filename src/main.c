/* yggdrasil-c: CLI runtime for the Yggdrasil node core (no SOCKS gateway).
 * Flag parsing, logging and panic behaviour mirror yggdrasil-go 0.5.16
 * cmd/yggdrasil/main.go (see src/ygg/gocli.c for the shared machinery). */
#include "yggdrasil/node.h"
#include "yggdrasil/admin.h"
#include "yggdrasil/addr.h"
#include "yggdrasil/config.h"
#include "yggdrasil/gocli.h"
#include "yggdrasil/stun_client.h"
#include "yggdrasil/goquote.h"
#include "yggdrasil/multicast.h"
#include "yggdrasil/hostudp.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef _WIN32
#include <ctype.h>
#include <grp.h>
#include <pwd.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/types.h>
#else
#include <ctype.h>
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

#define DAEMON_BUILD_NAME "yggdrasil"
#define DAEMON_BUILD_VERSION "0.5.16"
#define DAEMON_MAIN_GO "/home/neil/yggdrasil-go/cmd/yggdrasil/main.go"

static ygg_node *g_node;
static ygg_hostudp *g_hostudp;
static char g_hostudp_host[64];
static unsigned int g_hostudp_port;
static ygg_admin_server *g_admin;
static ygg_multicast *g_multicast;
static ygg_logger g_logger;
static const char *g_chuser_to = "";
static long long g_notifyfd = -1;
static volatile int g_stop_requested; /* set by signals, console and SCM */
static int g_is_service;              /* 1 = started by SCM */

#ifdef _WIN32
static const ygg_config *g_service_config;
static DWORD g_service_exit_code;
static SERVICE_STATUS_HANDLE g_service_status_handle;
static SERVICE_STATUS g_service_status;
static BOOL WINAPI console_ctrl_handler(DWORD ctrl_type);
#endif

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

static void request_stop(int signal_number)
{
    (void)signal_number;
    g_stop_requested = 1;
    if (g_node != NULL)
        ygg_node_request_stop(g_node);
}

/* ---- deferred (goroutine-ordered) listener log lines ---- */

typedef struct {
    char *message;
    int level;
} deferred_line;

static deferred_line g_deferred[128];
static int g_deferred_count;

static void log_dispatch(int level, const char *message)
{
    switch (level) {
    case YGG_NODE_LOG_ERROR:
        ygg_logger_errorf(&g_logger, "%s", message);
        break;
    case YGG_NODE_LOG_WARN:
        ygg_logger_warnf(&g_logger, "%s", message);
        break;
    case YGG_NODE_LOG_INFO:
        ygg_logger_infof(&g_logger, "%s", message);
        break;
    case YGG_NODE_LOG_DEBUG:
        ygg_logger_debugf(&g_logger, "%s", message);
        break;
    default:
        ygg_logger_printf(&g_logger, "%s", message);
        break;
    }
}

static void node_log_cb(void *context, int level, int deferred,
                        const char *message)
{
    (void)context;
    if (deferred) {
        if (g_deferred_count <
            (int)(sizeof g_deferred / sizeof g_deferred[0])) {
            g_deferred[g_deferred_count].message = strdup(message);
            g_deferred[g_deferred_count].level = level;
            g_deferred_count++;
        }
        return;
    }
    log_dispatch(level, message);
}

static void flush_deferred(void)
{
    int i;
    for (i = 0; i < g_deferred_count; i++) {
        if (g_deferred[i].message != NULL) {
            log_dispatch(g_deferred[i].level, g_deferred[i].message);
            free(g_deferred[i].message);
            g_deferred[i].message = NULL;
        }
    }
    g_deferred_count = 0;
}

/* ---- Go panic helpers (main.go line sites of the 0.5.16 release) ---- */

static void panic_at(const char *message, int line, unsigned int offset)
{
    char trace[512];
    snprintf(trace, sizeof trace,
             "goroutine 1 [running]:\nmain.main()\n\t%s:%d +0x%x\n",
             DAEMON_MAIN_GO, line, offset);
    ygg_go_panic(message, trace);
}

static void panic_mustcompile(const char *message, size_t pattern_len)
{
    char trace[640];
    snprintf(trace, sizeof trace,
             "goroutine 1 [running]:\nregexp.MustCompile({0x98bc58, "
             "0x%zx})\n\t/usr/local/"
             "go/src/regexp/regexp.go:312 +0xb4\nmain.main()\n\t%s:259 "
             "+0x2150\n",
             pattern_len, DAEMON_MAIN_GO);
    ygg_go_panic(message, trace);
}

/* ---- small helpers ---- */

static void go_errno_text_main(int e, char *buf, size_t cap)
{
    const char *s = NULL;
    switch (e) {
    case EACCES: s = "permission denied"; break;
    case EPERM: s = "operation not permitted"; break;
    case EINVAL: s = "invalid argument"; break;
    case ENOENT: s = "no such file or directory"; break;
    case EISDIR: s = "is a directory"; break;
    case ENOTDIR: s = "not a directory"; break;
    default: break;
    }
    if (s == NULL) {
        char tmp[128];
        const char *e2 = strerror(e != 0 ? e : EINVAL);
        size_t i;
        for (i = 0; i + 1 < sizeof tmp && e2[i] != '\0'; i++)
            tmp[i] = (char)tolower((unsigned char)e2[i]);
        tmp[i] = '\0';
        snprintf(buf, cap, "%s", tmp);
        return;
    }
    snprintf(buf, cap, "%s", s);
}

static char *read_all_stdin(size_t *len_out)
{
    size_t cap = 65536, len = 0;
    char *buf = (char *)malloc(cap);
    if (buf == NULL)
        return NULL;
    for (;;) {
        size_t n;
        if (len + 8192 + 1 > cap) {
            char *nb;
            cap *= 2;
            nb = (char *)realloc(buf, cap);
            if (nb == NULL) {
                free(buf);
                return NULL;
            }
            buf = nb;
        }
        n = fread(buf + len, 1, 8192, stdin);
        len += n;
        if (n < 8192)
            break;
    }
    buf[len] = '\0';
    *len_out = len;
    return buf;
}

static char *format_config(const ygg_config *config, int json_mode,
                           size_t *len_out)
{
    size_t cap = 1u << 20, len = 0;
    char *buf = (char *)malloc(cap);
    if (buf == NULL)
        return NULL;
    for (;;) {
        int ok = json_mode ? ygg_config_format_json(config, buf, cap, &len)
                           : ygg_config_format_hjson(config, buf, cap, &len);
        if (ok) {
            *len_out = len;
            return buf;
        }
        if (cap >= (64u << 20))
            break;
        cap *= 4;
        {
            char *nb = (char *)realloc(buf, cap);
            if (nb == NULL)
                break;
            buf = nb;
        }
    }
    free(buf);
    return NULL;
}

static void hex_encode_key(const uint8_t key[32], char out[65])
{
    static const char hexd[] = "0123456789abcdef";
    int i;
    for (i = 0; i < 32; i++) {
        out[i * 2] = hexd[(key[i] >> 4) & 0xF];
        out[i * 2 + 1] = hexd[key[i] & 0xF];
    }
    out[64] = '\0';
}

static void format_subnet_text(const uint8_t address[16], char *out,
                               size_t cap)
{
    uint8_t snet[16];
    char ip[46];
    memcpy(snet, address, 16);
    memset(snet + 8, 0, 8);
    snet[0] |= 0x01u; /* Go address.SubnetForKey: prefix last byte | 1 */
    ygg_addr_format(snet, ip);
    snprintf(out, cap, "%s/64", ip);
}

/* ---- chuser (Go cmd/yggdrasil/chuser_unix.go) ---- */

#ifndef _WIN32
static int lookup_user_fallback(const char *name, uid_t *uid_out,
                                gid_t *gid_out)
{
    struct passwd *pw = NULL;
    const char *q;
    int numeric = name[0] != '\0';
    for (q = name; *q != '\0'; q++)
        if (!isdigit((unsigned char)*q))
            numeric = 0;
    if (numeric)
        pw = getpwuid((uid_t)strtoul(name, NULL, 10));
    if (pw == NULL)
        pw = getpwnam(name);
    if (pw == NULL)
        return -1;
    *uid_out = pw->pw_uid;
    *gid_out = pw->pw_gid;
    return 0;
}

static int lookup_group_fallback(const char *name, gid_t *gid_out)
{
    struct group *gr = NULL;
    const char *q;
    int numeric = name[0] != '\0';
    for (q = name; *q != '\0'; q++)
        if (!isdigit((unsigned char)*q))
            numeric = 0;
    if (numeric)
        gr = getgrgid((gid_t)strtoul(name, NULL, 10));
    if (gr == NULL)
        gr = getgrnam(name);
    if (gr == NULL)
        return -1;
    *gid_out = gr->gr_gid;
    return 0;
}

/* Extract unix socket path from an AdminListen URL the way Go's
 * url.Parse + u.Path would (scheme must be "unix", case-insensitive).
 * Returns 1 with path_out filled, 0 when not a unix URL, -1 on a
 * url.Parse-style error (bad escape / control character). */
static int admin_unix_path_of(const char *url, char *path_out, size_t cap)
{
    const char *colon;
    const char *p;
    const char *path_start;
    const char *path_end;
    size_t i, o = 0;
    if (strncasecmp(url, "unix:", 5) != 0)
        return 0;
    colon = url + 4;
    p = colon + 1;
    if (p[0] == '/' && p[1] == '/') {
        const char *aend = p + 2;
        const char *at = NULL;
        const char *q;
        while (*aend != '\0' && *aend != '/' && *aend != '?' &&
               *aend != '#')
            aend++;
        for (q = p + 2; q < aend; q++)
            if (*q == '@')
                at = q;
        path_start = at != NULL ? at + 1 : p + 2;
        /* path itself starts at the first '/' after the authority */
        path_start = aend;
    } else {
        path_start = p;
    }
    path_end = path_start;
    while (*path_end != '\0' && *path_end != '?' && *path_end != '#')
        path_end++;
    for (i = 0; path_start + i < path_end; i++) {
        unsigned char c = (unsigned char)path_start[i];
        if (c < 0x20 || c == 0x7F)
            return -1;
        if (c == '%') {
            int hi, lo;
            unsigned char h, l;
            if (path_start + i + 2 >= path_end)
                return -1;
            h = (unsigned char)path_start[i + 1];
            l = (unsigned char)path_start[i + 2];
            hi = isdigit(h) ? h - '0' : (h >= 'a' && h <= 'f') ? h - 'a' + 10
                             : (h >= 'A' && h <= 'F')
                                 ? h - 'A' + 10
                                 : -1;
            lo = isdigit(l) ? l - '0' : (l >= 'a' && l <= 'f') ? l - 'a' + 10
                             : (l >= 'A' && l <= 'F')
                                 ? l - 'A' + 10
                                 : -1;
            if (hi < 0 || lo < 0)
                return -1;
            if (o + 1 >= cap)
                return -1;
            path_out[o++] = (char)((hi << 4) | lo);
            i += 2;
        } else {
            if (o + 1 >= cap)
                return -1;
            path_out[o++] = (char)c;
        }
    }
    path_out[o] = '\0';
    return 1;
}
#endif /* !_WIN32 */

static int go_chuser(const char *input, const char *admin_url, char *err,
                     size_t errcap)
{
#ifdef _WIN32
    (void)input;
    (void)admin_url;
    snprintf(err, errcap,
             "setting uid/gid is not supported on this platform");
    return -1;
#else
    const char *colon = strchr(input, ':');
    char userbuf[1024];
    char groupbuf[1024];
    uid_t uid;
    gid_t gid;
    size_t ulen, glen;
    if (colon == NULL) {
        snprintf(userbuf, sizeof userbuf, "%s", input);
        groupbuf[0] = '\0';
    } else {
        ulen = (size_t)(colon - input);
        if (ulen >= sizeof userbuf)
            ulen = sizeof userbuf - 1;
        memcpy(userbuf, input, ulen);
        userbuf[ulen] = '\0';
        snprintf(groupbuf, sizeof groupbuf, "%s", colon + 1);
    }
    glen = strlen(groupbuf);
    (void)glen;
    if (userbuf[0] == '\0') {
        snprintf(err, errcap, "user is empty");
        return -1;
    }
    if (colon != NULL && groupbuf[0] == '\0') {
        snprintf(err, errcap, "group is empty");
        return -1;
    }
    if (lookup_user_fallback(userbuf, &uid, &gid) != 0) {
        snprintf(err, errcap, "user: unknown user %s", userbuf);
        return -1;
    }
    if (groupbuf[0] != '\0') {
        if (lookup_group_fallback(groupbuf, &gid) != 0) {
            snprintf(err, errcap, "group: unknown group %s", groupbuf);
            return -1;
        }
    }
    if (admin_url != NULL && admin_url[0] != '\0') {
        char pathbuf[1024];
        int pr = admin_unix_path_of(admin_url, pathbuf, sizeof pathbuf);
        if (pr < 0) {
            char qbuf[1200];
            ygg_go_quote_into(qbuf, sizeof qbuf, admin_url);
            snprintf(err, errcap,
                     "chown %s %d:%d: parse %s: invalid URL escape",
                     admin_url, (int)uid, (int)gid, qbuf);
            return -1;
        }
        if (pr > 0 && chown(pathbuf, uid, gid) != 0) {
            char ebuf[128];
            go_errno_text_main(errno, ebuf, sizeof ebuf);
            snprintf(err, errcap, "chown %s %d:%d: chown %s: %s", admin_url,
                     (int)uid, (int)gid, pathbuf, ebuf);
            return -1;
        }
    }
    {
        gid_t groups[1];
        groups[0] = gid;
        if (setgroups(1, groups) != 0) {
            char ebuf[128];
            go_errno_text_main(errno, ebuf, sizeof ebuf);
            snprintf(err, errcap, "setgroups: %d: %s", (int)gid, ebuf);
            return -1;
        }
    }
    if (setgid(gid) != 0) {
        char ebuf[128];
        go_errno_text_main(errno, ebuf, sizeof ebuf);
        snprintf(err, errcap, "setgid: %d: %s", (int)gid, ebuf);
        return -1;
    }
    if (setuid(uid) != 0) {
        char ebuf[128];
        go_errno_text_main(errno, ebuf, sizeof ebuf);
        snprintf(err, errcap, "setuid: %d: %s", (int)uid, ebuf);
        return -1;
    }
    return 0;
#endif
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

static void print_defaults_only(FILE *stream)
{
    /* Byte-for-byte yggdrasil-go 0.5.16 flag.PrintDefaults output. */
    fprintf(stream,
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
        "    \tprints the version of this build\n");
}


/* Run the node until a stop request arrives. Panics (Go-style) on the
 * startup failures yggdrasil-go's main panics on; returns the process
 * exit code for the admin-socket failure path (Go os.Exit(1)). */
static int run_node(ygg_config *config)
{
    ygg_node_error node_error;
    int exit_code = 1;
    size_t i;

    /* AllowedPublicKeys hex decoding happens while Go builds the core
     * options, before core.New logs anything (panic :225). */
    for (i = 0; i < config->allowed_public_keys.count; i++) {
        uint8_t tmp[32];
        size_t dlen = 0;
        char herr[160];
        if (!ygg_config_hex_decode_go(config->allowed_public_keys.items[i],
                                      tmp, sizeof tmp, &dlen, herr,
                                      sizeof herr))
            panic_at(herr, 225, 0x2707);
    }
    /* core.New logs the build identity at info level. */
    ygg_logger_infof(&g_logger, "Build name: %s", DAEMON_BUILD_NAME);
    if (strcmp(DAEMON_BUILD_VERSION, "unknown") != 0)
        ygg_logger_infof(&g_logger, "Build version: %s",
                         DAEMON_BUILD_VERSION);
    if (ygg_node_create(config, &g_node, &node_error) != YGG_NODE_OK) {
        if (strcmp(node_error.field, "Peers") == 0 ||
            strcmp(node_error.field, "InterfacePeers") == 0) {
            char msg[512];
            snprintf(msg, sizeof msg,
                     "failed to apply configuration option core.Peer: %s",
                     node_error.message);
            panic_at(msg, 230, 0x26fb);
        }
        panic_at(node_error.message, 230, 0x26fb);
    }
    ygg_node_set_log_fn(g_node, node_log_cb, NULL);
    ygg_node_set_path_notify(g_node, log_path_notify, NULL);
    ygg_node_set_tun_deferred(g_node, 1);
    /* Go 0.5.16 parity: with the TUN up the OS owns our address fully. */
    ygg_node_set_tun_local_delivery(g_node, 1);
    if (ygg_node_start(g_node, &node_error) != YGG_NODE_OK)
        panic_at(node_error.message, 230, 0x26fb);
    {
        char public_key_hex[65];
        char address_text[46];
        char subnet_text[64];
        hex_encode_key(ygg_node_public_key(g_node)->b, public_key_hex);
        ygg_addr_format(ygg_node_address(g_node), address_text);
        format_subnet_text(ygg_node_address(g_node), subnet_text,
                           sizeof subnet_text);
        ygg_logger_printf(&g_logger, "Your public key is %s", public_key_hex);
        ygg_logger_printf(&g_logger, "Your IPv6 address is %s", address_text);
        ygg_logger_printf(&g_logger, "Your IPv6 subnet is %s", subnet_text);
    }
    flush_deferred();
    /* Admin socket (Go admin.New exits 1 by itself on listen failure). */
    {
        const char *admin_listen =
            config->admin_listen != NULL ? config->admin_listen : "";
        char errbuf[640];
        char bound[320];
        int kind = 0;
        int rc = ygg_admin_server_start_ex(g_node, admin_listen, &g_admin,
                                           errbuf, sizeof errbuf, &kind,
                                           bound, sizeof bound);
        if (rc < 0) {
            ygg_logger_errorf(&g_logger, "%s", errbuf);
            goto cleanup;
        }
        if (rc == 2)
            ygg_logger_warnf(&g_logger, "%s", errbuf);
        if (g_admin != NULL)
            ygg_logger_printf(&g_logger,
                              "%s admin socket listening on %s",
                              kind == 2 ? "UNIX" : "TCP", bound);
    }
    /* C-only hidden -host-udp endpoint (not a Go flag). */
    if (g_hostudp_port != 0) {
        ygg_hostudp_error hostudp_error;
        g_hostudp = ygg_hostudp_create(g_node, g_hostudp_host,
                                       (uint16_t)g_hostudp_port,
                                       &hostudp_error);
        if (g_hostudp == NULL) {
            char msg[512];
            snprintf(msg, sizeof msg, "host UDP endpoint error %s: %s",
                     hostudp_error.field, hostudp_error.message);
            ygg_logger_errorf(&g_logger, "%s", msg);
            goto cleanup;
        }
        fprintf(stdout, "Host UDP endpoint: %s:%u (one raw IPv6 packet per "
                        "datagram; empty datagram attaches the host app)\n",
                g_hostudp_host, (unsigned int)ygg_hostudp_port(g_hostudp));
    }
    /* Multicast: regexp.MustCompile per interface (panic :259), then
     * multicast.New (panic :268). */
    for (i = 0; i < config->multicast_interfaces_count; i++) {
        char rerr[1200];
        const char *pat = config->multicast_interfaces[i].regex != NULL
                              ? config->multicast_interfaces[i].regex
                              : "";
        if (!ygg_go_regexp_validate(pat, rerr, sizeof rerr))
            panic_mustcompile(rerr, strlen(pat));
    }
    if (config->multicast_interfaces_count > 0) {
        if (ygg_multicast_start(g_node, config, &g_multicast,
                                &node_error) != YGG_NODE_OK) {
            ygg_multicast_destroy(g_multicast);
            g_multicast = NULL;
            panic_at(node_error.message, 268, 0x2707);
        }
        (void)fflush(stdout);
    }
    /* TUN (panic :282). */
    if (ygg_node_start_tun(g_node, &node_error) != YGG_NODE_OK)
        panic_at(node_error.message, 282, 0x26c8);
    /* Change user (panic :301). */
    if (g_chuser_to != NULL && g_chuser_to[0] != '\0') {
        char cerr[640];
        const char *admin_listen =
            config->admin_listen != NULL ? config->admin_listen : "";
        if (go_chuser(g_chuser_to, admin_listen, cerr, sizeof cerr) != 0)
            panic_at(cerr, 301, 0x26bc);
    }
    /* notifyfd: newline to the service manager once ready. */
#ifndef _WIN32
    if (g_notifyfd > 0 && g_notifyfd != 1 && g_notifyfd != 2) {
        ssize_t nw = write((int)g_notifyfd, "\n", 1);
        (void)nw;
        close((int)g_notifyfd);
    }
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
            exit_code = 1;
            break;
        }
        if (g_hostudp != NULL) {
            (void)ygg_hostudp_deliver(g_hostudp, from_key, packet,
                                      (size_t)length);
            (void)ygg_hostudp_pump(g_hostudp);
        }
        (void)ygg_node_tun_pump(g_node);
    }

cleanup:
    ygg_hostudp_destroy(g_hostudp);
    g_hostudp = NULL;
    ygg_admin_server_stop(g_admin);
    g_admin = NULL;
    ygg_multicast_destroy(g_multicast);
    g_multicast = NULL;
    if (g_node != NULL) {
        ygg_node_destroy(g_node);
        g_node = NULL;
    }
    flush_deferred();
    return exit_code;
}

#ifdef _WIN32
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

static DWORD WINAPI service_ctrl_handler(DWORD control, DWORD event_type,
                                         LPVOID event_data, LPVOID context)
{
    (void)event_type;
    (void)event_data;
    (void)context;
    switch (control) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
        ygg_logger_infof(&g_logger, "Shutting down service ...");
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

/* C-only hidden flags kept for existing deployments (they are not Go
 * flags and never appear in usage): --config/-c <file> (alias of
 * -useconffile) and -host-udp HOST:PORT. Matched tokens are removed
 * from argv before Go-style parsing; malformed -host-udp values keep
 * the historical C error texts. */
static int hidden_prescan(int argc, char **argv, const char **conffile_out)
{
    int i, out = 1;
    *conffile_out = NULL;
    for (i = 1; i < argc; i++) {
        char *arg = argv[i];
        if (strcmp(arg, "--") == 0) {
            while (i < argc)
                argv[out++] = argv[i++];
            break;
        }
        if ((strcmp(arg, "--config") == 0 || strcmp(arg, "-c") == 0) &&
            i + 1 < argc) {
            *conffile_out = argv[i + 1];
            i++;
            continue;
        }
        if (strcmp(arg, "-host-udp") == 0 && i + 1 < argc) {
            const char *spec = argv[i + 1];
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
            i++;
            continue;
        }
        argv[out++] = arg;
    }
    argv[out] = NULL;
    return out;
}

static void daemon_usage(ygg_flags *fs)
{
    print_usage(stderr, fs->argv0);
}

int main(int argc, char **argv)
{
    ygg_config config;
    ygg_config_error config_error;
    ygg_flags fs;
    int genconf = 0, useconf = 0, normaliseconf = 0, exportkey = 0;
    int confjson = 0, autoconf = 0, ver = 0;
    int getaddr = 0, getsnet = 0, getpkey = 0;
    const char *useconffile = "";
    const char *logto = "stdout";
    const char *loglevel = "info";
    const char *user_value = "";
    long long notifyfd = -1;
    int prc;

    /* Go's os.Stdout writes are unbuffered. */
    setvbuf(stdout, NULL, _IONBF, 0);
    /* C-only extension (no Go counterpart): `yggdrasil-c --stun-test`
     * discovers the reflexive UDP endpoint via STUN (udp+kcp link,
     * stun_client.c). Intercepted before flag parsing, so the Go help
     * surface is unchanged. */
    if (argc > 1 &&
        (strcmp(argv[1], "-stun-test") == 0 ||
         strcmp(argv[1], "--stun-test") == 0))
        return ygg_stun_test_cli(argc - 1, argv + 1);
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif
    {
        const char *hidden_conffile = NULL;
        int new_argc = hidden_prescan(argc, argv, &hidden_conffile);
        if (new_argc < 0)
            return 2;
        if (hidden_conffile != NULL)
            useconffile = hidden_conffile;
        argc = new_argc;
    }
    ygg_flags_init(&fs, argv[0]);
    ygg_flags_set_usage(&fs, daemon_usage);
    ygg_flag_bool(&fs, "genconf", &genconf);
    ygg_flag_bool(&fs, "useconf", &useconf);
    ygg_flag_string(&fs, "useconffile", &useconffile);
    ygg_flag_bool(&fs, "normaliseconf", &normaliseconf);
    ygg_flag_bool(&fs, "exportkey", &exportkey);
    ygg_flag_bool(&fs, "json", &confjson);
    ygg_flag_bool(&fs, "autoconf", &autoconf);
    ygg_flag_bool(&fs, "version", &ver);
    ygg_flag_string(&fs, "logto", &logto);
    ygg_flag_bool(&fs, "address", &getaddr);
    ygg_flag_bool(&fs, "subnet", &getsnet);
    ygg_flag_bool(&fs, "publickey", &getpkey);
    ygg_flag_string(&fs, "loglevel", &loglevel);
    ygg_flag_string(&fs, "user", &user_value);
    ygg_flag_int(&fs, "notifyfd", &notifyfd);
    prc = ygg_flags_parse(&fs, argc, argv, 0);
    if (prc != 0)
        return prc == 1 ? 0 : 2;

    /* Go: signal.NotifyContext is installed before anything else. */
    (void)signal(SIGINT, request_stop);
#ifdef SIGTERM
    (void)signal(SIGTERM, request_stop);
#endif

    ygg_logger_init(&g_logger);
    ygg_logger_open(&g_logger, logto, DAEMON_BUILD_NAME);
    if (normaliseconf)
        ygg_logger_set_level(&g_logger, "error");
    else
        ygg_logger_set_level(&g_logger, loglevel);
    g_chuser_to = user_value;
    g_notifyfd = notifyfd;

    memset(&config, 0, sizeof config);
    ygg_config_init(&config);
    if (!ygg_config_init_defaults(&config, &config_error))
        panic_at(config_error.message, 129, 0x2700);
    if (ver) {
        printf("Build name: %s\n", DAEMON_BUILD_NAME);
        printf("Build version: %s\n", DAEMON_BUILD_VERSION);
        ygg_config_free(&config);
        return 0;
    }
    if (autoconf) {
        /* default-generated config */
    } else if (useconf) {
        size_t text_len = 0;
        char *text = read_all_stdin(&text_len);
        if (text == NULL)
            panic_at("out of memory", 107, 0x271d);
        if (!ygg_config_parse_text(text, text_len, &config, &config_error)) {
            free(text);
            panic_at(config_error.message, 107, 0x271d);
        }
        free(text);
    } else if (useconffile[0] != '\0') {
        if (!ygg_config_load_file(useconffile, &config, &config_error)) {
            if (config_error.stage == 1)
                panic_at(config_error.message, 113, 0x2735);
            panic_at(config_error.message, 116, 0x2729);
        }
    } else if (genconf) {
        size_t len = 0;
        char *buf;
        ygg_config_set_admin_listen(&config, "");
        buf = format_config(&config, confjson, &len);
        if (buf == NULL)
            panic_at("out of memory", 129, 0x2700);
        fwrite(buf, 1, len, stdout);
        free(buf);
        ygg_config_free(&config);
        return 0;
    } else {
        fputs("Usage:\n", stdout);
        print_defaults_only(stderr);
        if (getaddr || getsnet)
            fputs("\nError: You need to specify some config data using "
                  "-useconf or -useconffile.\n",
                  stdout);
        ygg_config_free(&config);
        return 0;
    }

    if (getaddr) {
        uint8_t address[16];
        char text[46];
        ygg_addr_for_key(config.private_key + 32, address);
        ygg_addr_format(address, text);
        printf("%s\n", text);
        ygg_config_free(&config);
        return 0;
    }
    if (getsnet) {
        uint8_t address[16];
        char text[64];
        ygg_addr_for_key(config.private_key + 32, address);
        format_subnet_text(address, text, sizeof text);
        printf("%s\n", text);
        ygg_config_free(&config);
        return 0;
    }
    if (getpkey) {
        char hex[65];
        hex_encode_key(config.private_key + 32, hex);
        printf("%s\n", hex);
        ygg_config_free(&config);
        return 0;
    }
    if (normaliseconf) {
        size_t len = 0;
        char *buf;
        ygg_config_set_admin_listen(&config, "");
        if (config.private_key_path != NULL &&
            config.private_key_path[0] != '\0')
            ygg_config_clear_private_key(&config);
        buf = format_config(&config, confjson, &len);
        if (buf == NULL)
            panic_at("out of memory", 179, 0x2700);
        fwrite(buf, 1, len, stdout);
        free(buf);
        ygg_config_free(&config);
        return 0;
    }
    if (exportkey) {
        char pem[512];
        size_t plen = 0;
        if (!ygg_config_format_pem_private_key(&config, pem, sizeof pem,
                                               &plen))
            panic_at("out of memory", 187, 0x2700);
        fwrite(pem, 1, plen, stdout);
        fputc('\n', stdout);
        ygg_config_free(&config);
        return 0;
    }

#ifdef _WIN32
    {
        /* kardianos/minwinsvc parity: when started by the SCM, connect
         * and run as a service; Stop/Shutdown shut the node down. */
        SERVICE_TABLE_ENTRYA table[2];
        table[0].lpServiceName = (LPSTR)"";
        table[0].lpServiceProc = service_main;
        table[1].lpServiceName = NULL;
        table[1].lpServiceProc = NULL;
        g_service_config = &config;
        if (StartServiceCtrlDispatcherA(table)) {
            int rc = (int)g_service_exit_code;
            ygg_config_free(&config);
            return rc;
        }
        /* ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: interactive run. */
    }
#endif
    {
        int rc = run_node(&config);
        ygg_config_free(&config);
        return rc;
    }
}
