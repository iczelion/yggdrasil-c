/* yggstack-c: TCP forward manager with host<->Yggdrasil relay bridges.
 * Bridges are pumped by one event-loop timer (10 ms); host sockets are
 * nonblocking, Ygg-side connections use the ygg_tcp_stack API. */
#include "yggstack/tcp_forward.h"
#include "ironwood/iw_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET fwd_socket;
#define FWD_INVALID_SOCKET INVALID_SOCKET
#define FWD_SOCKET_ERROR SOCKET_ERROR
#define fwd_shutdown_send(socket) shutdown((socket), SD_SEND)
#else
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
typedef int fwd_socket;
#define FWD_INVALID_SOCKET (-1)
#define FWD_SOCKET_ERROR (-1)
#define fwd_shutdown_send(socket) shutdown((socket), SHUT_WR)
#endif

#define FWD_BUFFER_CAPACITY 16384u
#define FWD_POLL_INTERVAL_MS 2u /* was 10ms: tick quantisation dominated RTT on loopback transfers (T13) */
#define FWD_LISTEN_BACKLOG 16u
#define FWD_CONNECT_TIMEOUT_MS 30000u
#define FWD_CONNECT_RETRY_MS 250u

static int fwd_debug_enabled = -1;

static int fwd_debug(void)
{
    if (fwd_debug_enabled < 0)
        fwd_debug_enabled = getenv("YGGSTACK_FORWARD_DEBUG") != NULL;
    return fwd_debug_enabled;
}

typedef struct fwd_entry {
    ygg_tcp_forward_spec spec;
    fwd_socket host_listener;        /* local-tcp only */
    ygg_tcp_listener *ygg_listener;  /* remote-tcp only */
    uint16_t bound_port;
} fwd_entry;

typedef struct fwd_bridge {
    ygg_tcp_forward_mgr *mgr;
    fwd_entry *entry;
    fwd_socket host;
    int host_connecting;
    ygg_tcp_conn *ygg;
    uint8_t host_to_ygg[FWD_BUFFER_CAPACITY];
    size_t host_to_ygg_length;
    uint8_t ygg_to_host[FWD_BUFFER_CAPACITY];
    size_t ygg_to_host_length;
    int host_eof;
    int ygg_eof;
    int stream_started;
    int ygg_close_sent;
    int host_shutdown_sent;
    int failed;
    int zombie; /* host side gone; drain Ygg side until CLOSED/FAILED */
    uint64_t connect_deadline;
    uint64_t next_connect_attempt;
    struct fwd_bridge *next;
} fwd_bridge;

struct ygg_tcp_forward_mgr {
    ygg_event_loop *loop;
    ygg_tcp_stack *stack;
    fwd_entry entries[YGG_TCP_FORWARD_MAX];
    size_t entry_count;
    fwd_bridge *bridges;
    size_t bridge_count;
    ygg_event_id timer_id;
    int started;
};

static int socket_would_block(int error)
{
#ifdef _WIN32
    return error == WSAEWOULDBLOCK || error == WSAEINTR ||
           error == WSAEINPROGRESS;
#else
    return error == EWOULDBLOCK || error == EAGAIN || error == EINTR ||
           error == EINPROGRESS;
#endif
}

static int socket_last_error(void)
{
#ifdef _WIN32
    return WSAGetLastError();
#else
    return errno;
#endif
}

static void socket_close(fwd_socket socket)
{
    if (socket == FWD_INVALID_SOCKET)
        return;
#ifdef _WIN32
    (void)closesocket(socket);
#else
    (void)close(socket);
#endif
}

static int socket_set_nonblocking(fwd_socket socket)
{
#ifdef _WIN32
    u_long enabled = 1;
    return ioctlsocket(socket, FIONBIO, &enabled) == 0;
#else
    int flags = fcntl(socket, F_GETFL, 0);
    return flags >= 0 && fcntl(socket, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

static int socket_connect_done(fwd_socket socket)
{
    /* Writability check with error extraction; 0 = still pending. */
    fd_set write_set, error_set;
    struct timeval timeout;
    int result;
    int socket_error = 0;
    socklen_t length = (socklen_t)sizeof socket_error;
    FD_ZERO(&write_set);
    FD_ZERO(&error_set);
    FD_SET(socket, &write_set);
    FD_SET(socket, &error_set);
    timeout.tv_sec = 0;
    timeout.tv_usec = 0;
    result = select((int)socket + 1, NULL, &write_set, &error_set, &timeout);
    if (result <= 0)
        return 0;
    if (getsockopt(socket, SOL_SOCKET, SO_ERROR, (char *)&socket_error,
                   &length) != 0 || socket_error != 0)
        return -1;
    return 1;
}

static fwd_socket socket_connect_start(uint32_t ipv4_host_order,
                                       uint16_t port, int *pending_out)
{
    struct sockaddr_in address;
    fwd_socket handle;
    *pending_out = 0;
    handle = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (handle == FWD_INVALID_SOCKET)
        return FWD_INVALID_SOCKET;
    if (!socket_set_nonblocking(handle)) {
        socket_close(handle);
        return FWD_INVALID_SOCKET;
    }
    memset(&address, 0, sizeof address);
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(ipv4_host_order);
    if (connect(handle, (const struct sockaddr *)&address,
                sizeof address) != 0) {
        int error = socket_last_error();
        if (!socket_would_block(error)) {
            socket_close(handle);
            return FWD_INVALID_SOCKET;
        }
        *pending_out = 1;
    }
    return handle;
}

static fwd_socket socket_listen_start(uint32_t ipv4_host_order,
                                      uint16_t port, uint16_t *bound_port,
                                      int *os_error_out)
{
    struct sockaddr_in address;
    fwd_socket handle;
    socklen_t length = (socklen_t)sizeof address;
    if (os_error_out != NULL)
        *os_error_out = 0;
    handle = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (handle == FWD_INVALID_SOCKET) {
        if (os_error_out != NULL)
            *os_error_out = socket_last_error();
        return FWD_INVALID_SOCKET;
    }
    {
        int enabled = 1;
        (void)setsockopt(handle, SOL_SOCKET, SO_REUSEADDR,
                         (const char *)&enabled, sizeof enabled);
    }
    if (!socket_set_nonblocking(handle)) {
        socket_close(handle);
        return FWD_INVALID_SOCKET;
    }
    memset(&address, 0, sizeof address);
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(ipv4_host_order);
    if (bind(handle, (const struct sockaddr *)&address, sizeof address) != 0 ||
        listen(handle, (int)FWD_LISTEN_BACKLOG) != 0) {
        if (os_error_out != NULL)
            *os_error_out = socket_last_error();
        socket_close(handle);
        return FWD_INVALID_SOCKET;
    }
    if (getsockname(handle, (struct sockaddr *)&address, &length) != 0) {
        socket_close(handle);
        return FWD_INVALID_SOCKET;
    }
    *bound_port = ntohs(address.sin_port);
    return handle;
}

static void bridge_free(fwd_bridge *bridge)
{
    socket_close(bridge->host);
    free(bridge);
}

static void bridge_teardown_host(fwd_bridge *bridge)
{
    /* Lose the host side and wait for the Ygg connection to close/expire. */
    if (bridge->host != FWD_INVALID_SOCKET) {
        socket_close(bridge->host);
        bridge->host = FWD_INVALID_SOCKET;
    }
    bridge->host_to_ygg_length = 0;
    bridge->ygg_to_host_length = 0;
    bridge->zombie = 1;
    if (bridge->ygg != NULL && !bridge->ygg_close_sent) {
        (void)ygg_tcp_close(bridge->ygg, iw_now_ms());
        bridge->ygg_close_sent = 1;
    }
}

static const char *state_name(ygg_tcp_conn_state state)
{
    switch (state) {
    case YGG_TCP_STATE_CLOSED: return "CLOSED";
    case YGG_TCP_STATE_SYN_SENT: return "SYN_SENT";
    case YGG_TCP_STATE_SYN_RECEIVED: return "SYN_RECEIVED";
    case YGG_TCP_STATE_ESTABLISHED: return "ESTABLISHED";
    case YGG_TCP_STATE_FIN_WAIT_1: return "FIN_WAIT_1";
    case YGG_TCP_STATE_FIN_WAIT_2: return "FIN_WAIT_2";
    case YGG_TCP_STATE_CLOSE_WAIT: return "CLOSE_WAIT";
    case YGG_TCP_STATE_CLOSING: return "CLOSING";
    case YGG_TCP_STATE_LAST_ACK: return "LAST_ACK";
    case YGG_TCP_STATE_TIME_WAIT: return "TIME_WAIT";
    case YGG_TCP_STATE_FAILED: return "FAILED";
    default: return "?";
    }
}

static void bridge_pump(fwd_bridge *bridge, uint64_t now_ms)
{
    ygg_tcp_conn *ygg = bridge->ygg;
    int ygg_done;

    if (bridge->host_connecting && bridge->host != FWD_INVALID_SOCKET) {
        int progress = socket_connect_done(bridge->host);
        if (progress < 0) {
            bridge->failed = 1;
        } else if (progress > 0) {
            bridge->host_connecting = 0;
        } else {
            return; /* still connecting */
        }
    }

    /* Start/retry the Ygg-side connect while the host side is alive. The
     * SYN send fails until the route is resolved, so keep retrying until
     * the deadline like a port-forward client expects. */
    if (!bridge->zombie && !bridge->failed &&
        bridge->host != FWD_INVALID_SOCKET && bridge->ygg == NULL) {
        if (now_ms >= bridge->connect_deadline) {
            bridge->failed = 1;
        } else if (now_ms >= bridge->next_connect_attempt) {
            ygg_tcp_conn *connection = NULL;
            ygg_tcp_stack_result result =
                ygg_tcp_connect(bridge->mgr->stack,
                                bridge->entry->spec.ygg_target,
                                bridge->entry->spec.ygg_port, 0, now_ms,
                                &connection);
            if (fwd_debug())
                fprintf(stderr, "fwd: connect attempt -> result=%d conn=%p\n",
                        (int)result, (void *)connection);
            if (result == YGG_TCP_STACK_OK && connection != NULL) {
                bridge->ygg = connection;
            } else if (connection != NULL) {
                ygg_tcp_conn_state state = ygg_tcp_conn_get_state(connection);
                if (state == YGG_TCP_STATE_CLOSED ||
                    state == YGG_TCP_STATE_FAILED) {
                    (void)ygg_tcp_conn_release(connection);
                    bridge->next_connect_attempt =
                        now_ms + FWD_CONNECT_RETRY_MS;
                } else {
                    bridge->ygg = connection; /* pending, driven by ticks */
                }
            } else {
                bridge->failed = 1;
            }
        }
    }

    /* Ygg -> host. Read/write API errors on a live connection are
     * transient (pre-handshake ERR_STATE, FAILED error codes); the state
     * machine below decides the bridge fate, never the I/O result. */
    if (ygg != NULL && !bridge->ygg_eof) {
        size_t space = FWD_BUFFER_CAPACITY - bridge->ygg_to_host_length;
        if (space > 0) {
            size_t received = 0;
            ygg_tcp_stack_result result =
                ygg_tcp_read(ygg, bridge->ygg_to_host +
                             bridge->ygg_to_host_length, space, &received,
                             now_ms);
            if (result == YGG_TCP_STACK_OK && received > 0) {
                bridge->ygg_to_host_length += received;
                if (!bridge->stream_started && fwd_debug())
                    fprintf(stderr, "fwd: ygg->host %u bytes\n",
                            (unsigned)received);
                bridge->stream_started = 1;
            } else if (result == YGG_TCP_STACK_EOF) {
                if (fwd_debug())
                    fprintf(stderr, "fwd: ygg EOF\n");
                bridge->ygg_eof = 1;
            }
        }
    }

    /* host -> Ygg */
    if (ygg != NULL && bridge->host_to_ygg_length > 0 &&
        !bridge->ygg_close_sent) {
        size_t accepted = 0;
        ygg_tcp_stack_result result =
            ygg_tcp_write(ygg, bridge->host_to_ygg,
                          bridge->host_to_ygg_length, &accepted, now_ms);
        if (result == YGG_TCP_STACK_OK && accepted > 0) {
            memmove(bridge->host_to_ygg, bridge->host_to_ygg + accepted,
                    bridge->host_to_ygg_length - accepted);
            bridge->host_to_ygg_length -= accepted;
            if (!bridge->stream_started && fwd_debug())
                fprintf(stderr, "fwd: host->ygg %u bytes\n",
                        (unsigned)accepted);
            bridge->stream_started = 1;
        }
    }

    if (bridge->zombie || bridge->failed) {
        bridge_teardown_host(bridge);
    } else {
        /* host read */
        if (bridge->host != FWD_INVALID_SOCKET && !bridge->host_eof) {
            size_t space = FWD_BUFFER_CAPACITY - bridge->host_to_ygg_length;
            if (space > 0) {
                int received = recv(bridge->host,
                    (char *)(bridge->host_to_ygg + bridge->host_to_ygg_length),
                    (int)space, 0);
                if (received > 0) {
                    bridge->host_to_ygg_length += (size_t)received;
                } else if (received == 0) {
                    bridge->host_eof = 1;
                } else if (!socket_would_block(socket_last_error())) {
                    bridge->failed = 1;
                }
            }
        }
        /* host write */
        if (bridge->host != FWD_INVALID_SOCKET &&
            bridge->ygg_to_host_length > 0) {
            int sent = send(bridge->host,
                            (const char *)bridge->ygg_to_host,
                            (int)bridge->ygg_to_host_length, 0);
            if (sent > 0) {
                memmove(bridge->ygg_to_host, bridge->ygg_to_host + sent,
                        bridge->ygg_to_host_length - (size_t)sent);
                bridge->ygg_to_host_length -= (size_t)sent;
            } else if (sent < 0 && !socket_would_block(socket_last_error())) {
                bridge->failed = 1;
            }
        }
    }

    /* half-close transitions */
    if (!bridge->zombie && bridge->host_eof &&
        bridge->host_to_ygg_length == 0 && ygg != NULL &&
        !bridge->ygg_close_sent) {
        (void)ygg_tcp_close(ygg, now_ms);
        bridge->ygg_close_sent = 1;
    }
    if (!bridge->zombie && bridge->ygg_eof &&
        bridge->ygg_to_host_length == 0 &&
        bridge->host != FWD_INVALID_SOCKET && !bridge->host_shutdown_sent) {
        (void)fwd_shutdown_send(bridge->host);
        bridge->host_shutdown_sent = 1;
    }

    /* completion: both directions finished and the Ygg conn released */
    ygg_done = ygg == NULL;
    if (ygg != NULL) {
        ygg_tcp_conn_state state = ygg_tcp_conn_get_state(ygg);
        if (state == YGG_TCP_STATE_CLOSED || state == YGG_TCP_STATE_FAILED) {
            if (fwd_debug())
                fprintf(stderr, "fwd: ygg conn %s after %s, releasing\n",
                        state_name(state),
                        bridge->stream_started ? "stream" : "no data");
            (void)ygg_tcp_conn_release(ygg);
            bridge->ygg = NULL;
            ygg_done = 1;
            if (!bridge->ygg_eof) {
                if (bridge->ygg_close_sent) {
                    bridge->ygg_eof = 1; /* our close completed */
                } else if (bridge->stream_started) {
                    bridge->failed = 1; /* mid-stream loss */
                }
                /* else: connection died before any data; retry connect */
            }
        }
    }
    if (ygg_done && bridge->host_to_ygg_length == 0 &&
        bridge->ygg_to_host_length == 0 &&
        (bridge->zombie || (bridge->host_eof && bridge->ygg_eof) ||
         bridge->failed)) {
        bridge->host_eof = 1;
        bridge->ygg_eof = 1;
    }
}

static int bridge_finished(const fwd_bridge *bridge)
{
    if (bridge->ygg != NULL)
        return 0;
    return bridge->host_to_ygg_length == 0 &&
           bridge->ygg_to_host_length == 0 &&
           (bridge->zombie || (bridge->host_eof && bridge->ygg_eof) ||
            bridge->failed);
}

static fwd_bridge *bridge_new(ygg_tcp_forward_mgr *mgr, fwd_entry *entry)
{
    fwd_bridge *bridge;
    if (mgr->bridge_count >= YGG_TCP_FORWARD_MAX_BRIDGES)
        return NULL;
    bridge = (fwd_bridge *)calloc(1, sizeof *bridge);
    if (bridge == NULL)
        return NULL;
    bridge->mgr = mgr;
    bridge->entry = entry;
    bridge->host = FWD_INVALID_SOCKET;
    bridge->next = mgr->bridges;
    mgr->bridges = bridge;
    mgr->bridge_count++;
    return bridge;
}

static void bridge_reap(ygg_tcp_forward_mgr *mgr)
{
    fwd_bridge **link = &mgr->bridges;
    while (*link != NULL) {
        fwd_bridge *bridge = *link;
        if (bridge_finished(bridge)) {
            *link = bridge->next;
            mgr->bridge_count--;
            bridge_free(bridge);
        } else {
            link = &bridge->next;
        }
    }
}

static void forward_tick(ygg_event_loop *loop, ygg_event_id timer_id,
                         void *context)
{
    ygg_tcp_forward_mgr *mgr = (ygg_tcp_forward_mgr *)context;
    fwd_bridge *bridge;
    size_t i;
    uint64_t now_ms = iw_now_ms();
    (void)loop;
    (void)timer_id;

    for (i = 0; i < mgr->entry_count; i++) {
        fwd_entry *entry = &mgr->entries[i];
        if (entry->spec.remote) {
            if (entry->ygg_listener != NULL) {
                for (;;) {
                    ygg_tcp_conn *connection = NULL;
                    fwd_bridge *created;
                    if (ygg_tcp_accept(entry->ygg_listener, &connection) !=
                        YGG_TCP_STACK_OK)
                        break;
                    created = bridge_new(mgr, entry);
                    if (created == NULL) {
                        (void)ygg_tcp_close(connection, now_ms);
                        (void)ygg_tcp_conn_release(connection);
                        break;
                    }
                    created->ygg = connection;
                    created->host = socket_connect_start(
                        entry->spec.host_ipv4_host_order,
                        entry->spec.host_port, &created->host_connecting);
                    if (created->host == FWD_INVALID_SOCKET)
                        created->failed = 1;
                    if (fwd_debug())
                        fprintf(stderr,
                                "fwd: remote-tcp ygg accepted, host %s\n",
                                created->host == FWD_INVALID_SOCKET ?
                                "connect failed" : "connecting");
                }
            }
        } else if (entry->host_listener != FWD_INVALID_SOCKET) {
            for (;;) {
                struct sockaddr_in address;
                socklen_t length = (socklen_t)sizeof address;
                fwd_socket accepted = accept(entry->host_listener,
                    (struct sockaddr *)&address, &length);
                fwd_bridge *created;
                if (accepted == FWD_INVALID_SOCKET)
                    break;
                (void)socket_set_nonblocking(accepted);
                created = bridge_new(mgr, entry);
                if (created == NULL) {
                    socket_close(accepted);
                    break;
                }
                created->host = accepted;
                created->connect_deadline = now_ms + FWD_CONNECT_TIMEOUT_MS;
                created->next_connect_attempt = now_ms;
                if (fwd_debug())
                    fprintf(stderr, "fwd: local-tcp host accepted\n");
            }
        }
    }
    for (bridge = mgr->bridges; bridge != NULL; bridge = bridge->next)
        bridge_pump(bridge, now_ms);
    bridge_reap(mgr);
    (void)ygg_tcp_stack_tick(mgr->stack, now_ms);
    if (mgr->started)
        (void)ygg_event_loop_add_timer(mgr->loop, FWD_POLL_INTERVAL_MS,
                                       forward_tick, mgr, &mgr->timer_id);
}

ygg_tcp_forward_mgr *ygg_tcp_forward_create(ygg_event_loop *loop,
                                            ygg_tcp_stack *stack)
{
    ygg_tcp_forward_mgr *mgr;
    if (loop == NULL || stack == NULL)
        return NULL;
    mgr = (ygg_tcp_forward_mgr *)calloc(1, sizeof *mgr);
    if (mgr == NULL)
        return NULL;
    mgr->loop = loop;
    mgr->stack = stack;
    return mgr;
}

int ygg_tcp_forward_add(ygg_tcp_forward_mgr *mgr,
                        const ygg_tcp_forward_spec *spec)
{
    if (mgr == NULL || spec == NULL || mgr->started)
        return 0;
    if (mgr->entry_count >= YGG_TCP_FORWARD_MAX)
        return 0;
    mgr->entries[mgr->entry_count].spec = *spec;
    mgr->entries[mgr->entry_count].host_listener = FWD_INVALID_SOCKET;
    mgr->entry_count++;
    return 1;
}

static int forward_ensure_timer(ygg_tcp_forward_mgr *mgr)
{
    if (mgr->timer_id != 0)
        return 1;
    mgr->started = 1;
    return ygg_event_loop_add_timer(mgr->loop, FWD_POLL_INTERVAL_MS,
                                    forward_tick, mgr, &mgr->timer_id) ==
           YGG_EVENT_LOOP_OK;
}

int ygg_tcp_forward_start_one(ygg_tcp_forward_mgr *mgr, size_t index,
                              int *os_error_out)
{
    fwd_entry *entry;
    if (os_error_out != NULL)
        *os_error_out = 0;
    if (mgr == NULL || index >= mgr->entry_count)
        return 0;
    entry = &mgr->entries[index];
    if (entry->spec.remote) {
        if (entry->ygg_listener != NULL)
            return forward_ensure_timer(mgr);
        if (entry->spec.ygg_port == 0)
            return 0;
        entry->ygg_listener = ygg_tcp_listen(mgr->stack,
                                entry->spec.ygg_port, FWD_LISTEN_BACKLOG);
        if (entry->ygg_listener == NULL)
            return 0;
        entry->bound_port = entry->spec.ygg_port;
    } else {
        if (entry->host_listener != FWD_INVALID_SOCKET)
            return forward_ensure_timer(mgr);
        entry->host_listener = socket_listen_start(
            entry->spec.listen_ipv4_host_order, entry->spec.listen_port,
            &entry->bound_port, os_error_out);
        if (entry->host_listener == FWD_INVALID_SOCKET)
            return 0;
    }
    return forward_ensure_timer(mgr);
}

int ygg_tcp_forward_start(ygg_tcp_forward_mgr *mgr)
{
    size_t i;
    if (mgr == NULL)
        return 0;
    for (i = 0; i < mgr->entry_count; i++)
        if (!ygg_tcp_forward_start_one(mgr, i, NULL))
            return 0;
    return forward_ensure_timer(mgr);
}

size_t ygg_tcp_forward_count(const ygg_tcp_forward_mgr *mgr)
{
    return mgr != NULL ? mgr->entry_count : 0;
}

size_t ygg_tcp_forward_local_count(const ygg_tcp_forward_mgr *mgr)
{
    size_t i, count = 0;
    if (mgr == NULL)
        return 0;
    for (i = 0; i < mgr->entry_count; i++)
        if (!mgr->entries[i].spec.remote)
            count++;
    return count;
}

uint16_t ygg_tcp_forward_local_bound_port(const ygg_tcp_forward_mgr *mgr,
                                          size_t ordinal)
{
    size_t i;
    if (mgr == NULL)
        return 0;
    for (i = 0; i < mgr->entry_count; i++) {
        if (mgr->entries[i].spec.remote)
            continue;
        if (ordinal == 0)
            return mgr->entries[i].bound_port;
        ordinal--;
    }
    return 0;
}

uint16_t ygg_tcp_forward_local_port(const ygg_tcp_forward_mgr *mgr,
                                    size_t index)
{
    if (mgr == NULL || index >= mgr->entry_count)
        return 0;
    return mgr->entries[index].bound_port;
}

void ygg_tcp_forward_destroy(ygg_tcp_forward_mgr *mgr)
{
    fwd_bridge *bridge;
    size_t i;
    if (mgr == NULL)
        return;
    mgr->started = 0;
    if (mgr->timer_id != 0)
        (void)ygg_event_loop_cancel_timer(mgr->loop, mgr->timer_id);
    bridge = mgr->bridges;
    while (bridge != NULL) {
        fwd_bridge *next = bridge->next;
        if (bridge->host != FWD_INVALID_SOCKET)
            socket_close(bridge->host);
        if (bridge->ygg != NULL)
            (void)ygg_tcp_close(bridge->ygg, iw_now_ms());
        /* Stack destroy releases remaining Ygg connections. */
        free(bridge);
        bridge = next;
    }
    mgr->bridges = NULL;
    for (i = 0; i < mgr->entry_count; i++) {
        if (mgr->entries[i].host_listener != FWD_INVALID_SOCKET)
            socket_close(mgr->entries[i].host_listener);
    }
    free(mgr);
}
