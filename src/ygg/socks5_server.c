/* Nonblocking host-socket SOCKS5 server backed by ygg_tcp_stack. */
#include "yggdrasil/socks5_server.h"

#include "yggdrasil/socks5.h"
#include "ironwood/iw_conn.h"
#include "ironwood/iw_platform.h"

#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
typedef SOCKET socks_socket;
#define SOCKS_INVALID_SOCKET INVALID_SOCKET
#define SOCKS_SOCKET_ERROR SOCKET_ERROR
#else
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
typedef int socks_socket;
#define SOCKS_INVALID_SOCKET (-1)
#define SOCKS_SOCKET_ERROR (-1)
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
#endif

#define SOCKS_BUFFER_CAPACITY 16384u
#define SOCKS_IO_CHUNK 4096u
#define SOCKS_LISTEN_BACKLOG 32
#define SOCKS_ACCEPTS_PER_TURN 8u

#define SOCKS_IO_WOULD_BLOCK (-2)
#define SOCKS_IO_FAILED (-1)

typedef enum client_phase {
    CLIENT_PROTOCOL = 0,
    CLIENT_CONNECTING,
    CLIENT_RELAY,
    CLIENT_CLOSING,
    CLIENT_DRAINING
} client_phase;

typedef struct socks5_client {
    struct ygg_socks5_server *server;
    socks_socket socket;
    ygg_event_id watch_id;
    ygg_socks5_session *protocol;
    ygg_tcp_conn *tcp;
    client_phase phase;
    uint8_t client_to_stack[SOCKS_BUFFER_CAPACITY];
    size_t client_to_stack_length;
    uint8_t stack_to_client[SOCKS_BUFFER_CAPACITY];
    size_t stack_to_client_length;
    int host_eof;
    int remote_eof;
    int host_write_shutdown;
    int tcp_close_requested;
    int close_after_flush;
} socks5_client;

struct ygg_socks5_server {
    ygg_event_loop *loop;
    ygg_tcp_stack *stack;
    socks_socket listener;
    ygg_event_id listener_watch_id;
    ygg_event_id timer_id;
    uint16_t port;
    int closed;
    int last_os_error;
    socks5_client *sessions[YGG_SOCKS5_SERVER_MAX_SESSIONS];
};

static int socket_last_error(void)
{
#ifdef _WIN32
    return WSAGetLastError();
#else
    return errno;
#endif
}

static int socket_would_block(int error)
{
#ifdef _WIN32
    return error == WSAEWOULDBLOCK || error == WSAEINTR;
#else
    return error == EAGAIN || error == EWOULDBLOCK || error == EINTR;
#endif
}

static void socket_close(socks_socket socket)
{
    if (socket == SOCKS_INVALID_SOCKET)
        return;
#ifdef _WIN32
    (void)closesocket(socket);
#else
    (void)close(socket);
#endif
}

static int socket_set_nonblocking(socks_socket socket, int *error_out)
{
#ifdef _WIN32
    u_long enabled = 1;
    if (ioctlsocket(socket, FIONBIO, &enabled) != 0) {
        if (error_out != NULL)
            *error_out = socket_last_error();
        return 0;
    }
#else
    int flags = fcntl(socket, F_GETFL, 0);
    if (flags < 0 || fcntl(socket, F_SETFL, flags | O_NONBLOCK) < 0) {
        if (error_out != NULL)
            *error_out = socket_last_error();
        return 0;
    }
#ifdef SO_NOSIGPIPE
    {
        int enabled = 1;
        (void)setsockopt(socket, SOL_SOCKET, SO_NOSIGPIPE,
                         &enabled, sizeof enabled);
    }
#endif
#endif
    return 1;
}

static int socket_recv(socks_socket socket, uint8_t *buffer, size_t capacity)
{
#ifdef _WIN32
    int result;
    if (capacity > (size_t)0x7fffffff)
        capacity = (size_t)0x7fffffff;
    result = recv(socket, (char *)buffer, (int)capacity, 0);
    if (result == SOCKET_ERROR) {
        int error = socket_last_error();
        return socket_would_block(error) ? SOCKS_IO_WOULD_BLOCK
                                         : SOCKS_IO_FAILED;
    }
    return result;
#else
    ssize_t result = recv(socket, buffer, capacity, 0);
    if (result < 0) {
        int error = socket_last_error();
        return socket_would_block(error) ? SOCKS_IO_WOULD_BLOCK
                                         : SOCKS_IO_FAILED;
    }
    if (result > 0x7fffffff)
        return SOCKS_IO_FAILED;
    return (int)result;
#endif
}

static int socket_send(socks_socket socket, const uint8_t *buffer, size_t length)
{
#ifdef _WIN32
    int result;
    if (length > (size_t)0x7fffffff)
        length = (size_t)0x7fffffff;
    result = send(socket, (const char *)buffer, (int)length, 0);
    if (result == SOCKET_ERROR) {
        int error = socket_last_error();
        return socket_would_block(error) ? SOCKS_IO_WOULD_BLOCK
                                         : SOCKS_IO_FAILED;
    }
    return result;
#else
    ssize_t result = send(socket, buffer, length, MSG_NOSIGNAL);
    if (result < 0) {
        int error = socket_last_error();
        return socket_would_block(error) ? SOCKS_IO_WOULD_BLOCK
                                         : SOCKS_IO_FAILED;
    }
    if (result > 0x7fffffff)
        return SOCKS_IO_FAILED;
    return (int)result;
#endif
}

static void queue_consume(uint8_t *buffer, size_t *length, size_t consumed)
{
    if (consumed >= *length) {
        *length = 0;
        return;
    }
    memmove(buffer, buffer + consumed, *length - consumed);
    *length -= consumed;
}

static int queue_append(uint8_t *buffer, size_t *length,
                        const uint8_t *data, size_t data_length)
{
    if (data_length > SOCKS_BUFFER_CAPACITY - *length)
        return 0;
    if (data_length != 0)
        memcpy(buffer + *length, data, data_length);
    *length += data_length;
    return 1;
}

static int queue_socks_reply(socks5_client *client, uint8_t reply_code,
                             const uint8_t address[16], uint16_t port)
{
    uint8_t reply[YGG_SOCKS5_REPLY_IPV6_SIZE];
    size_t length = ygg_socks5_build_reply(reply, sizeof reply, reply_code,
                                           address, port);
    return length != 0 && queue_append(client->stack_to_client,
                                       &client->stack_to_client_length,
                                       reply, length);
}

static void client_begin_drain(socks5_client *client, uint64_t now_ms);
static void server_update_client_watch(socks5_client *client);
static void server_poll_client(socks5_client *client, uint64_t now_ms);

static void client_close_host(socks5_client *client)
{
    if (client->watch_id != 0) {
        (void)ygg_event_loop_remove_socket(client->server->loop,
                                           client->watch_id);
        client->watch_id = 0;
    }
    if (client->socket != SOCKS_INVALID_SOCKET) {
        socket_close(client->socket);
        client->socket = SOCKS_INVALID_SOCKET;
    }
}

static void client_begin_drain(socks5_client *client, uint64_t now_ms)
{
    ygg_tcp_conn_state state;
    if (client->phase == CLIENT_DRAINING)
        return;
    client->phase = CLIENT_DRAINING;
    client_close_host(client);
    if (client->protocol != NULL) {
        ygg_socks5_session_destroy(client->protocol);
        client->protocol = NULL;
    }
    client->client_to_stack_length = 0;
    client->stack_to_client_length = 0;
    if (client->tcp == NULL)
        return;
    state = ygg_tcp_conn_get_state(client->tcp);
    if (!client->tcp_close_requested &&
        (state == YGG_TCP_STATE_ESTABLISHED ||
         state == YGG_TCP_STATE_CLOSE_WAIT)) {
        if (ygg_tcp_close(client->tcp, now_ms) == YGG_TCP_STACK_OK)
            client->tcp_close_requested = 1;
    }
}

static void client_free(socks5_client *client)
{
    if (client == NULL)
        return;
    client_close_host(client);
    if (client->protocol != NULL)
        ygg_socks5_session_destroy(client->protocol);
    free(client);
}

static void server_reap_client(ygg_socks5_server *server, size_t index,
                               uint64_t now_ms)
{
    socks5_client *client = server->sessions[index];
    ygg_tcp_conn_state state;
    if (client == NULL || client->phase != CLIENT_DRAINING)
        return;
    if (client->tcp != NULL) {
        state = ygg_tcp_conn_get_state(client->tcp);
        if (!client->tcp_close_requested &&
            (state == YGG_TCP_STATE_ESTABLISHED ||
             state == YGG_TCP_STATE_CLOSE_WAIT)) {
            if (ygg_tcp_close(client->tcp, now_ms) == YGG_TCP_STACK_OK)
                client->tcp_close_requested = 1;
            state = ygg_tcp_conn_get_state(client->tcp);
        }
        if (state != YGG_TCP_STATE_CLOSED && state != YGG_TCP_STATE_FAILED)
            return;
        (void)ygg_tcp_conn_release(client->tcp);
        client->tcp = NULL;
    }
    server->sessions[index] = NULL;
    client_free(client);
}

static void client_close_after_flush(socks5_client *client)
{
    client->phase = CLIENT_CLOSING;
    client->close_after_flush = 1;
}

static uint8_t map_connect_error(ygg_tcp_stack_result result)
{
    if (result == YGG_TCP_STACK_ERR_RESET)
        return YGG_SOCKS5_REP_CONNECTION_REFUSED;
    if (result == YGG_TCP_STACK_ERR_TIMEOUT)
        return YGG_SOCKS5_REP_HOST_UNREACHABLE;
    if (result == YGG_TCP_STACK_ERR_NO_PORT ||
        result == YGG_TCP_STACK_ERR_NOMEM)
        return YGG_SOCKS5_REP_GENERAL_FAILURE;
    return YGG_SOCKS5_REP_HOST_UNREACHABLE;
}

static void client_fail_connect(socks5_client *client,
                                ygg_tcp_stack_result reason,
                                uint64_t now_ms)
{
    uint8_t reply_code = map_connect_error(reason);
    if (client->tcp != NULL) {
        ygg_tcp_conn_state state = ygg_tcp_conn_get_state(client->tcp);
        if (state == YGG_TCP_STATE_CLOSED || state == YGG_TCP_STATE_FAILED) {
            (void)ygg_tcp_conn_release(client->tcp);
            client->tcp = NULL;
        } else if (state == YGG_TCP_STATE_ESTABLISHED ||
                   state == YGG_TCP_STATE_CLOSE_WAIT) {
            if (ygg_tcp_close(client->tcp, now_ms) == YGG_TCP_STACK_OK)
                client->tcp_close_requested = 1;
        }
    }
    if (!queue_socks_reply(client, reply_code, NULL, 0)) {
        client_begin_drain(client, now_ms);
        return;
    }
    client_close_after_flush(client);
}

static int client_start_connect(socks5_client *client,
                                const ygg_socks5_request *request,
                                uint64_t now_ms)
{
    ygg_tcp_stack_result result;
    ygg_tcp_conn *connection = NULL;
    if (request->command != YGG_SOCKS5_CMD_CONNECT) {
        if (!queue_socks_reply(client,
                               YGG_SOCKS5_REP_COMMAND_NOT_SUPPORTED,
                               NULL, 0))
            return 0;
        client_close_after_flush(client);
        return 1;
    }
    if (request->address_type != YGG_SOCKS5_ATYP_IPV6) {
        if (!queue_socks_reply(client,
                               YGG_SOCKS5_REP_ADDRESS_TYPE_NOT_SUPPORTED,
                               NULL, 0))
            return 0;
        client_close_after_flush(client);
        return 1;
    }
    result = ygg_tcp_connect(client->server->stack, request->address,
                             request->port, 0, now_ms, &connection);
    if (connection != NULL)
        client->tcp = connection;
    if (result != YGG_TCP_STACK_OK) {
        client_fail_connect(client, result, now_ms);
        return 1;
    }
    if (client->tcp == NULL) {
        client_fail_connect(client, YGG_TCP_STACK_ERR_NOMEM, now_ms);
        return 1;
    }
    client->phase = CLIENT_CONNECTING;
    return 1;
}

static void client_parse_protocol(socks5_client *client,
                                  const uint8_t *input, size_t length,
                                  uint64_t now_ms)
{
    size_t position = 0;
    while (position < length && client->phase == CLIENT_PROTOCOL) {
        size_t consumed = 0;
        ygg_socks5_result result = ygg_socks5_feed(
            client->protocol, input + position, length - position, &consumed);
        if (consumed > length - position) {
            client_begin_drain(client, now_ms);
            return;
        }
        position += consumed;
        if (result == YGG_SOCKS5_METHOD_REPLY_READY ||
            result == YGG_SOCKS5_METHOD_REJECTED) {
            uint8_t method_reply[2];
            if (!ygg_socks5_take_method_reply(client->protocol, method_reply) ||
                !queue_append(client->stack_to_client,
                              &client->stack_to_client_length,
                              method_reply, sizeof method_reply)) {
                client_begin_drain(client, now_ms);
                return;
            }
            if (result == YGG_SOCKS5_METHOD_REJECTED) {
                client_close_after_flush(client);
                break;
            }
            continue;
        }
        if (result == YGG_SOCKS5_REQUEST_READY) {
            const ygg_socks5_request *request = NULL;
            if (ygg_socks5_get_request(client->protocol, &request) !=
                    YGG_SOCKS5_REQUEST_READY || request == NULL ||
                !client_start_connect(client, request, now_ms)) {
                client_begin_drain(client, now_ms);
                return;
            }
            if (client->phase == CLIENT_CONNECTING && position < length &&
                !queue_append(client->client_to_stack,
                              &client->client_to_stack_length,
                              input + position, length - position)) {
                client_begin_drain(client, now_ms);
                return;
            }
            return;
        }
        if (result == YGG_SOCKS5_PROTOCOL_REJECTED) {
            uint8_t reply_code = ygg_socks5_rejection_code(client->protocol);
            if (!queue_socks_reply(client, reply_code, NULL, 0)) {
                client_begin_drain(client, now_ms);
                return;
            }
            client_close_after_flush(client);
            return;
        }
        if (result == YGG_SOCKS5_NEED_MORE)
            return;
        if (result < 0) {
            client_begin_drain(client, now_ms);
            return;
        }
        if (consumed == 0)
            return;
    }
}

static int client_flush_host(socks5_client *client)
{
    while (client->stack_to_client_length != 0) {
        int sent = socket_send(client->socket, client->stack_to_client,
                               client->stack_to_client_length);
        if (sent == SOCKS_IO_WOULD_BLOCK)
            return 1;
        if (sent <= 0)
            return 0;
        queue_consume(client->stack_to_client,
                      &client->stack_to_client_length, (size_t)sent);
    }
    return 1;
}

static int client_read_host(socks5_client *client, uint64_t now_ms)
{
    uint8_t input[SOCKS_IO_CHUNK];
    size_t available = SOCKS_BUFFER_CAPACITY -
                       client->client_to_stack_length;
    size_t capacity = sizeof input;
    int received;
    if (available == 0)
        return 1;
    if (capacity > available)
        capacity = available;
    received = socket_recv(client->socket, input, capacity);
    if (received == SOCKS_IO_WOULD_BLOCK)
        return 1;
    if (received == SOCKS_IO_FAILED)
        return 0;
    if (received == 0) {
        client->host_eof = 1;
        if (client->phase == CLIENT_PROTOCOL) {
            client_begin_drain(client, now_ms);
            return 1;
        }
        return 1;
    }
    if (client->phase == CLIENT_PROTOCOL) {
        client_parse_protocol(client, input, (size_t)received, now_ms);
    } else if (client->phase == CLIENT_RELAY ||
               client->phase == CLIENT_CONNECTING) {
        if (!queue_append(client->client_to_stack,
                          &client->client_to_stack_length,
                          input, (size_t)received))
            return 0;
    }
    return 1;
}

static void server_update_client_watch(socks5_client *client)
{
    unsigned events = YGG_EVENT_EXCEPT;
    if (client->socket == SOCKS_INVALID_SOCKET || client->watch_id == 0 ||
        client->phase == CLIENT_DRAINING)
        return;
    if (!client->host_eof &&
        ((client->phase == CLIENT_PROTOCOL) ||
         ((client->phase == CLIENT_CONNECTING ||
           client->phase == CLIENT_RELAY) &&
          client->client_to_stack_length < SOCKS_BUFFER_CAPACITY)))
        events |= YGG_EVENT_READ;
    if (client->stack_to_client_length != 0)
        events |= YGG_EVENT_WRITE;
    (void)ygg_event_loop_update_socket(client->server->loop,
                                       client->watch_id, events);
}

static void client_socket_event(ygg_event_loop *loop, ygg_event_id watch_id,
                                ygg_event_socket event_socket,
                                unsigned events, void *context)
{
    socks5_client *client = (socks5_client *)context;
    uint64_t now_ms = iw_now_ms();
    (void)loop;
    (void)watch_id;
    (void)event_socket;
    if ((events & YGG_EVENT_EXCEPT) != 0) {
        client_begin_drain(client, now_ms);
        return;
    }
    if ((events & YGG_EVENT_WRITE) != 0) {
        if (!client_flush_host(client)) {
            client_begin_drain(client, now_ms);
            return;
        }
        if (client->close_after_flush &&
            client->stack_to_client_length == 0) {
            client_begin_drain(client, now_ms);
            return;
        }
    }
    if ((events & YGG_EVENT_READ) != 0 &&
        client->socket != SOCKS_INVALID_SOCKET && !client->host_eof) {
        if (!client_read_host(client, now_ms)) {
            client_begin_drain(client, now_ms);
            return;
        }
    }
    if (client->phase == CLIENT_DRAINING)
        return;
    /* A greeting response can be produced while processing a read event; try
     * an immediate nonblocking write rather than waiting for another select. */
    if (client->stack_to_client_length != 0 &&
        !client_flush_host(client)) {
        client_begin_drain(client, now_ms);
        return;
    }
    if (client->close_after_flush && client->stack_to_client_length == 0) {
        client_begin_drain(client, now_ms);
        return;
    }
    server_update_client_watch(client);
}

static void server_poll_client(socks5_client *client, uint64_t now_ms)
{
    ygg_tcp_conn_state state;
    if (client->phase == CLIENT_DRAINING)
        return;
    if (client->phase == CLIENT_CLOSING) {
        if (client->stack_to_client_length != 0 &&
            !client_flush_host(client)) {
            client_begin_drain(client, now_ms);
            return;
        }
        if (client->stack_to_client_length == 0)
            client_begin_drain(client, now_ms);
        else
            server_update_client_watch(client);
        return;
    }
    if (client->phase == CLIENT_CONNECTING) {
        state = ygg_tcp_conn_get_state(client->tcp);
        if (state == YGG_TCP_STATE_ESTABLISHED) {
            if (!queue_socks_reply(client, YGG_SOCKS5_REP_SUCCEEDED,
                                   ygg_tcp_stack_address(client->server->stack),
                                   ygg_tcp_conn_local_port(client->tcp))) {
                client_begin_drain(client, now_ms);
                return;
            }
            client->phase = CLIENT_RELAY;
        } else if (state == YGG_TCP_STATE_FAILED ||
                   state == YGG_TCP_STATE_CLOSED) {
            ygg_tcp_stack_result error = ygg_tcp_conn_get_error(client->tcp);
            client_fail_connect(client, error, now_ms);
            server_update_client_watch(client);
            return;
        } else {
            server_update_client_watch(client);
            return;
        }
    }
    if (client->phase != CLIENT_RELAY || client->tcp == NULL)
        return;

    state = ygg_tcp_conn_get_state(client->tcp);
    if (state == YGG_TCP_STATE_FAILED || state == YGG_TCP_STATE_CLOSED) {
        client->close_after_flush = 1;
        client->phase = CLIENT_CLOSING;
        if (client->stack_to_client_length == 0)
            client_begin_drain(client, now_ms);
        else
            server_update_client_watch(client);
        return;
    }

    while (client->client_to_stack_length != 0 &&
           (state == YGG_TCP_STATE_ESTABLISHED ||
            state == YGG_TCP_STATE_CLOSE_WAIT)) {
        size_t accepted = 0;
        ygg_tcp_stack_result result = ygg_tcp_write(
            client->tcp, client->client_to_stack,
            client->client_to_stack_length, &accepted, now_ms);
        if (accepted != 0)
            queue_consume(client->client_to_stack,
                          &client->client_to_stack_length, accepted);
        if (result != YGG_TCP_STACK_OK &&
            result != YGG_TCP_STACK_WOULD_BLOCK) {
            client->close_after_flush = 1;
            client->phase = CLIENT_CLOSING;
            break;
        }
        if (accepted == 0)
            break;
        state = ygg_tcp_conn_get_state(client->tcp);
    }

    state = ygg_tcp_conn_get_state(client->tcp);
    if (client->host_eof && client->client_to_stack_length == 0 &&
        !client->tcp_close_requested &&
        (state == YGG_TCP_STATE_ESTABLISHED ||
         state == YGG_TCP_STATE_CLOSE_WAIT)) {
        ygg_tcp_stack_result result = ygg_tcp_close(client->tcp, now_ms);
        if (result == YGG_TCP_STACK_OK)
            client->tcp_close_requested = 1;
        else if (result != YGG_TCP_STACK_WOULD_BLOCK) {
            client->close_after_flush = 1;
            client->phase = CLIENT_CLOSING;
        }
    }

    if (client->phase == CLIENT_RELAY) {
        while (client->stack_to_client_length < SOCKS_BUFFER_CAPACITY) {
            size_t received = 0;
            size_t available = SOCKS_BUFFER_CAPACITY -
                               client->stack_to_client_length;
            ygg_tcp_stack_result result = ygg_tcp_read(
                client->tcp,
                client->stack_to_client + client->stack_to_client_length,
                available, &received, now_ms);
            if (result == YGG_TCP_STACK_OK) {
                if (received == 0)
                    break;
                client->stack_to_client_length += received;
                continue;
            }
            if (result == YGG_TCP_STACK_EOF) {
                client->remote_eof = 1;
                break;
            }
            if (result == YGG_TCP_STACK_WOULD_BLOCK)
                break;
            client->close_after_flush = 1;
            client->phase = CLIENT_CLOSING;
            break;
        }
    }

    if (client->remote_eof && client->stack_to_client_length == 0 &&
        !client->host_write_shutdown &&
        client->socket != SOCKS_INVALID_SOCKET) {
#ifdef _WIN32
        if (shutdown(client->socket, SD_SEND) != 0) {
#else
        if (shutdown(client->socket, SHUT_WR) != 0) {
#endif
            client_begin_drain(client, now_ms);
            return;
        }
        client->host_write_shutdown = 1;
    }

    if (client->phase == CLIENT_CLOSING) {
        if (client->stack_to_client_length == 0)
            client_begin_drain(client, now_ms);
        else
            server_update_client_watch(client);
        return;
    }
    state = ygg_tcp_conn_get_state(client->tcp);
    if (state == YGG_TCP_STATE_FAILED || state == YGG_TCP_STATE_CLOSED) {
        client->close_after_flush = 1;
        client->phase = CLIENT_CLOSING;
        if (client->stack_to_client_length == 0)
            client_begin_drain(client, now_ms);
        else
            server_update_client_watch(client);
        return;
    }
    server_update_client_watch(client);
}

static void server_poll_timer(ygg_event_loop *loop, ygg_event_id timer_id,
                              void *context)
{
    ygg_socks5_server *server = (ygg_socks5_server *)context;
    uint64_t now_ms = iw_now_ms();
    size_t i;
    (void)loop;
    (void)timer_id;
    server->timer_id = 0;
    if (server->closed)
        return;
    (void)ygg_tcp_stack_tick(server->stack, now_ms);
    for (i = 0; i < YGG_SOCKS5_SERVER_MAX_SESSIONS; i++) {
        socks5_client *client = server->sessions[i];
        if (client == NULL)
            continue;
        if (client->phase == CLIENT_DRAINING) {
            server_reap_client(server, i, now_ms);
            continue;
        }
        server_poll_client(client, now_ms);
        if (server->sessions[i] != NULL &&
            server->sessions[i]->phase == CLIENT_DRAINING)
            server_reap_client(server, i, now_ms);
    }
    if (!server->closed) {
        ygg_event_loop_result result = ygg_event_loop_add_timer(
            server->loop, YGG_SOCKS5_SERVER_POLL_INTERVAL_MS,
            server_poll_timer, server, &server->timer_id);
        if (result != YGG_EVENT_LOOP_OK) {
            server->last_os_error = (int)result;
            server->timer_id = 0;
        }
    }
}

static void server_accept_client(ygg_socks5_server *server,
                                 socks_socket socket)
{
    socks5_client *client;
    ygg_event_id watch_id = 0;
    ygg_event_loop_result result;
    size_t i;
    int os_error = 0;
    for (i = 0; i < YGG_SOCKS5_SERVER_MAX_SESSIONS; i++) {
        if (server->sessions[i] == NULL)
            break;
    }
    if (i == YGG_SOCKS5_SERVER_MAX_SESSIONS) {
        socket_close(socket);
        return;
    }
    if (!socket_set_nonblocking(socket, &os_error)) {
        server->last_os_error = os_error;
        socket_close(socket);
        return;
    }
    client = (socks5_client *)calloc(1, sizeof *client);
    if (client == NULL) {
        socket_close(socket);
        return;
    }
    client->server = server;
    client->socket = socket;
    client->phase = CLIENT_PROTOCOL;
    client->protocol = ygg_socks5_session_create();
    if (client->protocol == NULL) {
        client_free(client);
        return;
    }
    result = ygg_event_loop_add_socket(server->loop,
                                       (ygg_event_socket)socket,
                                       YGG_EVENT_READ | YGG_EVENT_EXCEPT,
                                       client_socket_event, client, &watch_id);
    if (result != YGG_EVENT_LOOP_OK) {
        client_free(client);
        return;
    }
    client->watch_id = watch_id;
    server->sessions[i] = client;
}

static void server_listener_event(ygg_event_loop *loop, ygg_event_id watch_id,
                                  ygg_event_socket event_socket,
                                  unsigned events, void *context)
{
    ygg_socks5_server *server = (ygg_socks5_server *)context;
    size_t accepted_count = 0;
    (void)loop;
    (void)watch_id;
    (void)event_socket;
    if (server->closed)
        return;
    if ((events & YGG_EVENT_EXCEPT) != 0) {
        server->last_os_error = -1;
        return;
    }
    if ((events & YGG_EVENT_READ) == 0)
        return;
    while (accepted_count++ < SOCKS_ACCEPTS_PER_TURN) {
        socks_socket socket = accept(server->listener, NULL, NULL);
        if (socket == SOCKS_INVALID_SOCKET) {
            int error = socket_last_error();
            if (!socket_would_block(error))
                server->last_os_error = error;
            return;
        }
        server_accept_client(server, socket);
    }
}

static int create_listener(ygg_socks5_server *server,
                           uint32_t bind_ipv4_host_order, uint16_t port,
                           int *os_error_out)
{
    socks_socket listener;
    struct sockaddr_in address;
    int reuse = 1;
#ifdef _WIN32
    int address_length = (int)sizeof address;
#else
    socklen_t address_length = (socklen_t)sizeof address;
#endif
    listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == SOCKS_INVALID_SOCKET) {
        *os_error_out = socket_last_error();
        return 0;
    }
    (void)setsockopt(listener, SOL_SOCKET, SO_REUSEADDR,
#ifdef _WIN32
                     (const char *)&reuse, (int)sizeof reuse
#else
                     &reuse, sizeof reuse
#endif
    );
    if (!socket_set_nonblocking(listener, os_error_out)) {
        socket_close(listener);
        return 0;
    }
    memset(&address, 0, sizeof address);
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(bind_ipv4_host_order);
    address.sin_port = htons(port);
    if (bind(listener, (struct sockaddr *)&address, sizeof address) != 0 ||
        listen(listener, SOCKS_LISTEN_BACKLOG) != 0) {
        *os_error_out = socket_last_error();
        socket_close(listener);
        return 0;
    }
    if (getsockname(listener, (struct sockaddr *)&address,
                    &address_length) != 0) {
        *os_error_out = socket_last_error();
        socket_close(listener);
        return 0;
    }
    server->listener = listener;
    server->port = ntohs(address.sin_port);
    return 1;
}

ygg_socks5_server_result ygg_socks5_server_create(
    ygg_event_loop *loop, ygg_tcp_stack *stack,
    uint32_t bind_ipv4_host_order, uint16_t port,
    ygg_socks5_server **server_out, int *os_error_out)
{
    ygg_socks5_server *server;
    ygg_event_loop_result loop_result;
    int os_error = 0;
    if (server_out != NULL)
        *server_out = NULL;
    if (os_error_out != NULL)
        *os_error_out = 0;
    if (loop == NULL || stack == NULL || server_out == NULL)
        return YGG_SOCKS5_SERVER_ERR_ARGUMENT;
    if (iw_tcp_init() != 0)
        return YGG_SOCKS5_SERVER_ERR_SOCKET;
    server = (ygg_socks5_server *)calloc(1, sizeof *server);
    if (server == NULL)
        return YGG_SOCKS5_SERVER_ERR_NOMEM;
    server->listener = SOCKS_INVALID_SOCKET;
    server->loop = loop;
    server->stack = stack;
    if (!create_listener(server, bind_ipv4_host_order, port, &os_error)) {
        if (os_error_out != NULL)
            *os_error_out = os_error;
        free(server);
        return YGG_SOCKS5_SERVER_ERR_SOCKET;
    }
    loop_result = ygg_event_loop_add_socket(
        loop, (ygg_event_socket)server->listener,
        YGG_EVENT_READ | YGG_EVENT_EXCEPT,
        server_listener_event, server, &server->listener_watch_id);
    if (loop_result != YGG_EVENT_LOOP_OK) {
        socket_close(server->listener);
        free(server);
        return YGG_SOCKS5_SERVER_ERR_EVENT_LOOP;
    }
    loop_result = ygg_event_loop_add_timer(
        loop, YGG_SOCKS5_SERVER_POLL_INTERVAL_MS,
        server_poll_timer, server, &server->timer_id);
    if (loop_result != YGG_EVENT_LOOP_OK) {
        (void)ygg_event_loop_remove_socket(loop, server->listener_watch_id);
        socket_close(server->listener);
        free(server);
        return YGG_SOCKS5_SERVER_ERR_EVENT_LOOP;
    }
    *server_out = server;
    return YGG_SOCKS5_SERVER_OK;
}

void ygg_socks5_server_destroy(ygg_socks5_server *server)
{
    size_t i;
    uint64_t now_ms;
    if (server == NULL)
        return;
    server->closed = 1;
    now_ms = iw_now_ms();
    if (server->timer_id != 0)
        (void)ygg_event_loop_cancel_timer(server->loop, server->timer_id);
    server->timer_id = 0;
    if (server->listener_watch_id != 0)
        (void)ygg_event_loop_remove_socket(server->loop,
                                           server->listener_watch_id);
    server->listener_watch_id = 0;
    socket_close(server->listener);
    server->listener = SOCKS_INVALID_SOCKET;
    for (i = 0; i < YGG_SOCKS5_SERVER_MAX_SESSIONS; i++) {
        socks5_client *client = server->sessions[i];
        if (client == NULL)
            continue;
        client_close_host(client);
        if (client->protocol != NULL) {
            ygg_socks5_session_destroy(client->protocol);
            client->protocol = NULL;
        }
        if (client->tcp != NULL) {
            ygg_tcp_conn_state state = ygg_tcp_conn_get_state(client->tcp);
            if (state == YGG_TCP_STATE_ESTABLISHED ||
                state == YGG_TCP_STATE_CLOSE_WAIT)
                (void)ygg_tcp_close(client->tcp, now_ms);
            state = ygg_tcp_conn_get_state(client->tcp);
            if (state == YGG_TCP_STATE_CLOSED ||
                state == YGG_TCP_STATE_FAILED)
                (void)ygg_tcp_conn_release(client->tcp);
            /* Active connections remain owned by the supplied TCP stack and
             * are reclaimed when that stack is destroyed. */
        }
        free(client);
        server->sessions[i] = NULL;
    }
    free(server);
}

uint16_t ygg_socks5_server_port(const ygg_socks5_server *server)
{
    return server == NULL ? 0 : server->port;
}

size_t ygg_socks5_server_active_sessions(const ygg_socks5_server *server)
{
    size_t count = 0;
    size_t i;
    if (server == NULL)
        return 0;
    for (i = 0; i < YGG_SOCKS5_SERVER_MAX_SESSIONS; i++) {
        if (server->sessions[i] != NULL)
            count++;
    }
    return count;
}

int ygg_socks5_server_last_os_error(const ygg_socks5_server *server)
{
    return server == NULL ? 0 : server->last_os_error;
}
