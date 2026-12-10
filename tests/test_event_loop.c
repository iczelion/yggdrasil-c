/* Cooperative event loop timers and socket readiness tests. */
#include "yggdrasil/event_loop.h"
#include "ironwood/iw_conn.h"

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
typedef SOCKET test_socket;
#define TEST_INVALID_SOCKET INVALID_SOCKET
#define test_close_socket closesocket
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
typedef int test_socket;
#define TEST_INVALID_SOCKET (-1)
#define test_close_socket close
#endif

static int checks;
static int fails;

#define CHECK(expr, label) do { \
    checks++; \
    if (!(expr)) { \
        fails++; \
        printf("FAIL %s (line %d)\n", label, __LINE__); \
    } \
} while (0)

typedef struct timer_context {
    int fired;
    int canceled_fired;
    ygg_event_id cancel_id;
    ygg_event_loop_result cancel_result;
} timer_context;

typedef struct socket_context {
    int called;
    int received;
    char buffer[16];
} socket_context;

static void cancel_timer_callback(ygg_event_loop *loop, ygg_event_id id,
                                  void *context)
{
    timer_context *state = (timer_context *)context;
    (void)id;
    state->fired++;
    state->cancel_result = ygg_event_loop_cancel_timer(loop,
                                                       state->cancel_id);
}

static void canceled_timer_callback(ygg_event_loop *loop, ygg_event_id id,
                                    void *context)
{
    timer_context *state = (timer_context *)context;
    (void)loop;
    (void)id;
    state->canceled_fired++;
}

static void simple_timer_callback(ygg_event_loop *loop, ygg_event_id id,
                                  void *context)
{
    timer_context *state = (timer_context *)context;
    (void)loop;
    (void)id;
    state->fired++;
}

static void read_socket_callback(ygg_event_loop *loop, ygg_event_id watch_id,
                                 ygg_event_socket socket, unsigned events,
                                 void *context)
{
    socket_context *state = (socket_context *)context;
    int n = 0;
    state->called++;
    if ((events & YGG_EVENT_READ) != 0) {
#ifdef _WIN32
        n = recv((SOCKET)socket, state->buffer,
                 (int)sizeof state->buffer, 0);
#else
        n = (int)recv((int)socket, state->buffer,
                      sizeof state->buffer, 0);
#endif
        if (n > 0)
            state->received = n;
    }
    (void)ygg_event_loop_remove_socket(loop, watch_id);
    ygg_event_loop_stop(loop);
}

static int make_loopback_pair(test_socket *client_out, test_socket *server_out)
{
    test_socket listener = TEST_INVALID_SOCKET;
    test_socket client = TEST_INVALID_SOCKET;
    test_socket server = TEST_INVALID_SOCKET;
    struct sockaddr_in address;
#ifdef _WIN32
    int address_length;
#else
    socklen_t address_length;
#endif

    listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == TEST_INVALID_SOCKET)
        goto fail;
    memset(&address, 0, sizeof address);
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    if (bind(listener, (struct sockaddr *)&address, sizeof address) != 0 ||
        listen(listener, 1) != 0)
        goto fail;
    address_length = (int)sizeof address;
    if (getsockname(listener, (struct sockaddr *)&address,
                    &address_length) != 0)
        goto fail;
    client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (client == TEST_INVALID_SOCKET)
        goto fail;
    if (connect(client, (struct sockaddr *)&address, sizeof address) != 0)
        goto fail;
    server = accept(listener, NULL, NULL);
    if (server == TEST_INVALID_SOCKET)
        goto fail;
    test_close_socket(listener);
    *client_out = client;
    *server_out = server;
    return 1;

fail:
    if (server != TEST_INVALID_SOCKET)
        test_close_socket(server);
    if (client != TEST_INVALID_SOCKET)
        test_close_socket(client);
    if (listener != TEST_INVALID_SOCKET)
        test_close_socket(listener);
    return 0;
}

static void test_timers_and_mutation(void)
{
    ygg_event_loop *loop = ygg_event_loop_create();
    timer_context state;
    ygg_event_id first_id = 0, second_id = 0, later_id = 0;
    ygg_event_loop_result result;

    memset(&state, 0, sizeof state);
    CHECK(loop != NULL, "timer event loop allocated");
    if (loop == NULL)
        return;
    CHECK(ygg_event_loop_add_timer(loop, 0, cancel_timer_callback, &state,
                                   &first_id) == YGG_EVENT_LOOP_OK,
          "immediate callback timer added");
    CHECK(ygg_event_loop_add_timer(loop, 0, canceled_timer_callback, &state,
                                   &second_id) == YGG_EVENT_LOOP_OK,
          "timer to cancel added");
    state.cancel_id = second_id;
    result = ygg_event_loop_run_once(loop, 0);
    CHECK(result == YGG_EVENT_LOOP_OK && state.fired == 1,
          "due timer runs in cooperative turn");
    CHECK(state.cancel_result == YGG_EVENT_LOOP_OK &&
          state.canceled_fired == 0,
          "timer callback may cancel another due timer");
    CHECK(ygg_event_loop_cancel_timer(loop, first_id) ==
              YGG_EVENT_LOOP_ERR_NOT_FOUND,
          "fired one-shot timer is no longer registered");

    CHECK(ygg_event_loop_add_timer(loop, 8, simple_timer_callback, &state,
                                   &later_id) == YGG_EVENT_LOOP_OK,
          "delayed one-shot timer added");
    result = ygg_event_loop_run_once(loop, 200);
    CHECK(result == YGG_EVENT_LOOP_OK && state.fired == 2,
          "loop waits for and dispatches timer");
    CHECK(ygg_event_loop_cancel_timer(loop, later_id) ==
              YGG_EVENT_LOOP_ERR_NOT_FOUND,
          "completed timer cannot be cancelled");
    CHECK(ygg_event_loop_add_timer(loop, YGG_EVENT_LOOP_MAX_DELAY_MS + 1u,
                                   simple_timer_callback, &state, &later_id) ==
              YGG_EVENT_LOOP_ERR_ARGUMENT,
          "timer delay over wrap-safe limit rejected");
    CHECK(ygg_event_loop_add_timer(loop, 1, NULL, &state, &later_id) ==
              YGG_EVENT_LOOP_ERR_ARGUMENT,
          "null timer callback rejected");
    CHECK(ygg_event_loop_is_stopped(loop) == 0,
          "loop remains active after timer turn");
    ygg_event_loop_destroy(loop);
}

static void test_socket_readiness(void)
{
    test_socket client = TEST_INVALID_SOCKET;
    test_socket server = TEST_INVALID_SOCKET;
    ygg_event_loop *loop;
    ygg_event_id watch_id = 0;
    socket_context state;
    ygg_event_loop_result result;
    int sent;

    CHECK(iw_tcp_init() == 0, "socket subsystem initialized");
    CHECK(make_loopback_pair(&client, &server), "loopback socket pair created");
    if (client == TEST_INVALID_SOCKET || server == TEST_INVALID_SOCKET)
        return;
    loop = ygg_event_loop_create();
    CHECK(loop != NULL, "socket event loop allocated");
    if (loop == NULL) {
        test_close_socket(client);
        test_close_socket(server);
        return;
    }
    memset(&state, 0, sizeof state);
    CHECK(ygg_event_loop_add_socket(loop, (ygg_event_socket)server,
                                    YGG_EVENT_READ, read_socket_callback,
                                    &state, &watch_id) == YGG_EVENT_LOOP_OK,
          "read watcher registered");
    CHECK(ygg_event_loop_add_socket(loop, (ygg_event_socket)server,
                                    YGG_EVENT_READ, read_socket_callback,
                                    &state, &watch_id) ==
              YGG_EVENT_LOOP_ERR_ARGUMENT,
          "duplicate socket watch rejected");
    CHECK(ygg_event_loop_update_socket(loop, watch_id, 0) ==
              YGG_EVENT_LOOP_ERR_ARGUMENT,
          "empty event mask rejected");
    CHECK(ygg_event_loop_update_socket(loop, watch_id,
                                       YGG_EVENT_READ | YGG_EVENT_WRITE) ==
              YGG_EVENT_LOOP_OK,
          "watch event mask updated");
    CHECK(ygg_event_loop_update_socket(loop, UINT64_MAX, YGG_EVENT_READ) ==
              YGG_EVENT_LOOP_ERR_NOT_FOUND,
          "unknown watch id rejected");
    CHECK(ygg_event_loop_update_socket(loop, watch_id, YGG_EVENT_READ) ==
              YGG_EVENT_LOOP_OK,
          "watch restored to readable only");

#ifdef _WIN32
    sent = send(client, "ping", 4, 0);
#else
    sent = (int)send(client, "ping", 4, 0);
#endif
    CHECK(sent == 4, "socket peer writes test data");
    result = ygg_event_loop_run_once(loop, 1000);
    CHECK(result == YGG_EVENT_LOOP_STOPPED,
          "socket callback stops current loop turn");
    CHECK(state.called == 1 && state.received == 4 &&
          memcmp(state.buffer, "ping", 4) == 0,
          "read readiness delivered to callback");
    CHECK(ygg_event_loop_run_once(loop, 0) == YGG_EVENT_LOOP_STOPPED,
          "stopped loop stays stopped");
    CHECK(ygg_event_loop_is_stopped(loop) == 1,
          "stop state visible to caller");
    CHECK(ygg_event_loop_remove_socket(loop, watch_id) ==
              YGG_EVENT_LOOP_ERR_NOT_FOUND,
          "self-removed watch is absent after callback");
    ygg_event_loop_destroy(loop);
    test_close_socket(client);
    test_close_socket(server);
}

int main(void)
{
    CHECK(ygg_event_loop_run_once(NULL, 0) == YGG_EVENT_LOOP_ERR_ARGUMENT,
          "null loop rejected");
    test_timers_and_mutation();
    test_socket_readiness();
    printf("event_loop_checks=%d event_loop_fails=%d\n", checks, fails);
    return fails != 0;
}
