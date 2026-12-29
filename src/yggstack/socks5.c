/* Incremental RFC 1928 SOCKS5 greeting and request parser. */
#include "yggstack/socks5.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef enum socks5_phase {
    SOCKS5_PHASE_GREETING = 0,
    SOCKS5_PHASE_REQUEST,
    SOCKS5_PHASE_READY,
    SOCKS5_PHASE_METHOD_FAILED,
    SOCKS5_PHASE_REJECTED
} socks5_phase;

#define SOCKS5_MAX_MESSAGE 262u

struct ygg_socks5_session {
    socks5_phase phase;
    uint8_t buffer[SOCKS5_MAX_MESSAGE];
    size_t buffered;
    size_t target;
    uint8_t method_reply[2];
    int method_reply_pending;
    uint8_t rejection_code;
    char error_text[128];
    ygg_socks5_request request;
};

static size_t copy_until_target(ygg_socks5_session *session,
                                const uint8_t *input, size_t input_length,
                                size_t *input_position)
{
    size_t remaining;
    size_t take;
    if (session->buffered >= session->target ||
        *input_position >= input_length)
        return 0;
    remaining = session->target - session->buffered;
    take = input_length - *input_position;
    if (take > remaining)
        take = remaining;
    memcpy(session->buffer + session->buffered,
           input + *input_position, take);
    session->buffered += take;
    *input_position += take;
    return take;
}

static ygg_socks5_result reject_request(ygg_socks5_session *session,
                                       uint8_t reply_code)
{
    session->phase = SOCKS5_PHASE_REJECTED;
    session->rejection_code = reply_code;
    /* Only caller is the unrecognized-address-type branch; the text is
     * the things-go wrapped ParseRequest error (TODO T21). */
    (void)snprintf(session->error_text, sizeof session->error_text,
                   "failed to read destination address, unrecognized "
                   "address type");
    return YGG_SOCKS5_PROTOCOL_REJECTED;
}

ygg_socks5_session *ygg_socks5_session_create(void)
{
    ygg_socks5_session *session =
        (ygg_socks5_session *)calloc(1, sizeof *session);
    if (session != NULL) {
        session->phase = SOCKS5_PHASE_GREETING;
        session->target = 2;
    }
    return session;
}

void ygg_socks5_session_destroy(ygg_socks5_session *session)
{
    if (session != NULL) {
        memset(session, 0, sizeof *session);
        free(session);
    }
}

ygg_socks5_result ygg_socks5_feed(ygg_socks5_session *session,
                                    const uint8_t *input, size_t input_length,
                                    size_t *consumed)
{
    size_t input_position = 0;
    if (consumed != NULL)
        *consumed = 0;
    if (session == NULL || consumed == NULL ||
        (input_length != 0 && input == NULL))
        return YGG_SOCKS5_ERR_ARGUMENT;
    if (session->phase == SOCKS5_PHASE_READY ||
        session->phase == SOCKS5_PHASE_METHOD_FAILED ||
        session->phase == SOCKS5_PHASE_REJECTED)
        return YGG_SOCKS5_ERR_STATE;

    while (input_position < input_length ||
           session->buffered == session->target) {
        copy_until_target(session, input, input_length, &input_position);
        if (session->buffered < session->target) {
            *consumed = input_position;
            return YGG_SOCKS5_NEED_MORE;
        }

        if (session->phase == SOCKS5_PHASE_GREETING) {
            size_t expected;
            size_t i;
            int accepts_no_auth = 0;

            expected = 2u + session->buffer[1];
            if (expected > sizeof session->buffer)
                return YGG_SOCKS5_ERR_STATE;
            if (session->target != expected) {
                session->target = expected;
                if (session->buffered < session->target) {
                    if (input_position < input_length)
                        continue;
                    *consumed = input_position;
                    return YGG_SOCKS5_NEED_MORE;
                }
            }
            /* things-go checks the greeting version only after
             * ParseMethodRequest has read the full greeting (VER,
             * NMETHODS, then ReadAtLeast of the methods); an EOF
             * before that surfaces as EOF/unexpected EOF instead
             * (YS-01). */
            if (session->buffer[0] != 5u) {
                session->method_reply_pending = 0;
                (void)snprintf(session->error_text,
                               sizeof session->error_text,
                               "not support version");
                session->phase = SOCKS5_PHASE_METHOD_FAILED;
                *consumed = input_position;
                return YGG_SOCKS5_METHOD_REJECTED;
            }
            for (i = 2; i < expected; i++) {
                if (session->buffer[i] == YGG_SOCKS5_METHOD_NO_AUTH) {
                    accepts_no_auth = 1;
                    break;
                }
            }
            session->method_reply[0] = 5u;
            session->method_reply[1] = accepts_no_auth
                ? YGG_SOCKS5_METHOD_NO_AUTH
                : YGG_SOCKS5_METHOD_NONE_ACCEPTABLE;
            session->method_reply_pending = 1;
            session->buffered = 0;
            /* statute.ParseRequest reads 2 bytes (version+command)
             * first and checks the version before RSV+ATYP (YS-02). */
            session->target = 2;
            if (!accepts_no_auth) {
                session->phase = SOCKS5_PHASE_METHOD_FAILED;
                *consumed = input_position;
                return YGG_SOCKS5_METHOD_REJECTED;
            }
            session->phase = SOCKS5_PHASE_REQUEST;
            *consumed = input_position;
            return YGG_SOCKS5_METHOD_REPLY_READY;
        }

        if (session->phase == SOCKS5_PHASE_REQUEST) {
            uint8_t address_type;
            size_t expected;
            size_t address_length;
            size_t port_offset;

            if (session->buffered == 2u) {
                if (session->buffer[0] != 5u) {
                    /* things-go ParseRequest fails on a bad version and
                     * the server closes silently (no reply). */
                    session->method_reply_pending = 0;
                    (void)snprintf(session->error_text,
                                   sizeof session->error_text,
                                   "failed to read destination address, "
                                   "unrecognized SOCKS version[%u]",
                                   (unsigned)session->buffer[0]);
                    session->phase = SOCKS5_PHASE_METHOD_FAILED;
                    *consumed = input_position;
                    return YGG_SOCKS5_METHOD_REJECTED;
                }
                session->target = 4;
            }
            if (session->buffered == 4u) {
                /* RSV (buffer[2]) is read but never validated by
                 * things-go; accept any value. */
                address_type = session->buffer[3];
                if (address_type == YGG_SOCKS5_ATYP_IPV4) {
                    expected = 4u + 4u + 2u;
                } else if (address_type == YGG_SOCKS5_ATYP_IPV6) {
                    expected = 4u + 16u + 2u;
                } else if (address_type == YGG_SOCKS5_ATYP_DOMAIN) {
                    expected = 5u;
                } else {
                    *consumed = input_position;
                    return reject_request(
                        session, YGG_SOCKS5_REP_ADDRESS_TYPE_NOT_SUPPORTED);
                }
                session->target = expected;
            }

            if (session->buffered == 5u &&
                session->buffer[3] == YGG_SOCKS5_ATYP_DOMAIN) {
                size_t domain_length = session->buffer[4];
                /* Zero-length FQDN is accepted by things-go (resolution
                 * is skipped for an empty name); do not reject here. */
                session->target = 5u + domain_length + 2u;
            }

            if (session->buffered < session->target) {
                if (input_position < input_length)
                    continue;
                *consumed = input_position;
                return YGG_SOCKS5_NEED_MORE;
            }
            address_type = session->buffer[3];
            session->request.command = session->buffer[1];
            session->request.address_type = address_type;
            if (address_type == YGG_SOCKS5_ATYP_IPV4) {
                address_length = 4;
                memcpy(session->request.address, session->buffer + 4,
                       address_length);
                port_offset = 4u + address_length;
            } else if (address_type == YGG_SOCKS5_ATYP_IPV6) {
                address_length = 16;
                memcpy(session->request.address, session->buffer + 4,
                       address_length);
                port_offset = 4u + address_length;
            } else {
                address_length = session->buffer[4];
                memcpy(session->request.domain, session->buffer + 5,
                       address_length);
                session->request.domain[address_length] = '\0';
                session->request.domain_length = address_length;
                port_offset = 5u + address_length;
            }
            session->request.port =
                (uint16_t)(((uint16_t)session->buffer[port_offset] << 8) |
                           session->buffer[port_offset + 1]);
            session->phase = SOCKS5_PHASE_READY;
            *consumed = input_position;
            return YGG_SOCKS5_REQUEST_READY;
        }
    }

    *consumed = input_position;
    return YGG_SOCKS5_NEED_MORE;
}

int ygg_socks5_take_method_reply(ygg_socks5_session *session,
                                 uint8_t output[2])
{
    if (session == NULL || output == NULL || !session->method_reply_pending)
        return 0;
    output[0] = session->method_reply[0];
    output[1] = session->method_reply[1];
    session->method_reply_pending = 0;
    return 1;
}

ygg_socks5_result ygg_socks5_get_request(const ygg_socks5_session *session,
                                          const ygg_socks5_request **request_out)
{
    if (session == NULL || request_out == NULL)
        return YGG_SOCKS5_ERR_ARGUMENT;
    *request_out = NULL;
    if (session->phase != SOCKS5_PHASE_READY)
        return YGG_SOCKS5_ERR_STATE;
    *request_out = &session->request;
    return YGG_SOCKS5_REQUEST_READY;
}

uint8_t ygg_socks5_rejection_code(const ygg_socks5_session *session)
{
    return session == NULL ? 0u : session->rejection_code;
}

const char *ygg_socks5_session_error_text(const ygg_socks5_session *session)
{
    return session == NULL ? "" : session->error_text;
}

int ygg_socks5_session_eof_text(const ygg_socks5_session *session,
                                char *output, size_t capacity)
{
    static const char request_prefix[] =
        "failed to read destination address, ";
    if (session == NULL || output == NULL || capacity == 0)
        return 0;
    if (session->phase == SOCKS5_PHASE_GREETING) {
        /* statute.ParseMethodRequest: single-byte Reads for VER and
         * NMETHODS, then io.ReadAtLeast for the methods. A bare Read
         * or a zero-byte ReadAtLeast surfaces io.EOF; a partial
         * methods read surfaces io.ErrUnexpectedEOF. Errors are
         * returned unwrapped by things-go's ServeConn. */
        (void)snprintf(output, capacity, "%s",
                       session->buffered <= 2u ? "EOF" : "unexpected EOF");
        return 1;
    }
    if (session->phase != SOCKS5_PHASE_REQUEST)
        return 0;
    /* statute.ParseRequest: io.ReadFull(2) version+command (version
     * checked right after), io.ReadFull(2) RSV+ATYP, then the address
     * read(s). Buffered counts mirror ReadFull byte counts. */
    /* A bad version never reaches this stage: feed rejects it as
     * soon as the second byte is buffered (YS-02). */
    if (session->buffered == 0u) {
        (void)snprintf(output, capacity,
                       "%sfailed to get request version and command, EOF",
                       request_prefix);
    } else if (session->buffered == 1u) {
        (void)snprintf(
            output, capacity,
            "%sfailed to get request version and command, unexpected EOF",
            request_prefix);
    } else if (session->buffered == 2u) {
        (void)snprintf(output, capacity,
                       "%sfailed to get request RSV and address type, EOF",
                       request_prefix);
    } else if (session->buffered == 3u) {
        (void)snprintf(output, capacity,
                       "%sfailed to get request RSV and address type, "
                       "unexpected EOF",
                       request_prefix);
    } else {
        /* Address stage: IPv4/IPv6 are a single ReadFull(addr+port);
         * a domain is ReadFull(1) for the length then
         * ReadFull(length+2). Zero bytes in the current read is EOF,
         * a partial read is unexpected EOF. */
        int partial;
        if (session->buffer[3] == YGG_SOCKS5_ATYP_DOMAIN)
            partial = session->buffered > 5u;
        else
            partial = session->buffered > 4u;
        (void)snprintf(output, capacity, "%sfailed to get request, %s",
                       request_prefix,
                       partial ? "unexpected EOF" : "EOF");
    }
    return 1;
}

size_t ygg_socks5_build_reply(uint8_t *output, size_t capacity,
                              uint8_t reply_code,
                              const uint8_t bound_address[16],
                              uint16_t bound_port)
{
    if (output == NULL || capacity < YGG_SOCKS5_REPLY_IPV6_SIZE)
        return 0;
    output[0] = 5u;
    output[1] = reply_code;
    output[2] = 0u;
    output[3] = YGG_SOCKS5_ATYP_IPV6;
    if (bound_address != NULL)
        memcpy(output + 4, bound_address, 16);
    else
        memset(output + 4, 0, 16);
    output[20] = (uint8_t)(bound_port >> 8);
    output[21] = (uint8_t)bound_port;
    return YGG_SOCKS5_REPLY_IPV6_SIZE;
}

size_t ygg_socks5_build_reply_ipv4(uint8_t *output, size_t capacity,
                                  uint8_t reply_code,
                                  const uint8_t bound_address[4],
                                  uint16_t bound_port)
{
    if (output == NULL || bound_address == NULL ||
        capacity < YGG_SOCKS5_REPLY_IPV4_SIZE)
        return 0;
    output[0] = 5u;
    output[1] = reply_code;
    output[2] = 0u;
    output[3] = YGG_SOCKS5_ATYP_IPV4;
    memcpy(output + 4, bound_address, 4);
    output[8] = (uint8_t)(bound_port >> 8);
    output[9] = (uint8_t)bound_port;
    return YGG_SOCKS5_REPLY_IPV4_SIZE;
}
