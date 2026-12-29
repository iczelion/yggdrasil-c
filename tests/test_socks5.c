/* Incremental SOCKS5 parser/reply tests. */
#include "yggstack/socks5.h"

#include <stdio.h>
#include <string.h>

static int checks;
static int fails;

#define CHECK(expr, label) do { \
    checks++; \
    if (!(expr)) { \
        fails++; \
        printf("FAIL %s (line %d)\n", label, __LINE__); \
    } \
} while (0)

static ygg_socks5_session *begin_noauth(void)
{
    static const uint8_t greeting[] = {5, 1, YGG_SOCKS5_METHOD_NO_AUTH};
    ygg_socks5_session *session = ygg_socks5_session_create();
    uint8_t reply[2];
    size_t consumed = 0;
    if (session == NULL)
        return NULL;
    if (ygg_socks5_feed(session, greeting, sizeof greeting, &consumed) !=
            YGG_SOCKS5_METHOD_REPLY_READY ||
        consumed != sizeof greeting ||
        !ygg_socks5_take_method_reply(session, reply) ||
        reply[0] != 5 || reply[1] != YGG_SOCKS5_METHOD_NO_AUTH) {
        ygg_socks5_session_destroy(session);
        return NULL;
    }
    return session;
}

static void test_fragmented_greeting_and_ipv6_request(void)
{
    static const uint8_t greeting_a[] = {5, 2, 2};
    static const uint8_t greeting_b[] = {0};
    uint8_t request_bytes[24] = {
        5, YGG_SOCKS5_CMD_CONNECT, 0, YGG_SOCKS5_ATYP_IPV6,
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 7,
        0x01, 0xbb, 0xaa, 0x55
    };
    ygg_socks5_session *session = ygg_socks5_session_create();
    ygg_socks5_result result;
    const ygg_socks5_request *request = NULL;
    uint8_t reply[2];
    size_t consumed = 0;

    CHECK(session != NULL, "session allocated");
    if (session == NULL)
        return;
    result = ygg_socks5_feed(session, greeting_a, sizeof greeting_a,
                             &consumed);
    CHECK(result == YGG_SOCKS5_NEED_MORE && consumed == sizeof greeting_a,
          "partial greeting is buffered");
    CHECK(!ygg_socks5_take_method_reply(session, reply),
          "no method reply before greeting completes");
    result = ygg_socks5_feed(session, greeting_b, sizeof greeting_b,
                             &consumed);
    CHECK(result == YGG_SOCKS5_METHOD_REPLY_READY && consumed == 1,
          "split greeting selects no-auth");
    CHECK(ygg_socks5_take_method_reply(session, reply) &&
          reply[0] == 5 && reply[1] == YGG_SOCKS5_METHOD_NO_AUTH,
          "no-auth method response bytes");

    result = ygg_socks5_feed(session, request_bytes, 7, &consumed);
    CHECK(result == YGG_SOCKS5_NEED_MORE && consumed == 7,
          "IPv6 request is buffered across stream fragments");
    result = ygg_socks5_feed(session, request_bytes + 7,
                             sizeof request_bytes - 7, &consumed);
    CHECK(result == YGG_SOCKS5_REQUEST_READY && consumed == 15,
          "IPv6 request parsed without consuming following stream bytes");
    CHECK(ygg_socks5_get_request(session, &request) ==
              YGG_SOCKS5_REQUEST_READY && request != NULL,
          "IPv6 request is available");
    if (request != NULL) {
        CHECK(request->command == YGG_SOCKS5_CMD_CONNECT,
              "CONNECT command retained");
        CHECK(request->address_type == YGG_SOCKS5_ATYP_IPV6,
              "IPv6 address type retained");
        CHECK(request->address[0] == 0x20 && request->address[1] == 0x01 &&
              request->address[2] == 0x0d && request->address[3] == 0xb8 &&
              request->address[15] == 7,
              "IPv6 address bytes decoded");
        CHECK(request->port == 443, "network-order port converted");
    }
    CHECK(ygg_socks5_feed(session, request_bytes, 1, &consumed) ==
              YGG_SOCKS5_ERR_STATE && consumed == 0,
          "completed session rejects additional request parsing");
    ygg_socks5_session_destroy(session);
}

static void test_domain_and_ipv4_requests(void)
{
    static const uint8_t domain_request[] = {
        5, YGG_SOCKS5_CMD_CONNECT, 0, YGG_SOCKS5_ATYP_DOMAIN, 11,
        'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm',
        0x01, 0xbb
    };
    static const uint8_t ipv4_request[] = {
        5, YGG_SOCKS5_CMD_CONNECT, 0, YGG_SOCKS5_ATYP_IPV4,
        192, 0, 2, 55, 0x1f, 0x90
    };
    ygg_socks5_session *session;
    const ygg_socks5_request *request = NULL;
    size_t consumed;
    ygg_socks5_result result;

    session = begin_noauth();
    CHECK(session != NULL, "domain session initialized");
    if (session == NULL)
        return;
    result = ygg_socks5_feed(session, domain_request, sizeof domain_request,
                             &consumed);
    CHECK(result == YGG_SOCKS5_REQUEST_READY &&
          consumed == sizeof domain_request,
          "domain request parsed");
    CHECK(ygg_socks5_get_request(session, &request) ==
              YGG_SOCKS5_REQUEST_READY && request != NULL,
          "domain request retrieved");
    if (request != NULL) {
        CHECK(request->address_type == YGG_SOCKS5_ATYP_DOMAIN,
              "domain address type retained");
        CHECK(request->domain_length == 11 &&
              strcmp(request->domain, "example.com") == 0,
              "domain name retained with explicit length");
        CHECK(request->port == 443, "domain request port decoded");
    }
    ygg_socks5_session_destroy(session);

    session = begin_noauth();
    CHECK(session != NULL, "IPv4 session initialized");
    if (session == NULL)
        return;
    result = ygg_socks5_feed(session, ipv4_request, sizeof ipv4_request,
                             &consumed);
    CHECK(result == YGG_SOCKS5_REQUEST_READY &&
          consumed == sizeof ipv4_request,
          "IPv4 request parsed");
    CHECK(ygg_socks5_get_request(session, &request) ==
              YGG_SOCKS5_REQUEST_READY && request != NULL,
          "IPv4 request retrieved");
    if (request != NULL) {
        CHECK(request->address_type == YGG_SOCKS5_ATYP_IPV4 &&
              request->address[0] == 192 && request->address[1] == 0 &&
              request->address[2] == 2 && request->address[3] == 55,
              "IPv4 address bytes decoded");
        CHECK(request->port == 8080, "IPv4 port decoded");
    }
    ygg_socks5_session_destroy(session);
}

static void test_maximum_domain_length(void)
{
    uint8_t request_bytes[262];
    ygg_socks5_session *session = begin_noauth();
    const ygg_socks5_request *request = NULL;
    size_t consumed = 0;
    ygg_socks5_result result;
    size_t i;

    CHECK(session != NULL, "maximum-domain session initialized");
    if (session == NULL)
        return;
    request_bytes[0] = 5;
    request_bytes[1] = YGG_SOCKS5_CMD_CONNECT;
    request_bytes[2] = 0;
    request_bytes[3] = YGG_SOCKS5_ATYP_DOMAIN;
    request_bytes[4] = 255;
    for (i = 0; i < 255; i++)
        request_bytes[5 + i] = (uint8_t)('a' + (i % 26));
    request_bytes[260] = 0x12;
    request_bytes[261] = 0x34;
    result = ygg_socks5_feed(session, request_bytes, sizeof request_bytes,
                             &consumed);
    CHECK(result == YGG_SOCKS5_REQUEST_READY &&
          consumed == sizeof request_bytes,
          "maximum-size domain request parsed without overflow");
    CHECK(ygg_socks5_get_request(session, &request) ==
              YGG_SOCKS5_REQUEST_READY && request != NULL,
          "maximum domain request retrieved");
    if (request != NULL) {
        CHECK(request->domain_length == 255 && request->domain[255] == '\0',
              "255-byte domain length and terminator retained");
        CHECK(request->port == 0x1234, "maximum domain port decoded");
    }
    ygg_socks5_session_destroy(session);
}

static void test_rejections_and_reply_builder(void)
{
    static const uint8_t unsupported_method[] = {5, 1, 2};
    static const uint8_t no_methods[] = {5, 0};
    static const uint8_t bad_version[] = {4, 1, YGG_SOCKS5_METHOD_NO_AUTH};
    static const uint8_t bad_reserved[] = {5, YGG_SOCKS5_CMD_CONNECT, 1,
                                           YGG_SOCKS5_ATYP_IPV6,
                                           0, 0, 0, 0, 0, 0, 0, 0,
                                           0, 0, 0, 0, 0, 0, 0, 0, 0, 80};
    static const uint8_t bad_address_type[] = {5, YGG_SOCKS5_CMD_CONNECT, 0, 9};
    static const uint8_t empty_domain[] = {5, YGG_SOCKS5_CMD_CONNECT, 0,
                                           YGG_SOCKS5_ATYP_DOMAIN, 0, 0, 80};
    ygg_socks5_session *session;
    ygg_socks5_result result;
    uint8_t method_reply[2];
    uint8_t reply[YGG_SOCKS5_REPLY_IPV6_SIZE];
    const ygg_socks5_request *request = NULL;
    uint8_t bound[16];
    size_t consumed;
    size_t written;
    size_t i;

    session = ygg_socks5_session_create();
    CHECK(session != NULL, "zero-method session allocated");
    if (session != NULL) {
        result = ygg_socks5_feed(session, no_methods, sizeof no_methods,
                                 &consumed);
        CHECK(result == YGG_SOCKS5_METHOD_REJECTED && consumed == 2,
              "empty method list rejected");
        CHECK(ygg_socks5_take_method_reply(session, method_reply) &&
              method_reply[1] == YGG_SOCKS5_METHOD_NONE_ACCEPTABLE,
              "empty method list gets FF response");
        ygg_socks5_session_destroy(session);
    }

    session = ygg_socks5_session_create();
    CHECK(session != NULL, "bad-version session allocated");
    if (session != NULL) {
        result = ygg_socks5_feed(session, bad_version, sizeof bad_version,
                                 &consumed);
        /* YS-01: things-go validates VER only after the whole greeting
         * (VER + NMETHODS + methods) has been read. */
        CHECK(result == YGG_SOCKS5_METHOD_REJECTED &&
                  consumed == sizeof bad_version,
              "unsupported SOCKS version rejected after full greeting");
        CHECK(!ygg_socks5_take_method_reply(session, method_reply),
              "bad version gets no method reply (things-go closes)");
        ygg_socks5_session_destroy(session);
    }

    session = ygg_socks5_session_create();
    CHECK(session != NULL, "unsupported-method session allocated");
    if (session != NULL) {
        result = ygg_socks5_feed(session, unsupported_method,
                                 sizeof unsupported_method, &consumed);
        CHECK(result == YGG_SOCKS5_METHOD_REJECTED &&
              consumed == sizeof unsupported_method,
              "no acceptable method rejected");
        CHECK(ygg_socks5_take_method_reply(session, method_reply) &&
              method_reply[0] == 5 &&
              method_reply[1] == YGG_SOCKS5_METHOD_NONE_ACCEPTABLE,
              "unsupported method response is FF");
        ygg_socks5_session_destroy(session);
    }

    session = begin_noauth();
    CHECK(session != NULL, "malformed-request session initialized");
    if (session != NULL) {
        result = ygg_socks5_feed(session, bad_reserved, sizeof bad_reserved,
                                 &consumed);
        /* things-go reads RSV but never validates it; the request is
         * accepted like any other (verified live vs Go yggstack). */
        CHECK(result == YGG_SOCKS5_REQUEST_READY && consumed == 22,
              "nonzero reserved field accepted like things-go");
        CHECK(ygg_socks5_get_request(session, &request) ==
                  YGG_SOCKS5_REQUEST_READY && request != NULL &&
              request->command == YGG_SOCKS5_CMD_CONNECT,
              "reserved-field request parses as connect");
        ygg_socks5_session_destroy(session);
    }

    session = begin_noauth();
    CHECK(session != NULL, "unsupported-address session initialized");
    if (session != NULL) {
        result = ygg_socks5_feed(session, bad_address_type,
                                 sizeof bad_address_type, &consumed);
        CHECK(result == YGG_SOCKS5_PROTOCOL_REJECTED && consumed == 4,
              "unsupported address type rejected");
        CHECK(ygg_socks5_rejection_code(session) ==
                  YGG_SOCKS5_REP_ADDRESS_TYPE_NOT_SUPPORTED,
              "unsupported address type maps to REP 8");
        ygg_socks5_session_destroy(session);
    }

    session = begin_noauth();
    CHECK(session != NULL, "empty-domain session initialized");
    if (session != NULL) {
        result = ygg_socks5_feed(session, empty_domain, sizeof empty_domain,
                                 &consumed);
        /* things-go accepts a zero-length FQDN (resolution is skipped
         * for an empty name); the request parses with an empty domain
         * and the server dials the zero address (pends like Go). */
        CHECK(result == YGG_SOCKS5_REQUEST_READY && consumed == 7,
              "zero-length domain accepted like things-go");
        CHECK(ygg_socks5_get_request(session, &request) ==
                  YGG_SOCKS5_REQUEST_READY && request != NULL &&
              request->address_type == YGG_SOCKS5_ATYP_DOMAIN &&
              request->domain_length == 0,
              "empty domain parsed as empty hostname");
        ygg_socks5_session_destroy(session);
    }

    for (i = 0; i < sizeof bound; i++)
        bound[i] = (uint8_t)(i + 1);
    written = ygg_socks5_build_reply(reply, sizeof reply,
                                     YGG_SOCKS5_REP_SUCCEEDED, bound, 9001);
    CHECK(written == YGG_SOCKS5_REPLY_IPV6_SIZE,
          "IPv6 SOCKS reply has expected size");
    CHECK(reply[0] == 5 && reply[1] == YGG_SOCKS5_REP_SUCCEEDED &&
          reply[2] == 0 && reply[3] == YGG_SOCKS5_ATYP_IPV6,
          "IPv6 SOCKS reply header encoded");
    CHECK(memcmp(reply + 4, bound, sizeof bound) == 0,
          "IPv6 bound address copied");
    CHECK(reply[20] == (uint8_t)(9001 >> 8) && reply[21] == (uint8_t)9001,
          "bound port encoded in network byte order");
    written = ygg_socks5_build_reply(reply, sizeof reply,
                                     YGG_SOCKS5_REP_GENERAL_FAILURE,
                                     NULL, 0);
    CHECK(written == YGG_SOCKS5_REPLY_IPV6_SIZE && reply[1] == 1 &&
          reply[20] == 0 && reply[21] == 0,
          "failure reply supports a zero IPv6 bind address");
    for (i = 4; i < 20; i++)
        CHECK(reply[i] == 0, "null bound address serializes as unspecified");
    CHECK(ygg_socks5_build_reply(reply, sizeof reply - 1,
                                 YGG_SOCKS5_REP_GENERAL_FAILURE,
                                 NULL, 0) == 0,
          "undersized reply buffer rejected");
    CHECK(ygg_socks5_build_reply(NULL, sizeof reply,
                                 YGG_SOCKS5_REP_GENERAL_FAILURE,
                                 NULL, 0) == 0,
          "null reply buffer rejected");
}


/* things-go debug-log texts (TODO T21): terminal parse failures carry
 * their exact Serve-loop error strings; EOF errors are staged exactly
 * like statute's ReadAtLeast/ReadFull sequence. */
static void check_eof_after(const uint8_t *input, size_t length,
                            int complete_greeting, const char *expected,
                            const char *label)
{
    static const uint8_t greeting[] = {5, 1, YGG_SOCKS5_METHOD_NO_AUTH};
    char text[192];
    ygg_socks5_session *session = ygg_socks5_session_create();
    size_t consumed = 0;
    CHECK(session != NULL, "eof-text session allocated");
    if (session == NULL)
        return;
    if (complete_greeting) {
        uint8_t reply[2];
        CHECK(ygg_socks5_feed(session, greeting, sizeof greeting,
                              &consumed) == YGG_SOCKS5_METHOD_REPLY_READY,
              "eof-text greeting accepted");
        CHECK(ygg_socks5_take_method_reply(session, reply),
              "eof-text greeting reply taken");
    }
    if (length != 0) {
        ygg_socks5_result result =
            ygg_socks5_feed(session, input, length, &consumed);
        CHECK(result == YGG_SOCKS5_NEED_MORE,
              "eof-text input stays incomplete");
    }
    CHECK(ygg_socks5_session_eof_text(session, text, sizeof text) == 1,
          "eof text produced");
    CHECK(strcmp(text, expected) == 0, label);
    ygg_socks5_session_destroy(session);
}

static void test_error_and_eof_texts(void)
{
    static const uint8_t v_only[] = {5};
    static const uint8_t v_nmethods[] = {5, 2};
    static const uint8_t v_partial_methods[] = {5, 2, 7};
    static const uint8_t v_bad_hdr[] = {4, 1};
    static const uint8_t v_bad_partial[] = {4, 2, 7};
    static const uint8_t bad_greeting[] = {4, 1, 0};
    static const uint8_t r_one[] = {5};
    static const uint8_t r_badver_eof[] = {4, 1};
    static const uint8_t r_badver_full[] = {4, 1, 0, 1};
    static const uint8_t r_hdr1[] = {5, 1};
    static const uint8_t r_hdr_partial[] = {5, 1, 0};
    static const uint8_t r_hdr[] = {5, 1, 0, 1};
    static const uint8_t r_addr_partial[] = {5, 1, 0, 1, 127};
    static const uint8_t r_bad_atyp[] = {5, 1, 0, 9};
    static const uint8_t r_dom_len[] = {5, 1, 0, 3, 4};
    static const uint8_t r_dom_partial[] = {5, 1, 0, 3, 4, 'a'};
    static const char pre[] = "failed to read destination address, ";
    ygg_socks5_session *session;
    size_t consumed = 0;
    char text[192];

    check_eof_after(NULL, 0, 0, "EOF", "greeting 0 bytes EOF");
    check_eof_after(v_only, sizeof v_only, 0, "EOF",
                    "greeting VER only EOF");
    check_eof_after(v_nmethods, sizeof v_nmethods, 0, "EOF",
                    "greeting no methods EOF");
    check_eof_after(v_partial_methods, sizeof v_partial_methods, 0,
                    "unexpected EOF", "greeting partial methods");
    /* YS-01: a bad greeting version is not detected until the full
     * greeting arrives, so EOF staging mirrors the good-version
     * cases byte for byte. */
    check_eof_after(v_bad_hdr, sizeof v_bad_hdr, 0, "EOF",
                    "bad-version greeting header only EOF");
    check_eof_after(v_bad_partial, sizeof v_bad_partial, 0,
                    "unexpected EOF",
                    "bad-version greeting partial methods");
    check_eof_after(NULL, 0, 1,
                    "failed to read destination address, failed to get "
                    "request version and command, EOF",
                    "request 0 bytes");
    check_eof_after(r_one, sizeof r_one, 1,
                    "failed to read destination address, failed to get "
                    "request version and command, unexpected EOF",
                    "request 1 byte");
    /* Bad request version at 2 bytes rejects immediately (YS-02);
     * covered as a terminal case below, not via EOF staging. */
    check_eof_after(r_hdr1, sizeof r_hdr1, 1,
                    "failed to read destination address, failed to get "
                    "request RSV and address type, EOF",
                    "request header half");
    check_eof_after(r_hdr_partial, sizeof r_hdr_partial, 1,
                    "failed to read destination address, failed to get "
                    "request RSV and address type, unexpected EOF",
                    "request header 3 bytes");
    check_eof_after(r_hdr, sizeof r_hdr, 1,
                    "failed to read destination address, failed to get "
                    "request, EOF",
                    "request no address bytes");
    check_eof_after(r_addr_partial, sizeof r_addr_partial, 1,
                    "failed to read destination address, failed to get "
                    "request, unexpected EOF",
                    "request partial IPv4 address");
    check_eof_after(r_dom_len, sizeof r_dom_len, 1,
                    "failed to read destination address, failed to get "
                    "request, EOF",
                    "request domain length only");
    check_eof_after(r_dom_partial, sizeof r_dom_partial, 1,
                    "failed to read destination address, failed to get "
                    "request, unexpected EOF",
                    "request partial domain");

    session = ygg_socks5_session_create();
    CHECK(session != NULL, "error-text session allocated");
    if (session == NULL)
        return;
    CHECK(ygg_socks5_session_eof_text(session, text, sizeof text) == 1 &&
              strcmp(text, "EOF") == 0,
          "fresh session eof text");
    CHECK(strcmp(ygg_socks5_session_error_text(session), "") == 0,
          "fresh session has no terminal error text");
    CHECK(ygg_socks5_feed(session, bad_greeting, sizeof bad_greeting,
                          &consumed) == YGG_SOCKS5_METHOD_REJECTED,
          "bad greeting version rejected");
    CHECK(strcmp(ygg_socks5_session_error_text(session),
                 "not support version") == 0,
          "bad greeting version text");
    CHECK(ygg_socks5_session_eof_text(session, text, sizeof text) == 0,
          "terminal session has no eof text");
    ygg_socks5_session_destroy(session);

    session = begin_noauth();
    CHECK(session != NULL, "error-text noauth session");
    if (session == NULL)
        return;
    CHECK(strcmp(ygg_socks5_session_error_text(session), "") == 0,
          "noauth session has no terminal error text");
    CHECK(ygg_socks5_feed(session, r_badver_full, sizeof r_badver_full,
                          &consumed) == YGG_SOCKS5_METHOD_REJECTED,
          "bad request version rejected");
    CHECK(strcmp(ygg_socks5_session_error_text(session),
                 "failed to read destination address, unrecognized "
                 "SOCKS version[4]") == 0,
          "bad request version text");
    ygg_socks5_session_destroy(session);

    /* YS-02: the version is checked as soon as the first 2 request
     * bytes arrive; {4,1} alone already rejects (no NEED_MORE). */
    session = begin_noauth();
    CHECK(session != NULL, "error-text badver2 session");
    if (session == NULL)
        return;
    CHECK(ygg_socks5_feed(session, r_badver_eof, sizeof r_badver_eof,
                          &consumed) == YGG_SOCKS5_METHOD_REJECTED &&
              consumed == 2,
          "bad request version rejected at 2 bytes");
    CHECK(strcmp(ygg_socks5_session_error_text(session),
                 "failed to read destination address, unrecognized "
                 "SOCKS version[4]") == 0,
          "bad request version at 2 bytes text");
    ygg_socks5_session_destroy(session);

    session = begin_noauth();
    CHECK(session != NULL, "error-text atyp session");
    if (session == NULL)
        return;
    (void)pre;
    CHECK(ygg_socks5_feed(session, r_bad_atyp, sizeof r_bad_atyp,
                          &consumed) == YGG_SOCKS5_PROTOCOL_REJECTED,
          "bad address type rejected");
    CHECK(strcmp(ygg_socks5_session_error_text(session),
                 "failed to read destination address, unrecognized "
                 "address type") == 0,
          "bad address type text");
    ygg_socks5_session_destroy(session);
}

int main(void)
{
    size_t consumed = 99;
    CHECK(ygg_socks5_feed(NULL, NULL, 0, &consumed) ==
              YGG_SOCKS5_ERR_ARGUMENT && consumed == 0,
          "null session argument rejected");
    CHECK(ygg_socks5_feed(NULL, (const uint8_t *)"x", 1, NULL) ==
              YGG_SOCKS5_ERR_ARGUMENT,
          "null consumed pointer rejected");
    test_fragmented_greeting_and_ipv6_request();
    test_domain_and_ipv4_requests();
    test_maximum_domain_length();
    test_rejections_and_reply_builder();
    test_error_and_eof_texts();
    printf("socks5_checks=%d socks5_fails=%d\n", checks, fails);
    return fails != 0;
}
