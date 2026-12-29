/* C port of github.com/Arceliar/ironwood/encrypted at 0712eccbb962.
 * This wraps the raw Ironwood PacketConn; all session traffic is routed over
 * the existing network PacketConn as end-to-end encrypted payloads. */
#include "ironwood/iw_session.h"
#include "ironwood/iw_debug.h"
#include "ironwood/iw_crypto.h"
#include "ironwood/iw_platform.h"
#include "ironwood/iw_wire.h"
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define SESSION_TYPE_DUMMY 0u
#define SESSION_TYPE_INIT 1u
#define SESSION_TYPE_ACK 2u
#define SESSION_TYPE_TRAFFIC 3u
#define SESSION_BOX_KEY_SIZE 32u
#define SESSION_INIT_PLAINTEXT_SIZE 144u
#define SESSION_INIT_CIPHERTEXT_SIZE (SESSION_INIT_PLAINTEXT_SIZE + IW_BOX_OVERHEAD)
#define SESSION_INIT_PACKET_SIZE (1u + SESSION_BOX_KEY_SIZE + SESSION_INIT_CIPHERTEXT_SIZE)
#define SESSION_TRAFFIC_FIXED_OVERHEAD 79u
/* Go sessionTrafficOverheadMin = 1 + 1 + 1 + 1 + boxOverhead + boxPubSize */
#define SESSION_TRAFFIC_MIN (4u + IW_BOX_OVERHEAD + SESSION_BOX_KEY_SIZE)
#define SESSION_TIMEOUT_MS UINT64_C(60000)
#define SESSION_RECV_QUEUE_LIMIT (128u * 1024u)
#define SESSION_RAW_BUFFER_SIZE (128u * 1024u)

typedef struct session_box_keypair {
    uint8_t public_key[SESSION_BOX_KEY_SIZE];
    uint8_t private_key[SESSION_BOX_KEY_SIZE];
} session_box_keypair;

typedef struct session_init {
    uint8_t current[SESSION_BOX_KEY_SIZE];
    uint8_t next[SESSION_BOX_KEY_SIZE];
    uint64_t key_seq;
    uint64_t seq;
} session_init;

typedef struct session_info {
    struct session_info *next_info;
    iw_pubkey ed_key;
    uint64_t seq;
    uint64_t remote_key_seq;
    uint8_t current[SESSION_BOX_KEY_SIZE];
    uint8_t next[SESSION_BOX_KEY_SIZE];
    uint64_t local_key_seq;
    session_box_keypair recv;
    session_box_keypair send;
    session_box_keypair next_local;
    uint8_t recv_shared[32];
    uint8_t send_shared[32];
    uint8_t next_send_shared[32];
    uint8_t next_recv_shared[32];
    uint64_t recv_nonce;
    uint64_t send_nonce;
    uint64_t next_send_nonce;
    uint64_t next_recv_nonce;
    uint64_t last_active_ms;
    uint64_t created_ms;
    uint64_t created_ns;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    uint64_t rotated_ms;
    int has_rotated;
} session_info;

typedef struct session_buffer {
    struct session_buffer *next_buffer;
    iw_pubkey ed_key;
    session_init init;
    session_box_keypair current_local;
    session_box_keypair next_local;
    uint8_t *data;
    size_t data_length;
    int has_data;
    uint64_t expires_ms;
} session_buffer;

typedef struct session_rx_packet {
    iw_pubkey source;
    uint8_t *data;
    size_t length;
} session_rx_packet;

struct iw_sessionconn {
    iw_packetconn *network;
    iw_crypto identity;
    uint8_t identity_box[32];
    uint8_t group_auth[IW_SESSION_GROUP_AUTH_SIZE];
    int group_auth_enabled;
    iw_mutex *state_lock;
    session_info *sessions;
    session_buffer *buffers;
    iw_mutex *rx_lock;
    iw_queue *rx_queue;
    uint64_t rx_bytes;
    int closed;
    int read_error;   /* first fatal underlying read error (IW-05) */
    uint64_t read_deadline_ms; /* IW-03: absolute, 0 = none */
    iw_thread *reader;
    uint8_t *raw_buffer;
    size_t raw_buffer_size;
};

static void secure_zero(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- != 0)
        *p++ = 0;
}

static void session_rx_packet_free(void *ptr)
{
    session_rx_packet *packet = (session_rx_packet *)ptr;
    if (packet == NULL)
        return;
    if (packet->data != NULL) {
        secure_zero(packet->data, packet->length);
        free(packet->data);
    }
    secure_zero(packet, sizeof *packet);
    free(packet);
}

static void session_info_free(session_info *info)
{
    if (info != NULL) {
        secure_zero(info, sizeof *info);
        free(info);
    }
}

static void session_buffer_free(session_buffer *buffer)
{
    if (buffer == NULL)
        return;
    if (buffer->data != NULL) {
        secure_zero(buffer->data, buffer->data_length);
        free(buffer->data);
    }
    secure_zero(buffer, sizeof *buffer);
    free(buffer);
}

static int session_make_box_keypair(session_box_keypair *keypair)
{
    return iw_box_keypair(keypair->public_key, keypair->private_key) == 0;
}

static void session_nonce(uint64_t value, uint8_t nonce[IW_BOX_NONCE_SIZE])
{
    unsigned i;
    memset(nonce, 0, IW_BOX_NONCE_SIZE);
    for (i = 0; i < 8; i++)
        nonce[IW_BOX_NONCE_SIZE - 1u - i] = (uint8_t)(value >> (i * 8u));
}

static void session_store_be64(uint8_t out[8], uint64_t value)
{
    unsigned i;
    for (i = 0; i < 8; i++)
        out[7u - i] = (uint8_t)(value >> (i * 8u));
}

static uint64_t session_load_be64(const uint8_t in[8])
{
    uint64_t value = 0;
    unsigned i;
    for (i = 0; i < 8; i++)
        value = (value << 8) | in[i];
    return value;
}

static uint64_t session_unix_seconds(void)
{
    time_t now = time(NULL);
    return now < (time_t)0 ? 0 : (uint64_t)now;
}

static int session_fix_shared(session_info *info, uint64_t recv_nonce,
                              uint64_t send_nonce)
{
    /* Go _fixShared/getShared ignore Precompute results: a low-order
     * remote key yields a zero shared secret and the session still
     * proceeds (decryption just fails until valid keys arrive). */
    (void)iw_box_precompute(info->recv_shared, info->current,
                            info->recv.private_key);
    (void)iw_box_precompute(info->send_shared, info->current,
                            info->send.private_key);
    (void)iw_box_precompute(info->next_send_shared, info->next,
                            info->send.private_key);
    (void)iw_box_precompute(info->next_recv_shared, info->next,
                            info->recv.private_key);
    info->next_send_nonce = 0;
    info->next_recv_nonce = 0;
    info->recv_nonce = recv_nonce;
    info->send_nonce = send_nonce;
    return 1;
}

static int session_advance_local_keys(session_info *info,
                                      uint64_t recv_nonce,
                                      uint64_t send_nonce)
{
    info->recv = info->send;
    info->send = info->next_local;
    memset(&info->next_local, 0, sizeof info->next_local);
    if (!session_make_box_keypair(&info->next_local))
        return 0;
    info->local_key_seq++;
    return session_fix_shared(info, recv_nonce, send_nonce);
}

static session_info *session_find(iw_sessionconn *sessions,
                                  const iw_pubkey *key)
{
    session_info *info;
    for (info = sessions->sessions; info != NULL; info = info->next_info)
        if (iw_pubkey_equal(&info->ed_key, key))
            return info;
    return NULL;
}

static session_buffer *session_buffer_find(iw_sessionconn *sessions,
                                           const iw_pubkey *key,
                                           session_buffer ***link_out)
{
    session_buffer **link = &sessions->buffers;
    while (*link != NULL) {
        if (iw_pubkey_equal(&(*link)->ed_key, key))
            break;
        link = &(*link)->next_buffer;
    }
    if (link_out != NULL)
        *link_out = link;
    return *link;
}

static int session_send_init_packet(iw_sessionconn *sessions,
                                    const iw_pubkey *destination,
                                    const session_init *init, uint8_t type)
{
    session_init stamped;
    uint8_t ephemeral_public[32], ephemeral_private[32], remote_box[32];
    uint8_t shared[32], nonce[IW_BOX_NONCE_SIZE] = {0};
    uint8_t signature_message[112 + IW_SESSION_GROUP_AUTH_SIZE];
    uint8_t payload[SESSION_INIT_PLAINTEXT_SIZE];
    uint8_t packet[SESSION_INIT_PACKET_SIZE];
    iw_signature signature;
    size_t message_offset = 0, cipher_length = 0;
    int result = 0;

    if (sessions == NULL || destination == NULL || init == NULL ||
        (type != SESSION_TYPE_INIT && type != SESSION_TYPE_ACK))
        return 0;
    /* Stamp a fresh seq on every send. Re-sent INITs from a session buffer
     * otherwise carry the frozen creation-time seq and are rejected by the
     * receiver's init.seq > info->seq gate, which silently kills ACK retries
     * (and with them the only lookup retries for the return path). */
    stamped = *init;
    stamped.seq = session_unix_seconds();
    init = &stamped;
    if (iw_box_keypair(ephemeral_public, ephemeral_private) != 0 ||
        iw_ed25519_public_to_curve25519(destination, remote_box) != 0 ||
        iw_box_precompute(shared, remote_box, ephemeral_private) != 0)
        goto done;

    if (sessions->group_auth_enabled) {
        memcpy(signature_message, sessions->group_auth, sizeof sessions->group_auth);
        message_offset = sizeof sessions->group_auth;
    }
    memcpy(signature_message + message_offset, ephemeral_public, 32);
    memcpy(signature_message + message_offset + 32, init->current, 32);
    memcpy(signature_message + message_offset + 64, init->next, 32);
    session_store_be64(signature_message + message_offset + 96, init->key_seq);
    session_store_be64(signature_message + message_offset + 104, init->seq);
    message_offset += 112;
    iw_crypto_sign(&sessions->identity.privateKey, signature_message,
                   message_offset, &signature);

    memcpy(payload, signature.b, IW_SIG_SIZE);
    memcpy(payload + 64, init->current, 32);
    memcpy(payload + 96, init->next, 32);
    session_store_be64(payload + 128, init->key_seq);
    session_store_be64(payload + 136, init->seq);
    packet[0] = type;
    memcpy(packet + 1, ephemeral_public, sizeof ephemeral_public);
    if (iw_box_seal_after(packet + 33, SESSION_INIT_CIPHERTEXT_SIZE,
                          &cipher_length, payload, sizeof payload, nonce,
                          shared) != 0 ||
        cipher_length != SESSION_INIT_CIPHERTEXT_SIZE)
        goto done;
    result = iw_packetconn_write_to(sessions->network, packet, sizeof packet,
                                    destination) == (int)sizeof packet;

done:
    secure_zero(ephemeral_private, sizeof ephemeral_private);
    secure_zero(remote_box, sizeof remote_box);
    secure_zero(shared, sizeof shared);
    secure_zero(signature_message, sizeof signature_message);
    secure_zero(payload, sizeof payload);
    secure_zero(&signature, sizeof signature);
    secure_zero(packet, sizeof packet);
    return result;
}

static int session_decrypt_init_packet(iw_sessionconn *sessions,
                                       const iw_pubkey *from,
                                       const uint8_t *data, size_t data_len,
                                       uint8_t expected_type,
                                       session_init *init)
{
    uint8_t nonce[IW_BOX_NONCE_SIZE] = {0};
    uint8_t payload[SESSION_INIT_PLAINTEXT_SIZE];
    uint8_t signature_message[112 + IW_SESSION_GROUP_AUTH_SIZE];
    size_t payload_len = 0, offset = 0;
    iw_signature signature;
    int ok = 0;

    if (sessions == NULL || from == NULL || data == NULL || init == NULL ||
        data_len != SESSION_INIT_PACKET_SIZE || data[0] != expected_type)
        return 0;
    {
        uint8_t shared[32];
        if (iw_box_precompute(shared, data + 1, sessions->identity_box) != 0)
            return 0;
        if (iw_box_open_after(payload, sizeof payload, &payload_len,
                              data + 33, data_len - 33, nonce, shared) != 0 ||
            payload_len != sizeof payload) {
            secure_zero(shared, sizeof shared);
            secure_zero(payload, sizeof payload);
            return 0;
        }
        secure_zero(shared, sizeof shared);
    }
    if (!iw_pubkey_valid(from->b))
        goto done;
    if (sessions->group_auth_enabled) {
        memcpy(signature_message, sessions->group_auth, sizeof sessions->group_auth);
        offset = sizeof sessions->group_auth;
    }
    memcpy(signature_message + offset, data + 1, 32);
    memcpy(signature_message + offset + 32, payload + 64, 80);
    offset += 112;
    memcpy(signature.b, payload, sizeof signature.b);
    memcpy(init->current, payload + 64, 32);
    memcpy(init->next, payload + 96, 32);
    init->key_seq = session_load_be64(payload + 128);
    init->seq = session_load_be64(payload + 136);
    ok = iw_crypto_verify(from, signature_message, offset, &signature);
done:
    secure_zero(payload, sizeof payload);
    secure_zero(signature_message, sizeof signature_message);
    secure_zero(&signature, sizeof signature);
    return ok;
}

static session_info *session_info_new(iw_sessionconn *sessions,
                                      const iw_pubkey *ed_key,
                                      const session_init *init)
{
    session_info *info = (session_info *)calloc(1, sizeof *info);
    if (info == NULL)
        return NULL;
    info->ed_key = *ed_key;
    info->seq = init->seq - 1u;
    info->remote_key_seq = init->key_seq;
    memcpy(info->current, init->current, sizeof info->current);
    memcpy(info->next, init->next, sizeof info->next);
    if (!session_make_box_keypair(&info->recv) ||
        !session_make_box_keypair(&info->send) ||
        !session_make_box_keypair(&info->next_local) ||
        !session_fix_shared(info, 0, 0)) {
        session_info_free(info);
        return NULL;
    }
    info->last_active_ms = iw_now_ms();
    info->created_ms = info->last_active_ms;
    info->created_ns = iw_now_ns();
    (void)sessions;
    return info;
}

static void session_init_from_local(session_init *init,
                                    const uint8_t current[32],
                                    const uint8_t next[32], uint64_t key_seq)
{
    memcpy(init->current, current, sizeof init->current);
    memcpy(init->next, next, sizeof init->next);
    init->key_seq = key_seq;
    init->seq = session_unix_seconds();
}

static int session_send_traffic_locked(iw_sessionconn *sessions,
                                       session_info *info,
                                       const uint8_t *message,
                                       size_t message_len)
{
    size_t header_len = 1, plain_len, packet_capacity, cipher_len = 0;
    uint8_t nonce[IW_BOX_NONCE_SIZE];
    uint8_t *plain = NULL, *packet = NULL;
    int result = 0;

    if (message_len > SIZE_MAX - SESSION_BOX_KEY_SIZE ||
        message_len > SIZE_MAX - SESSION_TRAFFIC_FIXED_OVERHEAD)
        return 0;
    if (message_len != 0 && message == NULL)
        return 0;
    if (info->send_nonce == UINT64_MAX) {
        info->send_nonce++;
        if (!session_advance_local_keys(info, 0, 0))
            return 0;
    } else {
        info->send_nonce++;
    }
    plain_len = SESSION_BOX_KEY_SIZE + message_len;
    packet_capacity = SESSION_TRAFFIC_FIXED_OVERHEAD + message_len;
    plain = (uint8_t *)malloc(plain_len == 0 ? 1 : plain_len);
    packet = (uint8_t *)malloc(packet_capacity == 0 ? 1 : packet_capacity);
    if (plain == NULL || packet == NULL)
        goto done;
    memcpy(plain, info->next_local.public_key, SESSION_BOX_KEY_SIZE);
    if (message_len != 0)
        memcpy(plain + SESSION_BOX_KEY_SIZE, message, message_len);
    packet[0] = SESSION_TYPE_TRAFFIC;
    header_len += iw_uvarint_encode(info->local_key_seq, packet + header_len);
    header_len += iw_uvarint_encode(info->remote_key_seq, packet + header_len);
    header_len += iw_uvarint_encode(info->send_nonce, packet + header_len);
    session_nonce(info->send_nonce, nonce);
    if (iw_box_seal_after(packet + header_len, packet_capacity - header_len,
                          &cipher_len, plain, plain_len, nonce,
                          info->send_shared) != 0)
        goto done;
    if (header_len + cipher_len > packet_capacity)
        goto done;
    if (iw_packetconn_write_to(sessions->network, packet,
                                header_len + cipher_len, &info->ed_key) !=
        (int)(header_len + cipher_len))
        goto done;
    info->last_active_ms = iw_now_ms();
    info->tx_bytes += message_len;
    result = 1;
done:
    if (plain != NULL) {
        secure_zero(plain, plain_len);
        free(plain);
    }
    if (packet != NULL) {
        secure_zero(packet, packet_capacity);
        free(packet);
    }
    secure_zero(nonce, sizeof nonce);
    return result;
}

static int session_send_init_from_info(iw_sessionconn *sessions,
                                       session_info *info, uint8_t type)
{
    session_init init;
    session_init_from_local(&init, info->send.public_key,
                            info->next_local.public_key, info->local_key_seq);
    return session_send_init_packet(sessions, &info->ed_key, &init, type);
}

static int session_send_ack(iw_sessionconn *sessions, session_info *info)
{
    return session_send_init_from_info(sessions, info, SESSION_TYPE_ACK);
}

static int session_handle_update(session_info *info, const session_init *init)
{
    uint64_t old_send_nonce = info->send_nonce;
    info->seq = init->seq;
    info->remote_key_seq = init->key_seq;
    memcpy(info->current, init->current, sizeof info->current);
    memcpy(info->next, init->next, sizeof info->next);
    if (!session_advance_local_keys(info, 0, old_send_nonce))
        return 0;
    info->last_active_ms = iw_now_ms();
    return 1;
}

static session_buffer *session_buffer_new(const iw_pubkey *ed_key,
                                          const uint8_t *data,
                                          size_t data_len)
{
    session_buffer *buffer = (session_buffer *)calloc(1, sizeof *buffer);
    if (buffer == NULL)
        return NULL;
    buffer->ed_key = *ed_key;
    if (!session_make_box_keypair(&buffer->current_local) ||
        !session_make_box_keypair(&buffer->next_local)) {
        session_buffer_free(buffer);
        return NULL;
    }
    session_init_from_local(&buffer->init, buffer->current_local.public_key,
                            buffer->next_local.public_key, 0);
    buffer->data = (uint8_t *)malloc(data_len == 0 ? 1 : data_len);
    if (buffer->data == NULL) {
        session_buffer_free(buffer);
        return NULL;
    }
    if (data_len != 0)
        memcpy(buffer->data, data, data_len);
    buffer->data_length = data_len;
    buffer->has_data = 1;
    buffer->expires_ms = iw_now_ms() + SESSION_TIMEOUT_MS;
    return buffer;
}

static int session_buffer_replace_data(session_buffer *buffer,
                                       const uint8_t *data, size_t data_len)
{
    uint8_t *copy = (uint8_t *)malloc(data_len == 0 ? 1 : data_len);
    if (copy == NULL)
        return 0;
    if (data_len != 0)
        memcpy(copy, data, data_len);
    if (buffer->data != NULL) {
        secure_zero(buffer->data, buffer->data_length);
        free(buffer->data);
    }
    buffer->data = copy;
    buffer->data_length = data_len;
    buffer->has_data = 1;
    buffer->expires_ms = iw_now_ms() + SESSION_TIMEOUT_MS;
    return 1;
}

static session_info *session_for_init_locked(iw_sessionconn *sessions,
                                             const iw_pubkey *ed_key,
                                             const session_init *init,
                                             session_buffer **buffer_out)
{
    session_info *info = session_find(sessions, ed_key);
    session_buffer **buffer_link = NULL;
    session_buffer *buffer = NULL;
    if (buffer_out != NULL)
        *buffer_out = NULL;
    if (info != NULL)
        return info;
    info = session_info_new(sessions, ed_key, init);
    if (info == NULL)
        return NULL;
    buffer = session_buffer_find(sessions, ed_key, &buffer_link);
    if (buffer != NULL) {
        info->send = buffer->current_local;
        info->next_local = buffer->next_local;
        if (!session_fix_shared(info, 0, 0)) {
            session_info_free(info);
            return NULL;
        }
        *buffer_link = buffer->next_buffer;
        buffer->next_buffer = NULL;
        if (buffer_out != NULL)
            *buffer_out = buffer;
    }
    info->next_info = sessions->sessions;
    sessions->sessions = info;
    return info;
}

static void session_handle_init_or_ack(iw_sessionconn *sessions,
                                       const iw_pubkey *from,
                                       const uint8_t *data, size_t data_len,
                                       uint8_t type)
{
    session_init init;
    session_info *info;
    session_buffer *buffer = NULL;
    int existed;
    int accepted = 0;
    if (!session_decrypt_init_packet(sessions, from, data, data_len, type, &init))
        return;
    iw_mutex_lock(sessions->state_lock);
    existed = session_find(sessions, from) != NULL;
    info = session_for_init_locked(sessions, from, &init, &buffer);
    if (info != NULL) {
        if (init.seq > info->seq) {
            accepted = session_handle_update(info, &init);
            if (accepted && (type == SESSION_TYPE_INIT || !existed))
                (void)session_send_ack(sessions, info);
        }
        if (accepted && buffer != NULL && buffer->has_data)
            (void)session_send_traffic_locked(sessions, info, buffer->data,
                                              buffer->data_length);
    }
    session_buffer_free(buffer);
    iw_mutex_unlock(sessions->state_lock);
    secure_zero(&init, sizeof init);
}

static void session_send_untracked_init(iw_sessionconn *sessions,
                                         const iw_pubkey *destination)
{
    session_box_keypair current, next;
    session_init init;
    if (!session_make_box_keypair(&current) || !session_make_box_keypair(&next)) {
        secure_zero(&current, sizeof current);
        secure_zero(&next, sizeof next);
        return;
    }
    session_init_from_local(&init, current.public_key, next.public_key, 0);
    (void)session_send_init_packet(sessions, destination, &init,
                                   SESSION_TYPE_INIT);
    secure_zero(&current, sizeof current);
    secure_zero(&next, sizeof next);
    secure_zero(&init, sizeof init);
}

static int session_enqueue_rx(iw_sessionconn *sessions,
                              const iw_pubkey *from,
                              const uint8_t *data, size_t data_len)
{
    session_rx_packet *packet;
    iw_msg *message;
    if (data_len != 0 && data == NULL)
        return 0;
    packet = (session_rx_packet *)calloc(1, sizeof *packet);
    if (packet == NULL)
        return 0;
    packet->data = (uint8_t *)malloc(data_len == 0 ? 1 : data_len);
    if (packet->data == NULL) {
        free(packet);
        return 0;
    }
    if (data_len != 0)
        memcpy(packet->data, data, data_len);
    packet->source = *from;
    packet->length = data_len;
    message = iw_msg_new(0, packet, data_len, session_rx_packet_free);
    if (message == NULL) {
        session_rx_packet_free(packet);
        return 0;
    }
    iw_mutex_lock(sessions->rx_lock);
    /* IW-05: backpressure instead of the previous drop-oldest. Go
     * blocks its reader on readCh (cap 1 packet) until the consumer
     * takes the queued packet; this port keeps its documented
     * 128KiB byte bound but waits for the consumer to drain below
     * it rather than discarding packets. The wait polls on rx_lock
     * (the platform has no condition variables) and aborts on close.
     * Note: the pump thread performs this wait while handling
     * traffic, so session expiry is also deferred during a stall --
     * in Go the expiry timers are independent (IW-10). */
    while (!sessions->closed &&
           sessions->rx_bytes > SESSION_RECV_QUEUE_LIMIT) {
        iw_mutex_unlock(sessions->rx_lock);
        iw_sleep_ms(10u);
        iw_mutex_lock(sessions->rx_lock);
    }
    if (sessions->closed) {
        iw_mutex_unlock(sessions->rx_lock);
        iw_msg_free(message);
        return 0;
    }
    iw_queue_push(sessions->rx_queue, message);
    sessions->rx_bytes += data_len;
    iw_mutex_unlock(sessions->rx_lock);
    return 1;
}

static void session_handle_traffic(iw_sessionconn *sessions,
                                   const iw_pubkey *from,
                                   const uint8_t *data, size_t data_len)
{
    session_info *info;
    size_t offset = 1, cipher_len, plain_len = 0;
    uint64_t remote_key_seq, local_key_seq, nonce_value;
    int n;
    const uint8_t *shared;
    int mode;
    uint8_t nonce[IW_BOX_NONCE_SIZE];
    uint8_t *plain = NULL;
    uint8_t *payload_copy = NULL;
    size_t payload_len = 0;

    /* Go handleData already dispatched on the type byte; doRecv
     * re-checks it. The untracked init for unknown senders goes
     * out before any header parsing (_handleTraffic). */
    if (data_len < 1 || data[0] != SESSION_TYPE_TRAFFIC)
        return;

    iw_mutex_lock(sessions->state_lock);
    info = session_find(sessions, from);
    if (info == NULL) {
        iw_mutex_unlock(sessions->state_lock);
        session_send_untracked_init(sessions, from);
        return;
    }

    if (data_len < SESSION_TRAFFIC_MIN) {
        iw_mutex_unlock(sessions->state_lock);
        return;
    }
    n = iw_uvarint_decode(&remote_key_seq, data + offset, data_len - offset);
    if (n <= 0) {
        iw_mutex_unlock(sessions->state_lock);
        return;
    }
    offset += (size_t)n;
    if (offset >= data_len) {
        iw_mutex_unlock(sessions->state_lock);
        return;
    }
    n = iw_uvarint_decode(&local_key_seq, data + offset, data_len - offset);
    if (n <= 0) {
        iw_mutex_unlock(sessions->state_lock);
        return;
    }
    offset += (size_t)n;
    if (offset >= data_len) {
        iw_mutex_unlock(sessions->state_lock);
        return;
    }
    n = iw_uvarint_decode(&nonce_value, data + offset, data_len - offset);
    if (n <= 0) {
        iw_mutex_unlock(sessions->state_lock);
        return;
    }
    offset += (size_t)n;
    cipher_len = data_len - offset;
    if (cipher_len < IW_BOX_OVERHEAD + SESSION_BOX_KEY_SIZE) {
        /* Go: boxOpen fails on the short ciphertext -> _sendInit. */
        (void)session_send_init_from_info(sessions, info, SESSION_TYPE_INIT);
        iw_mutex_unlock(sessions->state_lock);
        return;
    }

    if (remote_key_seq == info->remote_key_seq &&
        local_key_seq + 1u == info->local_key_seq) {
        if (info->recv_nonce >= nonce_value) {
            iw_mutex_unlock(sessions->state_lock);
            return;
        }
        shared = info->recv_shared;
        mode = 1;
    } else if (remote_key_seq == info->remote_key_seq + 1u &&
               local_key_seq == info->local_key_seq) {
        if (info->next_send_nonce >= nonce_value) {
            iw_mutex_unlock(sessions->state_lock);
            return;
        }
        shared = info->next_send_shared;
        mode = 2;
    } else if (remote_key_seq == info->remote_key_seq + 1u &&
               local_key_seq + 1u == info->local_key_seq) {
        if (info->next_recv_nonce >= nonce_value) {
            iw_mutex_unlock(sessions->state_lock);
            return;
        }
        shared = info->next_recv_shared;
        mode = 3;
    } else {
        (void)session_send_init_from_info(sessions, info, SESSION_TYPE_INIT);
        iw_mutex_unlock(sessions->state_lock);
        return;
    }

    plain = (uint8_t *)malloc(cipher_len - IW_BOX_OVERHEAD);
    if (plain == NULL) {
        iw_mutex_unlock(sessions->state_lock);
        return;
    }
    session_nonce(nonce_value, nonce);
    if (iw_box_open_after(plain, cipher_len - IW_BOX_OVERHEAD, &plain_len,
                          data + offset, cipher_len, nonce, shared) != 0 ||
        plain_len < SESSION_BOX_KEY_SIZE) {
        (void)session_send_init_from_info(sessions, info, SESSION_TYPE_INIT);
        secure_zero(plain, cipher_len - IW_BOX_OVERHEAD);
        free(plain);
        secure_zero(nonce, sizeof nonce);
        iw_mutex_unlock(sessions->state_lock);
        return;
    }

    /* Go delivers every decrypted payload, including empty ones
     * (network.recv has no length check; ReadFrom returns n=0). */
    payload_len = plain_len - SESSION_BOX_KEY_SIZE;
    if (payload_len != 0) {
        payload_copy = (uint8_t *)malloc(payload_len);
        if (payload_copy != NULL)
            memcpy(payload_copy, plain + SESSION_BOX_KEY_SIZE, payload_len);
    }
    info->rx_bytes += payload_len;
    if (mode == 1) {
        info->recv_nonce = nonce_value;
    } else if (mode == 2) {
        info->next_send_nonce = nonce_value;
    } else {
        info->next_recv_nonce = nonce_value;
    }
    if (mode != 1 &&
        (!info->has_rotated || iw_now_ms() - info->rotated_ms > SESSION_TIMEOUT_MS)) {
        memcpy(info->current, info->next, sizeof info->current);
        memcpy(info->next, plain, sizeof info->next);
        info->remote_key_seq++;
        if (session_advance_local_keys(info, nonce_value, 0)) {
            info->rotated_ms = iw_now_ms();
            info->has_rotated = 1;
        }
    }
    info->last_active_ms = iw_now_ms();
    secure_zero(plain, cipher_len - IW_BOX_OVERHEAD);
    free(plain);
    secure_zero(nonce, sizeof nonce);
    iw_mutex_unlock(sessions->state_lock);

    /* Deliver outside state_lock: the backpressure wait in
     * session_enqueue_rx stalls only this reader thread (Go blocks
     * its reader actor likewise), never session state. */
    if (payload_len == 0 || payload_copy != NULL)
        (void)session_enqueue_rx(sessions, from, payload_copy, payload_len);
    free(payload_copy);
}

static void session_handle_packet(iw_sessionconn *sessions,
                                  const iw_pubkey *from,
                                  const uint8_t *data, size_t data_len)
{
    if (data_len == 0)
        return;
    switch (data[0]) {
    case SESSION_TYPE_DUMMY:
        return;
    case SESSION_TYPE_INIT:
    case SESSION_TYPE_ACK:
        session_handle_init_or_ack(sessions, from, data, data_len, data[0]);
        return;
    case SESSION_TYPE_TRAFFIC:
        session_handle_traffic(sessions, from, data, data_len);
        return;
    default:
        return;
    }
}

static void session_expire(iw_sessionconn *sessions, uint64_t now_ms)
{
    session_info **info_link;
    session_buffer **buffer_link;
    iw_mutex_lock(sessions->state_lock);
    info_link = &sessions->sessions;
    while (*info_link != NULL) {
        session_info *info = *info_link;
        if (now_ms - info->last_active_ms >= SESSION_TIMEOUT_MS) {
            *info_link = info->next_info;
            info->next_info = NULL;
            session_info_free(info);
        } else {
            info_link = &info->next_info;
        }
    }
    buffer_link = &sessions->buffers;
    while (*buffer_link != NULL) {
        session_buffer *buffer = *buffer_link;
        if (now_ms < buffer->expires_ms) {
            /* Retransmit the buffered INIT once per tick. First-contact
             * traffic is buffered until the peer ACKs; without a retransmit a
             * single write is lost whenever the path lookup races tree
             * formation, and the caller waits forever. Go re-sends the init
             * for pending buffers the same way. */
            (void)session_send_init_packet(sessions, &buffer->ed_key,
                                           &buffer->init, SESSION_TYPE_INIT);
            buffer_link = &buffer->next_buffer;
        } else {
            *buffer_link = buffer->next_buffer;
            buffer->next_buffer = NULL;
            session_buffer_free(buffer);
        }
    }
    iw_mutex_unlock(sessions->state_lock);
}

static int session_is_closed_mutable(iw_sessionconn *sessions)
{
    int closed;
    iw_mutex_lock(sessions->rx_lock);
    closed = sessions->closed;
    iw_mutex_unlock(sessions->rx_lock);
    return closed;
}

static void *session_reader(void *arg)
{
    iw_sessionconn *sessions = (iw_sessionconn *)arg;
    uint64_t last_expire = iw_now_ms();
    while (!session_is_closed_mutable(sessions)) {
        iw_pubkey from;
        int n = iw_packetconn_read_from_ex(sessions->network,
                    sessions->raw_buffer, sessions->raw_buffer_size,
                    &from, 100u);
        uint64_t now = iw_now_ms();
        if (n >= 0) {
            if (n != 0)
                session_handle_packet(sessions, &from, sessions->raw_buffer,
                                      (size_t)n);
        } else if (n == -IW_ERR_CLOSED) {
            iw_sessionconn_close(sessions);
            break;
        } else if (n != -IW_ERR_TIMEOUT) {
            /* Go stops its loop, delivers the error to the next
             * ReadFrom, and restarts on the following ReadFrom
             * (netManager.read). Mirror that: leave a one-shot error
             * for the consumer and keep looping, so expiry keeps
             * running and a recovered link resumes delivery. */
            iw_mutex_lock(sessions->rx_lock);
            if (sessions->read_error == 0)
                sessions->read_error = n;
            iw_mutex_unlock(sessions->rx_lock);
            iw_sleep_ms(10u); /* avoid a busy spin on a dead link */
        }
        if (now - last_expire >= 1000u) {
            session_expire(sessions, now);
            last_expire = now;
        }
    }
    return NULL;
}

iw_sessionconn *iw_sessionconn_create(iw_packetconn *network,
                                       const uint8_t *identity_secret,
                                       const uint8_t *group_auth,
                                       size_t group_auth_length)
{
    iw_sessionconn *sessions;
    if (network == NULL || identity_secret == NULL ||
        (group_auth_length != 0 && group_auth == NULL) ||
        (group_auth_length != 0 && group_auth_length != IW_SESSION_GROUP_AUTH_SIZE))
        return NULL;
    sessions = (iw_sessionconn *)calloc(1, sizeof *sessions);
    if (sessions == NULL)
        return NULL;
    sessions->network = network;
    sessions->state_lock = iw_mutex_create();
    sessions->rx_lock = iw_mutex_create();
    sessions->rx_queue = iw_queue_create();
    sessions->raw_buffer_size = SESSION_RAW_BUFFER_SIZE;
    sessions->raw_buffer = (uint8_t *)malloc(sessions->raw_buffer_size);
    if (sessions->state_lock == NULL || sessions->rx_lock == NULL ||
        sessions->rx_queue == NULL || sessions->raw_buffer == NULL) {
        if (sessions->raw_buffer != NULL) free(sessions->raw_buffer);
        if (sessions->rx_queue != NULL) iw_queue_destroy(sessions->rx_queue);
        if (sessions->rx_lock != NULL) iw_mutex_destroy(sessions->rx_lock);
        if (sessions->state_lock != NULL) iw_mutex_destroy(sessions->state_lock);
        free(sessions);
        return NULL;
    }
    if (iw_crypto_init(&sessions->identity, identity_secret) != 0 ||
        iw_ed25519_private_to_curve25519(&sessions->identity.privateKey,
                                        sessions->identity_box) != 0) {
        iw_sessionconn_free(sessions);
        return NULL;
    }
    if (group_auth_length != 0) {
        memcpy(sessions->group_auth, group_auth, group_auth_length);
        sessions->group_auth_enabled = 1;
    }
    sessions->reader = iw_thread_create(session_reader, sessions);
    if (sessions->reader == NULL) {
        iw_sessionconn_free(sessions);
        return NULL;
    }
    return sessions;
}

void iw_sessionconn_close(iw_sessionconn *sessions)
{
    int was_closed;
    if (sessions == NULL || sessions->rx_lock == NULL)
        return;
    iw_mutex_lock(sessions->rx_lock);
    was_closed = sessions->closed;
    sessions->closed = 1;
    iw_mutex_unlock(sessions->rx_lock);
    if (!was_closed)
        iw_queue_close(sessions->rx_queue);
}

void iw_sessionconn_free(iw_sessionconn *sessions)
{
    session_info *info;
    session_buffer *buffer;
    if (sessions == NULL)
        return;
    iw_sessionconn_close(sessions);
    if (sessions->reader != NULL) {
        (void)iw_thread_join(sessions->reader);
        sessions->reader = NULL;
    }
    info = sessions->sessions;
    while (info != NULL) {
        session_info *next = info->next_info;
        session_info_free(info);
        info = next;
    }
    buffer = sessions->buffers;
    while (buffer != NULL) {
        session_buffer *next = buffer->next_buffer;
        session_buffer_free(buffer);
        buffer = next;
    }
    if (sessions->rx_queue != NULL)
        iw_queue_destroy(sessions->rx_queue);
    if (sessions->rx_lock != NULL)
        iw_mutex_destroy(sessions->rx_lock);
    if (sessions->state_lock != NULL)
        iw_mutex_destroy(sessions->state_lock);
    if (sessions->raw_buffer != NULL) {
        secure_zero(sessions->raw_buffer, sessions->raw_buffer_size);
        free(sessions->raw_buffer);
    }
    secure_zero(sessions, sizeof *sessions);
    free(sessions);
}

int iw_sessionconn_is_closed(const iw_sessionconn *sessions_const)
{
    iw_sessionconn *sessions = (iw_sessionconn *)sessions_const;
    if (sessions == NULL || sessions->rx_lock == NULL)
        return 1;
    return session_is_closed_mutable(sessions);
}

int iw_sessionconn_peer_ready(const iw_sessionconn *sessions_const,
                              const iw_pubkey *peer)
{
    iw_sessionconn *sessions = (iw_sessionconn *)sessions_const;
    int ready;
    if (sessions == NULL || peer == NULL || sessions->state_lock == NULL)
        return 0;
    iw_mutex_lock(sessions->state_lock);
    ready = session_find(sessions, peer) != NULL;
    iw_mutex_unlock(sessions->state_lock);
    return ready;
}

int iw_sessionconn_read_from_ex(iw_sessionconn *sessions, uint8_t *buf,
                                size_t len, iw_pubkey *from_out,
                                uint64_t timeout_ms)
{
    uint64_t start;
    if (sessions == NULL || (len != 0 && buf == NULL))
        return -IW_ERR_BAD_ADDRESS;
    start = iw_now_ms();
    for (;;) {
        iw_msg *message;
        int closed;
        int read_error;
        uint64_t deadline;
        iw_mutex_lock(sessions->rx_lock);
        message = iw_queue_try_pop(sessions->rx_queue);
        if (message != NULL) {
            if (sessions->rx_bytes >= message->len)
                sessions->rx_bytes -= message->len;
            else
                sessions->rx_bytes = 0;
        }
        closed = sessions->closed;
        read_error = sessions->read_error;
        if (read_error != 0 && message == NULL)
            sessions->read_error = 0; /* one-shot (Go readCh delivery) */
        deadline = sessions->read_deadline_ms;
        iw_mutex_unlock(sessions->rx_lock);
        if (message != NULL) {
            session_rx_packet *packet = (session_rx_packet *)message->data;
            size_t copied = packet->length < len ? packet->length : len;
            if (copied != 0)
                memcpy(buf, packet->data, copied);
            if (from_out != NULL)
                *from_out = packet->source;
            iw_msg_free(message);
            return copied > INT_MAX ? INT_MAX : (int)copied;
        }
        if (closed)
            return -IW_ERR_CLOSED;
        if (read_error != 0)
            return read_error;
        if (deadline != 0 && iw_now_ms() >= deadline)
            return -IW_ERR_TIMEOUT;
        if (timeout_ms != 0 && iw_now_ms() - start >= timeout_ms)
            return -IW_ERR_TIMEOUT;
        iw_sleep_ms(10u);
    }
}

int iw_sessionconn_set_deadline(iw_sessionconn *sessions, uint64_t abs_ms)
{
    return iw_sessionconn_set_read_deadline(sessions, abs_ms);
}

int iw_sessionconn_set_read_deadline(iw_sessionconn *sessions, uint64_t abs_ms)
{
    if (sessions == NULL || sessions->rx_lock == NULL)
        return 0; /* Go: always nil */
    iw_mutex_lock(sessions->rx_lock);
    sessions->read_deadline_ms = abs_ms;
    iw_mutex_unlock(sessions->rx_lock);
    return 0;
}

int iw_sessionconn_set_write_deadline(iw_sessionconn *sessions, uint64_t abs_ms)
{
    (void)sessions;
    (void)abs_ms;
    return 0; /* Go: no-op */
}

const iw_privkey *iw_sessionconn_private_key(const iw_sessionconn *sessions)
{
    return sessions != NULL ? &sessions->identity.privateKey : NULL;
}

int iw_sessionconn_read_from(iw_sessionconn *sessions, uint8_t *buf,
                             size_t len, iw_pubkey *from_out)
{
    return iw_sessionconn_read_from_ex(sessions, buf, len, from_out, 0);
}

int iw_sessionconn_write_to(iw_sessionconn *sessions, const uint8_t *buf,
                            size_t len, const iw_pubkey *dest)
{
    session_info *info;
    session_buffer *buffer;
    session_buffer **buffer_link;
    uint64_t mtu;
    if (sessions == NULL || dest == NULL || (len != 0 && buf == NULL))
        return IW_ERR_BAD_ADDRESS;
    mtu = iw_sessionconn_mtu(sessions);
    if ((uint64_t)len > mtu || len > (size_t)INT_MAX)
        return IW_ERR_OVERSIZED_MESSAGE;
    if (iw_sessionconn_is_closed(sessions) ||
        iw_packetconn_is_closed(sessions->network))
        return IW_ERR_CLOSED;
    iw_mutex_lock(sessions->state_lock);
    info = session_find(sessions, dest);
    if (info != NULL) {
        /* Go WriteTo is fire-and-forget: a failed send drops the
         * packet silently and the caller still sees n == len(p). */
        (void)session_send_traffic_locked(sessions, info, buf, len);
        iw_mutex_unlock(sessions->state_lock);
        return (int)len;
    }
    buffer = session_buffer_find(sessions, dest, &buffer_link);
    if (buffer == NULL) {
        buffer = session_buffer_new(dest, buf, len);
        if (buffer == NULL) {
            iw_mutex_unlock(sessions->state_lock);
            return (int)len; /* Go: _bufferAndInit cannot fail visibly */
        }
        buffer->next_buffer = sessions->buffers;
        sessions->buffers = buffer;
    } else {
        if (!session_buffer_replace_data(buffer, buf, len)) {
            iw_mutex_unlock(sessions->state_lock);
            return (int)len;
        }
    }
    buffer->expires_ms = iw_now_ms() + SESSION_TIMEOUT_MS;
    (void)session_send_init_packet(sessions, dest, &buffer->init,
                                   SESSION_TYPE_INIT);
    iw_mutex_unlock(sessions->state_lock);
    return (int)len;
}

uint64_t iw_sessionconn_mtu(const iw_sessionconn *sessions)
{
    uint64_t mtu;
    if (sessions == NULL || sessions->network == NULL)
        return 0;
    mtu = iw_packetconn_mtu(sessions->network);
    return mtu - SESSION_TRAFFIC_FIXED_OVERHEAD; /* Go: plain uint64 sub */
}

const iw_pubkey *iw_sessionconn_local_addr(const iw_sessionconn *sessions)
{
    if (sessions == NULL || sessions->network == NULL)
        return NULL;
    return iw_packetconn_local_addr(sessions->network);
}

void iw_debug_enum_sessions(iw_sessionconn *sessions,
                            iw_debug_session_fn fn, void *ctx)
{
    session_info *info;
    if (sessions == NULL || fn == NULL)
        return;
    iw_mutex_lock(sessions->state_lock);
    for (info = sessions->sessions; info != NULL; info = info->next_info) {
        iw_debug_session_ent ent;
        ent.key = info->ed_key;
        ent.rx_bytes = info->rx_bytes;
        ent.tx_bytes = info->tx_bytes;
        ent.uptime_ms = iw_now_ms() - info->created_ms;
        ent.uptime_ns = iw_now_ns() - info->created_ns;
        fn(ctx, &ent);
    }
    iw_mutex_unlock(sessions->state_lock);
}
