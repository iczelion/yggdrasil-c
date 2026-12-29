/* ironwood-c: signed PacketConn wrapper (signed/packetconn.go).
 *
 * Wire format: sig(64) || msg, sig = Ed25519.Sign(secret,
 * recipientKey || msg). Read side verifies with the sender key
 * (from the underlying conn's authenticated source address) over
 * (ownKey || msg) and drops packets that fail, exactly like Go. */
#include "ironwood/iw_signed.h"
#include "ironwood/iw_platform.h"

#include <stdlib.h>
#include <string.h>

struct iw_signed_packetconn {
    iw_packetconn *pc; /* owned underlying network PacketConn */
    iw_privkey secret; /* Go: secret ed25519.PrivateKey */
    iw_pubkey public;  /* Go: public ed25519.PublicKey */
    uint64_t read_deadline_ms; /* IW-03: absolute, 0 = none */
};

static iw_signed_packetconn *wrap_common(iw_packetconn *pc,
                                         const iw_privkey *secret,
                                         const iw_pubkey *public)
{
    iw_signed_packetconn *spc =
        (iw_signed_packetconn *)calloc(1, sizeof *spc);
    if (spc == NULL)
        return NULL;
    spc->pc = pc;
    memcpy(spc->secret.b, secret->b, IW_PRIVKEY_SIZE);
    memcpy(spc->public.b, public->b, IW_PUBKEY_SIZE);
    return spc;
}

iw_signed_packetconn *iw_signed_packetconn_wrap(iw_packetconn *pc,
                                                const iw_crypto *crypto)
{
    if (pc == NULL || crypto == NULL)
        return NULL;
    return wrap_common(pc, &crypto->privateKey, &crypto->publicKey);
}

iw_signed_packetconn *iw_signed_packetconn_create(const uint8_t *secret,
                                                  const iw_config *config)
{
    iw_crypto crypto;
    iw_packetconn *pc;
    iw_signed_packetconn *spc;
    if (secret == NULL || iw_crypto_init(&crypto, secret) != 0)
        return NULL;
    pc = iw_packetconn_create_with_config(secret, config);
    if (pc == NULL)
        return NULL;
    spc = wrap_common(pc, &crypto.privateKey, &crypto.publicKey);
    if (spc == NULL)
        iw_packetconn_free(pc);
    return spc;
}

void iw_signed_packetconn_free(iw_signed_packetconn *spc)
{
    if (spc == NULL)
        return;
    iw_packetconn_free(spc->pc);
    free(spc);
}

int iw_signed_packetconn_write_to(iw_signed_packetconn *spc,
                                  const uint8_t *buf, size_t len,
                                  const iw_pubkey *dest)
{
    uint8_t *wire;
    iw_signature sig;
    int n;
    if (spc == NULL || dest == NULL || (len != 0 && buf == NULL))
        return IW_ERR_BAD_ADDRESS; /* Go: types.ErrBadAddress */
    wire = (uint8_t *)malloc((size_t)IW_SIG_SIZE + IW_PUBKEY_SIZE + len);
    if (wire == NULL)
        return IW_ERR_UNDEFINED;
    /* sign input lives at wire+64: destKey || msg */
    memcpy(wire + IW_SIG_SIZE, dest->b, IW_PUBKEY_SIZE);
    if (len > 0)
        memcpy(wire + IW_SIG_SIZE + IW_PUBKEY_SIZE, buf, len);
    iw_crypto_sign(&spc->secret, wire + IW_SIG_SIZE,
                   IW_PUBKEY_SIZE + len, &sig);
    memcpy(wire, sig.b, IW_SIG_SIZE);
    /* sent form is sig(64) || msg: slide msg down over destKey */
    memmove(wire + IW_SIG_SIZE, wire + IW_SIG_SIZE + IW_PUBKEY_SIZE, len);
    n = iw_packetconn_write_to(spc->pc, wire,
                               (size_t)IW_SIG_SIZE + len, dest);
    free(wire);
    if (n < 0)
        return n;
    n -= (int)IW_SIG_SIZE; /* Go subtracts the signature overhead */
    if (n < 0)
        n = 0;
    return n;
}

static int signed_read(iw_signed_packetconn *spc, uint8_t *buf, size_t len,
                       iw_pubkey *from_out, uint64_t timeout_ms,
                       int use_timeout)
{
    uint8_t *scratch = (uint8_t *)malloc(len != 0 ? len : 1);
    uint8_t *verify_buf = NULL;
    size_t verify_cap = 0;
    uint64_t start_ms = iw_now_ms();
    int result = IW_ERR_UNDEFINED;
    if (scratch == NULL)
        return IW_ERR_UNDEFINED;
    for (;;) {
        iw_pubkey from;
        const uint8_t *msg;
        if (spc->read_deadline_ms != 0 &&
            iw_now_ms() >= spc->read_deadline_ms) {
            result = -IW_ERR_TIMEOUT;
            break;
        }
        size_t msg_len, need;
        iw_signature sig;
        uint64_t budget_ms = 0; /* 0 = block indefinitely */
        int n;
        /* IW-11: timeout_ms is the total budget across bad-packet
         * retries, not per-attempt (Go: the underlying conn deadline
         * governs the whole ReadFrom). The signed read deadline is
         * propagated into the underlying timed read as well (IW2-13):
         * checking it only between attempts would let a blocking
         * read sail straight past the deadline. */
        if (use_timeout && timeout_ms != 0) {
            uint64_t elapsed = iw_now_ms() - start_ms;
            if (elapsed >= timeout_ms) {
                result = -IW_ERR_TIMEOUT;
                break;
            }
            budget_ms = timeout_ms - elapsed;
        }
        if (spc->read_deadline_ms != 0) {
            uint64_t now = iw_now_ms();
            if (now >= spc->read_deadline_ms) {
                result = -IW_ERR_TIMEOUT;
                break;
            }
            if (budget_ms == 0 || spc->read_deadline_ms - now < budget_ms)
                budget_ms = spc->read_deadline_ms - now;
        }
        n = budget_ms != 0 ? iw_packetconn_read_from_ex(spc->pc, scratch,
                                                       len, &from,
                                                       budget_ms)
                           : iw_packetconn_read_from(spc->pc, scratch,
                                                     len, &from);
        if (n < 0) {
            result = n; /* Go: propagate the underlying error */
            break;
        }
        if ((size_t)n < IW_SIG_SIZE)
            continue; /* Go unpack: too short -> drop */
        msg = scratch + IW_SIG_SIZE;
        msg_len = (size_t)n - IW_SIG_SIZE;
        need = IW_PUBKEY_SIZE + msg_len;
        if (need > verify_cap) {
            uint8_t *grown = (uint8_t *)realloc(verify_buf, need);
            if (grown == NULL) {
                result = IW_ERR_UNDEFINED;
                break;
            }
            verify_buf = grown;
            verify_cap = need;
        }
        memcpy(verify_buf, spc->public.b, IW_PUBKEY_SIZE);
        memcpy(verify_buf + IW_PUBKEY_SIZE, msg, msg_len);
        memcpy(sig.b, scratch, IW_SIG_SIZE);
        if (!iw_crypto_verify(&from, verify_buf, need, &sig))
            continue; /* Go: bad packet -> keep reading */
        memcpy(buf, msg, msg_len); /* msg_len <= len-64: always fits */
        if (from_out != NULL)
            *from_out = from;
        result = (int)msg_len;
        break;
    }
    free(scratch);
    free(verify_buf);
    return result;
}

int iw_signed_packetconn_read_from(iw_signed_packetconn *spc, uint8_t *buf,
                                   size_t len, iw_pubkey *from_out)
{
    if (spc == NULL || buf == NULL)
        return IW_ERR_BAD_ADDRESS;
    return signed_read(spc, buf, len, from_out, 0, 0);
}

int iw_signed_packetconn_read_from_ex(iw_signed_packetconn *spc, uint8_t *buf,
                                      size_t len, iw_pubkey *from_out,
                                      uint64_t timeout_ms)
{
    if (spc == NULL || buf == NULL)
        return IW_ERR_BAD_ADDRESS;
    return signed_read(spc, buf, len, from_out, timeout_ms, 1);
}

int iw_signed_packetconn_set_deadline(iw_signed_packetconn *spc, uint64_t abs_ms)
{
    return iw_signed_packetconn_set_read_deadline(spc, abs_ms);
}

int iw_signed_packetconn_set_read_deadline(iw_signed_packetconn *spc, uint64_t abs_ms)
{
    if (spc != NULL)
        spc->read_deadline_ms = abs_ms;
    return 0; /* Go: always nil */
}

int iw_signed_packetconn_set_write_deadline(iw_signed_packetconn *spc, uint64_t abs_ms)
{
    (void)spc;
    (void)abs_ms;
    return 0; /* Go: no-op */
}

const iw_privkey *iw_signed_packetconn_private_key(const iw_signed_packetconn *spc)
{
    return spc != NULL ? &spc->secret : NULL;
}

int iw_signed_packetconn_close(iw_signed_packetconn *spc)
{
    if (spc == NULL)
        return IW_ERR_CLOSED;
    return iw_packetconn_close(spc->pc);
}

const iw_pubkey *iw_signed_packetconn_local_addr(iw_signed_packetconn *spc)
{
    if (spc == NULL)
        return NULL;
    return iw_packetconn_local_addr(spc->pc);
}

uint64_t iw_signed_packetconn_mtu(iw_signed_packetconn *spc)
{
    uint64_t mtu;
    if (spc == NULL)
        return 0;
    mtu = iw_packetconn_mtu(spc->pc);
    return mtu - IW_SIG_SIZE; /* Go: plain uint64 sub */
}

iw_packetconn *iw_signed_packetconn_underlying(iw_signed_packetconn *spc)
{
    return spc != NULL ? spc->pc : NULL;
}
