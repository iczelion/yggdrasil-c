/* ironwood-c: wire message types, ported from network/{router,pathfinder,
 * traffic,peers}.go. Framing: uvarint(1+payload_len) || type || payload. */
#ifndef IRONWOOD_IW_WIREMSG_H
#define IRONWOOD_IW_WIREMSG_H

#include <stdint.h>
#include <stddef.h>
#include "ironwood/iw_types.h"

/* wirePacketType values (wire.go) - numeric values are wire-visible. */
typedef enum iw_wtype {
    IW_WT_DUMMY = 0,
    IW_WT_KEEPALIVE = 1,
    IW_WT_SIG_REQ = 2,
    IW_WT_SIG_RES = 3,
    IW_WT_ANNOUNCE = 4,
    IW_WT_BLOOM = 5,
    IW_WT_PATH_LOOKUP = 6,
    IW_WT_PATH_NOTIFY = 7,
    IW_WT_PATH_BROKEN = 8,
    IW_WT_TRAFFIC = 9
} iw_wtype;

/* ---- paths: lists of peerPort (uint64), wire = ports... + uvarint(0) ---- */

typedef struct iw_path {
    uint64_t *ports;
    size_t len;
    size_t cap;
} iw_path;

void iw_path_init(iw_path *p);
void iw_path_free(iw_path *p);
int  iw_path_push(iw_path *p, uint64_t port);        /* 0 ok, -1 OOM */
size_t iw_wire_size_path(const iw_path *p);           /* incl. terminator */
size_t iw_wire_encode_path(const iw_path *p, uint8_t *out);
/* Consumes ports + terminator. IW_ERR_DECODE on truncation/no terminator. */
iw_error iw_wire_decode_path(iw_path *p, const uint8_t **data, size_t *len);

/* ---- messages ---- */

typedef struct iw_sig_req {
    uint64_t seq;
    uint64_t nonce;
} iw_sig_req;

typedef struct iw_sig_res {
    iw_sig_req req;
    uint64_t port;                /* peerPort */
    uint8_t psig[IW_SIG_SIZE];
} iw_sig_res;

typedef struct iw_announce {
    uint8_t key[IW_PUBKEY_SIZE];
    uint8_t parent[IW_PUBKEY_SIZE];
    iw_sig_res res;
    uint8_t sig[IW_SIG_SIZE];
} iw_announce;

typedef struct iw_path_lookup {
    uint8_t source[IW_PUBKEY_SIZE];
    uint8_t dest[IW_PUBKEY_SIZE];
    iw_path from;
} iw_path_lookup;

typedef struct iw_notify_info {
    uint64_t seq;
    iw_path path;                  /* root-to-source, zero-terminated */
    uint8_t sig[IW_SIG_SIZE];
} iw_notify_info;

typedef struct iw_path_notify {
    iw_path path;
    uint64_t watermark;
    uint8_t source[IW_PUBKEY_SIZE];
    uint8_t dest[IW_PUBKEY_SIZE];
    iw_notify_info info;
} iw_path_notify;

typedef struct iw_path_broken {
    iw_path path;
    uint64_t watermark;
    uint8_t source[IW_PUBKEY_SIZE];
    uint8_t dest[IW_PUBKEY_SIZE];
} iw_path_broken;

typedef struct iw_traffic {
    iw_path path;
    iw_path from;
    uint8_t source[IW_PUBKEY_SIZE];
    uint8_t dest[IW_PUBKEY_SIZE];
    uint64_t watermark;
    uint8_t *payload;
    size_t payload_len;
} iw_traffic;

/* size()/encode() - mirror Go: size first, then encode into a buffer of
 * exactly that size (encode returns bytes written;0 = buffer too small). */
size_t iw_sig_req_size(const iw_sig_req *m);
size_t iw_sig_req_encode(const iw_sig_req *m, uint8_t *out);
iw_error iw_sig_req_decode(iw_sig_req *m, const uint8_t *data, size_t len);

size_t iw_sig_res_size(const iw_sig_res *m);
size_t iw_sig_res_encode(const iw_sig_res *m, uint8_t *out);
iw_error iw_sig_res_decode(iw_sig_res *m, const uint8_t *data, size_t len);

size_t iw_announce_size(const iw_announce *m);
size_t iw_announce_encode(const iw_announce *m, uint8_t *out);
iw_error iw_announce_decode(iw_announce *m, const uint8_t *data, size_t len);

size_t iw_lookup_size(const iw_path_lookup *m);
size_t iw_lookup_encode(const iw_path_lookup *m, uint8_t *out);
iw_error iw_lookup_decode(iw_path_lookup *m, const uint8_t *data, size_t len);

size_t iw_notify_info_size(const iw_notify_info *m);
size_t iw_notify_info_encode(const iw_notify_info *m, uint8_t *out);
iw_error iw_notify_info_decode(iw_notify_info *m, const uint8_t *data, size_t len);

size_t iw_notify_size(const iw_path_notify *m);
size_t iw_notify_encode(const iw_path_notify *m, uint8_t *out);
iw_error iw_notify_decode(iw_path_notify *m, const uint8_t *data, size_t len);

size_t iw_broken_size(const iw_path_broken *m);
size_t iw_broken_encode(const iw_path_broken *m, uint8_t *out);
iw_error iw_broken_decode(iw_path_broken *m, const uint8_t *data, size_t len);

size_t iw_traffic_size(const iw_traffic *m);
size_t iw_traffic_encode(const iw_traffic *m, uint8_t *out);
iw_error iw_traffic_decode(iw_traffic *m, const uint8_t *data, size_t len);

/* Freers for decoded messages (paths/payload are heap-allocated). */
void iw_lookup_free(iw_path_lookup *m);
void iw_notify_info_free(iw_notify_info *m);
void iw_notify_free(iw_path_notify *m);
void iw_broken_free(iw_path_broken *m);
void iw_traffic_free(iw_traffic *m);

/* ---- signature preimages (bytesForSig) - layouts from Go ---- */

/* sigReq: node || parent || uvarint(seq) || uvarint(nonce) */
size_t iw_sig_req_bytes_for_sig(const iw_sig_req *m,
                                const uint8_t node[32],
                                const uint8_t parent[32], uint8_t *out);
/* sigRes: sigReq preimage || uvarint(port) */
size_t iw_sig_res_bytes_for_sig(const iw_sig_res *m,
                                const uint8_t node[32],
                                const uint8_t parent[32], uint8_t *out);
/* notifyInfo: uvarint(seq) || path (incl. terminator) */
size_t iw_notify_info_bytes_for_sig(const iw_notify_info *m, uint8_t *out);

/* ---- framing: uvarint(1+body_len) || type || body ---- */

size_t iw_frame_size(size_t body_len);
size_t iw_frame_encode(uint8_t type, const uint8_t *body, size_t body_len,
                       uint8_t *out);

#endif /* IRONWOOD_IW_WIREMSG_H */
