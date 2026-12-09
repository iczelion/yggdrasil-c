/* ironwood-c: packet queue, ported from network/packetqueue.go.
 * Nested time-ordered heaps: dests (by oldest packet) / sources (by
 * oldest packet) / infos (FIFO). drop() evicts from the largest dest's
 * largest source. The queue OWNS pushed data until pop/drop/free. */
#ifndef IRONWOOD_IW_PQ_H
#define IRONWOOD_IW_PQ_H

#include <stdint.h>
#include <stddef.h>
#include "ironwood/iw_types.h"

typedef struct iw_pq_info {
    uint8_t *data;      /* owned by the queue until popped/dropped */
    size_t len;
    uint8_t wtype;      /* iw_wtype */
    uint64_t tick;      /* monotonically increasing push order */
} iw_pq_info;

typedef struct iw_packet_queue iw_packet_queue;

iw_packet_queue *iw_pq_create(void);
void iw_pq_free(iw_packet_queue *q);   /* frees pending data too */

/* Push; takes ownership of data (malloc'd). Returns0 or -1 (OOM). */
int iw_pq_push(iw_packet_queue *q, uint8_t wtype,
               const iw_pubkey *src, const iw_pubkey *dst,
               uint8_t *data, size_t len);

/* Pop the globally oldest packet. Returns1 and transfers ownership of
 * data to the caller, or0 if empty. */
int iw_pq_pop(iw_packet_queue *q, uint8_t *wtype,
              iw_pubkey *src, iw_pubkey *dst,
              uint8_t **data, size_t *len);

/* Like pop but data stays owned by the queue (borrowed pointer). */
int iw_pq_peek(const iw_packet_queue *q, uint8_t *wtype,
               iw_pubkey *src, iw_pubkey *dst,
               const uint8_t **data, size_t *len);

/* Evict one packet: oldest of the largest source of the largest dest.
 * Returns1 if a packet was dropped (its data freed),0 if empty. */
int iw_pq_drop(iw_packet_queue *q);

uint64_t iw_pq_size(const iw_packet_queue *q);   /* total queued bytes */

#endif /* IRONWOOD_IW_PQ_H */
