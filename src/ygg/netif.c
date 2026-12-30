/* yggdrasil-c: validation, asynchronous route resolution and IPv6 packet glue. */
#include "yggdrasil/netif.h"
#include "yggdrasil/addr.h"
#include "ironwood/iw_platform.h"

#include <stdlib.h>
#include <string.h>

/* Go ipv6rwc parity: one buffered packet per destination address and
 * one per destination subnet (addrBuffer/subnetBuffer). A new packet to
 * the same destination overwrites the buffered one and restarts the
 * 2-minute expiry timer; there is no global queue capacity. */
typedef struct ygg_pending_buffer {
    struct ygg_pending_buffer *next;
    uint8_t *data;
    size_t length;
    uint64_t queued_at_ms;
} ygg_pending_buffer;

#define YGG_NETIF_FRAG_MAX 8
#define YGG_NETIF_FRAG_TIMEOUT_MS 60000u
#define YGG_NETIF_FRAG_CHUNK 65480u /* (65535-40-8) aligned down to 8 */

typedef struct ygg_frag_entry {
    int used;
    uint8_t source[16];
    uint8_t destination[16];
    uint32_t identification;
    uint64_t created_ms;
    uint8_t header[YGG_IP6_HEADER_SIZE];
    uint8_t frag_next_header;
    int have_first;
    int have_last;
    size_t total_len;
    uint8_t *data; /* 65535-byte payload assembly buffer */
    uint8_t *cover; /* 65535 coverage bits */
} ygg_frag_entry;

struct ygg_netif {
    uint8_t local_key[32];
    uint8_t address[YGG_ADDR_SIZE];
    uint8_t subnet[YGG_SUBNET_SIZE];
    uint32_t mtu;
    uint32_t packet_cap;
    int reassemble;
    uint32_t frag_id;
    uint8_t *frag_scratch; /* 65575 bytes: fragment build / assembly */
    ygg_frag_entry frags[YGG_NETIF_FRAG_MAX];
    ygg_netif_route_fn route;
    ygg_netif_transmit_fn transmit;
    ygg_netif_receive_fn receive;
    void *context;
    ygg_pending_buffer *pending_addr_head;
    ygg_pending_buffer *pending_subnet_head;
};

static int address_in_subnet(const uint8_t address[16], const uint8_t subnet[8])
{
    return (uint8_t)(address[0] | 0x01u) == subnet[0] &&
           memcmp(address + 1, subnet + 1, 7) == 0;
}

/* Go compares Subnet values, which are [8]byte prefixes
 * (SubnetForKey truncated to 64 bits): derive the prefix from the
 * 16-byte local address (subnet = address with the marker bit set)
 * and compare only those 8 bytes; the host half is not part of a
 * subnet-form address. */
static int is_own_subnet(const uint8_t value[16], const uint8_t address[16])
{
    uint8_t s[YGG_ADDR_SIZE];
    memcpy(s, address, sizeof s);
    s[0] |= 0x01u;
    return memcmp(value, s, YGG_SUBNET_SIZE) == 0;
}

static ygg_netif_result deliver(ygg_netif *netif, const ygg_ip6_view *view,
                                const uint8_t from_key[32])
{
    if (netif->receive(netif->context, view, from_key) != 0)
        return YGG_NETIF_ERR_DELIVERY;
    return YGG_NETIF_OK;
}

static void pending_buffer_free(ygg_pending_buffer *buffer)
{
    if (buffer == NULL)
        return;
    free(buffer->data);
    free(buffer);
}

static void pending_buffers_free(ygg_pending_buffer *head)
{
    while (head != NULL) {
        ygg_pending_buffer *next = head->next;
        pending_buffer_free(head);
        head = next;
    }
}

/* Store packet as THE buffered packet for its destination: replace any
 * existing buffer for the same address (or subnet) and restart the
 * expiry timer, mirroring Go sendToAddress/sendToSubnet. The caller has
 * already classified the destination as addr-form or subnet-form.
 * Returns 1 on success, 0 on allocation failure. */
static int pending_buffer_packet(ygg_netif *netif, const ygg_ip6_view *view,
                                 const uint8_t *packet, size_t length)
{
    ygg_pending_buffer **list;
    ygg_pending_buffer *buffer;
    uint8_t *copy;

    if (ygg_subnet_is_valid(view->destination)) {
        list = &netif->pending_subnet_head;
    } else {
        list = &netif->pending_addr_head;
    }
    for (buffer = *list; buffer != NULL; buffer = buffer->next) {
        ygg_ip6_view stored;
        if (ygg_ip6_parse(buffer->data, buffer->length, &stored) !=
            YGG_IP6_OK)
            continue;
        if (list == &netif->pending_subnet_head) {
            if (memcmp(stored.destination, view->destination,
                       YGG_SUBNET_SIZE) != 0)
                continue;
        } else if (memcmp(stored.destination, view->destination,
                          YGG_ADDR_SIZE) != 0) {
            continue;
        }
        /* Same destination: overwrite and restart the timer. */
        copy = (uint8_t *)malloc(length);
        if (copy == NULL)
            return 0;
        memcpy(copy, packet, length);
        free(buffer->data);
        buffer->data = copy;
        buffer->length = length;
        buffer->queued_at_ms = iw_now_ms();
        return 1;
    }
    buffer = (ygg_pending_buffer *)calloc(1, sizeof *buffer);
    if (buffer == NULL)
        return 0;
    buffer->data = (uint8_t *)malloc(length);
    if (buffer->data == NULL) {
        free(buffer);
        return 0;
    }
    memcpy(buffer->data, packet, length);
    buffer->length = length;
    buffer->queued_at_ms = iw_now_ms();
    /* Append at the tail so flush order is insertion order. */
    if (*list == NULL) {
        *list = buffer;
    } else {
        ygg_pending_buffer *tail = *list;
        while (tail->next != NULL)
            tail = tail->next;
        tail->next = buffer;
    }
    return 1;
}

ygg_netif *ygg_netif_create(const uint8_t local_key[32], uint32_t mtu,
                             ygg_netif_route_fn route,
                             ygg_netif_transmit_fn transmit,
                             ygg_netif_receive_fn receive,
                             void *context)
{
    ygg_netif *netif;
    if (local_key == NULL || route == NULL || transmit == NULL || receive == NULL)
        return NULL;
    if (mtu == 0)
        mtu = 1280;
    if (mtu < 1280)
        return NULL;
    if (mtu > 65535)
        mtu = 65535;

    netif = (ygg_netif *)calloc(1, sizeof *netif);
    if (netif == NULL)
        return NULL;
    memcpy(netif->local_key, local_key, sizeof netif->local_key);
    ygg_addr_for_key(local_key, netif->address);
    ygg_subnet_for_key(local_key, netif->subnet);
    netif->mtu = mtu;
    netif->packet_cap = mtu;
    netif->route = route;
    netif->transmit = transmit;
    netif->receive = receive;
    netif->context = context;
    return netif;
}

void ygg_netif_destroy(ygg_netif *netif)
{
    if (netif == NULL)
        return;
    pending_buffers_free(netif->pending_addr_head);
    pending_buffers_free(netif->pending_subnet_head);
    {
        size_t i;
        for (i = 0; i < YGG_NETIF_FRAG_MAX; i++) {
            free(netif->frags[i].data);
            free(netif->frags[i].cover);
        }
    }
    free(netif->frag_scratch);
    free(netif);
}

/* gVisor fragments outbound packets larger than the NIC MTU
 * (65535 in yggstack) into 65480-byte chunks with incrementing
 * identifications; smaller packets (and all TUN-mode traffic)
 * pass through untouched. */
static int transmit_maybe_frag(ygg_netif *netif, const uint8_t peer_key[32],
                               const uint8_t *packet, size_t length)
{
    const uint8_t *payload;
    size_t plen;
    size_t offset = 0;
    uint32_t id;
    if (!netif->reassemble || length <= 65535u ||
        length < YGG_IP6_HEADER_SIZE)
        return netif->transmit(netif->context, peer_key, packet,
                               length) == 0
                   ? 0
                   : -1;
    payload = packet + YGG_IP6_HEADER_SIZE;
    plen = length - YGG_IP6_HEADER_SIZE;
    id = ++netif->frag_id;
    while (offset < plen) {
        size_t chunk = plen - offset;
        size_t frag_len;
        uint16_t off_field;
        uint8_t *out = netif->frag_scratch;
        int more;
        if (chunk > YGG_NETIF_FRAG_CHUNK)
            chunk = YGG_NETIF_FRAG_CHUNK;
        more = offset + chunk < plen;
        frag_len = YGG_IP6_HEADER_SIZE + 8u + chunk;
        memcpy(out, packet, YGG_IP6_HEADER_SIZE);
        out[4] = (uint8_t)((8u + chunk) >> 8);
        out[5] = (uint8_t)(8u + chunk);
        out[6] = YGG_IP6_NH_FRAGMENT;
        out[YGG_IP6_HEADER_SIZE + 0u] = packet[6];
        out[YGG_IP6_HEADER_SIZE + 1u] = 0;
        off_field = (uint16_t)(((unsigned)(offset / 8u) << 3) |
                               (more ? 1u : 0u));
        out[YGG_IP6_HEADER_SIZE + 2u] = (uint8_t)(off_field >> 8);
        out[YGG_IP6_HEADER_SIZE + 3u] = (uint8_t)off_field;
        out[YGG_IP6_HEADER_SIZE + 4u] = (uint8_t)(id >> 24);
        out[YGG_IP6_HEADER_SIZE + 5u] = (uint8_t)(id >> 16);
        out[YGG_IP6_HEADER_SIZE + 6u] = (uint8_t)(id >> 8);
        out[YGG_IP6_HEADER_SIZE + 7u] = (uint8_t)id;
        memcpy(out + YGG_IP6_HEADER_SIZE + 8u, payload + offset, chunk);
        if (netif->transmit(netif->context, peer_key, out, frag_len) != 0)
            return -1;
        offset += chunk;
    }
    return 0;
}

/* Feed one fragment packet. Returns 1 when a datagram completed
 * (assembled packet in frag_scratch, *len_out set), 0 when the
 * fragment was buffered or silently dropped (no slot, expired,
 * malformed), -1 on allocation failure. */
static int frag_feed(ygg_netif *netif, const uint8_t *packet, size_t length,
                     uint64_t now_ms, size_t *len_out)
{
    const uint8_t *fh;
    const uint8_t *data;
    size_t data_len;
    size_t byte_off;
    uint32_t id;
    int more;
    ygg_frag_entry *entry = NULL;
    size_t i;
    if (length < YGG_IP6_HEADER_SIZE + 8u)
        return 0;
    fh = packet + YGG_IP6_HEADER_SIZE;
    byte_off = (size_t)((fh[2] << 8) | fh[3]) >> 3 << 3;
    more = (fh[3] & 1u) != 0;
    id = ((uint32_t)fh[4] << 24) | ((uint32_t)fh[5] << 16) |
         ((uint32_t)fh[6] << 8) | fh[7];
    data = fh + 8;
    data_len = length - YGG_IP6_HEADER_SIZE - 8u;
    if (byte_off + data_len > 65535u)
        return 0;
    for (i = 0; i < YGG_NETIF_FRAG_MAX; i++) {
        ygg_frag_entry *e = &netif->frags[i];
        if (e->used &&
            now_ms - e->created_ms >= YGG_NETIF_FRAG_TIMEOUT_MS) {
            e->used = 0;
            e->have_first = 0;
            e->have_last = 0;
        }
        if (e->used && e->identification == id &&
            memcmp(e->source, packet + 8, 16) == 0 &&
            memcmp(e->destination, packet + 24, 16) == 0)
            entry = e;
    }
    if (entry == NULL) {
        for (i = 0; i < YGG_NETIF_FRAG_MAX; i++) {
            if (!netif->frags[i].used) {
                entry = &netif->frags[i];
                break;
            }
        }
        if (entry == NULL)
            return 0; /* table full: silent drop like gVisor */
        if (entry->data == NULL) {
            entry->data = (uint8_t *)malloc(65535u);
            entry->cover = (uint8_t *)calloc(1, 8192u);
            if (entry->data == NULL || entry->cover == NULL)
                return -1;
        }
        {
            uint8_t *data_buf = entry->data;
            uint8_t *cover_buf = entry->cover;
            memset(entry, 0, sizeof *entry);
            entry->data = data_buf;
            entry->cover = cover_buf;
        }
        entry->used = 1;
        entry->identification = id;
        memcpy(entry->source, packet + 8, 16);
        memcpy(entry->destination, packet + 24, 16);
        entry->created_ms = now_ms;
        memset(entry->cover, 0, 8192u);
    }
    if (byte_off == 0) {
        memcpy(entry->header, packet, YGG_IP6_HEADER_SIZE);
        entry->frag_next_header = fh[0];
        entry->have_first = 1;
    }
    memcpy(entry->data + byte_off, data, data_len);
    {
        size_t b;
        for (b = 0; b < data_len; b++) {
            size_t pos = byte_off + b;
            entry->cover[pos >> 3] |= (uint8_t)(1u << (pos & 7u));
        }
    }
    if (!more) {
        entry->total_len = byte_off + data_len;
        entry->have_last = 1;
    }
    if (entry->have_first && entry->have_last) {
        size_t pos;
        int complete = 1;
        for (pos = 0; pos < entry->total_len; pos++) {
            if ((entry->cover[pos >> 3] & (1u << (pos & 7u))) == 0) {
                complete = 0;
                break;
            }
        }
        if (complete) {
            uint8_t *out = netif->frag_scratch;
            memcpy(out, entry->header, YGG_IP6_HEADER_SIZE);
            out[4] = (uint8_t)(entry->total_len >> 8);
            out[5] = (uint8_t)entry->total_len;
            out[6] = entry->frag_next_header;
            memcpy(out + YGG_IP6_HEADER_SIZE, entry->data,
                   entry->total_len);
            *len_out = YGG_IP6_HEADER_SIZE + entry->total_len;
            entry->used = 0;
            entry->have_first = 0;
            entry->have_last = 0;
            return 1;
        }
    }
    return 0;
}

ygg_netif_result ygg_netif_send(ygg_netif *netif,
                                const uint8_t *packet, size_t length)
{
    ygg_ip6_view view;
    uint8_t peer_key[32];
    ygg_ip6_result parsed;
    int route_result;

    if (netif == NULL || packet == NULL)
        return YGG_NETIF_ERR_ARGUMENT;
    if (length > netif->packet_cap)
        return YGG_NETIF_ERR_MTU;
    parsed = ygg_ip6_parse(packet, length, &view);
    if (parsed != YGG_IP6_OK)
        return YGG_NETIF_ERR_PACKET;
    if (memcmp(view.source, netif->address, YGG_ADDR_SIZE) != 0 &&
        !is_own_subnet(view.source, netif->address))
        return YGG_NETIF_ERR_SOURCE;
    if (!ygg_addr_is_valid(view.destination) &&
        !ygg_subnet_is_valid(view.destination)) {
        /* Drop silently as if sent: gVisor/gonet accept any destination
         * and let callers pend on retransmit timers (e.g. a SYN to ::
         * retries until timeout). Returning an error here would make
         * TCP connects to unroutable addresses fail instantly. */
        return YGG_NETIF_OK;
    }

    /* Go writePC has no own-subnet shortcut: subnet-form
     * destinations go through the routing table (sendToSubnet),
     * which may resolve to a peer sharing our /64. A subnet that
     * resolves to our own key still self-delivers below. */
    if (ygg_addr_equal(view.destination, netif->address))
        return deliver(netif, &view, netif->local_key);

    route_result = netif->route(netif->context, view.destination, peer_key);
    if (route_result == YGG_NETIF_ROUTE_PENDING) {
        if (!pending_buffer_packet(netif, &view, packet, length))
            return YGG_NETIF_ERR_PENDING_FULL;
        return YGG_NETIF_QUEUED;
    }
    if (route_result == 0)
        return YGG_NETIF_ERR_NO_ROUTE;
    if (route_result == -1)
        return YGG_NETIF_ERR_AMBIGUOUS_ROUTE;
    if (route_result != 1)
        return YGG_NETIF_ERR_ROUTE;
    if (memcmp(peer_key, netif->local_key, 32) == 0)
        return deliver(netif, &view, netif->local_key);
    if (transmit_maybe_frag(netif, peer_key, packet, length) != 0)
        return YGG_NETIF_ERR_TRANSPORT;
    return YGG_NETIF_OK;
}

static size_t pending_flush_list(ygg_netif *netif,
                                 ygg_pending_buffer **head, uint64_t now_ms)
{
    size_t removed = 0;
    ygg_pending_buffer **link = head;

    while (*link != NULL) {
        ygg_pending_buffer *buffer = *link;
        ygg_ip6_view view;
        uint8_t peer_key[32];
        ygg_netif_result result;
        int route_result;

        if (now_ms >= buffer->queued_at_ms &&
            now_ms - buffer->queued_at_ms >= YGG_NETIF_PENDING_TIMEOUT_MS) {
            *link = buffer->next;
            pending_buffer_free(buffer);
            removed++;
            continue;
        }
        if (ygg_ip6_parse(buffer->data, buffer->length, &view) !=
            YGG_IP6_OK) {
            *link = buffer->next;
            pending_buffer_free(buffer);
            removed++;
            continue;
        }
        if (ygg_addr_equal(view.destination, netif->address)) {
            result = deliver(netif, &view, netif->local_key);
            if (result == YGG_NETIF_OK) {
                *link = buffer->next;
                pending_buffer_free(buffer);
                removed++;
                continue;
            }
            link = &buffer->next;
            continue;
        }

        route_result = netif->route(netif->context, view.destination,
                                     peer_key);
        if (route_result != 1) {
            link = &buffer->next;
            continue;
        }
        if (memcmp(peer_key, netif->local_key, 32) == 0)
            result = deliver(netif, &view, netif->local_key);
        else
            result = transmit_maybe_frag(netif, peer_key,
                                         buffer->data, buffer->length) == 0 ?
                     YGG_NETIF_OK : YGG_NETIF_ERR_TRANSPORT;
        if (result == YGG_NETIF_OK) {
            *link = buffer->next;
            pending_buffer_free(buffer);
            removed++;
            continue;
        }
        link = &buffer->next;
    }
    return removed;
}

size_t ygg_netif_flush_pending(ygg_netif *netif, uint64_t now_ms)
{
    if (netif == NULL)
        return 0;
    /* Go keyStore.update flushes the address buffer before the subnet
     * buffer for a newly learnt key; do the same here. */
    return pending_flush_list(netif, &netif->pending_addr_head, now_ms) +
           pending_flush_list(netif, &netif->pending_subnet_head, now_ms);
}

ygg_netif_result ygg_netif_input(ygg_netif *netif,
                                 const uint8_t from_key[32],
                                 const uint8_t *packet, size_t length)
{
    ygg_ip6_view view;
    uint8_t expected_source[YGG_ADDR_SIZE];
    ygg_ip6_result parsed;

    if (netif == NULL || from_key == NULL || packet == NULL)
        return YGG_NETIF_ERR_ARGUMENT;
    if (length > netif->packet_cap) {
        /* Go readPC: answer oversize packets with an ICMPv6 Packet
         * Too Big (MTU + first 512 bytes of the offending packet),
         * sent back via writePC. The PTB's source is the offending
         * packet's destination, so it only survives writePC's source
         * check when that destination is us; transmit straight to
         * the authenticated sender key in that case. */
        if (length >= YGG_IP6_HEADER_SIZE &&
            (packet[0] & 0xf0u) == 0x60u &&
            (memcmp(packet + 24, netif->address, YGG_ADDR_SIZE) == 0 ||
             is_own_subnet(packet + 24, netif->address)) &&
            (packet[8] == 0x02u || packet[8] == 0x03u)) {
            uint8_t ptb[YGG_IP6_HEADER_SIZE + 8 + 512];
            size_t data_len = length < 512 ? length : 512;
            size_t payload_len = 8 + data_len;
            uint16_t csum;
            memset(ptb, 0, sizeof ptb);
            ptb[0] = 0x60;
            ptb[4] = (uint8_t)(payload_len >> 8);
            ptb[5] = (uint8_t)payload_len;
            ptb[6] = 58; /* ICMPv6 */
            ptb[7] = 255;
            memcpy(ptb + 8, packet + 24, 16);
            memcpy(ptb + 24, packet + 8, 16);
            ptb[40] = 2; /* Packet Too Big */
            ptb[41] = 0;
            ptb[44] = (uint8_t)(netif->mtu >> 24);
            ptb[45] = (uint8_t)(netif->mtu >> 16);
            ptb[46] = (uint8_t)(netif->mtu >> 8);
            ptb[47] = (uint8_t)netif->mtu;
            memcpy(ptb + 48, packet, data_len);
            csum = ygg_ip6_transport_checksum(ptb + 8, ptb + 24, 58,
                                              ptb + 40, payload_len);
            ptb[42] = (uint8_t)(csum >> 8);
            ptb[43] = (uint8_t)csum;
            (void)netif->transmit(netif->context, from_key, ptb,
                                  YGG_IP6_HEADER_SIZE + payload_len);
        }
        return YGG_NETIF_ERR_MTU;
    }
    parsed = ygg_ip6_parse(packet, length, &view);
    if (parsed == YGG_IP6_ERR_FRAGMENT && netif->reassemble) {
        /* gVisor reassembles fragments before endpoint delivery. */
        size_t assembled_len = 0;
        int fr = frag_feed(netif, packet, length, iw_now_ms(),
                           &assembled_len);
        if (fr < 0)
            return YGG_NETIF_ERR_PACKET;
        if (fr == 0)
            return YGG_NETIF_OK; /* buffered or dropped silently */
        parsed = ygg_ip6_parse(netif->frag_scratch, assembled_len, &view);
        if (parsed != YGG_IP6_OK)
            return YGG_NETIF_ERR_PACKET;
    } else if (parsed == YGG_IP6_ERR_FRAGMENT) {
        /* Base-header fields are populated; deliver the raw packet
         * to the TUN untouched (Go readPC parity — the OS stack
         * reassembles). payload carries no upper-layer meaning. */
        view.payload = NULL;
        view.payload_length = 0;
        view.next_header = YGG_IP6_NH_FRAGMENT;
    } else if (parsed != YGG_IP6_OK)
        return YGG_NETIF_ERR_PACKET;
    /* gVisor's NIC (MTU 65535) drops unfragmented oversize packets
     * instead of delivering them to endpoints (YS-09). */
    if (netif->reassemble && parsed == YGG_IP6_OK && length > 65535u)
        return YGG_NETIF_ERR_MTU;
    if (!ygg_addr_equal(view.destination, netif->address) &&
        !is_own_subnet(view.destination, netif->address) &&
        !address_in_subnet(view.destination, netif->subnet))
        return YGG_NETIF_ERR_DESTINATION;
    ygg_addr_for_key(from_key, expected_source);
    if (!ygg_addr_equal(view.source, expected_source)) {
        /* Go ipv6rwc also accepts sources inside the sender's subnet
         * (any address whose first 64 bits match the sender's subnet);
         * the subnet prefix is key-derived, so this stays authenticated. */
        uint8_t expected_subnet[YGG_SUBNET_SIZE];
        ygg_subnet_for_key(from_key, expected_subnet);
        if (!address_in_subnet(view.source, expected_subnet))
            return YGG_NETIF_ERR_SOURCE_KEY;
    }
    return deliver(netif, &view, from_key);
}

const uint8_t *ygg_netif_address(const ygg_netif *netif)
{
    return netif == NULL ? NULL : netif->address;
}

const uint8_t *ygg_netif_subnet(const ygg_netif *netif)
{
    return netif == NULL ? NULL : netif->subnet;
}

const uint8_t *ygg_netif_local_key(const ygg_netif *netif)
{
    return netif == NULL ? NULL : netif->local_key;
}

uint32_t ygg_netif_mtu(const ygg_netif *netif)
{
    return netif == NULL ? 0 : netif->mtu;
}

void ygg_netif_set_packet_cap(ygg_netif *netif, uint32_t packet_cap)
{
    if (netif != NULL && packet_cap > netif->mtu)
        netif->packet_cap = packet_cap;
}

void ygg_netif_set_reassemble(ygg_netif *netif, int enabled)
{
    if (netif == NULL || !enabled)
        return;
    if (netif->frag_scratch == NULL)
        netif->frag_scratch = (uint8_t *)malloc(65575u);
    netif->reassemble = netif->frag_scratch != NULL;
}
