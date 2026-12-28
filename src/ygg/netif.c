/* yggdrasil-c: validation, asynchronous route resolution and IPv6 packet glue. */
#include "yggdrasil/netif.h"
#include "yggdrasil/addr.h"
#include "ironwood/iw_platform.h"

#include <stdlib.h>
#include <string.h>

typedef struct ygg_pending_packet {
    struct ygg_pending_packet *next;
    uint8_t *data;
    size_t length;
    uint64_t queued_at_ms;
} ygg_pending_packet;

struct ygg_netif {
    uint8_t local_key[32];
    uint8_t address[YGG_ADDR_SIZE];
    uint8_t subnet[YGG_SUBNET_SIZE];
    uint32_t mtu;
    ygg_netif_route_fn route;
    ygg_netif_transmit_fn transmit;
    ygg_netif_receive_fn receive;
    void *context;
    ygg_pending_packet *pending_head;
    ygg_pending_packet *pending_tail;
    size_t pending_count;
    size_t pending_bytes;
};

static int address_in_subnet(const uint8_t address[16], const uint8_t subnet[8])
{
    return (uint8_t)(address[0] | 0x01u) == subnet[0] &&
           memcmp(address + 1, subnet + 1, 7) == 0;
}

/* Go compares full 16-byte subnet values (SubnetForKey); the netif
 * only stores the 8-byte prefix, so derive the full form from the
 * 16-byte local address (subnet = address with the marker bit set). */
static int is_own_subnet(const uint8_t value[16], const uint8_t address[16])
{
    uint8_t s[YGG_ADDR_SIZE];
    memcpy(s, address, sizeof s);
    s[0] |= 0x01u;
    return memcmp(value, s, sizeof s) == 0;
}

static ygg_netif_result deliver(ygg_netif *netif, const ygg_ip6_view *view,
                                const uint8_t from_key[32])
{
    if (netif->receive(netif->context, view, from_key) != 0)
        return YGG_NETIF_ERR_DELIVERY;
    return YGG_NETIF_OK;
}

static void pending_packet_free(ygg_pending_packet *pending)
{
    if (pending == NULL)
        return;
    free(pending->data);
    free(pending);
}

static void pending_queue_remove(ygg_netif *netif,
                                 ygg_pending_packet **link,
                                 ygg_pending_packet *previous,
                                 ygg_pending_packet *pending)
{
    *link = pending->next;
    if (netif->pending_tail == pending)
        netif->pending_tail = previous;
    if (netif->pending_count != 0)
        netif->pending_count--;
    if (netif->pending_bytes >= pending->length)
        netif->pending_bytes -= pending->length;
    else
        netif->pending_bytes = 0;
    pending_packet_free(pending);
}

static int pending_queue_packet(ygg_netif *netif, const uint8_t *packet,
                                size_t length)
{
    ygg_pending_packet *pending;
    if (netif->pending_count >= YGG_NETIF_PENDING_MAX_PACKETS ||
        length > YGG_NETIF_PENDING_MAX_BYTES ||
        netif->pending_bytes > YGG_NETIF_PENDING_MAX_BYTES - length)
        return 0;
    pending = (ygg_pending_packet *)calloc(1, sizeof *pending);
    if (pending == NULL)
        return 0;
    pending->data = (uint8_t *)malloc(length);
    if (pending->data == NULL) {
        free(pending);
        return 0;
    }
    memcpy(pending->data, packet, length);
    pending->length = length;
    pending->queued_at_ms = iw_now_ms();
    if (netif->pending_tail != NULL)
        netif->pending_tail->next = pending;
    else
        netif->pending_head = pending;
    netif->pending_tail = pending;
    netif->pending_count++;
    netif->pending_bytes += length;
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
    netif->route = route;
    netif->transmit = transmit;
    netif->receive = receive;
    netif->context = context;
    return netif;
}

void ygg_netif_destroy(ygg_netif *netif)
{
    ygg_pending_packet *pending;
    if (netif == NULL)
        return;
    pending = netif->pending_head;
    while (pending != NULL) {
        ygg_pending_packet *next = pending->next;
        pending_packet_free(pending);
        pending = next;
    }
    free(netif);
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
    if (length > netif->mtu)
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

    if (ygg_addr_equal(view.destination, netif->address) ||
        is_own_subnet(view.destination, netif->address))
        return deliver(netif, &view, netif->local_key);

    route_result = netif->route(netif->context, view.destination, peer_key);
    if (route_result == YGG_NETIF_ROUTE_PENDING) {
        if (!pending_queue_packet(netif, packet, length))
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
    if (netif->transmit(netif->context, peer_key, packet, length) != 0)
        return YGG_NETIF_ERR_TRANSPORT;
    return YGG_NETIF_OK;
}

size_t ygg_netif_flush_pending(ygg_netif *netif, uint64_t now_ms)
{
    size_t removed = 0;
    ygg_pending_packet **link;
    ygg_pending_packet *previous = NULL;

    if (netif == NULL)
        return 0;
    link = &netif->pending_head;
    while (*link != NULL) {
        ygg_pending_packet *pending = *link;
        ygg_ip6_view view;
        uint8_t peer_key[32];
        ygg_netif_result result;
        int route_result;

        if (now_ms >= pending->queued_at_ms &&
            now_ms - pending->queued_at_ms >= YGG_NETIF_PENDING_TIMEOUT_MS) {
            pending_queue_remove(netif, link, previous, pending);
            removed++;
            continue;
        }
        if (ygg_ip6_parse(pending->data, pending->length, &view) != YGG_IP6_OK) {
            pending_queue_remove(netif, link, previous, pending);
            removed++;
            continue;
        }
        if (ygg_addr_equal(view.destination, netif->address) ||
            is_own_subnet(view.destination, netif->address)) {
            result = deliver(netif, &view, netif->local_key);
            if (result == YGG_NETIF_OK) {
                pending_queue_remove(netif, link, previous, pending);
                removed++;
                continue;
            }
            previous = pending;
            link = &pending->next;
            continue;
        }

        route_result = netif->route(netif->context, view.destination, peer_key);
        if (route_result != 1) {
            previous = pending;
            link = &pending->next;
            continue;
        }
        if (memcmp(peer_key, netif->local_key, 32) == 0)
            result = deliver(netif, &view, netif->local_key);
        else
            result = netif->transmit(netif->context, peer_key,
                                     pending->data, pending->length) == 0 ?
                     YGG_NETIF_OK : YGG_NETIF_ERR_TRANSPORT;
        if (result == YGG_NETIF_OK) {
            pending_queue_remove(netif, link, previous, pending);
            removed++;
            continue;
        }
        previous = pending;
        link = &pending->next;
    }
    return removed;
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
    if (length > netif->mtu) {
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
    if (parsed == YGG_IP6_ERR_FRAGMENT) {
        /* Base-header fields are populated; deliver the raw packet
         * to the TUN untouched (Go readPC parity — the OS stack
         * reassembles). payload carries no upper-layer meaning. */
        view.payload = NULL;
        view.payload_length = 0;
        view.next_header = YGG_IP6_NH_FRAGMENT;
    } else if (parsed != YGG_IP6_OK)
        return YGG_NETIF_ERR_PACKET;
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
