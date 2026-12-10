/* yggdrasil-c: validation and routing glue for raw IPv6 packets. */
#include "yggdrasil/netif.h"
#include "yggdrasil/addr.h"

#include <stdlib.h>
#include <string.h>

struct ygg_netif {
    uint8_t local_key[32];
    uint8_t address[YGG_ADDR_SIZE];
    uint8_t subnet[YGG_SUBNET_SIZE];
    uint32_t mtu;
    ygg_netif_route_fn route;
    ygg_netif_transmit_fn transmit;
    ygg_netif_receive_fn receive;
    void *context;
};

static int address_in_subnet(const uint8_t address[16], const uint8_t subnet[8])
{
    return (uint8_t)(address[0] | 0x01u) == subnet[0] &&
           memcmp(address + 1, subnet + 1, 7) == 0;
}

static ygg_netif_result deliver(ygg_netif *netif, const ygg_ip6_view *view,
                                const uint8_t from_key[32])
{
    if (netif->receive(netif->context, view, from_key) != 0)
        return YGG_NETIF_ERR_DELIVERY;
    return YGG_NETIF_OK;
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
    if (memcmp(view.source, netif->address, YGG_ADDR_SIZE) != 0)
        return YGG_NETIF_ERR_SOURCE;
    if (!ygg_addr_is_valid(view.destination))
        return YGG_NETIF_ERR_DESTINATION;

    if (ygg_addr_equal(view.destination, netif->address))
        return deliver(netif, &view, netif->local_key);

    route_result = netif->route(netif->context, view.destination, peer_key);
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

ygg_netif_result ygg_netif_input(ygg_netif *netif,
                                 const uint8_t from_key[32],
                                 const uint8_t *packet, size_t length)
{
    ygg_ip6_view view;
    uint8_t expected_source[YGG_ADDR_SIZE];
    ygg_ip6_result parsed;

    if (netif == NULL || from_key == NULL || packet == NULL)
        return YGG_NETIF_ERR_ARGUMENT;
    if (length > netif->mtu)
        return YGG_NETIF_ERR_MTU;
    parsed = ygg_ip6_parse(packet, length, &view);
    if (parsed != YGG_IP6_OK)
        return YGG_NETIF_ERR_PACKET;
    if (!ygg_addr_is_valid(view.destination) ||
        (!ygg_addr_equal(view.destination, netif->address) &&
         !address_in_subnet(view.destination, netif->subnet)))
        return YGG_NETIF_ERR_DESTINATION;
    ygg_addr_for_key(from_key, expected_source);
    if (!ygg_addr_equal(view.source, expected_source))
        return YGG_NETIF_ERR_SOURCE_KEY;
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
