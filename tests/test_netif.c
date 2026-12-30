/* yggdrasil-c static key store and virtual-netif integration tests. */
#include "yggdrasil/addr.h"
#include "yggdrasil/ip6.h"
#include "yggdrasil/keystore.h"
#include "yggdrasil/netif.h"
#include "ironwood/iw_platform.h"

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

typedef struct node_context {
    uint8_t local_key[32];
    ygg_keystore *store;
    ygg_netif *peer;
    size_t received;
    int lookup_on_miss;
    uint8_t last_from[32];
    uint8_t last_source[16];
    uint8_t last_destination[16];
    uint8_t last_payload[64];
    size_t last_payload_length;
    uint8_t last_next_header;
} node_context;

static void make_key(uint8_t key[32], uint8_t seed)
{
    size_t i;
    for (i = 0; i < 32; i++)
        key[i] = (uint8_t)(seed + (uint8_t)(i * 17u));
}

static int route_cb(void *context, const uint8_t destination[16],
                    uint8_t key_out[32])
{
    node_context *node = (node_context *)context;
    int result = ygg_keystore_route(node->store, destination, key_out);
    if (node->lookup_on_miss && (result == 0 || result == -1))
        return YGG_NETIF_ROUTE_PENDING;
    return result;
}

static int transmit_cb(void *context, const uint8_t peer_key[32],
                       const uint8_t *packet, size_t length)
{
    node_context *node = (node_context *)context;
    if (node->peer == NULL ||
        memcmp(ygg_netif_local_key(node->peer), peer_key, 32) != 0)
        return -1;
    return (int)ygg_netif_input(node->peer, node->local_key, packet, length);
}

static int receive_cb(void *context, const ygg_ip6_view *packet,
                      const uint8_t from_key[32])
{
    node_context *node = (node_context *)context;
    size_t copy_length = packet->payload_length;
    if (copy_length > sizeof node->last_payload)
        copy_length = sizeof node->last_payload;
    node->received++;
    memcpy(node->last_from, from_key, 32);
    memcpy(node->last_source, packet->source, 16);
    memcpy(node->last_destination, packet->destination, 16);
    if (copy_length != 0)
        memcpy(node->last_payload, packet->payload, copy_length);
    node->last_payload_length = packet->payload_length;
    node->last_next_header = packet->next_header;
    return 0;
}

static void test_keystore(void)
{
    uint8_t key_a[32], key_b[32], key_late[32];
    uint8_t addr_a[16], addr_b[16], addr_late[16], subnet_a[8], subnet_b[8];
    uint8_t out[32], other[16], packet[64];
    size_t packet_len = 0;
    node_context route_node;
    ygg_netif *route_if;
    ygg_keystore *store;

    memset(key_a, 0xff, sizeof key_a);
    memcpy(key_b, key_a, sizeof key_b);
    key_b[10] = 0xfe; /* changes address bits after the /64 */
    memcpy(key_late, key_a, sizeof key_late);
    key_late[20] = 0xfe; /* beyond the 128-bit address encoding */
    ygg_addr_for_key(key_a, addr_a);
    ygg_addr_for_key(key_b, addr_b);
    ygg_addr_for_key(key_late, addr_late);
    ygg_subnet_for_key(key_a, subnet_a);
    ygg_subnet_for_key(key_b, subnet_b);
    CHECK(ygg_subnet_equal(subnet_a, subnet_b), "distinct keys share /64 test vector");
    CHECK(!ygg_addr_equal(addr_a, addr_b), "shared subnet has different node addresses");
    CHECK(ygg_addr_equal(addr_a, addr_late), "key suffix beyond encoded address collides");

    store = ygg_keystore_create();
    CHECK(store != NULL, "keystore allocation");
    if (store == NULL)
        return;
    CHECK(ygg_keystore_add(store, key_a) == YGG_KEYSTORE_OK, "keystore add first key");
    CHECK(ygg_keystore_add(store, key_a) == YGG_KEYSTORE_EXISTS, "keystore duplicate idempotent");
    /* Go parity (YG-05): keyStore.update() writes addrToInfo[addr]
     * unconditionally, so a colliding key is accepted and wins
     * address lookups until it expires. */
    CHECK(ygg_keystore_add(store, key_late) == YGG_KEYSTORE_OK,
          "address collision accepted, last update wins");
    CHECK(ygg_keystore_add(store, key_b) == YGG_KEYSTORE_OK, "keystore add shared-subnet key");
    CHECK(ygg_keystore_count(store) == 3, "keystore count");
    CHECK(ygg_keystore_lookup(store, addr_a, out) == YGG_KEYSTORE_OK &&
          memcmp(out, key_late, 32) == 0,
          "colliding address resolves to last update (Go addrToInfo)");
    CHECK(ygg_keystore_lookup(store, addr_b, out) == YGG_KEYSTORE_OK &&
          memcmp(out, key_b, 32) == 0, "second exact address lookup");
    memcpy(other, addr_a, sizeof other);
    other[15] ^= 1;
    CHECK(ygg_keystore_lookup(store, other, out) == YGG_KEYSTORE_ERR_NOT_FOUND,
          "shared /64 does not resolve a distinct host address");
    other[0] |= 0x01;
    CHECK(ygg_keystore_lookup(store, other, out) == YGG_KEYSTORE_ERR_NOT_FOUND,
          "subnet marker is not a host-address route");
    other[0] &= 0xfe;
    memset(&route_node, 0, sizeof route_node);
    memcpy(route_node.local_key, key_a, 32);
    route_node.store = store;
    route_if = ygg_netif_create(key_a, 1280, route_cb, transmit_cb,
                                receive_cb, &route_node);
    CHECK(route_if != NULL, "ambiguity-test netif allocated");
    if (route_if != NULL) {
        CHECK(ygg_ip6_build(packet, sizeof packet, &packet_len, addr_a, other,
                            0, 0, 253, 64, "x", 1) == YGG_IP6_OK,
              "ambiguous subnet packet built");
        CHECK(ygg_netif_send(route_if, packet, packet_len)
              == YGG_NETIF_ERR_NO_ROUTE,
              "netif requires an exact host route");
        /* Go ipv6rwc parity: exact subnet-form destinations route via
         * the subnet table (sendToSubnet), the receiver accepts its
         * own subnet-form destination, and a subnet-form source is
         * accepted on the send side (writePC). */
        {
            node_context peer_node;
            ygg_netif *peer_if;
            uint8_t subnet_b_full[16], subnet_a_full[16];
            /* ygg_subnet_for_key writes only the 8-byte prefix; the
             * host half of subnet form is zero. */
            memset(subnet_b_full, 0, sizeof subnet_b_full);
            memset(subnet_a_full, 0, sizeof subnet_a_full);
            memset(&peer_node, 0, sizeof peer_node);
            memcpy(peer_node.local_key, key_b, 32);
            peer_node.store = store;
            peer_if = ygg_netif_create(key_b, 1280, route_cb, transmit_cb,
                                       receive_cb, &peer_node);
            CHECK(peer_if != NULL, "subnet peer netif allocated");
            route_node.peer = peer_if;
            ygg_subnet_for_key(key_b, subnet_b_full);
            ygg_subnet_for_key(key_a, subnet_a_full);
            CHECK(ygg_keystore_route(store, subnet_b_full, out) == 1 &&
                  memcmp(out, key_b, 32) == 0,
                  "route callback resolves exact subnet");
            CHECK(ygg_ip6_build(packet, sizeof packet, &packet_len, addr_a,
                                subnet_b_full, 0, 0, 253, 64, "s", 1)
                      == YGG_IP6_OK,
                  "subnet-destination packet built");
            CHECK(ygg_netif_send(route_if, packet, packet_len)
                      == YGG_NETIF_OK,
                  "subnet destination sent");
            CHECK(peer_node.received == 1 &&
                  memcmp(peer_node.last_destination, subnet_b_full, 16) == 0,
                  "subnet destination delivered to key_b");
            CHECK(ygg_ip6_build(packet, sizeof packet, &packet_len,
                                subnet_a_full, addr_b, 0, 0, 253, 64, "t", 1)
                      == YGG_IP6_OK,
                  "subnet-source packet built");
            CHECK(ygg_netif_send(route_if, packet, packet_len)
                      == YGG_NETIF_OK,
                  "subnet-form source accepted on send");
            ygg_netif_destroy(peer_if);
            route_node.peer = NULL;
        }
        ygg_netif_destroy(route_if);
    }
    CHECK(ygg_keystore_remove(store, key_b) == YGG_KEYSTORE_OK, "keystore remove key");
    CHECK(ygg_keystore_lookup(store, other, out) == YGG_KEYSTORE_ERR_NOT_FOUND,
          "removing sibling does not turn /64 into a host route");
    CHECK(ygg_keystore_remove(store, key_b) == YGG_KEYSTORE_ERR_NOT_FOUND,
          "missing remove reported");
    CHECK(ygg_keystore_count(store) == 2, "keystore count after removal");
    CHECK(ygg_keystore_route(store, addr_a, out) == 1 &&
          memcmp(out, key_late, 32) == 0, "route callback adapter");
    CHECK(ygg_keystore_route(store, other, out) == 0,
          "route adapter leaves non-exact host address unresolved");
    /* Go keyStoreTimeout parity: entries expire after 2 idle minutes;
     * lookups refresh the timer. */
    {
        uint64_t t0 = iw_now_ms();
        CHECK(ygg_keystore_lookup(store, addr_a, out) == YGG_KEYSTORE_OK,
              "pre-expiry lookup refreshes entry");
        ygg_keystore_expire(store, t0 + 119999u);
        CHECK(ygg_keystore_count(store) == 2,
              "entries survive just under the idle timeout");
        ygg_keystore_expire(store, t0 + 120000u);
        CHECK(ygg_keystore_count(store) == 0,
              "entry expires at the idle timeout");
        CHECK(ygg_keystore_lookup(store, addr_a, out) == YGG_KEYSTORE_ERR_NOT_FOUND,
              "expired entry no longer resolves");
    }
    ygg_keystore_destroy(store);
}

static void test_netif_delivery(void)
{
    uint8_t key_a[32], key_b[32], key_c[32];
    uint8_t addr_a[16], addr_b[16], addr_c[16], addr_local_alt[16];
    uint8_t packet[1400], large_packet[1400], payload[1241];
    size_t packet_len = 0, large_len = 0;
    node_context a, b;
    ygg_netif *net_a, *net_b;
    ygg_keystore *store_a, *store_b;

    make_key(key_a, 0x11);
    make_key(key_b, 0x72);
    make_key(key_c, 0xc3);
    ygg_addr_for_key(key_a, addr_a);
    ygg_addr_for_key(key_b, addr_b);
    ygg_addr_for_key(key_c, addr_c);

    store_a = ygg_keystore_create();
    store_b = ygg_keystore_create();
    CHECK(store_a != NULL && store_b != NULL, "node keystores allocated");
    if (store_a == NULL || store_b == NULL) {
        ygg_keystore_destroy(store_a);
        ygg_keystore_destroy(store_b);
        return;
    }
    CHECK(ygg_keystore_add(store_a, key_a) == YGG_KEYSTORE_OK, "node A local key");
    CHECK(ygg_keystore_add(store_a, key_b) == YGG_KEYSTORE_OK, "node A peer key");
    CHECK(ygg_keystore_add(store_b, key_b) == YGG_KEYSTORE_OK, "node B local key");
    CHECK(ygg_keystore_add(store_b, key_a) == YGG_KEYSTORE_OK, "node B peer key");

    memset(&a, 0, sizeof a);
    memset(&b, 0, sizeof b);
    memcpy(a.local_key, key_a, 32);
    memcpy(b.local_key, key_b, 32);
    a.store = store_a;
    b.store = store_b;
    net_a = ygg_netif_create(key_a, 1280, route_cb, transmit_cb, receive_cb, &a);
    net_b = ygg_netif_create(key_b, 1280, route_cb, transmit_cb, receive_cb, &b);
    CHECK(net_a != NULL && net_b != NULL, "virtual interfaces allocated");
    if (net_a == NULL || net_b == NULL) {
        ygg_netif_destroy(net_a);
        ygg_netif_destroy(net_b);
        ygg_keystore_destroy(store_a);
        ygg_keystore_destroy(store_b);
        return;
    }
    a.peer = net_b;
    b.peer = net_a;
    CHECK(ygg_netif_mtu(net_a) == 1280, "interface MTU");
    CHECK(ygg_addr_equal(ygg_netif_address(net_a), addr_a), "local address derived");
    CHECK(ygg_netif_send(NULL, packet, 0) == YGG_NETIF_ERR_ARGUMENT,
          "null netif rejected");

    CHECK(ygg_ip6_build(packet, sizeof packet, &packet_len,
                        addr_a, addr_b, 0, 0, 253, 64, "ping", 4)
          == YGG_IP6_OK, "outgoing test packet built");
    CHECK(ygg_netif_send(net_a, packet, packet_len) == YGG_NETIF_OK,
          "A-to-B virtual packet routed");
    CHECK(b.received == 1, "B receive callback invoked");
    CHECK(memcmp(b.last_from, key_a, 32) == 0, "B source peer key");
    CHECK(memcmp(b.last_source, addr_a, 16) == 0, "B source IPv6 address");
    CHECK(memcmp(b.last_destination, addr_b, 16) == 0, "B destination IPv6 address");
    CHECK(b.last_next_header == 253, "B next-header value");
    CHECK(b.last_payload_length == 4 && memcmp(b.last_payload, "ping", 4) == 0,
          "B packet payload");

    CHECK(ygg_keystore_remove(store_a, key_b) == YGG_KEYSTORE_OK,
          "remove cached destination before lookup test");
    a.lookup_on_miss = 1;
    CHECK(ygg_ip6_build(packet, sizeof packet, &packet_len,
                        addr_a, addr_b, 0, 0, 253, 64, "deferred", 8)
          == YGG_IP6_OK, "deferred route packet built");
    CHECK(ygg_netif_send(net_a, packet, packet_len) == YGG_NETIF_QUEUED,
          "unknown host packet accepted while partial-key lookup is pending");
    CHECK(b.received == 1, "deferred packet is not sent before route notification");
    CHECK(ygg_keystore_add(store_a, key_b) == YGG_KEYSTORE_OK,
          "PathNotify-equivalent route update registered");
    CHECK(ygg_netif_flush_pending(net_a, iw_now_ms()) == 1,
          "route update flushes one buffered packet");
    CHECK(b.received == 2 && b.last_payload_length == 8 &&
          memcmp(b.last_payload, "deferred", 8) == 0,
          "buffered packet reaches destination after route update");
    a.lookup_on_miss = 0;

    CHECK(ygg_ip6_build(packet, sizeof packet, &packet_len,
                        addr_b, addr_a, 0, 0, 253, 64, "pong", 4)
          == YGG_IP6_OK, "reply packet built");
    CHECK(ygg_netif_send(net_b, packet, packet_len) == YGG_NETIF_OK,
          "B-to-A virtual packet routed");
    CHECK(a.received == 1 && memcmp(a.last_payload, "pong", 4) == 0,
          "A reply received");

    CHECK(ygg_ip6_build(packet, sizeof packet, &packet_len,
                        addr_a, addr_a, 0, 0, 253, 64, "self", 4)
          == YGG_IP6_OK, "local packet built");
    CHECK(ygg_netif_send(net_a, packet, packet_len) == YGG_NETIF_OK,
          "local packet looped back");
    CHECK(a.received == 2 && memcmp(a.last_from, key_a, 32) == 0,
          "local receive source key");

    memcpy(addr_local_alt, addr_a, 16);
    addr_local_alt[15] ^= 1;
    CHECK(ygg_ip6_build(packet, sizeof packet, &packet_len,
                        addr_a, addr_local_alt, 0, 0, 253, 64, "subnet", 6)
          == YGG_IP6_OK, "same-subnet address packet built");
    CHECK(ygg_netif_send(net_a, packet, packet_len) == YGG_NETIF_ERR_NO_ROUTE,
          "same /64 without an exact host key is not routed locally");
    CHECK(a.received == 2, "unresolved same-subnet host is not looped back");

    CHECK(ygg_ip6_build(packet, sizeof packet, &packet_len,
                        addr_a, addr_c, 0, 0, 253, 64, "unknown", 7)
          == YGG_IP6_OK, "unknown-peer packet built");
    CHECK(ygg_netif_send(net_a, packet, packet_len) == YGG_NETIF_ERR_NO_ROUTE,
          "destination without a configured peer has no route");

    a.lookup_on_miss = 1;
    CHECK(ygg_ip6_build(packet, sizeof packet, &packet_len,
                        addr_a, addr_c, 0, 0, 253, 64, "expire", 6)
          == YGG_IP6_OK, "expiring route packet built");
    CHECK(ygg_netif_send(net_a, packet, packet_len) == YGG_NETIF_QUEUED,
          "unresolved packet enters per-destination pending buffer");
    {
        uint64_t future = iw_now_ms() + YGG_NETIF_PENDING_TIMEOUT_MS;
        CHECK(ygg_netif_flush_pending(net_a, future) == 1,
              "unresolved packet expires from pending buffer");
        CHECK(ygg_netif_flush_pending(net_a, future + 1u) == 0,
              "expired packet is not retained");
    }
    a.lookup_on_miss = 0;

    /* Go ipv6rwc envelope: exactly one buffered packet per destination
     * (a second packet overwrites the first), with addr-form and
     * subnet-form destinations buffered independently. */
    CHECK(ygg_keystore_remove(store_a, key_b) == YGG_KEYSTORE_OK,
          "remove B for pending-overwrite test");
    a.lookup_on_miss = 1;
    CHECK(ygg_ip6_build(packet, sizeof packet, &packet_len,
                        addr_a, addr_b, 0, 0, 253, 64, "first!", 6)
          == YGG_IP6_OK, "first overwrite-test packet built");
    CHECK(ygg_netif_send(net_a, packet, packet_len) == YGG_NETIF_QUEUED,
          "first packet buffered");
    CHECK(ygg_ip6_build(packet, sizeof packet, &packet_len,
                        addr_a, addr_b, 0, 0, 253, 64, "second", 6)
          == YGG_IP6_OK, "second overwrite-test packet built");
    CHECK(ygg_netif_send(net_a, packet, packet_len) == YGG_NETIF_QUEUED,
          "second packet buffered over the first");
    CHECK(ygg_netif_flush_pending(net_a, iw_now_ms()) == 0,
          "buffered packet still pending a route");
    CHECK(ygg_keystore_add(store_a, key_b) == YGG_KEYSTORE_OK,
          "route learnt for overwrite test");
    {
        size_t before = b.received;
        CHECK(ygg_netif_flush_pending(net_a, iw_now_ms()) == 1,
              "overwrite keeps exactly one buffered packet");
        CHECK(b.received == before + 1 &&
              b.last_payload_length == 6 &&
              memcmp(b.last_payload, "second", 6) == 0,
              "only the latest packet is delivered");
    }
    CHECK(ygg_keystore_remove(store_a, key_b) == YGG_KEYSTORE_OK,
          "remove B for addr/subnet buffer test");
    {
        uint8_t subnet_b_addr[16];
        memcpy(subnet_b_addr, addr_b, 16);
        subnet_b_addr[0] |= 0x01u; /* subnet-form destination */
        CHECK(ygg_ip6_build(packet, sizeof packet, &packet_len,
                            addr_a, addr_b, 0, 0, 253, 64, "foraddr", 7)
              == YGG_IP6_OK, "addr-form buffer packet built");
        CHECK(ygg_netif_send(net_a, packet, packet_len) == YGG_NETIF_QUEUED,
              "addr-form packet buffered");
        CHECK(ygg_ip6_build(packet, sizeof packet, &packet_len,
                            addr_a, subnet_b_addr, 0, 0, 253, 64, "forsub",
                            6) == YGG_IP6_OK,
              "subnet-form buffer packet built");
        CHECK(ygg_netif_send(net_a, packet, packet_len) == YGG_NETIF_QUEUED,
              "subnet-form packet buffered in its own slot");
    }
    CHECK(ygg_keystore_add(store_a, key_b) == YGG_KEYSTORE_OK,
          "route learnt for addr/subnet buffer test");
    {
        size_t before = b.received;
        CHECK(ygg_netif_flush_pending(net_a, iw_now_ms()) == 2,
              "addr and subnet buffers flush independently");
        CHECK(b.received == before + 2 &&
              b.last_payload_length == 6 &&
              memcmp(b.last_payload, "forsub", 6) == 0,
              "addr buffer flushes before subnet buffer");
    }
    a.lookup_on_miss = 0;

    CHECK(ygg_ip6_build(packet, sizeof packet, &packet_len,
                        addr_b, addr_a, 0, 0, 253, 64, "bad", 3)
          == YGG_IP6_OK, "wrong-source packet built");
    CHECK(ygg_netif_send(net_a, packet, packet_len) == YGG_NETIF_ERR_SOURCE,
          "spoofed local source rejected");

    /* T9 (Go ipv6rwc parity): a source inside the sender key's /64 subnet
     * is accepted even when it is not the sender's own address; a source
     * outside the sender's subnet is rejected. */
    CHECK(ygg_ip6_build(packet, sizeof packet, &packet_len,
                        addr_local_alt, addr_b, 0, 0, 253, 64, "subnet", 5)
          == YGG_IP6_OK, "in-subnet remote packet built");
    CHECK(ygg_netif_input(net_b, key_a, packet, packet_len)
          == YGG_NETIF_OK, "in-subnet source from peer accepted");
    CHECK(ygg_ip6_build(packet, sizeof packet, &packet_len,
                        addr_b, addr_b, 0, 0, 253, 64, "spoof", 5)
          == YGG_IP6_OK, "out-of-subnet remote packet built");
    CHECK(ygg_netif_input(net_b, key_a, packet, packet_len)
          == YGG_NETIF_ERR_SOURCE_KEY, "peer/source key mismatch rejected");

    CHECK(ygg_ip6_build(packet, sizeof packet, &packet_len,
                        addr_a, addr_local_alt, 0, 0, 253, 64, "wrong-dst", 9)
          == YGG_IP6_OK, "wrong-destination packet built");
    CHECK(ygg_netif_input(net_b, key_a, packet, packet_len)
          == YGG_NETIF_ERR_DESTINATION, "nonlocal destination rejected");
    memcpy(addr_local_alt, addr_b, 16);
    addr_local_alt[0] |= 0x01;
    CHECK(ygg_ip6_build(packet, sizeof packet, &packet_len,
                        addr_a, addr_local_alt, 0, 0, 253, 64, "prefix", 6)
          == YGG_IP6_OK, "subnet-marker destination packet built");
    CHECK(ygg_netif_input(net_b, key_a, packet, packet_len)
          == YGG_NETIF_OK, "own subnet-form destination accepted (Go readPC parity)");

    memset(payload, 0x5a, sizeof payload);
    CHECK(ygg_ip6_build(large_packet, sizeof large_packet, &large_len,
                        addr_a, addr_b, 0, 0, 253, 64,
                        payload, sizeof payload) == YGG_IP6_OK,
          "oversize packet built for MTU check");
    CHECK(large_len == 1281, "oversize packet length");
    CHECK(ygg_netif_send(net_a, large_packet, large_len) == YGG_NETIF_ERR_MTU,
          "outgoing packet over MTU rejected");
    CHECK(ygg_netif_input(net_b, key_a, large_packet, large_len) == YGG_NETIF_ERR_MTU,
          "incoming packet over MTU rejected");
    /* Go readPC parity: the oversize packet above elicited an ICMPv6
     * Packet Too Big (type 2, MTU 1280, 512 bytes of the offending
     * packet) delivered back at A. */
    /* Go readPC parity: fragmented packets are forwarded to the TUN
     * raw (the OS stack reassembles), not dropped by the parser. */
    {
        uint8_t frag[48];
        size_t before = b.received;
        memset(frag, 0, sizeof frag);
        frag[0] = 0x60;
        frag[5] = 8; /* payload length: fragment header only + 0 data */
        frag[6] = YGG_IP6_NH_FRAGMENT;
        frag[7] = 64;
        memcpy(frag + 8, addr_a, 16);
        memcpy(frag + 24, addr_b, 16);
        frag[40] = YGG_IP6_NH_UDP;
        frag[45] = 0x00; /* offset/M flags: last fragment, offset 0 */
        frag[46] = 0x12; frag[47] = 0x34; /* identification */
        frag[5] = 8;
        CHECK(ygg_netif_input(net_b, key_a, frag, sizeof frag) == YGG_NETIF_OK,
              "fragmented packet delivered to TUN");
        CHECK(b.received == before + 1 && b.last_next_header == 44 &&
              memcmp(b.last_source, addr_a, 16) == 0 &&
              memcmp(b.last_destination, addr_b, 16) == 0,
              "fragment delivered with base fields intact");
    }
    CHECK(a.last_next_header == 58 && a.last_payload_length == 520 &&
          a.last_payload[0] == 2 && a.last_payload[1] == 0 &&
          a.last_payload[4] == 0 && a.last_payload[5] == 0 &&
          a.last_payload[6] == 0x05 && a.last_payload[7] == 0x00 &&
          memcmp(a.last_destination, addr_a, 16) == 0 &&
          memcmp(a.last_source, addr_b, 16) == 0,
          "Packet Too Big returned to sender");

    memset(packet, 0, sizeof packet);
    CHECK(ygg_netif_send(net_a, packet, 40) == YGG_NETIF_ERR_PACKET,
          "invalid IPv6 packet rejected");

    ygg_netif_destroy(net_a);
    ygg_netif_destroy(net_b);
    ygg_keystore_destroy(store_a);
    ygg_keystore_destroy(store_b);
}

static void test_mtu_policy(void)
{
    uint8_t key[32];
    ygg_keystore *store;
    ygg_netif *netif;
    node_context node;

    make_key(key, 0x31);
    store = ygg_keystore_create();
    if (store == NULL) {
        CHECK(0, "MTU test keystore allocation");
        return;
    }
    memset(&node, 0, sizeof node);
    node.store = store;
    memcpy(node.local_key, key, 32);
    CHECK(ygg_netif_create(key, 1279, route_cb, transmit_cb, receive_cb, &node) == NULL,
          "MTU below IPv6 minimum rejected");
    netif = ygg_netif_create(key, 0, route_cb, transmit_cb, receive_cb, &node);
    CHECK(netif != NULL && ygg_netif_mtu(netif) == 1280,
          "zero MTU uses IPv6 default");
    ygg_netif_destroy(netif);
    netif = ygg_netif_create(key, 70000, route_cb, transmit_cb, receive_cb, &node);
    CHECK(netif != NULL && ygg_netif_mtu(netif) == 65535,
          "MTU capped to IPv6 non-jumbo maximum");
    ygg_netif_destroy(netif);
    ygg_keystore_destroy(store);
}

int main(void)
{
    test_keystore();
    test_netif_delivery();
    test_mtu_policy();
    printf("netif_checks=%d netif_fails=%d\n", checks, fails);
    return fails != 0;
}
