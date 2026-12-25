/* yggdrasil-c: udp+kcp link transport — stage 1: packet demux.
 * See udp_link.h for the classification contract. */
#include <string.h>
#include "yggdrasil/udp_link.h"

ygg_udp_packet_kind ygg_udp_classify(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len < 4)
        return YGG_UDP_PKT_DROP;
    if (memcmp(buf, YGG_PUNCH_MAGIC, 4) == 0)
        return YGG_UDP_PKT_PUNCH;
    if (len >= 8 && ygg_stun_is_packet(buf, len))
        return YGG_UDP_PKT_STUN;
    if (len >= YGG_KCP_HEADER_LEN)
        return YGG_UDP_PKT_KCP;
    return YGG_UDP_PKT_DROP;
}
