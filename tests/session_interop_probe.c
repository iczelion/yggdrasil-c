/* Live session interop probe: C encrypted PacketConn to yggdrasil-go 0.5.15. */
#include "yggdrasil/addr.h"
#include "yggdrasil/ip6.h"
#include "yggdrasil/peer_handshake.h"
#include "yggdrasil/session_crypto.h"
#include "ironwood/iw_conn.h"
#include "ironwood/iw_crypto.h"
#include "ironwood/iw_packetconn.h"
#include "ironwood/iw_platform.h"
#include "ironwood/iw_session.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct probe_peer {
    iw_packetconn *pc;
    iw_pubkey key;
    iw_conn *conn;
    int result;
} probe_peer;

/* yggdrasil-go 0.5.15's in-band session protocol packet types. */
enum {
    SESSION_PROTO_PACKET = 2u,
    PROTO_NODEINFO_REQUEST = 1u,
    PROTO_NODEINFO_RESPONSE = 2u
};
static const uint8_t nodeinfo_request[] = {
    SESSION_PROTO_PACKET, PROTO_NODEINFO_REQUEST
};
static const char expected_nodeinfo_json[] =
    "{\"interop\":\"yggdrasil-c-session-probe\"}";

static int exchange_nodeinfo(iw_sessionconn *sessions, const iw_pubkey *peer)
{
    uint8_t response[256];
    uint64_t start = iw_now_ms();
    uint64_t next_write = start;
    const size_t expected_length = sizeof expected_nodeinfo_json - 1u;

    while (iw_now_ms() - start < 12000u) {
        uint64_t now = iw_now_ms();
        iw_pubkey from;
        int n;
        if (now >= next_write) {
            int written = iw_sessionconn_write_to(
                sessions, nodeinfo_request, sizeof nodeinfo_request, peer);
            if (written != (int)sizeof nodeinfo_request) {
                fprintf(stderr, "encrypted NodeInfo request write failed: %d\n",
                        written);
                return 0;
            }
            next_write = now + 200u;
        }
        n = iw_sessionconn_read_from_ex(sessions, response, sizeof response,
                                        &from, 100u);
        if (n == -IW_ERR_TIMEOUT)
            continue;
        if (n < 0) {
            fprintf(stderr, "encrypted NodeInfo response read failed: %d\n", n);
            return 0;
        }
        if (n == 0 || !iw_pubkey_equal(&from, peer))
            continue;
        if ((size_t)n != 2u + expected_length ||
            response[0] != SESSION_PROTO_PACKET ||
            response[1] != PROTO_NODEINFO_RESPONSE ||
            memcmp(response + 2, expected_nodeinfo_json, expected_length) != 0) {
            fprintf(stderr, "unexpected encrypted Go NodeInfo response (length=%d)\n",
                    n);
            return 0;
        }
        puts("SESSION_PAYLOAD_C_TO_GO Go handled the encrypted NodeInfo request");
        printf("SESSION_PAYLOAD_GO_TO_C C decrypted Go's NodeInfo response: %.*s\n",
               (int)expected_length, (const char *)(response + 2));
        puts("SESSION_PAYLOAD_BIDIRECTIONAL exact Go NodeInfo response verified");
        (void)fflush(stdout);
        iw_sleep_ms(500u);
        return 1;
    }
    fprintf(stderr, "timed out waiting for Go's encrypted NodeInfo response\n");
    return 0;
}

static int exchange_ipv6_udp(iw_sessionconn *sessions, iw_packetconn *pc,
                             const iw_pubkey *peer)
{
    static const uint8_t udp_payload[] = "yggdrasil-c-ipv6-udp-probe";
    static const uint8_t expected_reply[] =
        "go-core-udp-echo:yggdrasil-c-ipv6-udp-probe";
    const uint16_t source_port = 41231u;
    const uint16_t destination_port = 41232u;
    const iw_pubkey *local_key = iw_packetconn_local_addr(pc);
    uint8_t source[16], destination[16];
    uint8_t udp[128], packet[256], wire_packet[257], response[512];
    size_t udp_length = 0, packet_length = 0;
    ygg_ip6_view ip6;
    ygg_udp_view datagram;
    int written;
    uint64_t start;

    if (local_key == NULL || peer == NULL) {
        fprintf(stderr, "IPv6/UDP probe has no local or remote key\n");
        return 0;
    }
    ygg_addr_for_key(local_key->b, source);
    ygg_addr_for_key(peer->b, destination);
    if (ygg_udp_build(udp, sizeof udp, &udp_length, source, destination,
                      source_port, destination_port, udp_payload,
                      sizeof udp_payload - 1u) != YGG_IP6_OK ||
        ygg_ip6_build(packet, sizeof packet, &packet_length, source,
                      destination, 0, 0, YGG_IP6_NH_UDP,
                      YGG_IP6_DEFAULT_HOP_LIMIT, udp, udp_length) != YGG_IP6_OK ||
        ygg_ip6_parse(packet, packet_length, &ip6) != YGG_IP6_OK ||
        ip6.next_header != YGG_IP6_NH_UDP ||
        memcmp(ip6.source, source, sizeof source) != 0 ||
        memcmp(ip6.destination, destination, sizeof destination) != 0 ||
        ygg_udp_parse(ip6.source, ip6.destination, ip6.payload,
                      ip6.payload_length, &datagram) != YGG_IP6_OK ||
        datagram.source_port != source_port ||
        datagram.destination_port != destination_port ||
        datagram.payload_length != sizeof udp_payload - 1u ||
        memcmp(datagram.payload, udp_payload, sizeof udp_payload - 1u) != 0) {
        fprintf(stderr, "could not construct/validate IPv6 UDP probe packet\n");
        return 0;
    }

    /* Go Core's in-band session data frame is type 1 + raw IPv6 packet. */
    wire_packet[0] = 1u;
    memcpy(wire_packet + 1u, packet, packet_length);
    written = iw_sessionconn_write_to(sessions, wire_packet,
                                      packet_length + 1u, peer);
    if (written != (int)(packet_length + 1u)) {
        fprintf(stderr, "encrypted IPv6/UDP write failed: %d\n", written);
        return 0;
    }
    printf("SESSION_DATAPLANE_UDP_SENT bytes=%zu\n", packet_length);
    (void)fflush(stdout);

    start = iw_now_ms();
    while (iw_now_ms() - start < 12000u) {
        iw_pubkey from;
        int n = iw_sessionconn_read_from_ex(sessions, response,
                                            sizeof response, &from, 100u);
        if (n == -IW_ERR_TIMEOUT)
            continue;
        if (n < 0) {
            fprintf(stderr, "encrypted IPv6/UDP response read failed: %d\n", n);
            return 0;
        }
        if (n < 2 || !iw_pubkey_equal(&from, peer))
            continue;
        if (response[0] != 1u)
            continue; /* Ignore any queued NodeInfo protocol response. */
        if (ygg_ip6_parse(response + 1u, (size_t)n - 1u, &ip6) != YGG_IP6_OK ||
            ip6.next_header != YGG_IP6_NH_UDP)
            continue;
        if (ygg_udp_parse(ip6.source, ip6.destination, ip6.payload,
                          ip6.payload_length, &datagram) != YGG_IP6_OK) {
            fprintf(stderr, "Go UDP response has an invalid IPv6 checksum\n");
            return 0;
        }
        if (memcmp(ip6.source, destination, sizeof destination) != 0 ||
            memcmp(ip6.destination, source, sizeof source) != 0 ||
            datagram.source_port != destination_port ||
            datagram.destination_port != source_port ||
            datagram.payload_length != sizeof expected_reply - 1u ||
            memcmp(datagram.payload, expected_reply,
                   sizeof expected_reply - 1u) != 0) {
            fprintf(stderr, "Go returned an unexpected IPv6/UDP response\n");
            return 0;
        }
        printf("SESSION_DATAPLANE_UDP_REPLY_VERIFIED bytes=%d\n", n - 1);
        (void)fflush(stdout);
        return 1;
    }
    fprintf(stderr, "timed out waiting for Go Core's encrypted IPv6/UDP reply\n");
    return 0;
}

static void *run_peer(void *arg)
{
    probe_peer *peer=(probe_peer *)arg;
    peer->result=iw_packetconn_handle_conn(peer->pc,&peer->key,peer->conn,0);
    return NULL;
}

static int parse_hex(const char *text,uint8_t *out,size_t length)
{
    size_t i;
    if(text==NULL||strlen(text)!=length*2u)return 0;
    for(i=0;i<length;i++){
        unsigned hi,lo;char a=text[2u*i],b=text[2u*i+1u];
        if(a>='0'&&a<='9')hi=(unsigned)(a-'0');
        else if(a>='a'&&a<='f')hi=(unsigned)(a-'a'+10);
        else if(a>='A'&&a<='F')hi=(unsigned)(a-'A'+10);
        else return 0;
        if(b>='0'&&b<='9')lo=(unsigned)(b-'0');
        else if(b>='a'&&b<='f')lo=(unsigned)(b-'a'+10);
        else if(b>='A'&&b<='F')lo=(unsigned)(b-'A'+10);
        else return 0;
        out[i]=(uint8_t)((hi<<4)|lo);
    }
    return 1;
}

int main(int argc,char **argv)
{
    unsigned long port;
    char *end=NULL;
    uint8_t secret[IW_PRIVKEY_SIZE];
    const char *password;
    size_t password_length;
    uint64_t start,next_write=0;
    iw_crypto identity;
    iw_conn *conn=NULL;
    iw_packetconn *pc=NULL;
    iw_sessionconn *sessions=NULL;
    iw_thread *peer_thread=NULL;
    probe_peer peer;
    ygg_peer_metadata remote;
    ygg_session_group_auth auth;
    const uint8_t *auth_preimage;
    size_t auth_length;
    int ready=0,exit_code=1,udp_mode=0,random_identity=0;
    if(argc==5&&strcmp(argv[4],"--udp")==0)
        udp_mode=1;
    else if(argc!=4){
        fprintf(stderr,"usage: %s TCP_PORT ED25519_PRIVATE_KEY_HEX|--random GROUP_PASSWORD_OR_DASH [--udp]\n",argv[0]);
        return 2;
    }
    port=strtoul(argv[1],&end,10);
    random_identity=strcmp(argv[2],"--random")==0;
    if(end==argv[1]||*end!=0||port==0||port>65535u||
       (!random_identity&&!parse_hex(argv[2],secret,sizeof secret))){
        fprintf(stderr,"invalid port or private-key argument\n");
        return 2;
    }
    password=strcmp(argv[3],"-")==0?"":argv[3];
    password_length=strlen(password);
    if(iw_tcp_init()!=0){
        fprintf(stderr,"TCP initialization failed\n");
        return 1;
    }
    if(random_identity){
        if(iw_crypto_keygen(&identity)!=0){
            fprintf(stderr,"OS key generation failed\n");
            return 1;
        }
        memcpy(secret,identity.privateKey.b,sizeof secret);
    }else if(iw_crypto_init(&identity,secret)!=0){
        fprintf(stderr,"crypto initialization failed\n");
        return 1;
    }
    if(iw_tcp_connect(UINT32_C(0x7f000001),(uint16_t)port,&conn)!=0){
        fprintf(stderr,"TCP connect to reference listener failed\n");
        return 1;
    }
    if(ygg_peer_handshake(conn,secret,0,NULL,0,NULL,0,&remote)!=YGG_PEER_HANDSHAKE_OK){
        fprintf(stderr,"signed Yggdrasil peer handshake failed\n");
        conn->ops->close(conn);conn->ops->destroy(conn);return 1;
    }
    {
        iw_config network_config;
        iw_config_defaults(&network_config);
        network_config.bloom_transform=ygg_addr_bloom_xform;
        pc=iw_packetconn_create_with_config(secret,&network_config);
    }
    if(pc==NULL){fprintf(stderr,"raw PacketConn create failed\n");goto done;}
    if(ygg_session_group_auth_init(&auth,(const uint8_t *)password,
                                   password_length)!=0){
        fprintf(stderr,"GroupPassword digest failed\n");goto done;
    }
    auth_preimage=ygg_session_group_auth_preimage(&auth,&auth_length);
    sessions=iw_sessionconn_create(pc,secret,auth_preimage,auth_length);
    memset(&auth,0,sizeof auth);
    if(sessions==NULL){fprintf(stderr,"encrypted session wrapper create failed\n");goto done;}
    memset(&peer,0,sizeof peer);peer.pc=pc;peer.key=remote.public_key;peer.conn=conn;
    peer_thread=iw_thread_create(run_peer,&peer);
    if(peer_thread==NULL){fprintf(stderr,"peer worker start failed\n");goto done;}
    conn=NULL; /* HandleConn owns it after the worker is started. */
    start=iw_now_ms();
    while(iw_now_ms()-start<18000u){
        uint64_t now=iw_now_ms();
        if(now>=next_write){
            int n=iw_sessionconn_write_to(sessions,nodeinfo_request,
                                          sizeof nodeinfo_request,
                                          &remote.public_key);
            if(n!=(int)sizeof nodeinfo_request){
                fprintf(stderr,"encrypted NodeInfo request write failed: %d\n",n);
                goto done;
            }
            next_write=now+150u;
        }
        if(iw_sessionconn_peer_ready(sessions,&remote.public_key)){
            ready=1;break;
        }
        iw_sleep_ms(20u);
    }
    if(ready){
        printf("SESSION_READY remote session established after signed init/ack exchange\n");
        (void)fflush(stdout);
        if(!exchange_nodeinfo(sessions,&remote.public_key))
            exit_code=4;
        else if(udp_mode)
            exit_code=exchange_ipv6_udp(sessions,pc,&remote.public_key)?0:5;
        else
            exit_code=0;
    }else{
        printf("SESSION_NOT_READY no authenticated session ack within timeout\n");
        exit_code=3;
    }
done:
    if(sessions!=NULL)iw_sessionconn_close(sessions);
    if(pc!=NULL)(void)iw_packetconn_close(pc);
    if(conn!=NULL){conn->ops->close(conn);conn->ops->destroy(conn);}
    if(peer_thread!=NULL)(void)iw_thread_join(peer_thread);
    if(sessions!=NULL)iw_sessionconn_free(sessions);
    if(pc!=NULL)iw_packetconn_free(pc);
    memset(secret,0,sizeof secret);memset(&identity,0,sizeof identity);
    return exit_code;
}
