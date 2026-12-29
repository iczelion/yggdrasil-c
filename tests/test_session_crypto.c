#include "yggdrasil/sha256.h"
#include "yggdrasil/session_crypto.h"
#include "ironwood/iw_conn.h"
#include "ironwood/iw_core.h"
#include "ironwood/iw_crypto.h"
#include "ironwood/iw_platform.h"
#include "ironwood/iw_router.h"
#include "ironwood/iw_session.h"
#include <stdio.h>
#include <string.h>

static unsigned checks, failures;
#define CHECK(label,cond) do { \
    checks++; \
    if (!(cond)) { failures++; fprintf(stderr,"FAIL %s:%d: %s\n", \
        __FILE__,__LINE__,label); } \
} while (0)

static int unhex(const char *s,uint8_t *out,size_t n)
{
    size_t i;
    if(strlen(s)!=2*n)return 0;
    for(i=0;i<n;i++){
        unsigned a,b;char x=s[2*i],y=s[2*i+1];
        if(x>='0'&&x<='9')a=(unsigned)(x-'0');
        else if(x>='a'&&x<='f')a=(unsigned)(x-'a'+10);
        else return 0;
        if(y>='0'&&y<='9')b=(unsigned)(y-'0');
        else if(y>='a'&&y<='f')b=(unsigned)(y-'a'+10);
        else return 0;
        out[i]=(uint8_t)((a<<4)|b);
    }
    return 1;
}

static void test_sha_and_group_auth(void)
{
    uint8_t out[32],expected[32];
    ygg_session_group_auth auth;
    size_t n;
    CHECK("empty SHA vector parses",unhex(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        expected,32));
    CHECK("SHA-256 empty vector",ygg_sha256(out,NULL,0)==0&&
          memcmp(out,expected,32)==0);
    CHECK("abc SHA vector parses",unhex(
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        expected,32));
    CHECK("SHA-256 abc vector",ygg_sha256(out,(const uint8_t *)"abc",3)==0&&
          memcmp(out,expected,32)==0);
    CHECK("empty password auth initializes",
          ygg_session_group_auth_init(&auth,NULL,0)==0&&!auth.enabled);
    CHECK("empty password has no preimage",
          ygg_session_group_auth_preimage(&auth,&n)==NULL&&n==0);
    CHECK("password auth initializes",
          ygg_session_group_auth_init(&auth,(const uint8_t *)"password",8)==0&&
          auth.enabled);
    CHECK("password auth vector parses",unhex(
        "c4cf047018139fdc9e20ffb9055b772f3c27339395666d9e9c20cd27a7bc0128",
        expected,32));
    CHECK("password auth SHA-256 vector",memcmp(auth.secret,expected,32)==0);
    CHECK("password preimage exposes 32 bytes",
          ygg_session_group_auth_preimage(&auth,&n)==auth.secret&&n==32);
    CHECK("null auth output rejected",
          ygg_session_group_auth_init(NULL,NULL,0)!=0);
}

static void test_ed_box(void)
{
    uint8_t seed[32],a_pub[32],a_priv[32],b_pub[32],b_priv[32];
    uint8_t sa[32],sb[32],nonce[24]={0},cipher[128],plain[128],opened[128];
    uint8_t expected[32],low[32]={0};
    size_t cipher_len=0,opened_len=0,i;
    iw_crypto a,b;
    CHECK("RFC seed parses",unhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        seed,32));
    CHECK("RFC identity A derives",iw_crypto_from_seed(&a,seed)==0);
    for(i=0;i<32;i++)seed[i]=(uint8_t)(255u-i);
    CHECK("identity B derives",iw_crypto_from_seed(&b,seed)==0);
    CHECK("A public conversion",
          iw_ed25519_public_to_curve25519(&a.publicKey,a_pub)==0);
    CHECK("A private conversion",
          iw_ed25519_private_to_curve25519(&a.privateKey,a_priv)==0);
    CHECK("expected Curve25519 public parses",unhex(
        "d85e07ec22b0ad881537c2f44d662d1a143cf830c57aca4305d85c7a90f6b62e",
        expected,32));
    CHECK("public conversion matches formula",memcmp(a_pub,expected,32)==0);
    CHECK("expected Curve25519 private parses",unhex(
        "357c83864f2833cb427a2ef1c00a013cfdff2768d980c0a3a520f006904de90f",
        expected,32));
    CHECK("private conversion matches SHA-512 seed",memcmp(a_priv,expected,32)==0);
    CHECK("B public conversion",
          iw_ed25519_public_to_curve25519(&b.publicKey,b_pub)==0);
    CHECK("B private conversion",
          iw_ed25519_private_to_curve25519(&b.privateKey,b_priv)==0);
    CHECK("A-side precompute",iw_box_precompute(sa,b_pub,a_priv)==0);
    CHECK("B-side precompute",iw_box_precompute(sb,a_pub,b_priv)==0);
    CHECK("precomputed keys agree",memcmp(sa,sb,32)==0);
    memcpy(plain,"session box test",16);
    CHECK("box seal",iw_box_seal_after(cipher,sizeof cipher,&cipher_len,
          plain,16,nonce,sa)==0&&cipher_len==32);
    CHECK("box open",iw_box_open_after(opened,sizeof opened,&opened_len,
          cipher,cipher_len,nonce,sb)==0&&opened_len==16&&
          memcmp(opened,plain,16)==0);
    CHECK("small seal buffer rejected",iw_box_seal_after(cipher,31,
          &cipher_len,plain,16,nonce,sa)!=0);
    CHECK("short box rejected",iw_box_open_after(opened,sizeof opened,
          &opened_len,cipher,15,nonce,sb)!=0);
    cipher[0]^=1;
    CHECK("tampered box rejected",iw_box_open_after(opened,sizeof opened,
          &opened_len,cipher,cipher_len,nonce,sb)!=0);
    /* Go box.Precompute never rejects: low-order remote keys yield a
     * zeroed ScalarMult result fed through HSalsa20 (IW2-09). */
    CHECK("all-zero Curve25519 key precomputes (Go box.Precompute)",
          iw_box_precompute(sa,low,a_priv)==0);
}

typedef struct handle_context {
    iw_packetconn *pc;
    iw_pubkey key;
    iw_conn *connection;
    int result;
} handle_context;

static void *handle_peer(void *arg)
{
    handle_context *ctx=(handle_context *)arg;
    ctx->result=iw_packetconn_handle_conn(ctx->pc,&ctx->key,
                                          ctx->connection,0);
    return NULL;
}

static int peer_root(iw_packetconn *pc,iw_pubkey *root_out)
{
    iw_core *core=iw_packetconn_core(pc);
    iw_path path;
    iw_pubkey parent;
    int ok;
    iw_path_init(&path);
    iw_mutex_lock(core->lock);
    iw_router_root_path(core->router,&core->crypto.publicKey,root_out,&path);
    ok=iw_router_get_info(core->router,root_out,&parent);
    iw_mutex_unlock(core->lock);
    iw_path_free(&path);
    return ok&&iw_pubkey_equal(&parent,root_out);
}

static int wait_peer_roots(iw_packetconn *a,iw_packetconn *b,uint64_t timeout)
{
    uint64_t start=iw_now_ms();
    iw_pubkey ra,rb;
    iw_sleep_ms(500);
    while(iw_now_ms()-start<timeout){
        if(peer_root(a,&ra)&&peer_root(b,&rb)&&iw_pubkey_equal(&ra,&rb))
            return 1;
        iw_sleep_ms(100);
    }
    return 0;
}

static void make_test_packet(uint8_t *packet,size_t length,uint8_t tag)
{
    size_t i;
    memset(packet,0,length);
    if(length>=40){
        packet[0]=0x60;
        packet[4]=(uint8_t)((length-40)>>8);
        packet[5]=(uint8_t)(length-40);
        packet[6]=59;
        packet[7]=64;
    }
    for(i=40;i<length;i++)packet[i]=(uint8_t)(tag+i);
}

static int send_until_received(iw_sessionconn *sender,iw_sessionconn *receiver,
                               const iw_pubkey *destination,
                               const iw_pubkey *expected_source,
                               const uint8_t *packet,size_t packet_len,
                               const char *label)
{
    uint8_t got[512];
    iw_pubkey from;
    uint64_t start=iw_now_ms(),next_send=0;
    while(iw_now_ms()-start<12000u){
        uint64_t now=iw_now_ms();
        if(now>=next_send){
            int written=iw_sessionconn_write_to(sender,packet,packet_len,destination);
            if(written!=(int)packet_len){CHECK(label,0);return 0;}
            next_send=now+100u;
        }
        {
            int n=iw_sessionconn_read_from_ex(receiver,got,sizeof got,&from,50u);
            if(n==-IW_ERR_TIMEOUT)continue;
            if(n<0){CHECK(label,0);return 0;}
            if(!iw_pubkey_equal(&from,expected_source))continue;
            if((size_t)n!=packet_len||memcmp(got,packet,packet_len)!=0)
                continue; /* ignore duplicates queued by earlier retries */
            CHECK(label,1);
            return 1;
        }
    }
    CHECK(label,0);
    return 0;
}

/* Go encrypted ReadFrom delivers zero-length payloads (n=0 with the
 * sender address); only the write side could drop them, and it
 * doesn't (IW2-11). */
static int empty_session_payload_is_delivered(iw_sessionconn *sender,
                                              iw_sessionconn *receiver,
                                              const iw_pubkey *destination,
                                              const iw_pubkey *expected_source)
{
    uint8_t got[128];
    iw_pubkey from;
    uint64_t start;
    int written=iw_sessionconn_write_to(sender,NULL,0,destination);
    if(written!=0)return 0;
    start=iw_now_ms();
    while(iw_now_ms()-start<1000u){
        int n=iw_sessionconn_read_from_ex(receiver,got,sizeof got,&from,100u);
        if(n==-IW_ERR_TIMEOUT)return 0;
        if(n<0)return 0;
        if(n==0&&iw_pubkey_equal(&from,expected_source))return 1;
    }
    return 0;
}

static int run_session_pair(const char *password_a,const char *password_b,
                            int expect_delivery)
{
    uint8_t seed_a[32],seed_b[32],packet_a[128],packet_b[128],recv_buf[256];
    iw_crypto key_a,key_b;
    iw_packetconn *raw_a=NULL,*raw_b=NULL;
    iw_sessionconn *sess_a=NULL,*sess_b=NULL;
    iw_conn *conn_a=NULL,*conn_b=NULL;
    handle_context ha,hb;
    iw_thread *ta=NULL,*tb=NULL;
    ygg_session_group_auth auth_a,auth_b;
    const uint8_t *pre_a,*pre_b;
    size_t pre_a_len,pre_b_len,i;
    iw_pubkey addr_a,addr_b,from;
    int setup=0;

    for(i=0;i<32;i++){seed_a[i]=(uint8_t)i;seed_b[i]=(uint8_t)(255u-i);}
    if(iw_crypto_from_seed(&key_a,seed_a)!=0||
       iw_crypto_from_seed(&key_b,seed_b)!=0){CHECK("session test keys derive",0);goto done;}
    raw_a=iw_packetconn_create(key_a.privateKey.b);
    raw_b=iw_packetconn_create(key_b.privateKey.b);
    if(raw_a==NULL||raw_b==NULL){CHECK("raw PacketConns create",0);goto done;}
    CHECK("raw PacketConns create",1);
    if(ygg_session_group_auth_init(&auth_a,(const uint8_t *)password_a,
                                   strlen(password_a))!=0||
       ygg_session_group_auth_init(&auth_b,(const uint8_t *)password_b,
                                   strlen(password_b))!=0){
        CHECK("session group auth derives",0);goto done;
    }
    pre_a=ygg_session_group_auth_preimage(&auth_a,&pre_a_len);
    pre_b=ygg_session_group_auth_preimage(&auth_b,&pre_b_len);
    sess_a=iw_sessionconn_create(raw_a,key_a.privateKey.b,pre_a,pre_a_len);
    sess_b=iw_sessionconn_create(raw_b,key_b.privateKey.b,pre_b,pre_b_len);
    memset(&auth_a,0,sizeof auth_a);memset(&auth_b,0,sizeof auth_b);
    if(sess_a==NULL||sess_b==NULL){CHECK("encrypted session wrappers create",0);goto done;}
    CHECK("encrypted session wrappers create",1);
    addr_a=*iw_packetconn_local_addr(raw_a);addr_b=*iw_packetconn_local_addr(raw_b);
    if(iw_conn_pipe(&conn_a,&conn_b)!=0){CHECK("in-memory peer pipe creates",0);goto done;}
    memset(&ha,0,sizeof ha);ha.pc=raw_a;ha.key=addr_b;ha.connection=conn_a;
    memset(&hb,0,sizeof hb);hb.pc=raw_b;hb.key=addr_a;hb.connection=conn_b;
    ta=iw_thread_create(handle_peer,&ha);
    if(ta!=NULL)conn_a=NULL;
    tb=iw_thread_create(handle_peer,&hb);
    if(tb!=NULL)conn_b=NULL;
    if(ta==NULL||tb==NULL){CHECK("Ironwood peer workers start",0);goto done;}
    CHECK("Ironwood peer workers start",1);
    if(!wait_peer_roots(raw_a,raw_b,15000u)){
        CHECK("Ironwood routes converge",0);goto done;
    }
    CHECK("Ironwood routes converge",1);

    make_test_packet(packet_a,sizeof packet_a,0x31);
    make_test_packet(packet_b,sizeof packet_b,0x72);
    if(expect_delivery){
        (void)send_until_received(sess_a,sess_b,&addr_b,&addr_a,
                                  packet_a,sizeof packet_a,
                                  "encrypted A-to-B packet delivered intact");
        (void)send_until_received(sess_b,sess_a,&addr_a,&addr_b,
                                  packet_b,sizeof packet_b,
                                  "encrypted B-to-A packet delivered intact");
        (void)send_until_received(sess_a,sess_b,&addr_b,&addr_a,
                                  packet_b,sizeof packet_b,
                                  "subsequent session packet delivered");
        CHECK("zero-length encrypted session payload is delivered",
              empty_session_payload_is_delivered(sess_a,sess_b,&addr_b,&addr_a));
    }else{
        int written=iw_sessionconn_write_to(sess_a,packet_a,sizeof packet_a,&addr_b);
        int received=iw_sessionconn_read_from_ex(sess_b,recv_buf,sizeof recv_buf,
                                                  &from,700u);
        CHECK("mismatched GroupPassword rejects encrypted traffic",
              written==(int)sizeof packet_a&&received==-IW_ERR_TIMEOUT);
    }
    setup=1;
done:
    if(sess_a!=NULL)iw_sessionconn_close(sess_a);
    if(sess_b!=NULL)iw_sessionconn_close(sess_b);
    if(raw_a!=NULL)(void)iw_packetconn_close(raw_a);
    if(raw_b!=NULL)(void)iw_packetconn_close(raw_b);
    if(conn_a!=NULL){conn_a->ops->close(conn_a);conn_a->ops->destroy(conn_a);}
    if(conn_b!=NULL){conn_b->ops->close(conn_b);conn_b->ops->destroy(conn_b);}
    if(ta!=NULL)(void)iw_thread_join(ta);
    if(tb!=NULL)(void)iw_thread_join(tb);
    if(sess_a!=NULL)iw_sessionconn_free(sess_a);
    if(sess_b!=NULL)iw_sessionconn_free(sess_b);
    if(raw_a!=NULL)iw_packetconn_free(raw_a);
    if(raw_b!=NULL)iw_packetconn_free(raw_b);
    return setup;
}

static void test_encrypted_session_delivery(void)
{
    CHECK("empty-password encrypted session delivery",
          run_session_pair("","",1));
    CHECK("matching GroupPassword encrypted session delivery",
          run_session_pair("test-group-password","test-group-password",1));
    CHECK("mismatched GroupPassword blocks delivery",
          run_session_pair("group-a","group-b",0));
}

int main(void)
{
    test_sha_and_group_auth();
    test_ed_box();
    test_encrypted_session_delivery();
    if(failures){fprintf(stderr,"%u/%u session-crypto checks failed\n",failures,checks);return 1;}
    printf("%u session-crypto checks passed\n",checks);
    return 0;
}
