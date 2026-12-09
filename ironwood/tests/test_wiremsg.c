/* ironwood-c wire message tests: roundtrips, exact byte vectors from the
 * Go spec, decode failure modes, framing. */
#include "ironwood/iw_wiremsg.h"
#include "ironwood/iw_wire.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;

#define CHECK(cond) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    } \
} while (0)

static void fill(uint8_t *p, size_t n, uint8_t seed)
{
    size_t i;
    for (i = 0; i < n; i++)
        p[i] = (uint8_t)(seed + i);
}

/* ---- framing ---- */

static void test_frame(void)
{
    uint8_t buf[64];
    size_t n;

    /* Go keepAlive: _write([]byte{0x01, wireKeepAlive}) ->
     * frame = uvarint(1) || type(1) with empty body. */
    n = iw_frame_encode(IW_WT_KEEPALIVE, NULL, 0, buf);
    CHECK(n == 2);
    CHECK(buf[0] == 0x01 && buf[1] == 0x01);
    CHECK(iw_frame_size(0) == 2);

    /* body of5 bytes: length prefix =6 ->0x06 */
    {
        uint8_t body[5] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee};
        n = iw_frame_encode(IW_WT_TRAFFIC, body, 5, buf);
        CHECK(n == 7);
        CHECK(buf[0] == 0x06 && buf[1] == IW_WT_TRAFFIC);
        CHECK(memcmp(buf + 2, body, 5) == 0);
        CHECK(iw_frame_size(5) == 7);
    }
}

/* ---- paths ---- */

static void test_path(void)
{
    iw_path p;
    uint8_t buf[64];
    const uint8_t *cp;
    size_t clen, n;
    iw_path q;

    iw_path_init(&p);
    CHECK(iw_wire_size_path(&p) == 1);          /* just terminator */
    n = iw_wire_encode_path(&p, buf);
    CHECK(n == 1 && buf[0] == 0x00);

    CHECK(iw_path_push(&p, 300) == 0);
    CHECK(iw_path_push(&p, 1) == 0);
    CHECK(iw_path_push(&p, 16384) == 0);
    /* ac02 |01 |808001 |00 ->2+1+3+1 (terminator included) */
    CHECK(iw_wire_size_path(&p) == 2 + 1 + 3 + 1);
    n = iw_wire_encode_path(&p, buf);
    CHECK(n == 7);
    CHECK(buf[0] == 0xac && buf[1] == 0x02);
    CHECK(buf[2] == 0x01);
    CHECK(buf[3] == 0x80 && buf[4] == 0x80 && buf[5] == 0x01);
    CHECK(buf[6] == 0x00);

    cp = buf;
    clen = n;
    iw_path_init(&q);
    CHECK(iw_wire_decode_path(&q, &cp, &clen) == 0);
    CHECK(clen == 0 && cp == buf + n);
    CHECK(q.len == 3);
    CHECK(q.ports[0] == 300 && q.ports[1] == 1 && q.ports[2] == 16384);
    iw_path_free(&q);

    /* missing terminator -> error */
    {
        uint8_t bad[2] = {0x01, 0x01};          /* two non-zero uvarints */
        cp = bad;
        clen = 2;
        iw_path_init(&q);
        CHECK(iw_wire_decode_path(&q, &cp, &clen) == IW_ERR_DECODE);
        iw_path_free(&q);
    }
    iw_path_free(&p);
}

/* ---- sigReq / sigRes / announce ---- */

static void test_router_msgs(void)
{
    iw_sig_req req;
    iw_sig_res res;
    iw_announce ann;
    uint8_t buf[512];
    size_t n;
    uint8_t node[32], parent[32], sigbuf[128];

    memset(&req, 0, sizeof req);
    req.seq = 300;
    req.nonce = 16384;
    CHECK(iw_sig_req_size(&req) == 2 + 3);
    n = iw_sig_req_encode(&req, buf);
    CHECK(n == 5);
    CHECK(buf[0] == 0xac && buf[1] == 0x02);        /*300 */
    CHECK(buf[2] == 0x80 && buf[3] == 0x80 && buf[4] == 0x01); /*16384 */
    {
        iw_sig_req d;
        CHECK(iw_sig_req_decode(&d, buf, n) == 0);
        CHECK(d.seq == req.seq && d.nonce == req.nonce);
        CHECK(iw_sig_req_decode(&d, buf, n - 1) == IW_ERR_DECODE);
        /* trailing byte */
        buf[n] = 0x00;
        CHECK(iw_sig_req_decode(&d, buf, n + 1) == IW_ERR_DECODE);
    }

    memset(&res, 0, sizeof res);
    res.req = req;
    res.port = 7;
    fill(res.psig, IW_SIG_SIZE, 0x40);
    CHECK(iw_sig_res_size(&res) == 5 + 1 + IW_SIG_SIZE);
    n = iw_sig_res_encode(&res, buf);
    CHECK(n == iw_sig_res_size(&res));
    {
        iw_sig_res d;
        CHECK(iw_sig_res_decode(&d, buf, n) == 0);
        CHECK(d.req.seq == 300 && d.req.nonce == 16384 && d.port == 7);
        CHECK(memcmp(d.psig, res.psig, IW_SIG_SIZE) == 0);
        CHECK(iw_sig_res_decode(&d, buf, n - 1) == IW_ERR_DECODE);
    }

    memset(&ann, 0, sizeof ann);
    fill(ann.key, IW_PUBKEY_SIZE, 0x01);
    fill(ann.parent, IW_PUBKEY_SIZE, 0x81);
    ann.res = res;
    fill(ann.sig, IW_SIG_SIZE, 0x20);
    CHECK(iw_announce_size(&ann) == 64 + iw_sig_res_size(&res) + 64);
    n = iw_announce_encode(&ann, buf);
    CHECK(n == iw_announce_size(&ann));
    {
        iw_announce d;
        CHECK(iw_announce_decode(&d, buf, n) == 0);
        CHECK(memcmp(d.key, ann.key, 32) == 0);
        CHECK(memcmp(d.parent, ann.parent, 32) == 0);
        CHECK(d.res.port == 7);
        CHECK(memcmp(d.sig, ann.sig, IW_SIG_SIZE) == 0);
        CHECK(iw_announce_decode(&d, buf, n - 1) == IW_ERR_DECODE);
    }

    /* bytesForSig layouts */
    fill(node, 32, 0xa0);
    fill(parent, 32, 0xc0);
    n = iw_sig_req_bytes_for_sig(&req, node, parent, sigbuf);
    CHECK(n == 64 + 5);
    CHECK(memcmp(sigbuf, node, 32) == 0);
    CHECK(memcmp(sigbuf + 32, parent, 32) == 0);
    CHECK(sigbuf[64] == 0xac && sigbuf[65] == 0x02);
    n = iw_sig_res_bytes_for_sig(&res, node, parent, sigbuf);
    CHECK(n == 64 + 5 + 1);
    CHECK(sigbuf[69] == 0x07);                     /* port uvarint */
}

/* ---- path messages ---- */

static void test_path_msgs(void)
{
    iw_path_lookup lk;
    iw_path_notify nt;
    iw_path_broken br;
    uint8_t buf[1024];
    size_t n;

    memset(&lk, 0, sizeof lk);
    fill(lk.source, 32, 0x11);
    fill(lk.dest, 32, 0x22);
    iw_path_init(&lk.from);
    CHECK(iw_path_push(&lk.from, 42) == 0);        /*1 byte */
    CHECK(iw_path_push(&lk.from, 0x1234) == 0);    /*2 bytes (4660 <16384) */
    /* keys64 + path(1+2+1 terminator) */
    CHECK(iw_lookup_size(&lk) == 64 + 1 + 2 + 1);
    n = iw_lookup_encode(&lk, buf);
    CHECK(n == iw_lookup_size(&lk));
    {
        iw_path_lookup d;
        memset(&d, 0, sizeof d);
        CHECK(iw_lookup_decode(&d, buf, n) == 0);
        CHECK(memcmp(d.source, lk.source, 32) == 0);
        CHECK(d.from.len == 2 && d.from.ports[1] == 0x1234);
        CHECK(iw_lookup_decode(&d, buf, n - 1) == IW_ERR_DECODE);
        iw_lookup_free(&d);
    }
    iw_lookup_free(&lk);

    memset(&nt, 0, sizeof nt);
    iw_path_init(&nt.path);
    iw_path_init(&nt.info.path);
    CHECK(iw_path_push(&nt.path, 9) == 0);
    nt.watermark = 0xdeadbeefULL;
    fill(nt.source, 32, 0x33);
    fill(nt.dest, 32, 0x44);
    nt.info.seq = 16384;                           /*3 bytes */
    CHECK(iw_path_push(&nt.info.path, 1) == 0);    /*1 */
    CHECK(iw_path_push(&nt.info.path, 2) == 0);    /*1 */
    fill(nt.info.sig, IW_SIG_SIZE, 0x55);
    n = iw_notify_encode(&nt, buf);
    CHECK(n == iw_notify_size(&nt));
    {
        iw_path_notify d;
        memset(&d, 0, sizeof d);
        CHECK(iw_notify_decode(&d, buf, n) == 0);
        CHECK(d.watermark == 0xdeadbeefULL);
        CHECK(d.info.seq == 16384 && d.info.path.len == 2);
        CHECK(memcmp(d.info.sig, nt.info.sig, IW_SIG_SIZE) == 0);
        CHECK(iw_notify_decode(&d, buf, n - 1) == IW_ERR_DECODE);
        iw_notify_free(&d);
    }
    {
        /* notifyInfo bytesForSig = uvarint(seq) || path incl. terminator */
        uint8_t pre[64];
        size_t pn = iw_notify_info_bytes_for_sig(&nt.info, pre);
        CHECK(pn == 3 + (1 + 1 + 1));              /*808001 |01 |02 |00 */
        CHECK(pre[0] == 0x80 && pre[1] == 0x80 && pre[2] == 0x01);
        CHECK(pre[6] == 0x00);
    }
    iw_notify_free(&nt);

    memset(&br, 0, sizeof br);
    iw_path_init(&br.path);
    CHECK(iw_path_push(&br.path, 5) == 0);
    br.watermark = 1;
    fill(br.source, 32, 0x55);
    fill(br.dest, 32, 0x66);
    n = iw_broken_encode(&br, buf);
    CHECK(n == iw_broken_size(&br));
    {
        iw_path_broken d;
        memset(&d, 0, sizeof d);
        CHECK(iw_broken_decode(&d, buf, n) == 0);
        CHECK(d.path.len == 1 && d.path.ports[0] == 5);
        CHECK(iw_broken_decode(&d, buf, n - 1) == IW_ERR_DECODE);
        iw_broken_free(&d);
    }
    iw_broken_free(&br);
}

/* ---- traffic ---- */

static void test_traffic(void)
{
    iw_traffic tr;
    uint8_t buf[512];
    uint8_t payload[100];
    size_t n;

    memset(&tr, 0, sizeof tr);
    iw_path_init(&tr.path);
    iw_path_init(&tr.from);
    CHECK(iw_path_push(&tr.path, 1) == 0);
    CHECK(iw_path_push(&tr.path, 2) == 0);
    CHECK(iw_path_push(&tr.from, 3) == 0);
    fill(tr.source, 32, 0x77);
    fill(tr.dest, 32, 0x88);
    tr.watermark = 127;
    fill(payload, sizeof payload, 0x90);
    tr.payload = payload;
    tr.payload_len = sizeof payload;

    /* path(1+1+1) + from(1+1) + keys64 + wm1 + payload100 */
    CHECK(iw_traffic_size(&tr) == (1 + 1 + 1) + (1 + 1) + 64 + 1 + 100);
    n = iw_traffic_encode(&tr, buf);
    CHECK(n == iw_traffic_size(&tr));
    {
        iw_traffic d;
        memset(&d, 0, sizeof d);
        CHECK(iw_traffic_decode(&d, buf, n) == 0);
        CHECK(d.path.len == 2 && d.from.len == 1);
        CHECK(d.watermark == 127);
        CHECK(d.payload_len == 100);
        CHECK(memcmp(d.payload, payload, 100) == 0);
        CHECK(memcmp(d.source, tr.source, 32) == 0);
        /* Cut into the fixed fields (payload truncation is undetectable
         * by design, same as Go): remove wm byte + payload =101 bytes. */
        CHECK(iw_traffic_decode(&d, buf, n - 101) == IW_ERR_DECODE);
        iw_traffic_free(&d);
    }
    /* traffic with empty payload */
    tr.payload = NULL;
    tr.payload_len = 0;
    n = iw_traffic_encode(&tr, buf);
    {
        iw_traffic d;
        memset(&d, 0, sizeof d);
        CHECK(iw_traffic_decode(&d, buf, n) == 0);
        CHECK(d.payload_len == 0 && d.payload == NULL);
        iw_traffic_free(&d);
    }
}

int main(void)
{
    test_frame();
    test_path();
    test_router_msgs();
    test_path_msgs();
    test_traffic();

    printf("wire_checks=%d wire_fails=%d\n", g_checks, g_fails);
    if (g_fails == 0)
        printf("ALL_WIRE_TESTS_PASSED\n");
    else
        printf("WIRE_TESTS_FAILED\n");
    return g_fails ? 1 : 0;
}
