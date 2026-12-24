/* Tests for the Yggdrasil 0.5.x signed TCP-link metadata handshake. */
#include "yggdrasil/blake2b.h"
#include "yggdrasil/peer_handshake.h"
#include "ironwood/iw_crypto.h"
#include "ironwood/iw_platform.h"
#include <stdio.h>
#include <string.h>
static unsigned checks, failures;
#define CHECK(label, condition) do { \
    checks++; if (!(condition)) { failures++; \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, label); } \
} while (0)
static int from_hex(const char *s, uint8_t *out, size_t n)
{
    size_t i; if (strlen(s) != n * 2u) return 0;
    for (i = 0; i < n; i++) {
        unsigned a, b; char x = s[2*i], y = s[2*i+1];
        if (x >= '0' && x <= '9') a = (unsigned)(x - '0');
        else if (x >= 'a' && x <= 'f') a = (unsigned)(x - 'a' + 10);
        else if (x >= 'A' && x <= 'F') a = (unsigned)(x - 'A' + 10);
        else return 0;
        if (y >= '0' && y <= '9') b = (unsigned)(y - '0');
        else if (y >= 'a' && y <= 'f') b = (unsigned)(y - 'a' + 10);
        else if (y >= 'A' && y <= 'F') b = (unsigned)(y - 'A' + 10);
        else return 0;
        out[i] = (uint8_t)((a << 4) | b);
    }
    return 1;
}
static void test_blake2b(void)
{
    uint8_t d[64], expected[64], m[32]; size_t i;
    CHECK("empty digest vector hex", from_hex(
      "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419"
      "d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce",
      expected, 64));
    CHECK("empty BLAKE2b-512 vector", ygg_blake2b512(d, NULL, 0, NULL, 0) == 0 &&
          memcmp(d, expected, 64) == 0);
    CHECK("keyed digest vector hex", from_hex(
      "66f642208454bf2e066dac9eab68fae0146bb544c1d46e1f427008f068a45d87"
      "2cd0c1fc23e7ba82a95d084aadf5e4af9edaf761fb6ced9e485a28c59a3f714c",
      expected, 64));
    CHECK("keyed BLAKE2b-512 vector", ygg_blake2b512(d,
          (const uint8_t *)"The quick brown fox jumps over the lazy dog", 43,
          (const uint8_t *)"key", 3) == 0 && memcmp(d, expected, 64) == 0);
    for (i = 0; i < 32; i++) m[i] = (uint8_t)i;
    CHECK("peer digest vector hex", from_hex(
      "23917395a9c4fda2ea47c92357be0ef5e4d2c032a4f142fc1dc4448aae832d78"
      "b028399c4b4cb18d55ca739aaea31ee397fae8db9870c85d9dd0ea4417798ebf",
      expected, 64));
    CHECK("keyed peer digest vector", ygg_blake2b512(d, m, sizeof m,
          (const uint8_t *)"test-password", 13) == 0 && memcmp(d, expected, 64) == 0);
}
typedef struct side {
    iw_conn *conn; const uint8_t *secret; uint8_t priority;
    const uint8_t *password; size_t password_length;
    const iw_pubkey *pins; size_t pin_count;
    ygg_peer_metadata remote; int result;
} side;
static void *handshake_thread(void *p)
{
    side *s = (side *)p;
    s->result = ygg_peer_handshake(s->conn, s->secret, s->priority,
        s->password, s->password_length, s->pins, s->pin_count, &s->remote);
    return NULL;
}
static int pair(const iw_crypto *a, const iw_crypto *b,
                const uint8_t *pw_a, size_t len_a,
                const uint8_t *pw_b, size_t len_b,
                const iw_pubkey *pins, size_t pin_count,
                int *res_a, int *res_b, ygg_peer_metadata *remote_a)
{
    iw_conn *ca = NULL, *cb = NULL; iw_thread *ta, *tb; side sa, sb;
    if (iw_conn_pipe(&ca, &cb) != 0) return 0;
    memset(&sa, 0, sizeof sa); memset(&sb, 0, sizeof sb);
    sa.conn = ca; sa.secret = a->privateKey.b; sa.priority = 17;
    sa.password = pw_a; sa.password_length = len_a; sa.pins = pins; sa.pin_count = pin_count;
    sb.conn = cb; sb.secret = b->privateKey.b; sb.priority = 29;
    sb.password = pw_b; sb.password_length = len_b;
    ta = iw_thread_create(handshake_thread, &sa); tb = iw_thread_create(handshake_thread, &sb);
    if (!ta || !tb) {
        ca->ops->close(ca); cb->ops->close(cb);
        if (ta) (void)iw_thread_join(ta);
        if (tb) (void)iw_thread_join(tb);
        ca->ops->destroy(ca); cb->ops->destroy(cb); return 0;
    }
    (void)iw_thread_join(ta); (void)iw_thread_join(tb);
    *res_a = sa.result; *res_b = sb.result;
    if (remote_a) *remote_a = sa.remote;
    ca->ops->destroy(ca); cb->ops->destroy(cb); return 1;
}
static void test_handshake(void)
{
    uint8_t seed_a[32], seed_b[32], packet[256]; size_t n = 0, i;
    iw_crypto a, b; ygg_peer_metadata remote; iw_pubkey pin;
    int ra = 99, rb = 99; const uint8_t pw[] = "peer-secret";
    for (i = 0; i < 32; i++) { seed_a[i] = (uint8_t)i; seed_b[i] = (uint8_t)(255u-i); }
    CHECK("derive key A", iw_crypto_from_seed(&a, seed_a) == 0);
    CHECK("derive key B", iw_crypto_from_seed(&b, seed_b) == 0);
    CHECK("encode metadata", ygg_peer_metadata_encode(a.privateKey.b, 17, pw,
          sizeof pw-1, packet, sizeof packet, &n) == 0);
    CHECK("metadata has v0.5 wire size", n == 123);
    CHECK("metadata preamble and length", memcmp(packet, "meta", 4) == 0 &&
          packet[4] == 0 && packet[5] == 117);
    CHECK("decode metadata", ygg_peer_metadata_decode(packet, n, pw,
          sizeof pw-1, &remote) == 0);
    CHECK("decoded key", memcmp(remote.public_key.b, a.publicKey.b, 32) == 0);
    CHECK("decoded version/priority", remote.major_version == 0 &&
          remote.minor_version == 5 && remote.priority == 17);
    CHECK("wrong password fails", ygg_peer_metadata_decode(packet, n,
          (const uint8_t *)"wrong", 5, &remote) == YGG_PEER_HANDSHAKE_ERR_SIGNATURE);
    CHECK("truncated metadata fails", ygg_peer_metadata_decode(packet, n-1,
          pw, sizeof pw-1, &remote) == YGG_PEER_HANDSHAKE_ERR_MALFORMED);
    packet[n-1] ^= 0x80u;
    CHECK("tampered signature fails", ygg_peer_metadata_decode(packet, n,
          pw, sizeof pw-1, &remote) == YGG_PEER_HANDSHAKE_ERR_SIGNATURE);
    pin = b.publicKey;
    CHECK("pipe handshake setup", pair(&a, &b, pw, sizeof pw-1, pw, sizeof pw-1,
          &pin, 1, &ra, &rb, &remote));
    CHECK("matching handshake accepted", ra == 0 && rb == 0);
    CHECK("pipe receives peer key and priority", remote.priority == 29 &&
          memcmp(remote.public_key.b, b.publicKey.b, 32) == 0);
    pin = a.publicKey;
    CHECK("wrong-pin pipe setup", pair(&a, &b, pw, sizeof pw-1, pw, sizeof pw-1,
          &pin, 1, &ra, &rb, NULL));
    CHECK("wrong pin rejected", ra == YGG_PEER_HANDSHAKE_ERR_PIN && rb == 0);
    CHECK("mismatched-password pipe setup", pair(&a, &b,
          (const uint8_t *)"alpha", 5, (const uint8_t *)"bravo", 5,
          NULL, 0, &ra, &rb, NULL));
    CHECK("password mismatch rejected", ra == YGG_PEER_HANDSHAKE_ERR_SIGNATURE &&
          rb == YGG_PEER_HANDSHAKE_ERR_SIGNATURE);
}
/* D1: every negative handshake case as its own check — corrupted preamble,
 * corrupted length field, corrupted signature, corrupted key field, wrong
 * password, truncated input, empty input, over-long length declaration,
 * wrong protocol version, argument guards. */
static void test_handshake_negatives(void)
{
    uint8_t seed[32], packet[256], scratch[256];
    size_t n = 0, i;
    iw_crypto a; ygg_peer_metadata remote;
    const uint8_t pw[] = "peer-secret";
    const uint8_t *wrong_pw = (const uint8_t *)"not-the-secret";
    for (i = 0; i < 32; i++) seed[i] = (uint8_t)(i + 7);
    CHECK("D1 derive key", iw_crypto_from_seed(&a, seed) == 0);
    CHECK("D1 encode baseline", ygg_peer_metadata_encode(a.privateKey.b, 9,
          pw, sizeof pw - 1, packet, sizeof packet, &n) == 0 && n == 123);
    CHECK("D1 baseline decodes", ygg_peer_metadata_decode(packet, n, pw,
          sizeof pw - 1, &remote) == 0);

    /* corrupted preamble */
    memcpy(scratch, packet, n); scratch[0] ^= 0x01u;
    CHECK("D1 corrupted preamble (meta->neta) rejected",
          ygg_peer_metadata_decode(scratch, n, pw, sizeof pw - 1, &remote)
              == YGG_PEER_HANDSHAKE_ERR_MALFORMED);
    memcpy(scratch, packet, n); scratch[3] ^= 0xFFu;
    CHECK("D1 corrupted preamble last byte rejected",
          ygg_peer_metadata_decode(scratch, n, pw, sizeof pw - 1, &remote)
              == YGG_PEER_HANDSHAKE_ERR_MALFORMED);

    /* corrupted length field */
    memcpy(scratch, packet, n); scratch[5] ^= 0x01u;
    CHECK("D1 corrupted length field rejected",
          ygg_peer_metadata_decode(scratch, n, pw, sizeof pw - 1, &remote)
              == YGG_PEER_HANDSHAKE_ERR_MALFORMED);
    memcpy(scratch, packet, n); scratch[4] = 0xFFu; scratch[5] = 0xFFu;
    CHECK("D1 over-long length declaration rejected",
          ygg_peer_metadata_decode(scratch, n, pw, sizeof pw - 1, &remote)
              == YGG_PEER_HANDSHAKE_ERR_MALFORMED);
    memcpy(scratch, packet, n); scratch[4] = 0; scratch[5] = 0;
    CHECK("D1 zero length field rejected",
          ygg_peer_metadata_decode(scratch, n, pw, sizeof pw - 1, &remote)
              == YGG_PEER_HANDSHAKE_ERR_MALFORMED);

    /* corrupted signature */
    memcpy(scratch, packet, n); scratch[n - 1] ^= 0x01u;
    CHECK("D1 corrupted signature (last byte) rejected",
          ygg_peer_metadata_decode(scratch, n, pw, sizeof pw - 1, &remote)
              == YGG_PEER_HANDSHAKE_ERR_SIGNATURE);
    memcpy(scratch, packet, n); scratch[n - 64] ^= 0x80u;
    CHECK("D1 corrupted signature (first byte) rejected",
          ygg_peer_metadata_decode(scratch, n, pw, sizeof pw - 1, &remote)
              == YGG_PEER_HANDSHAKE_ERR_SIGNATURE);

    /* corrupted key field inside the signed metadata */
    memcpy(scratch, packet, n); scratch[22] ^= 0x01u; /* key value[0] */
    CHECK("D1 corrupted public key field rejected",
          ygg_peer_metadata_decode(scratch, n, pw, sizeof pw - 1, &remote)
              == YGG_PEER_HANDSHAKE_ERR_SIGNATURE);

    /* wrong protocol version: the Go decoder itself does not sign the
     * version TLVs (signature covers blake2b512(publicKey) only), but
     * meta.check() then rejects any version mismatch with "remote node
     * incompatible version". The C decoder reports the same rejection as
     * YGG_PEER_HANDSHAKE_ERR_VERSION. */
    memcpy(scratch, packet, n); scratch[16] ^= 0x01u; /* minor version */
    CHECK("D1 wrong minor version rejected (Go meta.check parity)",
          ygg_peer_metadata_decode(scratch, n, pw, sizeof pw - 1, &remote)
              == YGG_PEER_HANDSHAKE_ERR_VERSION);
    memcpy(scratch, packet, n); scratch[11] ^= 0x01u; /* major version */
    CHECK("D1 wrong major version rejected (Go meta.check parity)",
          ygg_peer_metadata_decode(scratch, n, pw, sizeof pw - 1, &remote)
              == YGG_PEER_HANDSHAKE_ERR_VERSION);

    /* wrong passwords */
    CHECK("D1 wrong password rejected",
          ygg_peer_metadata_decode(packet, n, wrong_pw, 14, &remote)
              == YGG_PEER_HANDSHAKE_ERR_SIGNATURE);
    CHECK("D1 empty password against signed-with-password rejected",
          ygg_peer_metadata_decode(packet, n, NULL, 0, &remote)
              == YGG_PEER_HANDSHAKE_ERR_SIGNATURE);

    /* truncation */
    CHECK("D1 truncated by one byte rejected",
          ygg_peer_metadata_decode(packet, n - 1, pw, sizeof pw - 1, &remote)
              == YGG_PEER_HANDSHAKE_ERR_MALFORMED);
    CHECK("D1 truncated mid-preamble rejected",
          ygg_peer_metadata_decode(packet, 3, pw, sizeof pw - 1, &remote)
              == YGG_PEER_HANDSHAKE_ERR_MALFORMED);
    CHECK("D1 empty input rejected",
          ygg_peer_metadata_decode(packet, 0, pw, sizeof pw - 1, &remote)
              == YGG_PEER_HANDSHAKE_ERR_MALFORMED);

    /* argument guards */
    CHECK("D1 NULL output rejected",
          ygg_peer_metadata_encode(a.privateKey.b, 0, pw, sizeof pw - 1,
                                   NULL, 0, &n) == YGG_PEER_HANDSHAKE_ERR_ARGUMENT);
    CHECK("D1 short output buffer rejected",
          ygg_peer_metadata_encode(a.privateKey.b, 0, pw, sizeof pw - 1,
                                   scratch, 122, &n) == YGG_PEER_HANDSHAKE_ERR_ARGUMENT);
    CHECK("D1 over-long password rejected",
          ygg_peer_metadata_encode(a.privateKey.b, 0, pw, 65, scratch,
                                   sizeof scratch, &n) == YGG_PEER_HANDSHAKE_ERR_ARGUMENT);
    CHECK("D1 NULL metadata out rejected",
          ygg_peer_metadata_decode(packet, n, pw, sizeof pw - 1, NULL)
              == YGG_PEER_HANDSHAKE_ERR_ARGUMENT);

    /* zero-password metadata still verifies against zero password */
    {
        uint8_t zero_packet[256]; size_t zn = 0;
        CHECK("D1 encode with empty password",
              ygg_peer_metadata_encode(a.privateKey.b, 1, NULL, 0, zero_packet,
                                       sizeof zero_packet, &zn) == 0 && zn == 123);
        CHECK("D1 decode with empty password",
              ygg_peer_metadata_decode(zero_packet, zn, NULL, 0, &remote) == 0);
        CHECK("D1 non-empty password against empty-password metadata rejected",
              ygg_peer_metadata_decode(zero_packet, zn, pw, sizeof pw - 1,
                                       &remote) == YGG_PEER_HANDSHAKE_ERR_SIGNATURE);
    }
}

int main(void)
{
    test_blake2b(); test_handshake(); test_handshake_negatives();
    if (failures) { fprintf(stderr, "%u/%u peer-handshake checks failed\n", failures, checks); return 1; }
    printf("%u peer-handshake checks passed\n", checks); return 0;
}
