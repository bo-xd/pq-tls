#define _DEFAULT_SOURCE
#include "pq_tls.h"
#include "mlkem1024.h"

#include <errno.h>
#include <string.h>
#include <unistd.h>

/* =========================================================================
 * Endianness & Socket I/O Helpers
 * ========================================================================= */

static uint32_t load32_le(const uint8_t *p) {
    return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void store32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void store64_le(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
    p[4] = (uint8_t)(v >> 32);
    p[5] = (uint8_t)(v >> 40);
    p[6] = (uint8_t)(v >> 48);
    p[7] = (uint8_t)(v >> 56);
}

static uint32_t load32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | ((uint32_t)p[3]);
}

static void store32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint16_t load16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static void store16_be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static int write_exact(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n > 0) {
            off += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return -1;
        }
    }
    return 0;
}

static int read_exact(int fd, uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, buf + off, len - off);
        if (n > 0) {
            off += (size_t)n;
        } else if (n == 0) {
            return -1; /* EOF */
        } else if (errno == EINTR) {
            continue;
        } else {
            return -1;
        }
    }
    return 0;
}

/* =========================================================================
 * RFC 8439 ChaCha20
 * ========================================================================= */

#define ROTL32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

#define QUARTERROUND(a, b, c, d) \
    do {                         \
        a += b; d ^= a; d = ROTL32(d, 16); \
        c += d; b ^= c; b = ROTL32(b, 12); \
        a += b; d ^= a; d = ROTL32(d, 8);  \
        c += d; b ^= c; b = ROTL32(b, 7);  \
    } while (0)

static void chacha20_block(uint8_t out[64],
                           const uint8_t key[32],
                           uint32_t counter,
                           const uint8_t nonce[12]) {
    uint32_t state[16];
    uint32_t x[16];

    state[0] = 0x61707865U; /* "expa" */
    state[1] = 0x3320646eU; /* "nd 3" */
    state[2] = 0x79622d32U; /* "2-by" */
    state[3] = 0x6b206574U; /* "te k" */
    for (int i = 0; i < 8; i++) {
        state[4 + i] = load32_le(key + 4 * i);
    }
    state[12] = counter;
    state[13] = load32_le(nonce + 0);
    state[14] = load32_le(nonce + 4);
    state[15] = load32_le(nonce + 8);

    memcpy(x, state, sizeof(x));
    for (int i = 0; i < 10; i++) {
        QUARTERROUND(x[0], x[4], x[8], x[12]);
        QUARTERROUND(x[1], x[5], x[9], x[13]);
        QUARTERROUND(x[2], x[6], x[10], x[14]);
        QUARTERROUND(x[3], x[7], x[11], x[15]);
        QUARTERROUND(x[0], x[5], x[10], x[15]);
        QUARTERROUND(x[1], x[6], x[11], x[12]);
        QUARTERROUND(x[2], x[7], x[8], x[13]);
        QUARTERROUND(x[3], x[4], x[9], x[14]);
    }
    for (int i = 0; i < 16; i++) {
        store32_le(out + 4 * i, x[i] + state[i]);
    }
    mlkem_wipe(state, sizeof(state));
    mlkem_wipe(x, sizeof(x));
}

static void chacha20_xor(uint8_t *out,
                         const uint8_t *in,
                         size_t len,
                         const uint8_t key[32],
                         uint32_t counter,
                         const uint8_t nonce[12]) {
    uint8_t block[64];
    size_t off = 0;
    while (off < len) {
        chacha20_block(block, key, counter++, nonce);
        size_t take = len - off;
        if (take > 64) {
            take = 64;
        }
        for (size_t i = 0; i < take; i++) {
            out[off + i] = in[off + i] ^ block[i];
        }
        off += take;
    }
    mlkem_wipe(block, sizeof(block));
}

/* =========================================================================
 * RFC 8439 Poly1305 (5x26-bit limbs, pure ISO C17)
 * ========================================================================= */

typedef struct {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
    uint8_t buf[16];
    size_t leftover;
} poly1305_ctx;

static void poly1305_init(poly1305_ctx *ctx, const uint8_t key[32]) {
    uint8_t rk[16];
    memcpy(rk, key, 16);
    rk[3] &= 15;
    rk[7] &= 15;
    rk[11] &= 15;
    rk[15] &= 15;
    rk[4] &= 252;
    rk[8] &= 252;
    rk[12] &= 252;

    ctx->r[0] = load32_le(rk + 0) & 0x3ffffffU;
    ctx->r[1] = (load32_le(rk + 3) >> 2) & 0x3ffffffU;
    ctx->r[2] = (load32_le(rk + 6) >> 4) & 0x3ffffffU;
    ctx->r[3] = (load32_le(rk + 9) >> 6) & 0x3ffffffU;
    ctx->r[4] = load32_le(rk + 12) >> 8;

    memset(ctx->h, 0, sizeof(ctx->h));
    for (int i = 0; i < 4; i++) {
        ctx->pad[i] = load32_le(key + 16 + 4 * i);
    }
    ctx->leftover = 0;
    mlkem_wipe(rk, sizeof(rk));
}

static void poly1305_block(poly1305_ctx *ctx, const uint8_t block[16], uint32_t hibit) {
    uint32_t r0 = ctx->r[0], r1 = ctx->r[1], r2 = ctx->r[2], r3 = ctx->r[3], r4 = ctx->r[4];
    uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;

    uint32_t h0 = ctx->h[0] + (load32_le(block + 0) & 0x3ffffffU);
    uint32_t h1 = ctx->h[1] + ((load32_le(block + 3) >> 2) & 0x3ffffffU);
    uint32_t h2 = ctx->h[2] + ((load32_le(block + 6) >> 4) & 0x3ffffffU);
    uint32_t h3 = ctx->h[3] + ((load32_le(block + 9) >> 6) & 0x3ffffffU);
    uint32_t h4 = ctx->h[4] + ((load32_le(block + 12) >> 8) | hibit);

    uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
    uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
    uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
    uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
    uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

    uint32_t c;
    c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffffU;
    d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffffU;
    d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffffU;
    d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffffU;
    d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffffU;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffffU;
    h1 += c;

    ctx->h[0] = h0;
    ctx->h[1] = h1;
    ctx->h[2] = h2;
    ctx->h[3] = h3;
    ctx->h[4] = h4;
}

static void poly1305_update(poly1305_ctx *ctx, const uint8_t *in, size_t len) {
    if (ctx->leftover > 0) {
        size_t want = 16 - ctx->leftover;
        if (want > len) {
            want = len;
        }
        memcpy(ctx->buf + ctx->leftover, in, want);
        ctx->leftover += want;
        in += want;
        len -= want;
        if (ctx->leftover == 16) {
            poly1305_block(ctx, ctx->buf, 1U << 24);
            ctx->leftover = 0;
        }
    }
    while (len >= 16) {
        poly1305_block(ctx, in, 1U << 24);
        in += 16;
        len -= 16;
    }
    if (len > 0) {
        memcpy(ctx->buf, in, len);
        ctx->leftover = len;
    }
}

static void poly1305_finish(poly1305_ctx *ctx, uint8_t tag[16]) {
    if (ctx->leftover > 0) {
        ctx->buf[ctx->leftover] = 1;
        for (size_t i = ctx->leftover + 1; i < 16; i++) {
            ctx->buf[i] = 0;
        }
        poly1305_block(ctx, ctx->buf, 0);
    }

    uint32_t h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2], h3 = ctx->h[3], h4 = ctx->h[4];
    uint32_t c;
    c = h1 >> 26; h1 &= 0x3ffffffU; h2 += c;
    c = h2 >> 26; h2 &= 0x3ffffffU; h3 += c;
    c = h3 >> 26; h3 &= 0x3ffffffU; h4 += c;
    c = h4 >> 26; h4 &= 0x3ffffffU; h0 += c * 5;
    c = h0 >> 26; h0 &= 0x3ffffffU; h1 += c;

    uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffffU;
    uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffffU;
    uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffffU;
    uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffffU;
    uint32_t g4 = h4 + c - (1U << 26);

    uint32_t mask = (g4 >> 31) - 1U;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    h0 = (h0) | (h1 << 26);
    h1 = (h1 >> 6) | (h2 << 20);
    h2 = (h2 >> 12) | (h3 << 14);
    h3 = (h3 >> 18) | (h4 << 8);

    uint64_t f;
    f = (uint64_t)h0 + ctx->pad[0]; h0 = (uint32_t)f;
    f = (uint64_t)h1 + ctx->pad[1] + (f >> 32); h1 = (uint32_t)f;
    f = (uint64_t)h2 + ctx->pad[2] + (f >> 32); h2 = (uint32_t)f;
    f = (uint64_t)h3 + ctx->pad[3] + (f >> 32); h3 = (uint32_t)f;

    store32_le(tag + 0, h0);
    store32_le(tag + 4, h1);
    store32_le(tag + 8, h2);
    store32_le(tag + 12, h3);

    mlkem_wipe(ctx, sizeof(*ctx));
}

static void poly1305_aead_tag(uint8_t tag[16],
                              const uint8_t key[32],
                              const uint8_t nonce[12],
                              const uint8_t *aad,
                              size_t aad_len,
                              const uint8_t *ct,
                              size_t ct_len) {
    static const uint8_t zeros[16] = {0};
    uint8_t otk[64];
    chacha20_block(otk, key, 0, nonce);

    poly1305_ctx ctx;
    poly1305_init(&ctx, otk);
    if (aad_len > 0) {
        poly1305_update(&ctx, aad, aad_len);
        size_t rem = aad_len % 16;
        if (rem != 0) {
            poly1305_update(&ctx, zeros, 16 - rem);
        }
    }
    if (ct_len > 0) {
        poly1305_update(&ctx, ct, ct_len);
        size_t rem = ct_len % 16;
        if (rem != 0) {
            poly1305_update(&ctx, zeros, 16 - rem);
        }
    }
    uint8_t lens[16];
    store64_le(lens, (uint64_t)aad_len);
    store64_le(lens + 8, (uint64_t)ct_len);
    poly1305_update(&ctx, lens, 16);
    poly1305_finish(&ctx, tag);

    mlkem_wipe(otk, sizeof(otk));
}

void chacha20_poly1305_encrypt(uint8_t *ct,
                               uint8_t tag[PQ_TLS_TAG_BYTES],
                               const uint8_t key[PQ_TLS_KEY_BYTES],
                               const uint8_t nonce[PQ_TLS_IV_BYTES],
                               const uint8_t *aad,
                               size_t aad_len,
                               const uint8_t *pt,
                               size_t pt_len) {
    if (pt_len > 0) {
        chacha20_xor(ct, pt, pt_len, key, 1, nonce);
    }
    poly1305_aead_tag(tag, key, nonce, aad, aad_len, ct, pt_len);
}

int chacha20_poly1305_decrypt(uint8_t *pt,
                              const uint8_t key[PQ_TLS_KEY_BYTES],
                              const uint8_t nonce[PQ_TLS_IV_BYTES],
                              const uint8_t *aad,
                              size_t aad_len,
                              const uint8_t *ct,
                              size_t ct_len,
                              const uint8_t tag[PQ_TLS_TAG_BYTES]) {
    uint8_t expected[PQ_TLS_TAG_BYTES];
    poly1305_aead_tag(expected, key, nonce, aad, aad_len, ct, ct_len);

    uint8_t diff = 0;
    for (size_t i = 0; i < PQ_TLS_TAG_BYTES; i++) {
        diff |= expected[i] ^ tag[i];
    }
    mlkem_wipe(expected, sizeof(expected));
    if (diff != 0) {
        if (pt && ct_len > 0) {
            mlkem_wipe(pt, ct_len);
        }
        return -1;
    }
    if (ct_len > 0) {
        chacha20_xor(pt, ct, ct_len, key, 1, nonce);
    }
    return 0;
}

/* =========================================================================
 * Key Schedule & 2-Step Post-Quantum Handshake
 * ========================================================================= */

static void derive_session_keys(pq_tls_session *sess,
                                const uint8_t ss[MLKEM1024_SS_BYTES],
                                const uint8_t ek[MLKEM1024_EK_BYTES],
                                const uint8_t ct[MLKEM1024_CT_BYTES]) {
    uint8_t transcript[MLKEM1024_EK_BYTES + MLKEM1024_CT_BYTES];
    uint8_t thash[32];
    uint8_t kdf_in[MLKEM1024_SS_BYTES + 32];
    uint8_t key_block[2 * PQ_TLS_KEY_BYTES + 2 * PQ_TLS_IV_BYTES];

    memcpy(transcript, ek, MLKEM1024_EK_BYTES);
    memcpy(transcript + MLKEM1024_EK_BYTES, ct, MLKEM1024_CT_BYTES);
    sha3_256(thash, transcript, sizeof(transcript));

    memcpy(kdf_in, ss, MLKEM1024_SS_BYTES);
    memcpy(kdf_in + MLKEM1024_SS_BYTES, thash, 32);
    shake256(key_block, sizeof(key_block), kdf_in, sizeof(kdf_in));

    memcpy(sess->client_write_key, key_block, PQ_TLS_KEY_BYTES);
    memcpy(sess->server_write_key, key_block + PQ_TLS_KEY_BYTES, PQ_TLS_KEY_BYTES);
    memcpy(sess->client_write_iv, key_block + 2 * PQ_TLS_KEY_BYTES, PQ_TLS_IV_BYTES);
    memcpy(sess->server_write_iv, key_block + 2 * PQ_TLS_KEY_BYTES + PQ_TLS_IV_BYTES, PQ_TLS_IV_BYTES);
    sess->send_seq = 0;
    sess->recv_seq = 0;

    mlkem_wipe(transcript, sizeof(transcript));
    mlkem_wipe(thash, sizeof(thash));
    mlkem_wipe(kdf_in, sizeof(kdf_in));
    mlkem_wipe(key_block, sizeof(key_block));
}

static int send_hs_frame(int fd, const uint8_t *data, uint32_t len) {
    uint8_t hdr[4];
    store32_be(hdr, len);
    if (write_exact(fd, hdr, sizeof(hdr)) != 0) {
        return -1;
    }
    return write_exact(fd, data, len);
}

static int recv_hs_frame(int fd, uint8_t *data, uint32_t expected_len) {
    uint8_t hdr[4];
    if (read_exact(fd, hdr, sizeof(hdr)) != 0) {
        return -1;
    }
    uint32_t len = load32_be(hdr);
    if (len != expected_len) {
        return -1;
    }
    return read_exact(fd, data, len);
}

int pq_tls_handshake_client(pq_tls_session *sess, int fd) {
    if (!sess || fd < 0) {
        return -1;
    }
    memset(sess, 0, sizeof(*sess));
    sess->is_server = 0;
    sess->fd = fd;

    uint8_t ek[MLKEM1024_EK_BYTES];
    uint8_t dk[MLKEM1024_DK_BYTES];
    uint8_t ct[MLKEM1024_CT_BYTES];
    uint8_t ss[MLKEM1024_SS_BYTES];
    int rc = -1;

    if (mlkem1024_keygen(ek, dk) != 0) {
        goto cleanup;
    }
    /* Step 1: ClientHello (1,568-byte ML-KEM-1024 encapsulation key) */
    if (send_hs_frame(fd, ek, MLKEM1024_EK_BYTES) != 0) {
        goto cleanup;
    }
    /* Step 2: ServerHello (1,568-byte ML-KEM-1024 ciphertext) */
    if (recv_hs_frame(fd, ct, MLKEM1024_CT_BYTES) != 0) {
        goto cleanup;
    }
    if (mlkem1024_decaps(dk, sizeof(dk), ct, sizeof(ct), ss) != 0) {
        goto cleanup;
    }
    derive_session_keys(sess, ss, ek, ct);
    rc = 0;

cleanup:
    mlkem_wipe(ek, sizeof(ek));
    mlkem_wipe(dk, sizeof(dk));
    mlkem_wipe(ct, sizeof(ct));
    mlkem_wipe(ss, sizeof(ss));
    return rc;
}

int pq_tls_handshake_server(pq_tls_session *sess, int fd) {
    if (!sess || fd < 0) {
        return -1;
    }
    memset(sess, 0, sizeof(*sess));
    sess->is_server = 1;
    sess->fd = fd;

    uint8_t ek[MLKEM1024_EK_BYTES];
    uint8_t ct[MLKEM1024_CT_BYTES];
    uint8_t ss[MLKEM1024_SS_BYTES];
    int rc = -1;

    /* Step 1: Receive ClientHello (1,568-byte encapsulation key) */
    if (recv_hs_frame(fd, ek, MLKEM1024_EK_BYTES) != 0) {
        goto cleanup;
    }
    if (mlkem1024_encaps(ek, sizeof(ek), ct, ss) != 0) {
        goto cleanup;
    }
    /* Step 2: Send ServerHello (1,568-byte ciphertext) */
    if (send_hs_frame(fd, ct, MLKEM1024_CT_BYTES) != 0) {
        goto cleanup;
    }
    derive_session_keys(sess, ss, ek, ct);
    rc = 0;

cleanup:
    mlkem_wipe(ek, sizeof(ek));
    mlkem_wipe(ct, sizeof(ct));
    mlkem_wipe(ss, sizeof(ss));
    return rc;
}

/* =========================================================================
 * Encrypted Record Layer
 * ========================================================================= */

static void make_nonce(uint8_t nonce[PQ_TLS_IV_BYTES],
                       const uint8_t base_iv[PQ_TLS_IV_BYTES],
                       uint64_t seq) {
    memcpy(nonce, base_iv, PQ_TLS_IV_BYTES);
    for (int i = 0; i < 8; i++) {
        nonce[4 + i] ^= (uint8_t)(seq >> (56 - 8 * i));
    }
}

int pq_tls_send_record(pq_tls_session *sess,
                       uint8_t type,
                       const uint8_t *pt,
                       size_t pt_len) {
    if (!sess || sess->fd < 0 || pt_len > PQ_TLS_MAX_PLAINTEXT || sess->send_seq == UINT64_MAX) {
        return -1;
    }
    if (pt_len > 0 && !pt) {
        return -1;
    }

    uint16_t payload_len = (uint16_t)(pt_len + PQ_TLS_TAG_BYTES);
    uint8_t frame[3 + PQ_TLS_MAX_PLAINTEXT + PQ_TLS_TAG_BYTES];
    frame[0] = type;
    store16_be(frame + 1, payload_len);

    const uint8_t *key = sess->is_server ? sess->server_write_key : sess->client_write_key;
    const uint8_t *iv = sess->is_server ? sess->server_write_iv : sess->client_write_iv;
    uint8_t nonce[PQ_TLS_IV_BYTES];
    make_nonce(nonce, iv, sess->send_seq);

    chacha20_poly1305_encrypt(frame + 3, frame + 3 + pt_len,
                              key, nonce, frame, 3, pt, pt_len);

    sess->send_seq++;
    int rc = write_exact(sess->fd, frame, 3U + payload_len);
    mlkem_wipe(nonce, sizeof(nonce));
    mlkem_wipe(frame, 3U + payload_len);
    return rc;
}

int pq_tls_recv_record(pq_tls_session *sess,
                       uint8_t *type_out,
                       uint8_t *pt_out,
                       size_t pt_cap,
                       size_t *pt_len_out) {
    if (!sess || sess->fd < 0 || !type_out || !pt_len_out || sess->recv_seq == UINT64_MAX) {
        return -1;
    }

    uint8_t hdr[3];
    if (read_exact(sess->fd, hdr, sizeof(hdr)) != 0) {
        return -1;
    }
    uint16_t payload_len = load16_be(hdr + 1);
    if (payload_len < PQ_TLS_TAG_BYTES ||
        payload_len > PQ_TLS_MAX_PLAINTEXT + PQ_TLS_TAG_BYTES) {
        return -1;
    }

    size_t ct_len = (size_t)payload_len - PQ_TLS_TAG_BYTES;
    if (ct_len > pt_cap) {
        return -1;
    }

    uint8_t payload[PQ_TLS_MAX_PLAINTEXT + PQ_TLS_TAG_BYTES];
    if (read_exact(sess->fd, payload, payload_len) != 0) {
        mlkem_wipe(payload, sizeof(payload));
        return -1;
    }

    const uint8_t *key = sess->is_server ? sess->client_write_key : sess->server_write_key;
    const uint8_t *iv = sess->is_server ? sess->client_write_iv : sess->server_write_iv;
    uint8_t nonce[PQ_TLS_IV_BYTES];
    make_nonce(nonce, iv, sess->recv_seq);

    int rc = chacha20_poly1305_decrypt(pt_out, key, nonce, hdr, sizeof(hdr),
                                       payload, ct_len, payload + ct_len);
    mlkem_wipe(nonce, sizeof(nonce));
    mlkem_wipe(payload, payload_len);

    if (rc != 0) {
        return -1;
    }
    sess->recv_seq++;
    *type_out = hdr[0];
    *pt_len_out = ct_len;
    return 0;
}

void pq_tls_session_wipe(pq_tls_session *sess) {
    if (sess) {
        mlkem_wipe(sess, sizeof(*sess));
        sess->fd = -1;
    }
}
