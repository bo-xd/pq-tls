#define _DEFAULT_SOURCE
#include "mlkem1024.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

/* =========================================================================
 * Utilities: wipe, constant-time compare, randombytes
 * ========================================================================= */

void mlkem_wipe(void *ptr, size_t len) {
    if (ptr && len > 0) {
        explicit_bzero(ptr, len);
    }
}

static uint8_t ct_verify(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t r = 0;
    for (size_t i = 0; i < len; i++) {
        r |= a[i] ^ b[i];
    }
    /* Return 0 if equal, 1 if not equal (constant-time) */
    return (uint8_t)((-(uint32_t)r) >> 31);
}

static void ct_cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b) {
    /* b == 0 -> keep r; b == 1 -> copy x */
    uint8_t mask = (uint8_t)(-(int8_t)b);
    for (size_t i = 0; i < len; i++) {
        r[i] ^= mask & (r[i] ^ x[i]);
    }
}

int mlkem_randombytes(uint8_t *out, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = getrandom(out + off, len - off, 0);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        /* Fallback to /dev/urandom */
        int fd = open("/dev/urandom", O_RDONLY);
        if (fd < 0) {
            return -1;
        }
        while (off < len) {
            ssize_t r = read(fd, out + off, len - off);
            if (r > 0) {
                off += (size_t)r;
            } else if (r < 0 && errno == EINTR) {
                continue;
            } else {
                close(fd);
                return -1;
            }
        }
        close(fd);
        return 0;
    }
    return 0;
}

/* =========================================================================
 * Keccak-f[1600] / FIPS 202 (SHA3-256, SHA3-512, SHAKE128, SHAKE256)
 * ========================================================================= */

#define ROL64(x, n) (((x) << (n)) | ((x) >> (64 - (n))))

static const uint64_t keccak_rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

static const unsigned int keccak_rho[24] = {
    1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
    27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44
};

static const unsigned int keccak_pi[24] = {
    10, 7,  11, 17, 18, 3,  5,  16, 8,  21, 24, 4,
    15, 23, 19, 13, 12, 2,  20, 14, 22, 9,  6,  1
};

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

static void keccakf1600(uint64_t s[25]) {
    uint64_t bc[5];
    for (int round = 0; round < 24; round++) {
        /* Theta */
        for (int i = 0; i < 5; i++) {
            bc[i] = s[i] ^ s[i + 5] ^ s[i + 10] ^ s[i + 15] ^ s[i + 20];
        }
        for (int i = 0; i < 5; i++) {
            uint64_t t = bc[(i + 4) % 5] ^ ROL64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) {
                s[j + i] ^= t;
            }
        }
        /* Rho & Pi */
        uint64_t t = s[1];
        for (int i = 0; i < 24; i++) {
            unsigned int j = keccak_pi[i];
            bc[0] = s[j];
            s[j] = ROL64(t, keccak_rho[i]);
            t = bc[0];
        }
        /* Chi */
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) {
                bc[i] = s[j + i];
            }
            for (int i = 0; i < 5; i++) {
                s[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }
        /* Iota */
        s[0] ^= keccak_rc[round];
    }
}

static void keccak_init(shake_ctx *ctx, size_t rate) {
    memset(ctx->s, 0, sizeof(ctx->s));
    ctx->pos = 0;
    ctx->rate = rate;
}

static void keccak_absorb(shake_ctx *ctx, const uint8_t *in, size_t inlen) {
    while (inlen > 0) {
        size_t take = ctx->rate - ctx->pos;
        if (take > inlen) {
            take = inlen;
        }
        for (size_t i = 0; i < take; i++) {
            size_t idx = ctx->pos + i;
            ctx->s[idx / 8] ^= (uint64_t)in[i] << (8 * (idx % 8));
        }
        ctx->pos += take;
        in += take;
        inlen -= take;
        if (ctx->pos == ctx->rate) {
            keccakf1600(ctx->s);
            ctx->pos = 0;
        }
    }
}

static void keccak_finalize(shake_ctx *ctx, uint8_t dsbyte) {
    ctx->s[ctx->pos / 8] ^= (uint64_t)dsbyte << (8 * (ctx->pos % 8));
    ctx->s[(ctx->rate - 1) / 8] ^= (uint64_t)0x80ULL << (8 * ((ctx->rate - 1) % 8));
    keccakf1600(ctx->s);
    ctx->pos = 0;
}

static void keccak_squeeze(shake_ctx *ctx, uint8_t *out, size_t outlen) {
    while (outlen > 0) {
        if (ctx->pos == ctx->rate) {
            keccakf1600(ctx->s);
            ctx->pos = 0;
        }
        size_t take = ctx->rate - ctx->pos;
        if (take > outlen) {
            take = outlen;
        }
        for (size_t i = 0; i < take; i++) {
            size_t idx = ctx->pos + i;
            out[i] = (uint8_t)(ctx->s[idx / 8] >> (8 * (idx % 8)));
        }
        ctx->pos += take;
        out += take;
        outlen -= take;
    }
}

void shake128_init(shake_ctx *ctx) { keccak_init(ctx, 168); }
void shake128_absorb(shake_ctx *ctx, const uint8_t *in, size_t inlen) { keccak_absorb(ctx, in, inlen); }
void shake128_finalize(shake_ctx *ctx) { keccak_finalize(ctx, 0x1F); }
void shake128_squeeze(shake_ctx *ctx, uint8_t *out, size_t outlen) { keccak_squeeze(ctx, out, outlen); }

void shake256_init(shake_ctx *ctx) { keccak_init(ctx, 136); }
void shake256_absorb(shake_ctx *ctx, const uint8_t *in, size_t inlen) { keccak_absorb(ctx, in, inlen); }
void shake256_finalize(shake_ctx *ctx) { keccak_finalize(ctx, 0x1F); }
void shake256_squeeze(shake_ctx *ctx, uint8_t *out, size_t outlen) { keccak_squeeze(ctx, out, outlen); }

void shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) {
    shake_ctx ctx;
    shake256_init(&ctx);
    shake256_absorb(&ctx, in, inlen);
    shake256_finalize(&ctx);
    shake256_squeeze(&ctx, out, outlen);
    mlkem_wipe(&ctx, sizeof(ctx));
}

void sha3_256(uint8_t out[32], const uint8_t *in, size_t inlen) {
    shake_ctx ctx;
    keccak_init(&ctx, 136);
    keccak_absorb(&ctx, in, inlen);
    keccak_finalize(&ctx, 0x06);
    for (int i = 0; i < 4; i++) {
        store64_le(out + 8 * i, ctx.s[i]);
    }
    mlkem_wipe(&ctx, sizeof(ctx));
}

void sha3_512(uint8_t out[64], const uint8_t *in, size_t inlen) {
    shake_ctx ctx;
    keccak_init(&ctx, 72);
    keccak_absorb(&ctx, in, inlen);
    keccak_finalize(&ctx, 0x06);
    for (int i = 0; i < 8; i++) {
        store64_le(out + 8 * i, ctx.s[i]);
    }
    mlkem_wipe(&ctx, sizeof(ctx));
}

/* =========================================================================
 * Modular Arithmetic & NTT over Z_3329[X]/(X^256 + 1)
 * ========================================================================= */

#define QINV (-3327)
#define MONT_SQ 1353 /* 2^32 mod 3329 */
#define INVNTT_F 512 /* 128^(-1) * 2^16 mod 3329 */

static int16_t montgomery_reduce(int32_t a) {
    int16_t t = (int16_t)((int16_t)a * QINV);
    t = (int16_t)((a - (int32_t)t * MLKEM1024_Q) >> 16);
    return t;
}

static int16_t barrett_reduce(int16_t a) {
    const int16_t v = 20159; /* round(2^26 / 3329) */
    int16_t t = (int16_t)(((int32_t)v * a + (1 << 25)) >> 26);
    t = (int16_t)(t * MLKEM1024_Q);
    return (int16_t)(a - t);
}

static int16_t caddq(int16_t a) {
    a += (a >> 15) & MLKEM1024_Q;
    return a;
}

static int16_t fqmul(int16_t a, int16_t b) {
    return montgomery_reduce((int32_t)a * b);
}

/* FIPS 203 bit-reversed zeta table in Montgomery form: zeta^BitRev7(i) * 2^16 mod 3329 */
static const int16_t zetas[128] = {
    -1044,  -758,  -359, -1517,  1493,  1422,   287,   202,
     -171,   622,  1577,   182,   962, -1202, -1474,  1468,
      573, -1325,   264,   383,  -829,  1458, -1602,  -130,
     -681,  1017,   732,   608, -1542,   411,  -205, -1571,
     1223,   652,  -552,  1015, -1293,  1491,  -282, -1544,
      516,    -8,  -320,  -666, -1618, -1162,   126,  1469,
     -853,   -90,  -271,   830,   107, -1421,  -247,  -951,
     -398,   961, -1508,  -725,   448, -1065,   677, -1275,
    -1103,   430,   555,   843, -1251,   871,  1550,   105,
      422,   587,   177,  -235,  -291,  -460,  1574,  1653,
     -246,   778,  1159,  -147,  -777,  1483,  -602,  1119,
    -1590,   644,  -872,   349,   418,   329,  -156,   -75,
      817,  1097,   603,   610,  1322, -1285, -1465,   384,
    -1215,  -136,  1218, -1335,  -874,   220, -1187, -1659,
    -1185, -1530, -1278,   794, -1510,  -854,  -870,   478,
     -108,  -308,   996,   991,   958, -1460,  1522,  1628
};

static void poly_reduce_caddq(mlkem_poly *p) {
    for (int i = 0; i < MLKEM1024_N; i++) {
        p->coeffs[i] = caddq(barrett_reduce(p->coeffs[i]));
    }
}

void mlkem_poly_ntt(mlkem_poly *p) {
    int k = 1;
    for (int len = 128; len >= 2; len >>= 1) {
        for (int start = 0; start < MLKEM1024_N; start += 2 * len) {
            int16_t zeta = zetas[k++];
            for (int j = start; j < start + len; j++) {
                int16_t t = fqmul(zeta, p->coeffs[j + len]);
                p->coeffs[j + len] = p->coeffs[j] - t;
                p->coeffs[j] = p->coeffs[j] + t;
            }
        }
    }
    poly_reduce_caddq(p);
}

void mlkem_poly_invntt(mlkem_poly *p) {
    int k = 127;
    for (int len = 2; len <= 128; len <<= 1) {
        for (int start = 0; start < MLKEM1024_N; start += 2 * len) {
            int16_t zeta = zetas[k--];
            for (int j = start; j < start + len; j++) {
                int16_t t = p->coeffs[j];
                p->coeffs[j] = barrett_reduce(t + p->coeffs[j + len]);
                p->coeffs[j + len] = p->coeffs[j + len] - t;
                p->coeffs[j + len] = fqmul(zeta, p->coeffs[j + len]);
            }
        }
    }
    for (int j = 0; j < MLKEM1024_N; j++) {
        p->coeffs[j] = caddq(barrett_reduce(fqmul(p->coeffs[j], INVNTT_F)));
    }
}

static void basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta) {
    r[0] = fqmul(a[1], b[1]);
    r[0] = fqmul(r[0], zeta);
    r[0] = (int16_t)(r[0] + fqmul(a[0], b[0]));
    r[1] = fqmul(a[0], b[1]);
    r[1] = (int16_t)(r[1] + fqmul(a[1], b[0]));
}

static void poly_basemul_acc(mlkem_poly *r, const mlkem_polyvec *a, const mlkem_polyvec *b) {
    int16_t acc[MLKEM1024_N];
    memset(acc, 0, sizeof(acc));

    for (int k = 0; k < MLKEM1024_K; k++) {
        for (int i = 0; i < MLKEM1024_N / 4; i++) {
            int16_t t[2];
            int16_t zeta = zetas[64 + i];
            basemul(t, &a->vec[k].coeffs[4 * i], &b->vec[k].coeffs[4 * i], zeta);
            acc[4 * i] = (int16_t)(acc[4 * i] + t[0]);
            acc[4 * i + 1] = (int16_t)(acc[4 * i + 1] + t[1]);

            basemul(t, &a->vec[k].coeffs[4 * i + 2], &b->vec[k].coeffs[4 * i + 2], (int16_t)(-zeta));
            acc[4 * i + 2] = (int16_t)(acc[4 * i + 2] + t[0]);
            acc[4 * i + 3] = (int16_t)(acc[4 * i + 3] + t[1]);
        }
    }
    /* Convert from R^-1 form back to normal form via MONT_SQ (2^32 mod q) */
    for (int i = 0; i < MLKEM1024_N; i++) {
        r->coeffs[i] = caddq(barrett_reduce(fqmul(barrett_reduce(acc[i]), MONT_SQ)));
    }
}

static void poly_add(mlkem_poly *r, const mlkem_poly *a, const mlkem_poly *b) {
    for (int i = 0; i < MLKEM1024_N; i++) {
        r->coeffs[i] = (int16_t)(a->coeffs[i] + b->coeffs[i]);
    }
}

static void poly_sub(mlkem_poly *r, const mlkem_poly *a, const mlkem_poly *b) {
    for (int i = 0; i < MLKEM1024_N; i++) {
        r->coeffs[i] = (int16_t)(a->coeffs[i] - b->coeffs[i]);
    }
}

static void polyvec_ntt(mlkem_polyvec *v) {
    for (int i = 0; i < MLKEM1024_K; i++) {
        mlkem_poly_ntt(&v->vec[i]);
    }
}

static void polyvec_invntt(mlkem_polyvec *v) {
    for (int i = 0; i < MLKEM1024_K; i++) {
        mlkem_poly_invntt(&v->vec[i]);
    }
}

/* =========================================================================
 * FIPS 203 ByteEncode / ByteDecode & Compress / Decompress
 * ========================================================================= */

static uint16_t compress_coeff(int16_t x, int d) {
    uint32_t u = (uint32_t)caddq(barrett_reduce(x));
    uint32_t mask = (1U << d) - 1U;
    return (uint16_t)(((u << d) + (MLKEM1024_Q / 2U)) / MLKEM1024_Q) & mask;
}

static int16_t decompress_coeff(uint16_t y, int d) {
    uint32_t t = (uint32_t)y * MLKEM1024_Q + (1U << (d - 1));
    return (int16_t)(t >> d);
}

static void byte_encode(uint8_t *out, const int16_t *f, int d) {
    uint32_t acc = 0;
    int bits = 0;
    size_t idx = 0;

    for (int i = 0; i < MLKEM1024_N; i++) {
        uint32_t v = (uint32_t)f[i] & ((1U << d) - 1U);
        acc |= v << bits;
        bits += d;
        while (bits >= 8) {
            out[idx++] = (uint8_t)(acc & 0xFFU);
            acc >>= 8;
            bits -= 8;
        }
    }
}

static int byte_decode(int16_t *f, const uint8_t *in, int d, int check_q) {
    uint32_t acc = 0;
    int bits = 0;
    size_t idx = 0;
    uint32_t mask = (1U << d) - 1U;

    for (int i = 0; i < MLKEM1024_N; i++) {
        while (bits < d) {
            acc |= (uint32_t)in[idx++] << bits;
            bits += 8;
        }
        uint32_t v = acc & mask;
        acc >>= d;
        bits -= d;
        if (check_q && v >= MLKEM1024_Q) {
            return -1;
        }
        f[i] = (int16_t)v;
    }
    return 0;
}

static void poly_compress_encode(uint8_t *out, const mlkem_poly *p, int d) {
    int16_t tmp[MLKEM1024_N];
    for (int i = 0; i < MLKEM1024_N; i++) {
        tmp[i] = (int16_t)compress_coeff(p->coeffs[i], d);
    }
    byte_encode(out, tmp, d);
}

static void poly_decode_decompress(mlkem_poly *p, const uint8_t *in, int d) {
    int16_t tmp[MLKEM1024_N];
    byte_decode(tmp, in, d, 0);
    for (int i = 0; i < MLKEM1024_N; i++) {
        p->coeffs[i] = decompress_coeff((uint16_t)tmp[i], d);
    }
}

/* =========================================================================
 * FIPS 203 Sampling: SampleNTT and SamplePolyCBD_2
 * ========================================================================= */

static void sample_ntt(mlkem_poly *a, const uint8_t rho[32], uint8_t j_byte, uint8_t i_byte) {
    shake_ctx ctx;
    uint8_t seed[34];
    memcpy(seed, rho, 32);
    seed[32] = j_byte;
    seed[33] = i_byte;

    shake128_init(&ctx);
    shake128_absorb(&ctx, seed, sizeof(seed));
    shake128_finalize(&ctx);

    int ctr = 0;
    uint8_t buf[3];
    while (ctr < MLKEM1024_N) {
        shake128_squeeze(&ctx, buf, 3);
        uint16_t d1 = (uint16_t)buf[0] | (((uint16_t)buf[1] & 0x0FU) << 8);
        uint16_t d2 = ((uint16_t)buf[1] >> 4) | ((uint16_t)buf[2] << 4);
        if (d1 < MLKEM1024_Q) {
            a->coeffs[ctr++] = (int16_t)d1;
        }
        if (d2 < MLKEM1024_Q && ctr < MLKEM1024_N) {
            a->coeffs[ctr++] = (int16_t)d2;
        }
    }
    mlkem_wipe(&ctx, sizeof(ctx));
}

static void sample_cbd2(mlkem_poly *p, const uint8_t sigma[32], uint8_t nonce) {
    uint8_t in[33];
    uint8_t buf[128]; /* 64 * eta = 128 bytes for eta = 2 */
    memcpy(in, sigma, 32);
    in[32] = nonce;
    shake256(buf, sizeof(buf), in, sizeof(in));

    for (int i = 0; i < MLKEM1024_N / 8; i++) {
        uint32_t t = (uint32_t)buf[4 * i] | ((uint32_t)buf[4 * i + 1] << 8) |
                     ((uint32_t)buf[4 * i + 2] << 16) | ((uint32_t)buf[4 * i + 3] << 24);
        uint32_t d = t & 0x55555555U;
        d += (t >> 1) & 0x55555555U;
        for (int j = 0; j < 8; j++) {
            int16_t a = (int16_t)((d >> (4 * j)) & 0x3U);
            int16_t b = (int16_t)((d >> (4 * j + 2)) & 0x3U);
            p->coeffs[8 * i + j] = (int16_t)(a - b);
        }
    }
    mlkem_wipe(in, sizeof(in));
    mlkem_wipe(buf, sizeof(buf));
}

static void gen_matrix(mlkem_polyvec A[MLKEM1024_K], const uint8_t rho[32], int transposed) {
    for (int i = 0; i < MLKEM1024_K; i++) {
        for (int j = 0; j < MLKEM1024_K; j++) {
            if (transposed) {
                sample_ntt(&A[i].vec[j], rho, (uint8_t)i, (uint8_t)j);
            } else {
                sample_ntt(&A[i].vec[j], rho, (uint8_t)j, (uint8_t)i);
            }
        }
    }
}

/* =========================================================================
 * FIPS 203 K-PKE (KeyGen, Encrypt, Decrypt)
 * ========================================================================= */

static void kpke_keygen(uint8_t ek_pke[MLKEM1024_EK_BYTES],
                        uint8_t dk_pke[1536],
                        const uint8_t d[32]) {
    uint8_t g_in[33];
    uint8_t g_out[64];
    memcpy(g_in, d, 32);
    g_in[32] = MLKEM1024_K;
    sha3_512(g_out, g_in, sizeof(g_in));

    const uint8_t *rho = g_out;
    const uint8_t *sigma = g_out + 32;

    mlkem_polyvec A[MLKEM1024_K];
    mlkem_polyvec s, e, t;
    gen_matrix(A, rho, 0);

    uint8_t nonce = 0;
    for (int i = 0; i < MLKEM1024_K; i++) {
        sample_cbd2(&s.vec[i], sigma, nonce++);
    }
    for (int i = 0; i < MLKEM1024_K; i++) {
        sample_cbd2(&e.vec[i], sigma, nonce++);
    }

    polyvec_ntt(&s);
    polyvec_ntt(&e);

    for (int i = 0; i < MLKEM1024_K; i++) {
        poly_basemul_acc(&t.vec[i], &A[i], &s);
        poly_add(&t.vec[i], &t.vec[i], &e.vec[i]);
        poly_reduce_caddq(&t.vec[i]);
        byte_encode(ek_pke + 384 * i, t.vec[i].coeffs, 12);
        byte_encode(dk_pke + 384 * i, s.vec[i].coeffs, 12);
    }
    memcpy(ek_pke + 1536, rho, 32);

    mlkem_wipe(g_in, sizeof(g_in));
    mlkem_wipe(g_out, sizeof(g_out));
    mlkem_wipe(&s, sizeof(s));
    mlkem_wipe(&e, sizeof(e));
}

static int kpke_encrypt(uint8_t ct[MLKEM1024_CT_BYTES],
                        const uint8_t ek_pke[MLKEM1024_EK_BYTES],
                        const uint8_t m[32],
                        const uint8_t r[32]) {
    mlkem_polyvec t_hat, A_t[MLKEM1024_K], y, e1, u;
    mlkem_poly e2, mu, v;

    for (int i = 0; i < MLKEM1024_K; i++) {
        if (byte_decode(t_hat.vec[i].coeffs, ek_pke + 384 * i, 12, 1) != 0) {
            return -1;
        }
    }
    const uint8_t *rho = ek_pke + 1536;
    gen_matrix(A_t, rho, 1);

    uint8_t nonce = 0;
    for (int i = 0; i < MLKEM1024_K; i++) {
        sample_cbd2(&y.vec[i], r, nonce++);
    }
    for (int i = 0; i < MLKEM1024_K; i++) {
        sample_cbd2(&e1.vec[i], r, nonce++);
    }
    sample_cbd2(&e2, r, nonce);

    polyvec_ntt(&y);

    for (int i = 0; i < MLKEM1024_K; i++) {
        poly_basemul_acc(&u.vec[i], &A_t[i], &y);
    }
    polyvec_invntt(&u);
    for (int i = 0; i < MLKEM1024_K; i++) {
        poly_add(&u.vec[i], &u.vec[i], &e1.vec[i]);
        poly_compress_encode(ct + 352 * i, &u.vec[i], MLKEM1024_DU);
    }

    poly_basemul_acc(&v, &t_hat, &y);
    mlkem_poly_invntt(&v);
    poly_decode_decompress(&mu, m, 1);
    poly_add(&v, &v, &e2);
    poly_add(&v, &v, &mu);
    poly_compress_encode(ct + 1408, &v, MLKEM1024_DV);

    mlkem_wipe(&y, sizeof(y));
    mlkem_wipe(&e1, sizeof(e1));
    mlkem_wipe(&e2, sizeof(e2));
    mlkem_wipe(&mu, sizeof(mu));
    mlkem_wipe(&u, sizeof(u));
    mlkem_wipe(&v, sizeof(v));
    return 0;
}

static void kpke_decrypt(uint8_t m[32],
                         const uint8_t dk_pke[1536],
                         const uint8_t ct[MLKEM1024_CT_BYTES]) {
    mlkem_polyvec u, s_hat;
    mlkem_poly v, su, w;

    for (int i = 0; i < MLKEM1024_K; i++) {
        poly_decode_decompress(&u.vec[i], ct + 352 * i, MLKEM1024_DU);
        byte_decode(s_hat.vec[i].coeffs, dk_pke + 384 * i, 12, 0);
    }
    poly_decode_decompress(&v, ct + 1408, MLKEM1024_DV);

    polyvec_ntt(&u);
    poly_basemul_acc(&su, &s_hat, &u);
    mlkem_poly_invntt(&su);

    poly_sub(&w, &v, &su);
    poly_compress_encode(m, &w, 1);

    mlkem_wipe(&s_hat, sizeof(s_hat));
    mlkem_wipe(&su, sizeof(su));
    mlkem_wipe(&w, sizeof(w));
}

/* =========================================================================
 * FIPS 203 ML-KEM-1024 Public API
 * ========================================================================= */

int mlkem1024_keygen_derand(uint8_t ek[MLKEM1024_EK_BYTES],
                            uint8_t dk[MLKEM1024_DK_BYTES],
                            const uint8_t d[32],
                            const uint8_t z[32]) {
    if (!ek || !dk || !d || !z) {
        return -1;
    }
    kpke_keygen(ek, dk, d);
    memcpy(dk + 1536, ek, MLKEM1024_EK_BYTES);
    sha3_256(dk + 1536 + MLKEM1024_EK_BYTES, ek, MLKEM1024_EK_BYTES);
    memcpy(dk + 1536 + MLKEM1024_EK_BYTES + 32, z, 32);
    return 0;
}

int mlkem1024_keygen(uint8_t ek[MLKEM1024_EK_BYTES],
                     uint8_t dk[MLKEM1024_DK_BYTES]) {
    uint8_t d[32], z[32];
    if (mlkem_randombytes(d, sizeof(d)) != 0 ||
        mlkem_randombytes(z, sizeof(z)) != 0) {
        mlkem_wipe(d, sizeof(d));
        mlkem_wipe(z, sizeof(z));
        return -1;
    }
    int rc = mlkem1024_keygen_derand(ek, dk, d, z);
    mlkem_wipe(d, sizeof(d));
    mlkem_wipe(z, sizeof(z));
    return rc;
}

int mlkem1024_encaps_derand(const uint8_t ek[MLKEM1024_EK_BYTES],
                            size_t ek_len,
                            uint8_t ct[MLKEM1024_CT_BYTES],
                            uint8_t ss[MLKEM1024_SS_BYTES],
                            const uint8_t m[32]) {
    if (!ek || !ct || !ss || !m || ek_len != MLKEM1024_EK_BYTES) {
        return -1;
    }
    uint8_t g_in[64];
    uint8_t g_out[64];
    memcpy(g_in, m, 32);
    sha3_256(g_in + 32, ek, MLKEM1024_EK_BYTES);
    sha3_512(g_out, g_in, sizeof(g_in));

    if (kpke_encrypt(ct, ek, m, g_out + 32) != 0) {
        mlkem_wipe(g_in, sizeof(g_in));
        mlkem_wipe(g_out, sizeof(g_out));
        return -1;
    }
    memcpy(ss, g_out, MLKEM1024_SS_BYTES);
    mlkem_wipe(g_in, sizeof(g_in));
    mlkem_wipe(g_out, sizeof(g_out));
    return 0;
}

int mlkem1024_encaps(const uint8_t ek[MLKEM1024_EK_BYTES],
                     size_t ek_len,
                     uint8_t ct[MLKEM1024_CT_BYTES],
                     uint8_t ss[MLKEM1024_SS_BYTES]) {
    uint8_t m[32];
    if (mlkem_randombytes(m, sizeof(m)) != 0) {
        mlkem_wipe(m, sizeof(m));
        return -1;
    }
    int rc = mlkem1024_encaps_derand(ek, ek_len, ct, ss, m);
    mlkem_wipe(m, sizeof(m));
    return rc;
}

int mlkem1024_decaps(const uint8_t dk[MLKEM1024_DK_BYTES],
                     size_t dk_len,
                     const uint8_t ct[MLKEM1024_CT_BYTES],
                     size_t ct_len,
                     uint8_t ss[MLKEM1024_SS_BYTES]) {
    if (!dk || !ct || !ss ||
        dk_len != MLKEM1024_DK_BYTES ||
        ct_len != MLKEM1024_CT_BYTES) {
        return -1;
    }

    const uint8_t *dk_pke = dk;
    const uint8_t *ek_pke = dk + 1536;
    const uint8_t *h = dk + 1536 + MLKEM1024_EK_BYTES;
    const uint8_t *z = dk + 1536 + MLKEM1024_EK_BYTES + 32;

    /* FIPS 203 decapsulation input check: H(ek_pke) == h */
    uint8_t h_check[32];
    sha3_256(h_check, ek_pke, MLKEM1024_EK_BYTES);
    if (ct_verify(h_check, h, 32) != 0) {
        mlkem_wipe(h_check, sizeof(h_check));
        return -1;
    }
    mlkem_wipe(h_check, sizeof(h_check));

    uint8_t m_prime[32];
    uint8_t g_in[64];
    uint8_t g_out[64];
    uint8_t k_bar[32];
    uint8_t j_in[32 + MLKEM1024_CT_BYTES];
    uint8_t ct_prime[MLKEM1024_CT_BYTES];

    kpke_decrypt(m_prime, dk_pke, ct);

    memcpy(g_in, m_prime, 32);
    memcpy(g_in + 32, h, 32);
    sha3_512(g_out, g_in, sizeof(g_in));

    memcpy(j_in, z, 32);
    memcpy(j_in + 32, ct, MLKEM1024_CT_BYTES);
    shake256(k_bar, sizeof(k_bar), j_in, sizeof(j_in));

    int enc_rc = kpke_encrypt(ct_prime, ek_pke, m_prime, g_out + 32);
    uint8_t fail = (enc_rc != 0) ? 1 : ct_verify(ct, ct_prime, MLKEM1024_CT_BYTES);

    memcpy(ss, g_out, MLKEM1024_SS_BYTES);
    ct_cmov(ss, k_bar, MLKEM1024_SS_BYTES, fail);

    mlkem_wipe(m_prime, sizeof(m_prime));
    mlkem_wipe(g_in, sizeof(g_in));
    mlkem_wipe(g_out, sizeof(g_out));
    mlkem_wipe(k_bar, sizeof(k_bar));
    mlkem_wipe(j_in, sizeof(j_in));
    mlkem_wipe(ct_prime, sizeof(ct_prime));
    return 0;
}
