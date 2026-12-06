#ifndef MLKEM1024_H
#define MLKEM1024_H

#include <stddef.h>
#include <stdint.h>

#define MLKEM1024_N 256
#define MLKEM1024_K 4
#define MLKEM1024_Q 3329
#define MLKEM1024_ETA1 2
#define MLKEM1024_ETA2 2
#define MLKEM1024_DU 11
#define MLKEM1024_DV 5

#define MLKEM1024_EK_BYTES 1568
#define MLKEM1024_DK_BYTES 3168
#define MLKEM1024_CT_BYTES 1568
#define MLKEM1024_SS_BYTES 32
#define MLKEM1024_SYM_BYTES 32

typedef struct {
    int16_t coeffs[MLKEM1024_N];
} mlkem_poly;

typedef struct {
    mlkem_poly vec[MLKEM1024_K];
} mlkem_polyvec;

/* Keccak / SHA-3 / SHAKE primitives (FIPS 202) */
typedef struct {
    uint64_t s[25];
    size_t pos;
    size_t rate;
} shake_ctx;

void sha3_256(uint8_t out[32], const uint8_t *in, size_t inlen);
void sha3_512(uint8_t out[64], const uint8_t *in, size_t inlen);

void shake128_init(shake_ctx *ctx);
void shake128_absorb(shake_ctx *ctx, const uint8_t *in, size_t inlen);
void shake128_finalize(shake_ctx *ctx);
void shake128_squeeze(shake_ctx *ctx, uint8_t *out, size_t outlen);

void shake256_init(shake_ctx *ctx);
void shake256_absorb(shake_ctx *ctx, const uint8_t *in, size_t inlen);
void shake256_finalize(shake_ctx *ctx);
void shake256_squeeze(shake_ctx *ctx, uint8_t *out, size_t outlen);
void shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);

/* CSPRNG via getrandom() with /dev/urandom fallback */
int mlkem_randombytes(uint8_t *out, size_t len);

/* Constant-time wipe */
void mlkem_wipe(void *ptr, size_t len);

/* NTT / INVNTT over Z_3329[X]/(X^256 + 1) */
void mlkem_poly_ntt(mlkem_poly *p);
void mlkem_poly_invntt(mlkem_poly *p);

/* FIPS 203 ML-KEM-1024 API (returns 0 on success, -1 on validation error) */
int mlkem1024_keygen(uint8_t ek[MLKEM1024_EK_BYTES],
                     uint8_t dk[MLKEM1024_DK_BYTES]);

int mlkem1024_encaps(const uint8_t ek[MLKEM1024_EK_BYTES],
                     size_t ek_len,
                     uint8_t ct[MLKEM1024_CT_BYTES],
                     uint8_t ss[MLKEM1024_SS_BYTES]);

int mlkem1024_decaps(const uint8_t dk[MLKEM1024_DK_BYTES],
                     size_t dk_len,
                     const uint8_t ct[MLKEM1024_CT_BYTES],
                     size_t ct_len,
                     uint8_t ss[MLKEM1024_SS_BYTES]);

/* Deterministic variants for KAT / testing */
int mlkem1024_keygen_derand(uint8_t ek[MLKEM1024_EK_BYTES],
                            uint8_t dk[MLKEM1024_DK_BYTES],
                            const uint8_t d[32],
                            const uint8_t z[32]);

int mlkem1024_encaps_derand(const uint8_t ek[MLKEM1024_EK_BYTES],
                            size_t ek_len,
                            uint8_t ct[MLKEM1024_CT_BYTES],
                            uint8_t ss[MLKEM1024_SS_BYTES],
                            const uint8_t m[32]);

#endif /* MLKEM1024_H */
