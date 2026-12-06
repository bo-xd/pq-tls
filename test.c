#define _DEFAULT_SOURCE
#include "mlkem1024.h"
#include "pq_tls.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void assert_eq(const char *name, const uint8_t *got, const uint8_t *exp, size_t len) {
    if (memcmp(got, exp, len) != 0) {
        fprintf(stderr, "FAIL: %s\n  got: ", name);
        for (size_t i = 0; i < len; i++) fprintf(stderr, "%02x", got[i]);
        fprintf(stderr, "\n  exp: ");
        for (size_t i = 0; i < len; i++) fprintf(stderr, "%02x", exp[i]);
        fprintf(stderr, "\n");
        exit(1);
    }
}

static void test_keccak(void) {
    uint8_t out64[64];

    /* NIST FIPS 202 empty-string KATs */
    static const uint8_t sha3_256_empty[32] = {
        0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66,
        0x51, 0xc1, 0x47, 0x56, 0xa0, 0x61, 0xd6, 0x62,
        0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa,
        0x82, 0xd8, 0x0a, 0x4b, 0x80, 0xf8, 0x43, 0x4a
    };
    sha3_256(out64, (const uint8_t *)"", 0);
    assert_eq("SHA3-256(\"\")", out64, sha3_256_empty, 32);

    static const uint8_t sha3_512_empty[64] = {
        0xa6, 0x9f, 0x73, 0xcc, 0xa2, 0x3a, 0x9a, 0xc5,
        0xc8, 0xb5, 0x67, 0xdc, 0x18, 0x5a, 0x75, 0x6e,
        0x97, 0xc9, 0x82, 0x16, 0x4f, 0xe2, 0x58, 0x59,
        0xe0, 0xd1, 0xdc, 0xc1, 0x47, 0x5c, 0x80, 0xa6,
        0x15, 0xb2, 0x12, 0x3a, 0xf1, 0xf5, 0xf9, 0x4c,
        0x11, 0xe3, 0xe9, 0x40, 0x2c, 0x3a, 0xc5, 0x58,
        0xf5, 0x00, 0x19, 0x9d, 0x95, 0xb6, 0xd3, 0xe3,
        0x01, 0x75, 0x85, 0x86, 0x28, 0x1d, 0xcd, 0x26
    };
    sha3_512(out64, (const uint8_t *)"", 0);
    assert_eq("SHA3-512(\"\")", out64, sha3_512_empty, 64);

    static const uint8_t shake128_empty[32] = {
        0x7f, 0x9c, 0x2b, 0xa4, 0xe8, 0x8f, 0x82, 0x7d,
        0x61, 0x60, 0x45, 0x50, 0x76, 0x05, 0x85, 0x3e,
        0xd7, 0x3b, 0x80, 0x93, 0xf6, 0xef, 0xbc, 0x88,
        0xeb, 0x1a, 0x6e, 0xac, 0xfa, 0x66, 0xef, 0x26
    };
    shake_ctx sctx;
    shake128_init(&sctx);
    shake128_absorb(&sctx, (const uint8_t *)"", 0);
    shake128_finalize(&sctx);
    shake128_squeeze(&sctx, out64, 32);
    assert_eq("SHAKE128(\"\")", out64, shake128_empty, 32);

    static const uint8_t shake256_empty[32] = {
        0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13,
        0x23, 0x3b, 0x3f, 0xeb, 0x74, 0x3e, 0xeb, 0x24,
        0x3f, 0xcd, 0x52, 0xea, 0x62, 0xb8, 0x1b, 0x82,
        0xb5, 0x0c, 0x27, 0x64, 0x6e, 0xd5, 0x76, 0x2f
    };
    shake256(out64, 32, (const uint8_t *)"", 0);
    assert_eq("SHAKE256(\"\")", out64, shake256_empty, 32);

    printf("PASS: Keccak / SHA3-256 / SHA3-512 / SHAKE128 / SHAKE256\n");
}

static void test_ntt(void) {
    mlkem_poly orig, work;
    for (int i = 0; i < MLKEM1024_N; i++) {
        orig.coeffs[i] = (int16_t)((i * 137 + 42) % MLKEM1024_Q);
    }
    work = orig;
    mlkem_poly_ntt(&work);
    mlkem_poly_invntt(&work);
    for (int i = 0; i < MLKEM1024_N; i++) {
        if (work.coeffs[i] != orig.coeffs[i]) {
            fprintf(stderr, "FAIL: NTT/INVNTT mismatch at %d: got %d exp %d\n",
                    i, work.coeffs[i], orig.coeffs[i]);
            exit(1);
        }
    }
    printf("PASS: NTT / INVNTT round-trip\n");
}

static void test_chacha20_poly1305(void) {
    /* RFC 8439 Section 2.8.2 test vector */
    static const uint8_t key[32] = {
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
        0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
    };
    static const uint8_t nonce[12] = {
        0x07, 0x00, 0x00, 0x00,
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47
    };
    static const uint8_t aad[12] = {
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3,
        0xc4, 0xc5, 0xc6, 0xc7
    };
    static const char pt_str[] =
        "Ladies and Gentlemen of the class of '99: "
        "If I could offer you only one tip for the future, sunscreen would be it.";
    const uint8_t *pt = (const uint8_t *)pt_str;
    const size_t pt_len = sizeof(pt_str) - 1;
    static const uint8_t exp_ct[114] = {
        0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc,
        0x53, 0xef, 0x7e, 0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe,
        0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e,
        0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b,
        0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6,
        0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c,
        0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4,
        0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc,
        0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65,
        0x86, 0xce, 0xc6, 0x4b, 0x61, 0x16
    };
    static const uint8_t exp_tag[16] = {
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a,
        0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91
    };

    uint8_t ct[114], tag[16], dec[114];
    chacha20_poly1305_encrypt(ct, tag, key, nonce, aad, sizeof(aad), pt, pt_len);
    assert_eq("RFC 8439 ciphertext", ct, exp_ct, pt_len);
    assert_eq("RFC 8439 tag", tag, exp_tag, sizeof(tag));

    if (chacha20_poly1305_decrypt(dec, key, nonce, aad, sizeof(aad), ct, sizeof(ct), tag) != 0) {
        fprintf(stderr, "FAIL: RFC 8439 decrypt returned error\n");
        exit(1);
    }
    assert_eq("RFC 8439 plaintext", dec, pt, pt_len);

    /* Tampered tag must fail */
    tag[0] ^= 0x01;
    if (chacha20_poly1305_decrypt(dec, key, nonce, aad, sizeof(aad), ct, sizeof(ct), tag) == 0) {
        fprintf(stderr, "FAIL: RFC 8439 tampered tag accepted\n");
        exit(1);
    }
    printf("PASS: ChaCha20-Poly1305 (RFC 8439 vector + tamper check)\n");
}

static void test_mlkem1024(void) {
    uint8_t ek[MLKEM1024_EK_BYTES];
    uint8_t dk[MLKEM1024_DK_BYTES];
    uint8_t ct[MLKEM1024_CT_BYTES];
    uint8_t ss_enc[MLKEM1024_SS_BYTES];
    uint8_t ss_dec[MLKEM1024_SS_BYTES];
    uint8_t ss_bad[MLKEM1024_SS_BYTES];

    if (MLKEM1024_EK_BYTES != 1568 || MLKEM1024_DK_BYTES != 3168 ||
        MLKEM1024_CT_BYTES != 1568 || MLKEM1024_SS_BYTES != 32) {
        fprintf(stderr, "FAIL: ML-KEM-1024 parameter sizes incorrect\n");
        exit(1);
    }

    for (int i = 0; i < 5; i++) {
        if (mlkem1024_keygen(ek, dk) != 0) {
            fprintf(stderr, "FAIL: mlkem1024_keygen\n");
            exit(1);
        }
        if (mlkem1024_encaps(ek, sizeof(ek), ct, ss_enc) != 0) {
            fprintf(stderr, "FAIL: mlkem1024_encaps\n");
            exit(1);
        }
        if (mlkem1024_decaps(dk, sizeof(dk), ct, sizeof(ct), ss_dec) != 0) {
            fprintf(stderr, "FAIL: mlkem1024_decaps\n");
            exit(1);
        }
        assert_eq("ML-KEM-1024 shared secret", ss_dec, ss_enc, MLKEM1024_SS_BYTES);
    }

    /* Bit-flip in ciphertext -> implicit rejection (returns 0, produces K_bar != ss_enc) */
    ct[42] ^= 0x80;
    if (mlkem1024_decaps(dk, sizeof(dk), ct, sizeof(ct), ss_bad) != 0) {
        fprintf(stderr, "FAIL: implicit rejection returned error\n");
        exit(1);
    }
    if (memcmp(ss_bad, ss_enc, MLKEM1024_SS_BYTES) == 0) {
        fprintf(stderr, "FAIL: bit-flipped ciphertext produced matching secret\n");
        exit(1);
    }

    /* Input validation: wrong lengths */
    if (mlkem1024_encaps(ek, sizeof(ek) - 1, ct, ss_enc) == 0) {
        fprintf(stderr, "FAIL: short ek accepted\n");
        exit(1);
    }
    if (mlkem1024_decaps(dk, sizeof(dk), ct, sizeof(ct) - 1, ss_dec) == 0) {
        fprintf(stderr, "FAIL: short ct accepted\n");
        exit(1);
    }

    /* Input validation: out-of-range modulus (>= 3329) in ek */
    uint8_t bad_ek[MLKEM1024_EK_BYTES];
    memcpy(bad_ek, ek, sizeof(bad_ek));
    bad_ek[0] = 0xFF;
    bad_ek[1] = 0x0F; /* first 12-bit coeff = 4095 >= 3329 */
    if (mlkem1024_encaps(bad_ek, sizeof(bad_ek), ct, ss_enc) == 0) {
        fprintf(stderr, "FAIL: out-of-range ek accepted\n");
        exit(1);
    }

    printf("PASS: ML-KEM-1024 (KeyGen/Encaps/Decaps + implicit rejection + validation)\n");
}

int main(void) {
    test_keccak();
    test_ntt();
    test_chacha20_poly1305();
    test_mlkem1024();
    printf("ALL TESTS PASSED\n");
    return 0;
}
