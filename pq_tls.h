#ifndef PQ_TLS_H
#define PQ_TLS_H

#include <stddef.h>
#include <stdint.h>

#define PQ_TLS_KEY_BYTES 32
#define PQ_TLS_IV_BYTES 12
#define PQ_TLS_TAG_BYTES 16
#define PQ_TLS_MAX_PLAINTEXT 16384

#define PQ_TLS_REC_HANDSHAKE 0x16
#define PQ_TLS_REC_APPLICATION 0x17
#define PQ_TLS_REC_ALERT 0x15

typedef struct {
    uint8_t client_write_key[PQ_TLS_KEY_BYTES];
    uint8_t server_write_key[PQ_TLS_KEY_BYTES];
    uint8_t client_write_iv[PQ_TLS_IV_BYTES];
    uint8_t server_write_iv[PQ_TLS_IV_BYTES];
    uint64_t send_seq;
    uint64_t recv_seq;
    int is_server;
    int fd;
} pq_tls_session;

/* RFC 8439 ChaCha20-Poly1305 AEAD */
void chacha20_poly1305_encrypt(uint8_t *ct,
                               uint8_t tag[PQ_TLS_TAG_BYTES],
                               const uint8_t key[PQ_TLS_KEY_BYTES],
                               const uint8_t nonce[PQ_TLS_IV_BYTES],
                               const uint8_t *aad,
                               size_t aad_len,
                               const uint8_t *pt,
                               size_t pt_len);

int chacha20_poly1305_decrypt(uint8_t *pt,
                              const uint8_t key[PQ_TLS_KEY_BYTES],
                              const uint8_t nonce[PQ_TLS_IV_BYTES],
                              const uint8_t *aad,
                              size_t aad_len,
                              const uint8_t *ct,
                              size_t ct_len,
                              const uint8_t tag[PQ_TLS_TAG_BYTES]);

/* 2-step Post-Quantum Handshake (ML-KEM-1024 + SHA3-256 transcript + SHAKE256 KDF) */
int pq_tls_handshake_client(pq_tls_session *sess, int fd);
int pq_tls_handshake_server(pq_tls_session *sess, int fd);

/* Encrypted Record Layer: [type(1)][payload_len(2)][ct + tag(16)] */
int pq_tls_send_record(pq_tls_session *sess,
                       uint8_t type,
                       const uint8_t *pt,
                       size_t pt_len);

int pq_tls_recv_record(pq_tls_session *sess,
                       uint8_t *type_out,
                       uint8_t *pt_out,
                       size_t pt_cap,
                       size_t *pt_len_out);

/* Wipe session keys and IVs */
void pq_tls_session_wipe(pq_tls_session *sess);

#endif /* PQ_TLS_H */
