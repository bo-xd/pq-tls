#define _DEFAULT_SOURCE
#include "mlkem1024.h"
#include "pq_tls.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define SERVER_IP "127.0.0.1"
#define SERVER_PORT 8443

int main(void) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        perror("socket");
        return 1;
    }

    int opt = 1;
    if (setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
        perror("setsockopt");
        close(lfd);
        return 1;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(SERVER_PORT);
    if (inet_pton(AF_INET, SERVER_IP, &addr.sin_addr) != 1) {
        fprintf(stderr, "inet_pton failed\n");
        close(lfd);
        return 1;
    }

    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(lfd);
        return 1;
    }
    if (listen(lfd, 8) < 0) {
        perror("listen");
        close(lfd);
        return 1;
    }

    printf("[server] Listening on %s:%d (ML-KEM-1024 + ChaCha20-Poly1305)\n",
           SERVER_IP, SERVER_PORT);
    fflush(stdout);

    int cfd = accept(lfd, NULL, NULL);
    if (cfd < 0) {
        perror("accept");
        close(lfd);
        return 1;
    }

    pq_tls_session sess;
    if (pq_tls_handshake_server(&sess, cfd) != 0) {
        fprintf(stderr, "[server] Handshake failed\n");
        pq_tls_session_wipe(&sess);
        close(cfd);
        close(lfd);
        return 1;
    }

    printf("[server] Handshake complete: ClientHello ek=%d bytes, ServerHello ct=%d bytes, "
           "shared_secret=%d bytes, write_key=%d bytes, write_iv=%d bytes\n",
           MLKEM1024_EK_BYTES, MLKEM1024_CT_BYTES, MLKEM1024_SS_BYTES,
           PQ_TLS_KEY_BYTES, PQ_TLS_IV_BYTES);
    fflush(stdout);

    uint8_t buf[PQ_TLS_MAX_PLAINTEXT + 1];
    uint8_t rec_type = 0;
    size_t pt_len = 0;

    while (pq_tls_recv_record(&sess, &rec_type, buf, PQ_TLS_MAX_PLAINTEXT, &pt_len) == 0) {
        if (rec_type == PQ_TLS_REC_ALERT) {
            break;
        }
        buf[pt_len] = '\0';
        printf("[server] Decrypted (%zu bytes): %s", pt_len, (const char *)buf);
        if (pt_len == 0 || buf[pt_len - 1] != '\n') {
            putchar('\n');
        }
        fflush(stdout);

        if (pq_tls_send_record(&sess, PQ_TLS_REC_APPLICATION, buf, pt_len) != 0) {
            fprintf(stderr, "[server] Failed to send encrypted echo\n");
            break;
        }
    }

    mlkem_wipe(buf, sizeof(buf));
    pq_tls_session_wipe(&sess);
    close(cfd);
    close(lfd);
    printf("[server] Connection closed\n");
    return 0;
}
