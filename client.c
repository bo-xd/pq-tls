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
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(SERVER_PORT);
    if (inet_pton(AF_INET, SERVER_IP, &addr.sin_addr) != 1) {
        fprintf(stderr, "inet_pton failed\n");
        close(fd);
        return 1;
    }

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("connect");
        close(fd);
        return 1;
    }

    pq_tls_session sess;
    if (pq_tls_handshake_client(&sess, fd) != 0) {
        fprintf(stderr, "[client] Handshake failed\n");
        pq_tls_session_wipe(&sess);
        close(fd);
        return 1;
    }

    printf("[client] Connected to %s:%d (ML-KEM-1024 handshake complete, ek=%dB, ct=%dB)\n",
           SERVER_IP, SERVER_PORT, MLKEM1024_EK_BYTES, MLKEM1024_CT_BYTES);
    fflush(stdout);

    char line[PQ_TLS_MAX_PLAINTEXT + 1];
    uint8_t reply[PQ_TLS_MAX_PLAINTEXT + 1];

    while (fgets(line, sizeof(line), stdin) != NULL) {
        size_t len = strlen(line);
        if (len == 0) {
            continue;
        }
        if (pq_tls_send_record(&sess, PQ_TLS_REC_APPLICATION, (const uint8_t *)line, len) != 0) {
            fprintf(stderr, "[client] Failed to send record\n");
            break;
        }

        uint8_t rec_type = 0;
        size_t reply_len = 0;
        if (pq_tls_recv_record(&sess, &rec_type, reply, PQ_TLS_MAX_PLAINTEXT, &reply_len) != 0) {
            fprintf(stderr, "[client] Failed to receive reply\n");
            break;
        }
        reply[reply_len] = '\0';
        printf("%s", (const char *)reply);
        fflush(stdout);
    }

    mlkem_wipe(line, sizeof(line));
    mlkem_wipe(reply, sizeof(reply));
    pq_tls_session_wipe(&sess);
    close(fd);
    return 0;
}
