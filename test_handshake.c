#include "key_exchange.h"
#include <openssl/evp.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

struct server_args {
    int fd;
    EVP_PKEY *private_key;
    const unsigned char *public_pem;
    size_t public_pem_len;
    ke_status status;
    unsigned char aes_key[KE_AES_KEY_SIZE];
    unsigned char iv[KE_AES_IV_SIZE];
};

static void *server_thread_main(void *arg) {
    struct server_args *srv = (struct server_args *)arg;
    srv->status = ke_server_handshake(srv->fd,
                                      srv->private_key,
                                      srv->public_pem,
                                      srv->public_pem_len,
                                      srv->aes_key,
                                      srv->iv);
    return NULL;
}

int main(void) {
    EVP_PKEY *private_key = NULL;
    unsigned char *public_pem = NULL;
    size_t public_pem_len = 0;

    ke_status st = ke_generate_rsa_keypair(&private_key);
    if (st != KE_OK) {
        fprintf(stderr, "keypair generation failed: %s\n", ke_status_string(st));
        return 1;
    }

    st = ke_serialize_public_key_pem(private_key, &public_pem, &public_pem_len);
    if (st != KE_OK) {
        fprintf(stderr, "public key serialization failed: %s\n", ke_status_string(st));
        EVP_PKEY_free(private_key);
        return 1;
    }

    int sv[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        perror("socketpair");
        free(public_pem);
        EVP_PKEY_free(private_key);
        return 1;
    }

    struct server_args srv;
    memset(&srv, 0, sizeof(srv));
    srv.fd = sv[0];
    srv.private_key = private_key;
    srv.public_pem = public_pem;
    srv.public_pem_len = public_pem_len;

    pthread_t tid;
    if (pthread_create(&tid, NULL, server_thread_main, &srv) != 0) {
        perror("pthread_create");
        close(sv[0]);
        close(sv[1]);
        free(public_pem);
        EVP_PKEY_free(private_key);
        return 1;
    }

    unsigned char client_aes_key[KE_AES_KEY_SIZE];
    unsigned char client_iv[KE_AES_IV_SIZE];
    st = ke_client_handshake(sv[1], client_aes_key, client_iv);
    if (st != KE_OK) {
        fprintf(stderr, "client handshake failed: %s\n", ke_status_string(st));
        close(sv[1]);
        pthread_join(tid, NULL);
        close(sv[0]);
        free(public_pem);
        EVP_PKEY_free(private_key);
        return 1;
    }

    close(sv[1]);
    pthread_join(tid, NULL);
    close(sv[0]);

    if (srv.status != KE_OK) {
        fprintf(stderr, "server handshake failed: %s\n", ke_status_string(srv.status));
        free(public_pem);
        EVP_PKEY_free(private_key);
        return 1;
    }

    if (memcmp(client_aes_key, srv.aes_key, KE_AES_KEY_SIZE) != 0) {
        fprintf(stderr, "AES key mismatch\n");
        free(public_pem);
        EVP_PKEY_free(private_key);
        return 1;
    }

    if (memcmp(client_iv, srv.iv, KE_AES_IV_SIZE) != 0) {
        fprintf(stderr, "IV mismatch\n");
        free(public_pem);
        EVP_PKEY_free(private_key);
        return 1;
    }

    printf("Handshake test PASSED\n");

    free(public_pem);
    EVP_PKEY_free(private_key);
    return 0;
}
