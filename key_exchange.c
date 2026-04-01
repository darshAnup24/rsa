#include "key_exchange.h"

#include <arpa/inet.h>
#include <errno.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static ke_status send_all(int fd, const unsigned char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t rc = send(fd, buf + sent, len - sent, 0);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return KE_SOCKET_ERROR;
        }
        if (rc == 0) {
            return KE_SOCKET_ERROR;
        }
        sent += (size_t)rc;
    }
    return KE_OK;
}

static ke_status recv_all(int fd, unsigned char *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t rc = recv(fd, buf + got, len - got, 0);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return KE_SOCKET_ERROR;
        }
        if (rc == 0) {
            return KE_SOCKET_ERROR;
        }
        got += (size_t)rc;
    }
    return KE_OK;
}

static ke_status send_u32(int fd, uint32_t value) {
    uint32_t be = htonl(value);
    return send_all(fd, (const unsigned char *)&be, sizeof(be));
}

static ke_status recv_u32(int fd, uint32_t *out_value) {
    uint32_t be = 0;
    ke_status st = recv_all(fd, (unsigned char *)&be, sizeof(be));
    if (st != KE_OK) {
        return st;
    }
    *out_value = ntohl(be);
    return KE_OK;
}

ke_status ke_generate_rsa_keypair(EVP_PKEY **out_private_key) {
    if (out_private_key == NULL) {
        return KE_INVALID_ARGUMENT;
    }

    *out_private_key = NULL;

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (ctx == NULL) {
        return KE_CRYPTO_ERROR;
    }

    if (EVP_PKEY_keygen_init(ctx) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        return KE_CRYPTO_ERROR;
    }

    if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        return KE_CRYPTO_ERROR;
    }

    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        return KE_CRYPTO_ERROR;
    }

    EVP_PKEY_CTX_free(ctx);
    *out_private_key = pkey;
    return KE_OK;
}

ke_status ke_serialize_public_key_pem(EVP_PKEY *private_key,
                                      unsigned char **out_pem,
                                      size_t *out_pem_len) {
    if (private_key == NULL || out_pem == NULL || out_pem_len == NULL) {
        return KE_INVALID_ARGUMENT;
    }

    *out_pem = NULL;
    *out_pem_len = 0;

    BIO *bio = BIO_new(BIO_s_mem());
    if (bio == NULL) {
        return KE_CRYPTO_ERROR;
    }

    if (PEM_write_bio_PUBKEY(bio, private_key) != 1) {
        BIO_free(bio);
        return KE_CRYPTO_ERROR;
    }

    char *bio_data = NULL;
    long bio_len = BIO_get_mem_data(bio, &bio_data);
    if (bio_len <= 0 || bio_data == NULL) {
        BIO_free(bio);
        return KE_CRYPTO_ERROR;
    }

    unsigned char *pem = (unsigned char *)malloc((size_t)bio_len);
    if (pem == NULL) {
        BIO_free(bio);
        return KE_MEMORY_ERROR;
    }

    memcpy(pem, bio_data, (size_t)bio_len);
    BIO_free(bio);

    *out_pem = pem;
    *out_pem_len = (size_t)bio_len;
    return KE_OK;
}

static ke_status encrypt_bundle_with_public_pem(const unsigned char *public_key_pem,
                                                size_t public_key_pem_len,
                                                const unsigned char bundle[KE_BUNDLE_SIZE],
                                                unsigned char **out_ciphertext,
                                                size_t *out_ciphertext_len) {
    if (public_key_pem == NULL || public_key_pem_len == 0 || bundle == NULL ||
        out_ciphertext == NULL || out_ciphertext_len == NULL) {
        return KE_INVALID_ARGUMENT;
    }

    *out_ciphertext = NULL;
    *out_ciphertext_len = 0;

    BIO *bio = BIO_new_mem_buf((const void *)public_key_pem, (int)public_key_pem_len);
    if (bio == NULL) {
        return KE_CRYPTO_ERROR;
    }

    EVP_PKEY *pub = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (pub == NULL) {
        return KE_CRYPTO_ERROR;
    }

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pub, NULL);
    if (ctx == NULL) {
        EVP_PKEY_free(pub);
        return KE_CRYPTO_ERROR;
    }

    if (EVP_PKEY_encrypt_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha256()) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pub);
        return KE_CRYPTO_ERROR;
    }

    size_t out_len = 0;
    if (EVP_PKEY_encrypt(ctx, NULL, &out_len, bundle, KE_BUNDLE_SIZE) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pub);
        return KE_CRYPTO_ERROR;
    }

    unsigned char *ciphertext = (unsigned char *)malloc(out_len);
    if (ciphertext == NULL) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pub);
        return KE_MEMORY_ERROR;
    }

    if (EVP_PKEY_encrypt(ctx, ciphertext, &out_len, bundle, KE_BUNDLE_SIZE) <= 0) {
        free(ciphertext);
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pub);
        return KE_CRYPTO_ERROR;
    }

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pub);

    *out_ciphertext = ciphertext;
    *out_ciphertext_len = out_len;
    return KE_OK;
}

static ke_status decrypt_bundle_with_private_key(EVP_PKEY *private_key,
                                                 const unsigned char *ciphertext,
                                                 size_t ciphertext_len,
                                                 unsigned char out_bundle[KE_BUNDLE_SIZE]) {
    if (private_key == NULL || ciphertext == NULL || ciphertext_len == 0 || out_bundle == NULL) {
        return KE_INVALID_ARGUMENT;
    }

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(private_key, NULL);
    if (ctx == NULL) {
        return KE_CRYPTO_ERROR;
    }

    if (EVP_PKEY_decrypt_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha256()) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        return KE_CRYPTO_ERROR;
    }

    size_t plain_len = 0;
    if (EVP_PKEY_decrypt(ctx, NULL, &plain_len, ciphertext, ciphertext_len) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        return KE_CRYPTO_ERROR;
    }

    unsigned char *tmp = (unsigned char *)malloc(plain_len);
    if (tmp == NULL) {
        EVP_PKEY_CTX_free(ctx);
        return KE_MEMORY_ERROR;
    }

    if (EVP_PKEY_decrypt(ctx, tmp, &plain_len, ciphertext, ciphertext_len) <= 0) {
        free(tmp);
        EVP_PKEY_CTX_free(ctx);
        return KE_CRYPTO_ERROR;
    }

    EVP_PKEY_CTX_free(ctx);

    if (plain_len != KE_BUNDLE_SIZE) {
        free(tmp);
        return KE_PROTOCOL_ERROR;
    }

    memcpy(out_bundle, tmp, KE_BUNDLE_SIZE);
    free(tmp);

    return KE_OK;
}

ke_status ke_server_handshake(int conn_fd,
                              EVP_PKEY *private_key,
                              const unsigned char *public_key_pem,
                              size_t public_key_pem_len,
                              unsigned char out_aes_key[KE_AES_KEY_SIZE],
                              unsigned char out_iv[KE_AES_IV_SIZE]) {
    if (conn_fd < 0 || private_key == NULL || public_key_pem == NULL || public_key_pem_len == 0 ||
        out_aes_key == NULL || out_iv == NULL) {
        return KE_INVALID_ARGUMENT;
    }

    if (public_key_pem_len > UINT32_MAX) {
        return KE_PROTOCOL_ERROR;
    }

    ke_status st = send_u32(conn_fd, (uint32_t)public_key_pem_len);
    if (st != KE_OK) {
        return st;
    }

    st = send_all(conn_fd, public_key_pem, public_key_pem_len);
    if (st != KE_OK) {
        return st;
    }

    uint32_t enc_len_u32 = 0;
    st = recv_u32(conn_fd, &enc_len_u32);
    if (st != KE_OK) {
        return st;
    }

    if (enc_len_u32 == 0) {
        return KE_PROTOCOL_ERROR;
    }

    size_t enc_len = (size_t)enc_len_u32;
    unsigned char *encrypted = (unsigned char *)malloc(enc_len);
    if (encrypted == NULL) {
        return KE_MEMORY_ERROR;
    }

    st = recv_all(conn_fd, encrypted, enc_len);
    if (st != KE_OK) {
        free(encrypted);
        return st;
    }

    unsigned char bundle[KE_BUNDLE_SIZE];
    st = decrypt_bundle_with_private_key(private_key, encrypted, enc_len, bundle);
    free(encrypted);
    if (st != KE_OK) {
        return st;
    }

    memcpy(out_aes_key, bundle, KE_AES_KEY_SIZE);
    memcpy(out_iv, bundle + KE_AES_KEY_SIZE, KE_AES_IV_SIZE);

    return KE_OK;
}

ke_status ke_client_handshake(int conn_fd,
                              unsigned char out_aes_key[KE_AES_KEY_SIZE],
                              unsigned char out_iv[KE_AES_IV_SIZE]) {
    if (conn_fd < 0 || out_aes_key == NULL || out_iv == NULL) {
        return KE_INVALID_ARGUMENT;
    }

    uint32_t pem_len_u32 = 0;
    ke_status st = recv_u32(conn_fd, &pem_len_u32);
    if (st != KE_OK) {
        return st;
    }

    if (pem_len_u32 == 0) {
        return KE_PROTOCOL_ERROR;
    }

    size_t pem_len = (size_t)pem_len_u32;
    unsigned char *public_pem = (unsigned char *)malloc(pem_len);
    if (public_pem == NULL) {
        return KE_MEMORY_ERROR;
    }

    st = recv_all(conn_fd, public_pem, pem_len);
    if (st != KE_OK) {
        free(public_pem);
        return st;
    }

    if (RAND_bytes(out_aes_key, KE_AES_KEY_SIZE) != 1 || RAND_bytes(out_iv, KE_AES_IV_SIZE) != 1) {
        free(public_pem);
        return KE_CRYPTO_ERROR;
    }

    unsigned char bundle[KE_BUNDLE_SIZE];
    memcpy(bundle, out_aes_key, KE_AES_KEY_SIZE);
    memcpy(bundle + KE_AES_KEY_SIZE, out_iv, KE_AES_IV_SIZE);

    unsigned char *ciphertext = NULL;
    size_t ciphertext_len = 0;
    st = encrypt_bundle_with_public_pem(public_pem, pem_len, bundle, &ciphertext, &ciphertext_len);
    free(public_pem);
    if (st != KE_OK) {
        return st;
    }

    if (ciphertext_len > UINT32_MAX) {
        free(ciphertext);
        return KE_PROTOCOL_ERROR;
    }

    st = send_u32(conn_fd, (uint32_t)ciphertext_len);
    if (st != KE_OK) {
        free(ciphertext);
        return st;
    }

    st = send_all(conn_fd, ciphertext, ciphertext_len);
    free(ciphertext);
    return st;
}

const char *ke_status_string(ke_status status) {
    switch (status) {
    case KE_OK:
        return "ok";
    case KE_INVALID_ARGUMENT:
        return "invalid argument";
    case KE_SOCKET_ERROR:
        return "socket error";
    case KE_CRYPTO_ERROR:
        return "crypto error";
    case KE_PROTOCOL_ERROR:
        return "protocol error";
    case KE_MEMORY_ERROR:
        return "out of memory";
    default:
        return "unknown error";
    }
}
