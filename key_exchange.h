#ifndef KEY_EXCHANGE_H
#define KEY_EXCHANGE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KE_AES_KEY_SIZE 32
#define KE_AES_IV_SIZE 16
#define KE_BUNDLE_SIZE (KE_AES_KEY_SIZE + KE_AES_IV_SIZE)

/* Opaque OpenSSL key pointer. */
typedef struct evp_pkey_st EVP_PKEY;

typedef enum {
    KE_OK = 0,
    KE_INVALID_ARGUMENT = -1,
    KE_SOCKET_ERROR = -2,
    KE_CRYPTO_ERROR = -3,
    KE_PROTOCOL_ERROR = -4,
    KE_MEMORY_ERROR = -5
} ke_status;

/* Server side: create 2048-bit RSA keypair. */
ke_status ke_generate_rsa_keypair(EVP_PKEY **out_private_key);

/* Export RSA public key in PEM format. Caller frees with free(). */
ke_status ke_serialize_public_key_pem(EVP_PKEY *private_key,
                                      unsigned char **out_pem,
                                      size_t *out_pem_len);

/* Runs on server right after accept(). */
ke_status ke_server_handshake(int conn_fd,
                              EVP_PKEY *private_key,
                              const unsigned char *public_key_pem,
                              size_t public_key_pem_len,
                              unsigned char out_aes_key[KE_AES_KEY_SIZE],
                              unsigned char out_iv[KE_AES_IV_SIZE]);

/* Runs on client right after connect(). */
ke_status ke_client_handshake(int conn_fd,
                              unsigned char out_aes_key[KE_AES_KEY_SIZE],
                              unsigned char out_iv[KE_AES_IV_SIZE]);

/* Optional helper to map status code to text. */
const char *ke_status_string(ke_status status);

#ifdef __cplusplus
}
#endif

#endif
