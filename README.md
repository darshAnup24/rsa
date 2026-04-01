# Secure Key Exchange (C)

This repository contains a standalone handshake module for securely exchanging AES session material between a client and server.

## TL;DR

1. Server creates RSA-2048 keypair.
2. Server sends public key to client.
3. Client generates fresh AES-256 key + 16-byte IV.
4. Client encrypts key+IV using RSA-OAEP(SHA-256).
5. Server decrypts and both sides now share the same AES key + IV.

Important: this module only performs key exchange. It does not encrypt file/text payload data. The encryption module must use the returned AES key and IV to encrypt/decrypt actual content.

## Files

1. key_exchange.h: public API for handshake module.
2. key_exchange.c: implementation using OpenSSL and sockets.
3. test_handshake.c: socketpair-based local test.
4. Makefile: build/test commands.
5. HANDOFF.txt: team handoff notes and integration contract.

## Public API

1. ke_generate_rsa_keypair(EVP_PKEY **out_private_key)
2. ke_serialize_public_key_pem(EVP_PKEY *private_key, unsigned char **out_pem, size_t *out_pem_len)
3. ke_server_handshake(int conn_fd, EVP_PKEY *private_key, const unsigned char *public_key_pem, size_t public_key_pem_len, unsigned char out_aes_key[32], unsigned char out_iv[16])
4. ke_client_handshake(int conn_fd, unsigned char out_aes_key[32], unsigned char out_iv[16])
5. ke_status_string(ke_status status)

## Build

Requirements:
1. C compiler (gcc/clang)
2. OpenSSL development package

Debian/Ubuntu:
1. sudo apt-get update
2. sudo apt-get install -y libssl-dev

Build and run test:
1. make
2. ./test_handshake

Expected output:
1. Handshake test PASSED

## Integration Contract

Server side:
1. Generate RSA keypair once at startup.
2. Serialize public key once.
3. After accept(), call ke_server_handshake().
4. Pass returned key/IV to encryption module.

Client side:
1. After connect(), call ke_client_handshake().
2. Pass returned key/IV to encryption module.

## Security Notes

1. RSA padding is OAEP with SHA-256 (not PKCS1v1.5).
2. AES key/IV are generated from cryptographic RNG each session.
3. Socket send/recv use exact-length loops.
4. Never log raw AES key or IV.
5. For payload encryption, prefer per-message/per-file unique IV/nonce strategy in the encryption module.
