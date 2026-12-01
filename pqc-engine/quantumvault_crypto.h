#ifndef QUANTUMVAULT_CRYPTO_H
#define QUANTUMVAULT_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#define QV_PUBLIC_KEY_SIZE 1184
#define QV_SECRET_KEY_SIZE 2400
#define QV_KEM_CIPHERTEXT_SIZE 1088
#define QV_NONCE_SIZE 12
#define QV_TAG_SIZE 16

int qv_generate_keypair(
    const char *public_key_path,
    const char *secret_key_path
);

int qv_encrypt_file(
    const char *public_key_path,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t **output,
    size_t *output_len
);

int qv_decrypt_file(
    const char *secret_key_path,
    const uint8_t *input,
    size_t input_len,
    uint8_t **plaintext,
    size_t *plaintext_len
);

void qv_free_buffer(uint8_t *buffer, size_t length);

#endif
