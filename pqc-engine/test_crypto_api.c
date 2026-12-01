#include "quantumvault_crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <unistd.h>

int main(void) {
    const char *public_key = "/tmp/qv_test_public.key";
    const char *secret_key = "/tmp/qv_test_secret.key";

    const uint8_t original[] = {
        'Q', 'u', 'a', 'n', 't', 'u', 'm',
        0x00, 0x01, 0x7f, 0xff, 'V', 'a', 'u', 'l', 't'
    };

    uint8_t *encrypted = NULL;
    uint8_t *decrypted = NULL;

    size_t encrypted_len = 0;
    size_t decrypted_len = 0;

    int success = 0;

    printf("[1] Checking persistent ML-KEM-768 keypair...\n");

    if (access(public_key, F_OK) == 0 &&
        access(secret_key, F_OK) == 0) {
        printf("Existing keypair found; reusing it.\n");
    } else if (access(public_key, F_OK) != 0 &&
               access(secret_key, F_OK) != 0) {
        if (!qv_generate_keypair(public_key, secret_key)) {
            printf("FAIL: Keypair generation\n");
            goto cleanup;
        }
        printf("New keypair generated.\n");
    } else {
        printf("FAIL: Incomplete keypair on disk.\n");
        goto cleanup;
    }

    printf("[2] Encrypting binary test data...\n");

    if (!qv_encrypt_file(
            public_key,
            original,
            sizeof(original),
            &encrypted,
            &encrypted_len)) {
        printf("FAIL: Encryption\n");
        goto cleanup;
    }

    printf("Encrypted size: %zu bytes\n", encrypted_len);

    printf("[3] Decrypting test data...\n");

    if (!qv_decrypt_file(
            secret_key,
            encrypted,
            encrypted_len,
            &decrypted,
            &decrypted_len)) {
        printf("FAIL: Decryption\n");
        goto cleanup;
    }

    if (decrypted_len != sizeof(original) ||
        memcmp(original, decrypted, sizeof(original)) != 0) {
        printf("FAIL: Recovered data mismatch\n");
        goto cleanup;
    }

    printf("[4] Binary round-trip successful!\n");

    printf("[5] Testing ciphertext tampering...\n");

    encrypted[encrypted_len - 1] ^= 0x01;

    uint8_t *tampered_output = NULL;
    size_t tampered_length = 0;

    if (qv_decrypt_file(
            secret_key,
            encrypted,
            encrypted_len,
            &tampered_output,
            &tampered_length)) {
        printf("FAIL: Tampered ciphertext was accepted\n");
        qv_free_buffer(tampered_output, tampered_length);
        goto cleanup;
    }

    printf("[6] Tampering correctly rejected!\n");

    success = 1;

cleanup:
    qv_free_buffer(encrypted, encrypted_len);
    qv_free_buffer(decrypted, decrypted_len);

    if (success) {
        printf("\nALL CRYPTO API TESTS PASSED!\n");
        return 0;
    }

    printf("\nCRYPTO API TEST FAILED!\n");
    return 1;
}
