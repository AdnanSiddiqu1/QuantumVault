#include "quantumvault_crypto.h"

#include <oqs/oqs.h>

#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define QV_HEADER_SIZE (4 + QV_KEM_CIPHERTEXT_SIZE + QV_NONCE_SIZE + QV_TAG_SIZE)

static const uint8_t QV_MAGIC[4] = {'Q', 'V', '0', '1'};

static int write_key_file(
    const char *path,
    const uint8_t *data,
    size_t length,
    mode_t permissions
) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, permissions);

    if (fd < 0) {
        return 0;
    }

    size_t written = 0;

    while (written < length) {
        ssize_t result = write(fd, data + written, length - written);

        if (result <= 0) {
            close(fd);
            unlink(path);
            return 0;
        }

        written += (size_t)result;
    }

    if (fsync(fd) != 0) {
        close(fd);
        unlink(path);
        return 0;
    }

    if (close(fd) != 0) {
        unlink(path);
        return 0;
    }

    return 1;
}

static int read_key_file(
    const char *path,
    uint8_t *buffer,
    size_t expected_length
) {
    int fd = open(path, O_RDONLY);

    if (fd < 0) {
        return 0;
    }

    struct stat info;

    if (fstat(fd, &info) != 0 ||
        !S_ISREG(info.st_mode) ||
        info.st_size != (off_t)expected_length) {
        close(fd);
        return 0;
    }

    size_t received = 0;

    while (received < expected_length) {
        ssize_t result = read(
            fd,
            buffer + received,
            expected_length - received
        );

        if (result <= 0) {
            close(fd);
            return 0;
        }

        received += (size_t)result;
    }

    close(fd);
    return 1;
}

static int derive_aes_key(
    const uint8_t *shared_secret,
    size_t secret_length,
    uint8_t aes_key[32]
) {
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);

    if (context == NULL) {
        return 0;
    }

    int ok =
        EVP_PKEY_derive_init(context) > 0 &&
        EVP_PKEY_CTX_set_hkdf_md(context, EVP_sha256()) > 0 &&
        EVP_PKEY_CTX_set1_hkdf_salt(
            context,
            (const unsigned char *)"QuantumVault-v1",
            15
        ) > 0 &&
        EVP_PKEY_CTX_set1_hkdf_key(
            context,
            shared_secret,
            (int)secret_length
        ) > 0 &&
        EVP_PKEY_CTX_add1_hkdf_info(
            context,
            (const unsigned char *)"AES-256-GCM",
            11
        ) > 0;

    size_t key_length = 32;

    if (ok) {
        ok = EVP_PKEY_derive(context, aes_key, &key_length) > 0
             && key_length == 32;
    }

    EVP_PKEY_CTX_free(context);
    return ok;
}

int qv_generate_keypair(
    const char *public_key_path,
    const char *secret_key_path
) {
    if (public_key_path == NULL || secret_key_path == NULL ||
        strcmp(public_key_path, secret_key_path) == 0) {
        return 0;
    }

    int result = 0;
    OQS_KEM *kem = OQS_KEM_new("ML-KEM-768");

    uint8_t *public_key = NULL;
    uint8_t *secret_key = NULL;

    if (kem == NULL ||
        kem->length_public_key != QV_PUBLIC_KEY_SIZE ||
        kem->length_secret_key != QV_SECRET_KEY_SIZE) {
        goto cleanup;
    }

    public_key = malloc(kem->length_public_key);
    secret_key = malloc(kem->length_secret_key);

    if (public_key == NULL || secret_key == NULL) {
        goto cleanup;
    }

    if (OQS_KEM_keypair(kem, public_key, secret_key) != OQS_SUCCESS) {
        goto cleanup;
    }

    if (!write_key_file(
            public_key_path, public_key,
            kem->length_public_key, 0644)) {
        goto cleanup;
    }

    if (!write_key_file(
            secret_key_path, secret_key,
            kem->length_secret_key, 0600)) {
        unlink(public_key_path);
        goto cleanup;
    }

    result = 1;

cleanup:
    free(public_key);

    OQS_MEM_secure_free(
        secret_key,
        kem != NULL ? kem->length_secret_key : 0
    );

    OQS_KEM_free(kem);

    return result;
}

int qv_encrypt_file(
    const char *public_key_path,
    const uint8_t *plaintext,
    size_t plaintext_len,
    uint8_t **output,
    size_t *output_len
) {
    if (public_key_path == NULL || output == NULL ||
        output_len == NULL ||
        (plaintext == NULL && plaintext_len != 0) ||
        plaintext_len > INT_MAX ||
        plaintext_len > SIZE_MAX - QV_HEADER_SIZE) {
        return 0;
    }

    *output = NULL;
    *output_len = 0;

    int result = 0;
    OQS_KEM *kem = OQS_KEM_new("ML-KEM-768");
    EVP_CIPHER_CTX *cipher = NULL;

    uint8_t *public_key = NULL;
    uint8_t *kem_ciphertext = NULL;
    uint8_t *shared_secret = NULL;
    uint8_t aes_key[32] = {0};

    uint8_t *buffer = NULL;

    if (kem == NULL ||
        kem->length_public_key != QV_PUBLIC_KEY_SIZE ||
        kem->length_ciphertext != QV_KEM_CIPHERTEXT_SIZE) {
        goto cleanup;
    }

    public_key = malloc(kem->length_public_key);
    kem_ciphertext = malloc(kem->length_ciphertext);
    shared_secret = malloc(kem->length_shared_secret);

    if (public_key == NULL || kem_ciphertext == NULL ||
        shared_secret == NULL) {
        goto cleanup;
    }

    if (!read_key_file(
            public_key_path, public_key, kem->length_public_key)) {
        goto cleanup;
    }

    if (OQS_KEM_encaps(
            kem, kem_ciphertext, shared_secret, public_key
        ) != OQS_SUCCESS) {
        goto cleanup;
    }

    if (!derive_aes_key(
            shared_secret, kem->length_shared_secret, aes_key)) {
        goto cleanup;
    }

    buffer = malloc(QV_HEADER_SIZE + plaintext_len + 16);

    if (buffer == NULL) {
        goto cleanup;
    }

    memcpy(buffer, QV_MAGIC, sizeof(QV_MAGIC));

    memcpy(
        buffer + 4,
        kem_ciphertext,
        kem->length_ciphertext
    );

    uint8_t *nonce = buffer + 4 + kem->length_ciphertext;
    uint8_t *tag = nonce + QV_NONCE_SIZE;
    uint8_t *encrypted = buffer + QV_HEADER_SIZE;

    if (RAND_bytes(nonce, QV_NONCE_SIZE) != 1) {
        goto cleanup;
    }

    cipher = EVP_CIPHER_CTX_new();

    if (cipher == NULL) {
        goto cleanup;
    }

    int length = 0;
    int encrypted_length = 0;

    if (EVP_EncryptInit_ex(
            cipher, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(
            cipher, EVP_CTRL_GCM_SET_IVLEN,
            QV_NONCE_SIZE, NULL) != 1 ||
        EVP_EncryptInit_ex(
            cipher, NULL, NULL, aes_key, nonce) != 1 ||
        EVP_EncryptUpdate(
            cipher, NULL, &length,
            buffer, 4 + QV_KEM_CIPHERTEXT_SIZE) != 1 ||
        EVP_EncryptUpdate(
            cipher, encrypted, &length,
            plaintext, (int)plaintext_len) != 1) {
        goto cleanup;
    }

    encrypted_length = length;

    if (EVP_EncryptFinal_ex(
            cipher, encrypted + encrypted_length, &length) != 1) {
        goto cleanup;
    }

    encrypted_length += length;

    if (EVP_CIPHER_CTX_ctrl(
            cipher, EVP_CTRL_GCM_GET_TAG,
            QV_TAG_SIZE, tag) != 1) {
        goto cleanup;
    }

    *output = buffer;
    *output_len = QV_HEADER_SIZE + (size_t)encrypted_length;
    buffer = NULL;
    result = 1;

cleanup:
    EVP_CIPHER_CTX_free(cipher);

    free(public_key);
    free(kem_ciphertext);

    OQS_MEM_secure_free(
        shared_secret,
        kem != NULL ? kem->length_shared_secret : 0
    );

    OQS_KEM_free(kem);

    OQS_MEM_cleanse(aes_key, sizeof(aes_key));
    free(buffer);

    return result;
}

int qv_decrypt_file(
    const char *secret_key_path,
    const uint8_t *input,
    size_t input_len,
    uint8_t **plaintext,
    size_t *plaintext_len
) {
    if (secret_key_path == NULL || input == NULL ||
        plaintext == NULL || plaintext_len == NULL ||
        input_len < QV_HEADER_SIZE ||
        input_len - QV_HEADER_SIZE > INT_MAX ||
        memcmp(input, QV_MAGIC, sizeof(QV_MAGIC)) != 0) {
        return 0;
    }

    *plaintext = NULL;
    *plaintext_len = 0;

    int result = 0;
    OQS_KEM *kem = OQS_KEM_new("ML-KEM-768");
    EVP_CIPHER_CTX *cipher = NULL;

    uint8_t *secret_key = NULL;
    uint8_t *shared_secret = NULL;
    uint8_t aes_key[32] = {0};
    uint8_t *buffer = NULL;

    if (kem == NULL ||
        kem->length_secret_key != QV_SECRET_KEY_SIZE ||
        kem->length_ciphertext != QV_KEM_CIPHERTEXT_SIZE) {
        goto cleanup;
    }

    secret_key = malloc(kem->length_secret_key);
    shared_secret = malloc(kem->length_shared_secret);

    if (secret_key == NULL || shared_secret == NULL) {
        goto cleanup;
    }

    if (!read_key_file(
            secret_key_path, secret_key, kem->length_secret_key)) {
        goto cleanup;
    }

    const uint8_t *kem_ciphertext = input + 4;
    const uint8_t *nonce = kem_ciphertext + QV_KEM_CIPHERTEXT_SIZE;
    const uint8_t *tag = nonce + QV_NONCE_SIZE;
    const uint8_t *encrypted = input + QV_HEADER_SIZE;

    size_t encrypted_len = input_len - QV_HEADER_SIZE;

    if (OQS_KEM_decaps(
            kem, shared_secret, kem_ciphertext, secret_key
        ) != OQS_SUCCESS) {
        goto cleanup;
    }

    if (!derive_aes_key(
            shared_secret, kem->length_shared_secret, aes_key)) {
        goto cleanup;
    }

    buffer = malloc(encrypted_len + 16);

    if (buffer == NULL) {
        goto cleanup;
    }

    cipher = EVP_CIPHER_CTX_new();

    if (cipher == NULL) {
        goto cleanup;
    }

    int length = 0;
    int decrypted_length = 0;

    if (EVP_DecryptInit_ex(
            cipher, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(
            cipher, EVP_CTRL_GCM_SET_IVLEN,
            QV_NONCE_SIZE, NULL) != 1 ||
        EVP_DecryptInit_ex(
            cipher, NULL, NULL, aes_key, nonce) != 1 ||
        EVP_DecryptUpdate(
            cipher, NULL, &length,
            input, 4 + QV_KEM_CIPHERTEXT_SIZE) != 1 ||
        EVP_DecryptUpdate(
            cipher, buffer, &length,
            encrypted, (int)encrypted_len) != 1) {
        goto cleanup;
    }

    decrypted_length = length;

    if (EVP_CIPHER_CTX_ctrl(
            cipher, EVP_CTRL_GCM_SET_TAG,
            QV_TAG_SIZE, (void *)tag) != 1) {
        goto cleanup;
    }

    if (EVP_DecryptFinal_ex(
            cipher, buffer + decrypted_length, &length) != 1) {
        goto cleanup;
    }

    decrypted_length += length;

    *plaintext = buffer;
    *plaintext_len = (size_t)decrypted_length;
    buffer = NULL;
    result = 1;

cleanup:
    EVP_CIPHER_CTX_free(cipher);

    OQS_MEM_secure_free(
        secret_key,
        kem != NULL ? kem->length_secret_key : 0
    );

    OQS_MEM_secure_free(
        shared_secret,
        kem != NULL ? kem->length_shared_secret : 0
    );

    OQS_KEM_free(kem);

    OQS_MEM_cleanse(aes_key, sizeof(aes_key));

    if (buffer != NULL) {
        OQS_MEM_cleanse(buffer, encrypted_len + 16);
        free(buffer);
    }

    return result;
}

void qv_free_buffer(uint8_t *buffer, size_t length) {
    if (buffer != NULL) {
        OQS_MEM_cleanse(buffer, length);
        free(buffer);
    }
}
