# QuantumVault - Post-Quantum Cryptography Engine

## 1. Overview

The QuantumVault PQC Engine is a C-based cryptographic component
that demonstrates post-quantum key establishment and secure data
encryption.

It uses liboqs for post-quantum cryptography and OpenSSL for
symmetric encryption.

The engine is designed to explore protection against Harvest Now,
Decrypt Later (HNDL) attacks.

## 2. Technologies Used

- C Programming Language
- liboqs 0.16.0
- ML-KEM-768
- OpenSSL 3.x
- AES-256-GCM
- GCC

## 3. Implemented Features

### ML-KEM-768 Key Establishment

- Generates public and secret key pairs.
- Performs key encapsulation.
- Performs key decapsulation.
- Verifies that sender and receiver obtain matching shared secrets.

### AES-256-GCM Encryption

- Generates a random 12-byte nonce.
- Encrypts plaintext using AES-256-GCM.
- Generates a 16-byte authentication tag.
- Decrypts ciphertext using the recovered shared secret.
- Verifies the authentication tag during decryption.

### Secure Memory Management

- Uses centralized cleanup paths.
- Handles memory allocation and cryptographic operation failures.
- Securely frees secret keys and shared-secret buffers.
- Cleanses temporary encryption and decryption buffers.

## 4. Project Files

| File | Description |
|---|---|
| kem_demo.c | ML-KEM-768 key generation and shared-secret verification |
| pqc_encrypt_demo.c | ML-KEM-768 and AES-256-GCM encryption/decryption |
| ../tests/test_gcm_tampering.c | Tests ciphertext tampering detection |
| ../tests/test_gcm_tag_tampering.c | Tests authentication-tag tampering detection |

## 5. Compilation

### Compile the KEM Demo

```bash
gcc -Wall -Wextra -Wpedantic pqc-engine/kem_demo.c \
-o pqc-engine/kem_demo $(pkg-config --cflags --libs liboqs)

cd ~/QuantumVault && cat >> pqc-engine/README.md <<'EOF'

## 6. Reusable QuantumVault Cryptography API

The reusable C API is provided through:

- `quantumvault_crypto.h` — public API declarations and size constants.
- `quantumvault_crypto.c` — cryptographic implementation.
- `test_crypto_api.c` — API validation tests.

### Available Functions

| Function | Purpose |
|---|---|
| `qv_generate_keypair()` | Generates and saves an ML-KEM-768 keypair |
| `qv_encrypt_file()` | Encrypts binary data using ML-KEM-768 and AES-256-GCM |
| `qv_decrypt_file()` | Authenticates and decrypts encrypted data |
| `qv_free_buffer()` | Securely cleans and frees allocated buffers |

### Encryption Format

The encrypted output uses the following envelope:

| Component | Size |
|---|---:|
| Magic identifier (`QV01`) | 4 bytes |
| ML-KEM-768 ciphertext | 1088 bytes |
| AES-GCM nonce | 12 bytes |
| Authentication tag | 16 bytes |
| Encrypted payload | Variable |

HKDF-SHA256 derives the AES-256-GCM key from the ML-KEM shared secret.

### Build and Test

Compile the reusable API test:

```bash
gcc -Wall -Wextra -Wpedantic -Werror \
pqc-engine/test_crypto_api.c \
pqc-engine/quantumvault_crypto.c \
-o /tmp/qv_crypto_test \
$(pkg-config --cflags --libs liboqs openssl)
