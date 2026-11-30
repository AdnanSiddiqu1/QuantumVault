# QuantumVault Secure Filesystem

## Overview

The QuantumVault Secure Filesystem is being developed in Rust using FUSE. It provides a filesystem layer that will eventually integrate post-quantum cryptography to protect stored files.

## Implemented Components

### 1. Rust Filesystem Foundation
- Initialized a Rust binary project using Cargo.
- Added filesystem configuration and storage validation.
- Implemented automatic storage directory creation.
- Added initialization error handling.

### 2. FUSE Foundation
- Integrated the `fuser` Rust crate (version 0.19.0).
- Configured dependencies using Cargo.
- Verified compatibility with Rust 1.93.1.
- Added `libc` for process user and group information.
- Successfully compiled and ran the project with FUSE support.

### 3. FUSE Mount Implementation
- Implemented the `QuantumVaultFS` filesystem using the FUSE `Filesystem` trait.
- Added root directory attributes and basic `lookup` and `getattr` operations.
- Configured QuantumVault mount options and owner access.
- Added mount and storage directory validation.
- Successfully mounted and unmounted the filesystem.

### 4. File Read/Write Interception
- Implemented directory listing using `readdir`.
- Added file lookup and metadata retrieval.
- Implemented file creation using `create`.
- Added file opening using `open`.
- Implemented file reading using `read`.
- Implemented file writing using `write`.
- Added file-size modification and truncation support using `setattr`.
- Added filename validation and filesystem error handling.
- Verified file creation, reading, writing, appending, and truncation through the mounted filesystem.
- Confirmed that file contents are correctly stored in the backing storage directory.

## Testing and Validation

The following checks were completed successfully:

- `cargo fmt --check` - Passed.
- `cargo check` - Passed without errors or warnings.
- `cargo test` - Passed (0 automated tests currently defined).
- Manual FUSE testing - File operations verified successfully.
- Backing storage verification - Confirmed written contents.
- Mount and unmount verification - Successful.

## Project Structure

- `Cargo.toml` - Rust project and dependency configuration.
- `Cargo.lock` - Locked dependency versions.
- `src/main.rs` - FUSE filesystem implementation and initialization.
- `vault-storage/` - Local backing storage directory.
- `mountpoint/` - FUSE mount directory.

## Build and Run

```bash
cargo check
cargo run
```

## Current Development Status

The FUSE filesystem foundation and basic file read/write interception are implemented.

Files are currently stored as regular plaintext files in the backing storage directory. Post-quantum encryption integration is planned for a later development phase.
