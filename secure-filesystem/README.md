# QuantumVault Secure Filesystem

## Overview
The secure filesystem component is being developed in Rust.
It will provide a FUSE-based layer for protecting files using
post-quantum cryptography.

## Implemented Components

### Rust Filesystem Foundation
- Initialized a Rust binary project using Cargo.
- Added filesystem configuration and storage validation.
- Implemented automatic storage directory creation.
- Added initialization error handling.

### FUSE Foundation
- Integrated the fuser Rust crate (version 0.19.0).
- Configured the dependency using Cargo.
- Verified compatibility with Rust 1.93.1.
- Added libc for process user and group information.
- Successfully compiled and ran the project with FUSE support.

### FUSE Mount Implementation
- Implemented the QuantumVaultFS filesystem using the FUSE Filesystem trait.
- Added root directory attributes and basic lookup/getattr operations.
- Configured the QuantumVault mount options and owner access.
- Added mount and storage directory validation.
- Successfully mounted the filesystem and verified it with mountpoint.
- Successfully unmounted the filesystem using fusermount3.
- File listing and read/write operations remain future work.

## Project Structure

- `Cargo.toml` - Rust project and dependency configuration.
- `Cargo.lock` - Locked dependency versions.
- `src/main.rs` - FUSE filesystem implementation and initialization.
- `vault-storage/` - Local storage directory.
- `mountpoint/` - FUSE mount directory.

## Build and Run

```bash
cargo check
cargo run
```
