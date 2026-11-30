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
- Successfully compiled and ran the project with FUSE support.

## Project Structure

- `Cargo.toml` - Rust project and dependency configuration.
- `Cargo.lock` - Locked dependency versions.
- `src/main.rs` - Filesystem initialization logic.
- `vault-storage/` - Local storage directory.

## Build and Run

```bash
cargo check
cargo run
