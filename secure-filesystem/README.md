# QuantumVault Secure Filesystem

## Overview
The secure filesystem component is being developed in Rust.
It will provide a FUSE-based layer for protecting files using
post-quantum cryptography.

## Current Implementation

### Rust Filesystem Foundation
- Initialized a Rust binary project using Cargo.
- Added a filesystem configuration structure.
- Implemented storage directory initialization.
- Added storage path validation.
- Added basic initialization error handling.

## Project Structure

- `Cargo.toml` - Rust project configuration.
- `Cargo.lock` - Dependency lock file.
- `src/main.rs` - Filesystem initialization logic.
- `vault-storage/` - Local storage directory.

## Build and Run

```bash
cargo check
cargo run
