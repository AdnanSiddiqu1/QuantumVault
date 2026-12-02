use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let source = manifest.join("../pqc-engine/quantumvault_crypto.c");
    let object = out.join("quantumvault_crypto.o");
    let archive = out.join("libquantumvault_crypto.a");

    let status = Command::new("cc")
        .args([
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Werror",
            "-fPIC",
            "-I/usr/local/include",
            "-c",
        ])
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .status()
        .expect("Failed to run C compiler");
    assert!(status.success(), "C cryptography compilation failed");

    let status = Command::new("ar")
        .arg("crus")
        .arg(&archive)
        .arg(&object)
        .status()
        .expect("Failed to run ar");
    assert!(status.success(), "C library archive creation failed");

    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-search=native=/usr/local/lib");
    println!("cargo:rustc-link-lib=static=quantumvault_crypto");
    println!("cargo:rustc-link-lib=oqs");
    println!("cargo:rustc-link-lib=crypto");
    println!("cargo:rerun-if-changed={}", source.display());
}
