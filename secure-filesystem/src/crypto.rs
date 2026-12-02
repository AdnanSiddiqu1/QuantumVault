use std::ffi::CString;
use std::os::raw::{c_char, c_int};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::slice;

unsafe extern "C" {
    fn qv_generate_keypair(public_path: *const c_char, secret_path: *const c_char) -> c_int;
    fn qv_encrypt_file(
        public_path: *const c_char,
        plaintext: *const u8,
        plaintext_len: usize,
        output: *mut *mut u8,
        output_len: *mut usize,
    ) -> c_int;
    fn qv_decrypt_file(
        secret_path: *const c_char,
        input: *const u8,
        input_len: usize,
        output: *mut *mut u8,
        output_len: *mut usize,
    ) -> c_int;
    fn qv_free_buffer(buffer: *mut u8, length: usize);
}

fn path_string(path: &Path) -> Result<CString, String> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| "Path contains a null byte".to_string())
}

pub fn generate_keypair(public: &Path, secret: &Path) -> Result<(), String> {
    let public = path_string(public)?;
    let secret = path_string(secret)?;

    let result = unsafe { qv_generate_keypair(public.as_ptr(), secret.as_ptr()) };

    if result == 1 {
        Ok(())
    } else {
        Err("Keypair generation failed".to_string())
    }
}

pub fn encrypt(public: &Path, plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let public = path_string(public)?;
    let mut output = ptr::null_mut();
    let mut output_len = 0;

    let result = unsafe {
        qv_encrypt_file(
            public.as_ptr(),
            plaintext.as_ptr(),
            plaintext.len(),
            &mut output,
            &mut output_len,
        )
    };

    if result != 1 {
        return Err("Encryption failed".to_string());
    }

    let data = if output_len == 0 {
        Vec::new()
    } else if output.is_null() {
        return Err("Encryption returned an invalid buffer".to_string());
    } else {
        unsafe { slice::from_raw_parts(output, output_len).to_vec() }
    };

    if !output.is_null() {
        unsafe { qv_free_buffer(output, output_len) };
    }

    Ok(data)
}

pub fn decrypt(secret: &Path, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    let secret = path_string(secret)?;
    let mut output = ptr::null_mut();
    let mut output_len = 0;

    let result = unsafe {
        qv_decrypt_file(
            secret.as_ptr(),
            ciphertext.as_ptr(),
            ciphertext.len(),
            &mut output,
            &mut output_len,
        )
    };

    if result != 1 {
        return Err("Decryption or authentication failed".to_string());
    }

    let data = if output_len == 0 {
        Vec::new()
    } else if output.is_null() {
        return Err("Decryption returned an invalid buffer".to_string());
    } else {
        unsafe { slice::from_raw_parts(output, output_len).to_vec() }
    };

    if !output.is_null() {
        unsafe { qv_free_buffer(output, output_len) };
    }

    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn rust_c_crypto_round_trip() {
        let base = std::env::temp_dir().join(format!("quantumvault_rust_{}", std::process::id()));
        let public = base.with_extension("pub");
        let secret = base.with_extension("sec");

        let _ = fs::remove_file(&public);
        let _ = fs::remove_file(&secret);

        generate_keypair(&public, &secret).expect("keypair generation");

        let original = b"QuantumVault Rust-C integration test";
        let encrypted = encrypt(&public, original).expect("encryption");
        let decrypted = decrypt(&secret, &encrypted).expect("decryption");

        assert_eq!(decrypted, original);

        let mut tampered = encrypted.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(decrypt(&secret, &tampered).is_err());

        fs::remove_file(public).unwrap();
        fs::remove_file(secret).unwrap();
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;
    use std::fs;

    #[test]
    fn rejects_decryption_with_wrong_key() {
        let base =
            std::env::temp_dir().join(format!("quantumvault_wrong_key_{}", std::process::id()));

        let public_a = base.with_extension("a.pub");
        let secret_a = base.with_extension("a.sec");
        let public_b = base.with_extension("b.pub");
        let secret_b = base.with_extension("b.sec");

        generate_keypair(&public_a, &secret_a).unwrap();
        generate_keypair(&public_b, &secret_b).unwrap();

        let encrypted = encrypt(&public_a, b"Protected QuantumVault data").unwrap();

        assert!(decrypt(&secret_b, &encrypted).is_err());

        fs::remove_file(public_a).unwrap();
        fs::remove_file(secret_a).unwrap();
        fs::remove_file(public_b).unwrap();
        fs::remove_file(secret_b).unwrap();
    }
}
