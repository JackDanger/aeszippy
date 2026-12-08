//! FFI anchors to the vendored competitor C stacks (bench-only).
//!
//! Built only under `--features ffi-anchor` (see build.rs): OpenSSL EVP as
//! the C oracle, mbedTLS 3.6.4, tiny-AES-c. The production path never links
//! these; they exist for the confidence-audit grid and third-party
//! byte-identity spot checks in study/confidence-audit-lockzippy.md.

#![cfg(feature = "ffi-anchor")]

use std::ffi::c_int;

// OpenSSL EVP (libcrypto.a, built from external/openssl via Configure).
unsafe extern "C" {
    fn anchor_ossl_kdf(
        pw: *const u8,
        pw_len: usize,
        salt: *const u8,
        salt_len: usize,
        power: u32,
        out: *mut u8,
    ) -> c_int;
    fn anchor_ossl_cbc_dec(
        ct: *const u8,
        ct_len: usize,
        key: *const u8,
        iv: *const u8,
        pt: *mut u8,
    ) -> c_int;
    fn anchor_ossl_cbc_enc(
        pt: *const u8,
        pt_len: usize,
        key: *const u8,
        iv: *const u8,
        ct: *mut u8,
    ) -> c_int;

    // mbedTLS 3.6.4 subset (external/mbedtls/library via cc).
    fn anchor_mbedtls_kdf(
        pw: *const u8,
        pw_len: usize,
        salt: *const u8,
        salt_len: usize,
        power: u32,
        out: *mut u8,
    ) -> c_int;
    fn anchor_mbedtls_cbc_dec(
        ct: *const u8,
        ct_len: usize,
        key: *const u8,
        iv: *const u8,
        pt: *mut u8,
    ) -> c_int;
    fn anchor_mbedtls_cbc_enc(
        pt: *const u8,
        pt_len: usize,
        key: *const u8,
        iv: *const u8,
        ct: *mut u8,
    ) -> c_int;

    // tiny-AES-c (software baseline).
    fn anchor_tinyaes_cbc_dec(
        ct: *const u8,
        ct_len: usize,
        key: *const u8,
        iv: *const u8,
        pt: *mut u8,
    ) -> c_int;
    fn anchor_tinyaes_cbc_enc(
        pt: *const u8,
        pt_len: usize,
        key: *const u8,
        iv: *const u8,
        ct: *mut u8,
    ) -> c_int;
}

/// OpenSSL EVP_Digest-based 7z KDF.
pub fn ossl_kdf(pw_utf16le: &[u8], salt: &[u8], power: u8) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    // SAFETY: anchors are plain C calls with valid pointers and lengths for
    // the duration of the call (see ffi/anchor.c).
    let rc = unsafe {
        anchor_ossl_kdf(
            pw_utf16le.as_ptr(),
            pw_utf16le.len(),
            salt.as_ptr(),
            salt.len(),
            power as u32,
            out.as_mut_ptr(),
        )
    };
    (rc == 0).then_some(out)
}

/// mbedTLS SHA-256-based 7z KDF.
pub fn mbedtls_kdf(pw_utf16le: &[u8], salt: &[u8], power: u8) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    let rc = unsafe {
        anchor_mbedtls_kdf(
            pw_utf16le.as_ptr(),
            pw_utf16le.len(),
            salt.as_ptr(),
            salt.len(),
            power as u32,
            out.as_mut_ptr(),
        )
    };
    (rc == 0).then_some(out)
}

/// OpenSSL EVP AES-256-CBC decrypt into `pt` (caller-allocated).
pub fn ossl_cbc_dec(ct: &[u8], key: &[u8; 32], iv: &[u8; 16], pt: &mut [u8]) -> bool {
    let rc = unsafe {
        anchor_ossl_cbc_dec(
            ct.as_ptr(),
            ct.len(),
            key.as_ptr(),
            iv.as_ptr(),
            pt.as_mut_ptr(),
        )
    };
    rc == 0
}

/// OpenSSL EVP AES-256-CBC encrypt into `ct`.
pub fn ossl_cbc_enc(pt: &[u8], key: &[u8; 32], iv: &[u8; 16], ct: &mut [u8]) -> bool {
    let rc = unsafe {
        anchor_ossl_cbc_enc(
            pt.as_ptr(),
            pt.len(),
            key.as_ptr(),
            iv.as_ptr(),
            ct.as_mut_ptr(),
        )
    };
    rc == 0
}

/// mbedTLS AES-256-CBC decrypt into `pt`.
pub fn mbedtls_cbc_dec(ct: &[u8], key: &[u8; 32], iv: &[u8; 16], pt: &mut [u8]) -> bool {
    let rc = unsafe {
        anchor_mbedtls_cbc_dec(
            ct.as_ptr(),
            ct.len(),
            key.as_ptr(),
            iv.as_ptr(),
            pt.as_mut_ptr(),
        )
    };
    rc == 0
}

/// mbedTLS AES-256-CBC encrypt into `ct`.
pub fn mbedtls_cbc_enc(pt: &[u8], key: &[u8; 32], iv: &[u8; 16], ct: &mut [u8]) -> bool {
    let rc = unsafe {
        anchor_mbedtls_cbc_enc(
            pt.as_ptr(),
            pt.len(),
            key.as_ptr(),
            iv.as_ptr(),
            ct.as_mut_ptr(),
        )
    };
    rc == 0
}

/// tiny-AES AES-256-CBC decrypt into `pt` (copies once inside the anchor).
pub fn tinyaes_cbc_dec(ct: &[u8], key: &[u8; 32], iv: &[u8; 16], pt: &mut [u8]) -> bool {
    let rc = unsafe {
        anchor_tinyaes_cbc_dec(
            ct.as_ptr(),
            ct.len(),
            key.as_ptr(),
            iv.as_ptr(),
            pt.as_mut_ptr(),
        )
    };
    rc == 0
}

/// tiny-AES AES-256-CBC encrypt into `ct` (copies once inside the anchor).
pub fn tinyaes_cbc_enc(pt: &[u8], key: &[u8; 32], iv: &[u8; 16], ct: &mut [u8]) -> bool {
    let rc = unsafe {
        anchor_tinyaes_cbc_enc(
            pt.as_ptr(),
            pt.len(),
            key.as_ptr(),
            iv.as_ptr(),
            ct.as_mut_ptr(),
        )
    };
    rc == 0
}
