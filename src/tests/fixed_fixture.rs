//! Byte-identity pins for the hardware-dispatch backend swap.
//!
//! The expected values below were captured from lockzippy 0.0.2 (RustCrypto
//! `aes 0.8` / `sha2 0.10`, software paths on aarch64) BEFORE the move to
//! `aes 0.9` / `sha2 0.11` (runtime ARMv8 AES/SHA2 dispatch). Any backend
//! change must keep these exact bytes. The NIST vector is externally sourced.

use crate::decrypt::{decrypt_7z, decrypt_aes256_cbc, decrypt_aes256_cbc_in_place, derive_key};
use crate::encrypt::{encrypt_aes256_cbc, encrypt_aes256_cbc_in_place};
use sha2::{Digest, Sha256};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Deterministic xorshift fixture (1 MiB + 48 bytes, block aligned).
fn fixture() -> Vec<u8> {
    let mut s: u64 = 0x9e37_79b9_7f4a_7c15;
    (0..(1 << 20) + 48)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s >> 24) as u8
        })
        .collect()
}

/// The census lane's KDF (password `7zippy-census`, no salt, NumCyclesPower=19).
#[test]
fn census_kdf_key_is_pinned() {
    let key = derive_key("7zippy-census", &[], 19);
    assert_eq!(
        hex(&key),
        "89fb9e7ff2a92645f5e647878aef30d01359e4bea4b042bc162ed61a0b03fb06"
    );
}

/// Salt + non-ASCII password + odd round count exercise the KDF's byte layout
/// (UTF-16LE surrogate pair, record length not a divisor of 64).
#[test]
fn salted_unicode_kdf_key_is_pinned() {
    let key = derive_key("pässwörd-🔐", &[0xde, 0xad, 0xbe, 0xef, 0x01], 13);
    assert_eq!(
        hex(&key),
        "2b693ae4d951f3b948d78a86cce9816f51189109fed886b0d39a9917e8290853"
    );
    assert_eq!(
        hex(&derive_key("", &[], 0)),
        "af5570f5a1810b7af78caf4bc70a660f0df51e42baf91d4de5b2328de0e83dfc"
    );
}

/// Fixed 1 MiB fixture decrypt: SHA-256 of the plaintext is pinned.
#[test]
fn fixed_fixture_decrypt_is_pinned() {
    let key = derive_key("7zippy-census", &[], 10);
    let iv = [0x5au8; 16];
    let pt = decrypt_aes256_cbc(&fixture(), &key, &iv).unwrap();
    assert_eq!(
        hex(&Sha256::digest(&pt)),
        "bb37b48548c7743b52de1665a75d893b965b6ab8e70fd26c8592c51153bdd31a"
    );
    // Round trip through the encrypt path restores the fixture exactly.
    assert_eq!(encrypt_aes256_cbc(&pt, &key, &iv).unwrap(), fixture());
}

/// `decrypt_7z` (props parse + KDF + CBC) on the fixture with a 7zz-shaped
/// props blob: NumCyclesPower=19, no salt, 16-byte IV.
#[test]
fn decrypt_7z_props_path_is_pinned() {
    let mut props = vec![0x53u8, 0x0F];
    props.extend_from_slice(&[0x11u8; 16]);
    let pt = decrypt_7z(&fixture()[..4096], &props, "7zippy-census").unwrap();
    assert_eq!(
        hex(&Sha256::digest(&pt)),
        "2f735edb658bc156f3925cca27116df577af4edbc2d1a98bf9b6f0a9b364eecc"
    );
}

/// NIST SP 800-38A F.2.6 CBC-AES256.Decrypt (first two blocks).
#[test]
fn nist_sp800_38a_cbc_aes256_decrypt() {
    let un = |s: &str| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    let key: [u8; 32] = un("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
        .try_into()
        .unwrap();
    let iv: [u8; 16] = un("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
    let ct = un("f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d");
    let pt = decrypt_aes256_cbc(&ct, &key, &iv).unwrap();
    assert_eq!(
        hex(&pt),
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
    );
}

/// The in-place path must produce the same bytes as the Vec-returning API
/// (byte-identity gate for the added zero-copy entry points).
#[test]
fn in_place_round_trip_matches_allocating_api() {
    let key = derive_key("7zippy-census", &[], 10);
    let iv = [0x5au8; 16];
    let fixture = fixture();

    // Decrypt: in-place result equals the allocating API bit-for-bit.
    let ours_vec = decrypt_aes256_cbc(&fixture, &key, &iv).unwrap();
    let mut in_place = fixture.clone();
    decrypt_aes256_cbc_in_place(&mut in_place, &key, &iv).unwrap();
    assert_eq!(in_place, ours_vec);

    // Encrypt round trip: in-place ciphertext equals the allocating API on
    // an unaligned (zero-padded) length, and decrypts back exactly.
    let ours_ct = encrypt_aes256_cbc(&fixture, &key, &iv).unwrap();
    let padded_len = ours_ct.len();
    let mut buf = vec![0u8; padded_len];
    buf[..fixture.len()].copy_from_slice(&fixture);
    encrypt_aes256_cbc_in_place(&mut buf, fixture.len(), &key, &iv).unwrap();
    assert_eq!(buf, ours_ct);

    // The encrypt_in_place output decrypts (in place) to the fixture.
    decrypt_aes256_cbc_in_place(&mut buf, &key, &iv).unwrap();
    assert_eq!(buf[..fixture.len()], fixture);
}

/// Odd lengths exercise the zero-padding + alignment gates of the in-place
/// encrypt path.
#[test]
fn in_place_encrypt_odd_lengths_are_zero_padded() {
    let key = derive_key("7zippy-pads", &[], 1);
    let iv = [0x33u8; 16];
    for msg_len in [1usize, 15, 17, 33] {
        let msg: Vec<u8> = (0..msg_len).map(|i| (i % 251) as u8).collect();
        let padded_len = msg_len.div_ceil(16) * 16;
        let mut buf = vec![0u8; padded_len];
        buf[..msg_len].copy_from_slice(&msg);
        encrypt_aes256_cbc_in_place(&mut buf, msg_len, &key, &iv).unwrap();

        let expected = encrypt_aes256_cbc(&msg, &key, &iv).unwrap();
        assert_eq!(buf, expected, "msg_len={msg_len}");
    }
    // Non-block-aligned buffer; odd msg_len within it must be rejected.
    let mut odd = vec![0u8; 20];
    assert!(matches!(
        encrypt_aes256_cbc_in_place(&mut odd, 3, &key, &iv),
        Err(crate::error::LockzippyError::InvalidCiphertextLength(20))
    ));
    assert!(matches!(
        decrypt_aes256_cbc_in_place(&mut odd, &key, &iv),
        Err(crate::error::LockzippyError::InvalidCiphertextLength(20))
    ));
}
