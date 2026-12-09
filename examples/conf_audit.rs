//! Confidence-audit grid: lockzippy vs vendored competitor C at matched
//! settings (see study/confidence-audit-lockzippy.md and ffi/anchor.c).
//!
//! ```text
//! cargo run --release --features ffi-anchor --example conf_audit -- kdf [pw] [power] [reps]
//! cargo run --release --features ffi-anchor --example conf_audit -- cbc-dec [file] [reps]
//! cargo run --release --features ffi-anchor --example conf_audit -- cbc-enc [file] [reps]
//! cargo run --release --features ffi-anchor --example conf_audit -- all
//! ```
//!
//! Every engine's output is cross-checked against ours (FNV digest) before
//! any timing; a mismatch aborts the section. Buffers are file-backed or
//! seeded (xorshift), so runs are comparable across engines and sessions.

use std::time::Instant;

use lockzippy::decrypt::{decrypt_aes256_cbc, decrypt_aes256_cbc_in_place, derive_key};
use lockzippy::encrypt::{
    encrypt_aes256_cbc, encrypt_aes256_cbc_in_place, encrypt_aes256_cbc_in_place_hot,
};
use lockzippy::ffi_anchor as anchor;

fn stats(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    (v[0], v[v.len() / 2], v[v.len() - 1])
}

fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf29ce484222325u64, |h, &b| {
        (h ^ b as u64).wrapping_mul(0x100000001b3)
    })
}

/// File-backed 16-byte-aligned ciphertext; generated once (seeded xorshift)
/// and reused across runs so engines and sessions share bit-exact inputs.
fn get_ct(path: &str, want_len: usize) -> Vec<u8> {
    if let Ok(ct) = std::fs::read(path) {
        if ct.len() >= want_len {
            let mut ct = ct;
            ct.truncate(ct.len() / 16 * 16);
            return ct;
        }
    }
    let mut s: u64 = 0x9e37_79b9_7f4a_7c15;
    let ct: Vec<u8> = (0..want_len)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s >> 24) as u8
        })
        .collect();
    if let Some(dir) = std::path::Path::new(path).parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(path, &ct);
    println!("  (generated {path}; {} bytes)", ct.len());
    ct
}

fn section_kdf(pw: &str, power: u8, reps: usize) {
    let pw16: Vec<u8> = pw.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let key_ours = derive_key(pw, &[], power);
    let key_ossl = anchor::ossl_kdf(&pw16, &[], power).expect("ossl kdf");
    let key_mbed = anchor::mbedtls_kdf(&pw16, &[], power).expect("mbedtls kdf");
    assert_eq!(
        key_ours, key_ossl,
        "byte-identity: our KDF != OpenSSL KDF (pw={pw:?})"
    );
    assert_eq!(
        key_ours, key_mbed,
        "byte-identity: our KDF != mbedTLS KDF (pw={pw:?})"
    );

    // Reps are interleaved across engines so frequency drift hits all of them.
    let mut t_ours = Vec::with_capacity(reps);
    let mut t_ossl = Vec::with_capacity(reps);
    let mut t_mbed = Vec::with_capacity(reps);
    for _ in 0..reps {
        t_ours.push(timed_ms(|| {
            std::hint::black_box(derive_key(pw, &[], power));
        }));
        t_ossl.push(timed_ms(|| {
            std::hint::black_box(anchor::ossl_kdf(&pw16, &[], power));
        }));
        t_mbed.push(timed_ms(|| {
            std::hint::black_box(anchor::mbedtls_kdf(&pw16, &[], power));
        }));
    }
    let o = stats(t_ours);
    let s = stats(t_ossl);
    let m = stats(t_mbed);
    println!("kdf pw={pw} power={power} reps={reps}");
    println!(
        "  ours    median={:.2}ms min={:.2} max={:.2}",
        o.1, o.0, o.2
    );
    println!(
        "  openssl median={:.2}ms min={:.2} max={:.2}",
        s.1, s.0, s.2
    );
    println!(
        "  mbedtls median={:.2}ms min={:.2} max={:.2}",
        m.1, m.0, m.2
    );
}

fn timed_ms(f: impl FnMut()) -> f64 {
    let mut f = f;
    let start = Instant::now();
    f();
    start.elapsed().as_secs_f64() * 1e3
}

fn section_cbc(dec: bool, path: &str, reps: usize) {
    let ct = get_ct(path, 16 << 20);
    let key = [0x5au8; 32];
    let iv = [0xa5u8; 16];

    if dec {
        let mut pt_ossl = vec![0u8; ct.len()];
        let mut pt_mbed = vec![0u8; ct.len()];
        let mut pt_tiny = vec![0u8; ct.len()];
        let pt_ours = decrypt_aes256_cbc(&ct, &key, &iv).expect("our decrypt");
        assert!(
            anchor::ossl_cbc_dec(&ct, &key, &iv, &mut pt_ossl),
            "ossl cbc-dec failed"
        );
        assert!(
            anchor::mbedtls_cbc_dec(&ct, &key, &iv, &mut pt_mbed),
            "mbedtls cbc-dec failed"
        );
        assert!(
            anchor::tinyaes_cbc_dec(&ct, &key, &iv, &mut pt_tiny),
            "tiny-aes cbc-dec failed"
        );
        // The in-place production entry must produce the same bytes.
        let mut pt_inplace = ct.clone();
        decrypt_aes256_cbc_in_place(&mut pt_inplace, &key, &iv).expect("our decrypt in place");
        let d_ours = fnv(&pt_ours);
        assert_eq!(
            fnv(&pt_inplace),
            d_ours,
            "byte-identity: in-place decrypt != Vec API"
        );
        assert_eq!(
            d_ours,
            fnv(&pt_ossl),
            "byte-identity: our CBC decrypt != OpenSSL"
        );
        assert_eq!(
            d_ours,
            fnv(&pt_mbed),
            "byte-identity: our CBC decrypt != mbedTLS"
        );
        assert_eq!(
            d_ours,
            fnv(&pt_tiny),
            "byte-identity: our CBC decrypt != tiny-AES"
        );

        // Ours allocates its destination (production API); the C anchors write
        // into preallocated buffers. That copy is the mechanism under audit;
        // the in-place API row isolates the same core without it (its reload
        // `pt_inplace.copy_from_slice(&ct)` sits OUTSIDE the timed call).
        let mut inplace_buf = ct.clone();
        let mut ours = Vec::with_capacity(reps);
        let mut ours_ip = Vec::with_capacity(reps);
        let mut ossl = Vec::with_capacity(reps);
        let mut mbed = Vec::with_capacity(reps);
        let mut tiny = Vec::with_capacity(reps);
        for _ in 0..reps {
            ours.push(timed_ms(|| {
                std::hint::black_box(decrypt_aes256_cbc(&ct, &key, &iv).unwrap());
            }));
            inplace_buf.copy_from_slice(&ct);
            ours_ip.push(timed_ms(|| {
                decrypt_aes256_cbc_in_place(&mut inplace_buf, &key, &iv).unwrap();
            }));
            ossl.push(timed_ms(|| {
                anchor::ossl_cbc_dec(&ct, &key, &iv, &mut pt_ossl);
            }));
            mbed.push(timed_ms(|| {
                anchor::mbedtls_cbc_dec(&ct, &key, &iv, &mut pt_mbed);
            }));
            tiny.push(timed_ms(|| {
                anchor::tinyaes_cbc_dec(&ct, &key, &iv, &mut pt_tiny);
            }));
        }
        println!("cbc-dec bytes={} reps={reps} file={path}", ct.len());
        for (engine, s, _d) in [
            ("ours-vec", stats(ours), d_ours),
            ("ours-inplace", stats(ours_ip), d_ours),
            ("openssl", stats(ossl), d_ours),
            ("mbedtls", stats(mbed), d_ours),
            ("tiny-aes", stats(tiny), d_ours),
        ] {
            println!(
                "  {:9} median={:.2}ms min={:.2} max={:.2} {:>6.0}MB/s",
                engine,
                s.1,
                s.0,
                s.2,
                ct.len() as f64 / 1e6 / (s.1 / 1e3)
            );
        }
        return;
    }

    // cbc-enc
    let mut ct_ossl = vec![0u8; ct.len()];
    let mut ct_mbed = vec![0u8; ct.len()];
    let mut ct_tiny = vec![0u8; ct.len()];
    let ct_ours = encrypt_aes256_cbc(&ct, &key, &iv).expect("our encrypt");
    assert!(
        anchor::ossl_cbc_enc(&ct, &key, &iv, &mut ct_ossl),
        "ossl cbc-enc failed"
    );
    assert!(
        anchor::mbedtls_cbc_enc(&ct, &key, &iv, &mut ct_mbed),
        "mbedtls cbc-enc failed"
    );
    assert!(
        anchor::tinyaes_cbc_enc(&ct, &key, &iv, &mut ct_tiny),
        "tiny-aes cbc-enc failed"
    );
    let d_ours = fnv(&ct_ours);
    assert_eq!(
        d_ours,
        fnv(&ct_ossl),
        "byte-identity: our CBC encrypt != OpenSSL"
    );
    assert_eq!(
        d_ours,
        fnv(&ct_mbed),
        "byte-identity: our CBC encrypt != mbedTLS"
    );
    assert_eq!(
        d_ours,
        fnv(&ct_tiny),
        "byte-identity: our CBC encrypt != tiny-AES"
    );
    // The in-place production entry must match the Vec API byte-for-byte.
    let mut ct_inplace = vec![0u8; ct.len()];
    ct_inplace.copy_from_slice(&ct);
    encrypt_aes256_cbc_in_place(&mut ct_inplace, ct.len(), &key, &iv)
        .expect("our encrypt in place");
    assert_eq!(
        fnv(&ct_inplace),
        d_ours,
        "byte-identity: in-place encrypt != Vec API"
    );
    // The hot-path production entry must match the Vec API byte-for-byte.
    let mut ct_hot = vec![0u8; ct.len()];
    ct_hot.copy_from_slice(&ct);
    encrypt_aes256_cbc_in_place_hot(&mut ct_hot, ct.len(), &key, &iv).expect("our encrypt hot");
    assert_eq!(
        fnv(&ct_hot),
        d_ours,
        "byte-identity: hot encrypt != Vec API"
    );

    // ours-vec carries the fresh alloc + init + copy of the plain API;
    // ours-inplace encrypts straight over a reused buffer whose plaintext is
    // reloaded OUTSIDE the timed call (matched with the C anchors).
    // ours-hot is the schedule-hoisted single-closure entry (src/encrypt/cbc_hot.rs).
    let mut inplace_buf = vec![0u8; ct.len()];
    let mut ours = Vec::with_capacity(reps);
    let mut ours_ip = Vec::with_capacity(reps);
    let mut ours_hot = Vec::with_capacity(reps);
    let mut ossl = Vec::with_capacity(reps);
    let mut mbed = Vec::with_capacity(reps);
    let mut tiny = Vec::with_capacity(reps);
    for _ in 0..reps {
        ours.push(timed_ms(|| {
            std::hint::black_box(encrypt_aes256_cbc(&ct, &key, &iv).unwrap());
        }));
        inplace_buf.copy_from_slice(&ct);
        ours_ip.push(timed_ms(|| {
            encrypt_aes256_cbc_in_place(&mut inplace_buf, ct.len(), &key, &iv).unwrap();
        }));
        inplace_buf.copy_from_slice(&ct);
        ours_hot.push(timed_ms(|| {
            encrypt_aes256_cbc_in_place_hot(&mut inplace_buf, ct.len(), &key, &iv).unwrap();
        }));
        ossl.push(timed_ms(|| {
            anchor::ossl_cbc_enc(&ct, &key, &iv, &mut ct_ossl);
        }));
        mbed.push(timed_ms(|| {
            anchor::mbedtls_cbc_enc(&ct, &key, &iv, &mut ct_mbed);
        }));
        tiny.push(timed_ms(|| {
            anchor::tinyaes_cbc_enc(&ct, &key, &iv, &mut ct_tiny);
        }));
    }
    println!("cbc-enc bytes={} reps={reps} file={path}", ct.len());
    for (engine, s, _d) in [
        ("ours-vec", stats(ours), d_ours),
        ("ours-inplace", stats(ours_ip), d_ours),
        ("ours-hot", stats(ours_hot), d_ours),
        ("openssl", stats(ossl), d_ours),
        ("mbedtls", stats(mbed), d_ours),
        ("tiny-aes", stats(tiny), d_ours),
    ] {
        println!(
            "  {:9} median={:.2}ms min={:.2} max={:.2} {:>6.0}MB/s",
            engine,
            s.1,
            s.0,
            s.2,
            ct.len() as f64 / 1e6 / (s.1 / 1e3)
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("all");
    let default_ct = "/tmp/lockzippy-conf/cbc16m.bin";
    match cmd {
        "kdf" => section_kdf(
            args.get(1).map(String::as_str).unwrap_or("7zippy-census"),
            args.get(2).map(|s| s.parse().unwrap()).unwrap_or(19),
            args.get(3).map(|s| s.parse().unwrap()).unwrap_or(9),
        ),
        "cbc-dec" => section_cbc(
            true,
            args.get(1).map(String::as_str).unwrap_or(default_ct),
            args.get(2).map(|s| s.parse().unwrap()).unwrap_or(7),
        ),
        "cbc-enc" => section_cbc(
            false,
            args.get(1).map(String::as_str).unwrap_or(default_ct),
            args.get(2).map(|s| s.parse().unwrap()).unwrap_or(7),
        ),
        "all" => {
            section_kdf("7zippy-census", 19, 9);
            section_cbc(true, default_ct, 7);
            section_cbc(false, default_ct, 7);
        }
        _ => eprintln!("usage: conf_audit kdf|cbc-dec|cbc-enc|all [args]"),
    }
}
