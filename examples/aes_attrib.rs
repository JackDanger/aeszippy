//! Attribution harness for the AES decode lane (see docs/AES_DECODE_ATTRIBUTION.md).
//!
//! ```text
//! cargo run --release --example aes_attrib -- kdf [password] [num_cycles_power] [reps]
//! cargo run --release --example aes_attrib -- decrypt <ciphertext-file> [reps]
//! ```
//!
//! `kdf` times `derive_key` alone (the 7z SHA-256 KDF); `decrypt` times
//! `decrypt_aes256_cbc` on a file-backed ciphertext (length rounded down to a
//! multiple of 16) with a fixed key/IV. Both print min/median/max wall in ms
//! and a digest of the output so before/after runs can be compared byte-for-byte.
use std::time::Instant;

fn stats(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    (v[0], v[v.len() / 2], v[v.len() - 1])
}

fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf29ce484222325u64, |h, &b| {
        (h ^ b as u64).wrapping_mul(0x100000001b3)
    })
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("kdf") => {
            let pw = args.get(1).map(String::as_str).unwrap_or("7zippy-census");
            let power: u8 = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(19);
            let reps: usize = args.get(3).map(|s| s.parse().unwrap()).unwrap_or(9);
            let mut times = Vec::new();
            let mut key = [0u8; 32];
            for _ in 0..reps {
                let t = Instant::now();
                key = lockzippy::decrypt::derive_key(pw, &[], power);
                times.push(t.elapsed().as_secs_f64() * 1e3);
            }
            let (mn, md, mx) = stats(times);
            let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
            println!("kdf power={power} reps={reps} min={mn:.2}ms median={md:.2}ms max={mx:.2}ms key={hex}");
        }
        Some("decrypt") => {
            let path = args.get(1).expect("ciphertext file");
            let reps: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(9);
            let mut ct = std::fs::read(path).unwrap();
            ct.truncate(ct.len() / 16 * 16);
            let key = [0x5au8; 32];
            let iv = [0xa5u8; 16];
            let mut times = Vec::new();
            let mut digest = 0;
            for _ in 0..reps {
                let t = Instant::now();
                let pt = lockzippy::decrypt::decrypt_aes256_cbc(&ct, &key, &iv).unwrap();
                times.push(t.elapsed().as_secs_f64() * 1e3);
                digest = fnv(&pt);
            }
            let (mn, md, mx) = stats(times);
            let mbps = ct.len() as f64 / 1e6 / (md / 1e3);
            println!(
                "decrypt bytes={} reps={reps} min={mn:.2}ms median={md:.2}ms max={mx:.2}ms {mbps:.0}MB/s fnv={digest:016x}",
                ct.len()
            );
        }
        _ => eprintln!("usage: aes_attrib kdf [pw] [power] [reps] | decrypt <file> [reps]"),
    }
}
