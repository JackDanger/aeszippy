# Confidence audit — lockzippy: AES-256-CBC decrypt/encrypt + SHA-256 KDF (NumCyclesPower 19)

**Standing rule in force:** no other implementation may be faster. Per the
receipt family: every competitor row gets a verdict — *ours-under* (we are
faster) / *tie-within-noise* (≤ noise band) / *WE-ARE-SLOWER* (with margin,
mechanism at code level, lever list, and the landed fix gated by byte
identity — or an explicit NO-GO receipt).

**Date:** 2026-12-08 · **Box:** AWS Graviton Neoverse-**V2** (4 cores,
`aes pmull sha1 sha2 sha3 sm4` in /proc/cpuinfo), Linux 6.8, gcc 13.3.0,
rustc 1.100.1. CPU part `0xd40`, the same Graviton family as the 7zippy
census (census v20 collected on V1, same ARMv8 crypto extensions — see
[docs/AES_DECODE_ATTRIBUTION.md](../docs/AES_DECODE_ATTRIBUTION.md), which
cross-references 7zz receipts: 7zz AES-CBC decode 8,304 MB/s, encode
1,393 MB/s, KDF power 19 ≈ 14 ms, SHA-256 1,367 MB/s (7zz b).

## Setup

* engines pinned one core (`taskset -c 3`), medians over interleaved reps,
  every bench run inside the fleet lock
  `while ! mkdir /tmp/jz-fleet/bench.lock 2>/dev/null; do sleep 60; done; …;
  rmdir /tmp/jz-fleet/bench.lock`
* release profile, matched settings:
  * KDF: password `7zippy-census` (our production 3-update/round loop with
    `sha2 0.11`; C anchors: single 34-byte record update/round — same SHA-256
    message, digest-identical, asserted at bench time)
  * CBC: 16 MiB seeded file-backed buffer (`/tmp/lockzippy-conf/cbc16m.bin`),
    key `0x5a*32`, IV `0xa5*16`; ours through the public API (`to_vec` copy
    included), C anchors write into caller-allocated buffers
* byte identity between engines asserted *before* timing
  (FNV digests / key bytes); a mismatch aborts the run
* vendoring (depth-1 submodules, untouched; built by build.rs under
  `--features ffi-anchor` — bench-only, production path stays pure Rust):
  * `external/openssl` @ openssl-3.5.4 (c1eeb94, LTS),
    built `no-shared no-tests -O2`, libcrypto.a
  * `external/mbedtls` @ mbedtls-3.6.4 (c765c83, LTS): cc subset —
    `library/{aes,aesce,sha256,platform_util}.c`, default mbedtls_config
    (MBEDTLS_AESCE_C hardware dispatch is default-on)
  * `external/tiny-AES-c` @ 23856752 (master): cc with `-DCBC=1 -DAES256=1`
  * cargo features: `ffi-anchor = ["dep:cc"]`; `exclude =
    ["external/", "ffi/", "study/"]` keeps the published crate pure Rust

## Inventory (standing-rule receipt list)

1. **Intel AVX2/VAES aes-cbc/xts pipelines — OpenSSL EVP C as the C oracle.**
   Sources at `external/openssl/crypto/aes/asm/aesni-x86_64.pl`,
   `vpaes-x86_64.pl`, `aesni-xts-avx512.pl` (XTS/CFB VAES pipelining), wired
   through `EVP_aes_256_cbc()` provider dispatch. **This box is aarch64**, so
   the AVX2/VAES pipelines are inventoried at source level only; the EVP
   oracle measured here selects the aarch64 row below at runtime
   (`OPENSSL_ia32cap`-equivalent CPUID dispatch in
   `crypto/modes/../providers`). On x86 the same EVP path is the standing
   rule's Intel oracle; on this hardware the oracle class is armv8 asm.
2. **aarch64 ARMv8 crypto extensions via asm/intrinsics.** Two independent
   sources measured:
   * OpenSSL: `crypto/aes/asm/aesv8-armx.pl` (AES block asm),
     `crypto/aes/asm/aes-sha*-armv8.pl` (stitched AES-SHA fused pipelines),
     `bsaes-armv8.pl`/`vpaes-armv8.pl`; EVP dispatches these through
     `EVP_CIPHER_CTX`.
   * mbedTLS: `library/aesce.c` — C intrinsics (`vaeseq_u8` family) over
     ARMv8 CE, runtime feature check, default-on via `MBEDTLS_AESCE_C`.
   * Our production stack rides the *same* instruction set: RustCrypto
     `aes 0.9` / `sha2 0.11` armv8 backends (runtime CPUID dispatch, no cfg —
     the c69f7e3 change). So section 2 measures ours **vs the asm/intrinsics
     reference implementations of the same instructions** — the decisive
     comparison for the "no other impl may be faster" rule on this box.
3. **mbedTLS 3.6.4 C** — AES C core + AES-CE dispatch + SHA-256 C; strong
   portable C baseline (hardware when the CPU provides it).
4. **tiny-AES-c** — pure software C, AES256+CBC; weak baseline, cited for
   the standing-rule list completeness. (No intrinsics, no unrolling.)

## Bench inputs

* 16 MiB seeded xorshift ciphertext/plaintext, file-backed, 16-byte aligned,
  fixed key/IV — identical bytes for every engine (asserted by FNV digest).
* KDF: 2^19 rounds of `salt‖password_utf16le‖round_u64le` (empty salt),
  password `7zippy-census`.

## Grid results

*(filled in by `cargo run --release --features ffi-anchor --example conf_audit`)*

### Section KDF — SHA-256 record loop, NumCyclesPower 19 (2^19 rounds)

| engine | median ms | min | max |
|---|---:|---:|---:|
| ours (sha2 0.11 runtime armv8) | TBD | | |
| openssl EVP_Digest (SHA256 asm) | TBD | | |
| mbedTLS sha256 (C) | TBD | | |

**Verdict:** TBD

### Section CBC decrypt — 16 MiB

| engine | median ms | MB/s |
|---|---:|---:|
| ours | TBD | TBD |
| openssl EVP | TBD | TBD |
| mbedTLS (AES-CE) | TBD | TBD |
| tiny-AES (soft) | TBD | TBD |

**Verdict:** TBD

### Section CBC encrypt — 16 MiB

| engine | median ms | MB/s |
|---|---:|---:|
| ours | TBD | TBD |
| openssl EVP | TBD | TBD |
| mbedTLS (AES-CE) | TBD | TBD |
| tiny-AES (soft) | TBD | TBD |

**Verdict:** TBD

## Landed fixes / NO-GO receipts

TBD after grid.

## Byte-identity gates

* `src/tests/fixed_fixture.rs` (pre-existing pins from the 0.0.1→0.0.2 swap):
  census KDF key, salted UTF-16 KDF, 1 MiB CBC fixture digest + encrypt
  round trip, `decrypt_7z` props path, NIST SP 800-38A F.2.6. These must
  pass for any production-path change.
* Bench-time cross-engine identity: every engine's KDF key and CBC
  digest equal ours before timing (assert in examples/conf_audit.rs).

## Reproduce

```sh
git submodule update --init --depth 1
cargo run --release --features ffi-anchor --example conf_audit -- all
```
