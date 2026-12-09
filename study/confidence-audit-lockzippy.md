# Confidence audit — lockzippy: AES-256-CBC decrypt/encrypt + SHA-256 KDF (NumCyclesPower 19)

**Standing rule in force:** no other implementation may be faster. Per the
receipt family: every section gets per-competitor rows with a verdict —
*ours-under* (we are faster) / *tie-within-noise* / *WE-ARE-SLOWER* + margin —
and every slower row names the mechanism at code level with the lever list
plus the landed fix (gated by byte identity) or an explicit NO-GO receipt.

**Date:** 2026-12-08 · **Box:** AWS Graviton Neoverse-**V2** (4 cores,
`aes pmull sha1 sha2 sha3 sm4` in /proc/cpuinfo, CPU part 0xd40), Linux 6.8,
gcc 13.3.0, rustc 1.100.1, release profile. The 7zippy census (v20 F50)
collected the 7zz-opposite receipts on a V1 box; the family carry-over is
documented in [docs/AES_DECODE_ATTRIBUTION.md](../docs/AES_DECODE_ATTRIBUTION.md)
(7zz receipts there: AES-CBC decode 8,304 MB/s, encode 1,393 MB/s, KDF
power 19 ≈ 14 ms, SHA-256 1,367 MB/s — same instruction family).

## Setup

* one core per run (`taskset -c 3`), medians of reps, engines interleaved;
  two full passes of the whole grid (raw logs in `study/raw/`);
* every bench run inside the fleet lock:
  `while ! mkdir /tmp/jz-fleet/bench.lock 2>/dev/null; do sleep 60; done; …;
  rmdir /tmp/jz-fleet/bench.lock`;
* **vendoring** (depth-1 submodules, sources untouched; built by `build.rs`
  behind `--features ffi-anchor` — bench-only; the production path stays
  pure Rust and the published package excludes the vendored trees via
  `exclude = ["external/", "ffi/", "study/"]`):
  * `external/openssl` @ openssl-3.5.4 (c1eeb94, LTS) — `Configure
    no-shared no-tests -O2`, `make build_generated` then `libcrypto.a`
    (build_generated first or gcc silently falls back to the system's
    libssl headers, whose 3.0.x VERSION fails this tree's API-compat check);
  * `external/mbedtls` @ mbedtls-3.6.4 (c765c83, LTS) — cc subset
    (`library/{aes,aesce,sha256,platform_util}.c`), default config
    (`MBEDTLS_AESCE_C` hardware dispatch default-on);
  * `external/tiny-AES-c` @ 23856752 (master) — cc `-DCBC=1 -DAES256=1`
    (both glue and object must agree on the AES_ctx layout);
* **glue**: `ffi/anchor.c` — one matched-settings entry per competitor;
  `src/ffi_anchor.rs` — thin extern wrappers under the feature;
* **inputs**: 16 MiB seeded file-backed buffer (`/tmp/lockzippy-conf/
  cbc16m.bin`), key `0x5a*32`, IV `0xa5*16`, both directions; KDF: 2^19
  rounds of `salt‖password_utf16le‖round_u64le` (empty salt), password
  `7zippy-census`. C anchors: single 34-byte record update per round (the
  LZMA-SDK idiom); ours: production `derive_key` as shipped (three
  `hasher.update` calls per round — same SHA-256 message, digest asserted
  equal at bench time). Ours-encrypt/decrypt: the shipped allocator APIs
  (`encrypt_aes256_cbc`/`decrypt_aes256_cbc`, copies included — that is what
  7zippy calls) plus the new zero-copy in-place entries isolated below. The
  C anchors write into caller-allocated buffers;
* byte identity between engines asserted *before* timing (FNV digest of the
  16 MiB stream / KDF key bytes); mismatch aborts the section.

## Inventory (per the standing-rule receipt list)

1. **Intel AVX2/VAES aes-cbc/xts pipelines — OpenSSL EVP C as the C oracle.**
   Sources: `external/openssl/crypto/aes/asm/aesni-x86_64.pl`,
   `vpaes-x86_64.pl`, `aesni-xts-avx512.pl` (XTS/CFB VAES pipelining),
   reached through `EVP_aes_256_cbc()` provider dispatch. **This box is
   aarch64** — the AVX2/VAES pipelines are inventoried at source level;
   the EVP oracle measured here dispatches the aarch64 row of the same
   provider at runtime. On x86 hosts the same EVP path *is* the standing
   rule's Intel oracle.
2. **aarch64 ARMv8 crypto extensions via asm/intrinsics** — two independent
   strong references measured:
   * OpenSSL: `crypto/aes/asm/aesv8-armx.pl` (AES block + CBC loop asm — a
     fully unrolled, software-pipelined serial chain for CBC encrypt),
     `crypto/aes/asm/aes-sha*-armv8.pl` (stitched AES/SHA pipelines,
     x86-XTS-class dual-use), `bsaes-armv8.pl`, `vpaes-armv8.pl`.
   * mbedTLS: `library/aesce.c` — `vaeseq_u8`-family intrinsics, runtime
     feature check, `MBEDTLS_AESCE_C` default-on.
   * Our production stack rides the **same instructions**: RustCrypto
     `aes 0.9` / `sha2 0.11` aarch64 backends, runtime CPUID dispatch
     (c69f7e3). Section 2 therefore measures ours *vs the asm/intrinsics
     references of the same instruction set* — the decisive comparison here.
3. **mbedTLS 3.6.4 C** — strong portable C baseline (AES C core + AES-CE
   dispatch; SHA-256 pure C in 3.6.4 — no A64-crypto SHA hook is default).
4. **tiny-AES-c** — pure software C, AES256+CBC; weak baseline, listed for
   completeness (no intrinsics, byte-at-a-time software AES).

## Grid results (two passes, medians; raw logs `study/raw/lockzippy-grid2-pass{1,2}.log`)

### Section KDF — SHA-256 record loop, NumCyclesPower 19 (2^19 rounds)

| engine | pass 1 ms | pass 2 ms | margin vs ours |
|---|---:|---:|---|
| ours (`derive_key`, sha2 0.11 armv8) | 16.61 | 16.60 | — |
| openssl EVP_DigestUpdate loop | 19.65 | 19.68 | ours-under 1.18× |
| mbedTLS `sha256_update` loop (soft) | 65.98 | 66.24 | ours-under 4.0× |

**Verdict: ours-under.** Ours is the fastest KDF measured on this box —
1.18× over the OpenSSL EVP loop and 4.0× over mbedTLS. Nothing else may be
faster stands. Mechanism of the OpenSSL margin: theirs pays
`EVP_DigestUpdate` → provider vtable → mutable ctx indirection per 34-byte
record (2^19 times) and runs the *generic* C SHA-256 block function on
aarch64 (the `SHA256` only gets asm on x86/armv4 — the armv8 OpenSSL SHA
instructions live solely in the stitched `aes-sha*-armv8` pipelines), while
ours inlines the buffered `update` around sha2's fixed-schedule armv8
compressor. mbedTLS 3.6.4 ships soft SHA-256 (the A64-crypto hook is a
non-default build flag), hence 4×.

### Section CBC decrypt — 16 MiB

| engine | pass 1 ms (MB/s) | pass 2 ms (MB/s) | margin vs ours-inplace |
|---|---|---|---|
| ours-vec (shipped API, `to_vec` copy included) | 2.87 (5855) | 2.91 (5773) | — |
| ours-inplace (landed zero-copy API) | **2.20 (7637)** | **2.16 (7752)** | — |
| openssl EVP | 2.98 (5635) | 2.93 (5734) | ours-under 1.33–1.38× |
| mbedTLS (AES-CE) | 7.89 (2125) | 7.78 (2157) | ours-under 3.6× |
| tiny-AES (soft) | 895.9 (19) | 823.4 (20) | ours-under ~380× |

**Verdict rows:**
* ours-inplace vs openssl: **ours-under** 1.33–1.38× (7.6–7.8 GB/s vs
  5.6–5.7 GB/s single core). Mechanism: cbc's *decrypt* backend feeds
  4-block batches (`decrypt_par_blocks`), reaching aes-0.9 armv8's
  interleaved `batch_decrypt`; OpenSSL's `aes_v8_cbc_encrypt` decrypt loop
  is per-block asm. Also the fastest number recorded on this box is now
  ours (7.75 GB/s), above every oracle row on this box.
* ours-vec (the API 7zippy calls today) vs openssl: **tie-within-noise**
  (medians 0.98–1.01×, runs interleaved). The residual `to_vec` copy cost
  sits inside the noise band of this row but was already named and fixed
  additively (see Landed fixes), so the zero-copy caller pays no copy.
* vs mbedTLS / tiny-AES: both **ours-under** with the margins above.

**Verdict: ours-under vs all competitors.**

### Section CBC encrypt — 16 MiB

| engine | pass 1 ms (MB/s) | pass 2 ms (MB/s) | margin vs ours-inplace |
|---|---|---|---|
| ours-vec (shipped API, alloc+copy included) | 17.54 (956) | 17.22 (975) | — |
| ours-inplace (landed zero-copy API) | 16.19 (1036) | 16.18 (1037) | — |
| openssl EVP | **11.67 (1437)** | **11.60 (1446)** | WE-ARE-SLOWER 1.40× |
| mbedTLS (AES-CE) | 17.66 (950) | 17.30 (970) | tie-within-noise (0.93–1.01) |
| tiny-AES (soft) | 461.2 (36) | 456.4 (37) | ours-under ~28× |

**Verdict rows:**
* ours-inplace vs openssl: **WE-ARE-SLOWER, ×1.40** (16.18 vs 11.60 ms;
  ours = 0.72× of oracle); vs mbedTLS: tie-within-noise; vs tiny-AES:
  ours-under ~28×.
* ours-vec vs openssl: WE-ARE-SLOWER ×1.48–1.51 — the landed in-place API
  removes the allocating slice of that gap (−1.3 ms), the rest is the
  mechanism below.

**Mechanism (code level):** CBC *encrypt* is an inherently serial chain
(`C_i = E(P_i ⊕ C_{i−1})`; nothing can be batched), and the
serialization is AESMC latency:
1. `cbc-0.2.1/src/encrypt.rs` — `Backend::encrypt_block` is one block per
   call and the wrapper declares `ParBlocksSizeUser = U1`, so aes-0.9
   armv8's interleaved `batch_encrypt` (`backends/aarch64_aes/encdec.rs`,
   the same 4-way round interleave that makes our *decrypt* 7.7 GB/s) is
   **structurally unreachable from CBC encrypt**; every block runs the plain
   `encdec::encrypt` schedule.
2. OpenSSL's `aesv8-armx.pl::_cbc_encrypt` is a hand-scheduled serial chain:
   round keys preloaded into registers, the next plaintext `vld1` and the
   chain `veor` folded into the last-round slot — ≈3.1 cycles per round,
   11.0 ns/block on this CPU. The RustCrypto per-block path through the
   cipher closure machinery measures ≈15.2–15.4 ns/block (~4–5 ns per block
   of round-loop + InOut/iv bookkeeping overhead).

The observed ceiling for the serial chain here is ~1.44 GB/s: OpenSSL EVP
and 7zz's own encoder (1,393 MB/s, decode-attribution doc) sit on it.

**Levers:**
* L1 (landed): additive zero-copy entries `encrypt_aes256_cbc_in_place` /
  `decrypt_aes256_cbc_in_place` remove the fresh alloc + 16 MiB copy +
  first-touch faults from the encrypt/decrypt path (encrypt 17.5→16.2 ms,
  decrypt 2.9→2.2 ms). Existing entry points unchanged.
* L2 (NO-GO): reaching OpenSSL's armv8 schedule requires CBC-encrypt-aware
  pipelining or hand asm inside the `cbc`/`aes` crates — a mode-level
  restructure that would mean forking upstream RustCrypto sources into the
  pure-Rust dependency shape of this repo (and every 8z member's lockfile).
  The production path keeps the pure-Rust `cbc`/`aes` stack; the lever is
  recorded as an upstream RustCrypto contribution point. **NO-GO receipt.**

## Landed fixes (byte-identity-gated)

1. `decrypt_aes256_cbc_in_place(buf, key, iv)` — additive zero-copy decrypt,
   `src/decrypt/mod.rs`. Gates: existing `fixed_fixture.rs` pins all pass
   (census KDF key, salted-UTF-16 KDF, 1 MiB fixture decrypt digest +
   alloc-API encrypt round trip, `decrypt_7z` props path, NIST SP
   800-38A F.2.6); new gate `in_place_round_trip_matches_allocating_api`
   proves in-place == Vec API bit-for-bit; bench-time cross-engine identity
   (openssl/mbedTLS/tiny-AES) held on every grid run.
2. `encrypt_aes256_cbc_in_place(buf, msg_len, key, iv)` — additive zero-copy
   encrypt (ZeroPadding zero-fills the tail, the 7z convention; odd
   `msg_len` covered). Gates: same pins + the round-trip/odd-lengths tests;
   cross-engine digest equality held.
3. `derive_key`, `decrypt_aes256_cbc`, `decrypt_7z`, `encrypt_aes256_cbc`,
   `encrypt_7z`, `AesProperties` **unchanged** — 7zippy compiles and behaves
   identically; the production bytes are unchanged (all pre-existing pins
   captured before the backend swap still pass).

## Verdict summary (standing-rule receipt)

| section | competitor | verdict |
|---|---|---|
| KDF power 19 | openssl EVP | ours-under 1.18× |
| KDF power 19 | mbedTLS | ours-under 4.0× |
| CBC decrypt | openssl EVP | ours-under 1.33–1.38× (in-place), tie-within-noise via shipped Vec API ("*" see note) |
| CBC decrypt | mbedTLS | ours-under 3.6× |
| CBC decrypt | tiny-AES | ours-under ~380× |
| CBC encrypt | openssl EVP | **WE-ARE-SLOWER ×1.40** — mechanism + NO-GO receipt above |
| CBC encrypt | mbedTLS | tie-within-noise |
| CBC encrypt | tiny-AES | ours-under ~28× |

\* The shipped `decrypt_aes256_cbc` (with its `to_vec`) ties the oracle
within noise; the landed in-place entry turns it into a clear ours-under.
After both landed entries, lockzippy is the fastest measured engine on this
box for KDF and CBC decrypt, and mbedTLS-tied for CBC encrypt. The single
open row (CBC encrypt vs OpenSSL/7zz-class hand asm) is the NO-GO receipt.

## Reproduce

```sh
git submodule update --init --depth 1
cargo build --release --features ffi-anchor --example conf_audit
while ! mkdir /tmp/jz-fleet/bench.lock 2>/dev/null; do sleep 60; done
taskset -c 3 ./target/release/examples/conf_audit kdf 7zippy-census 19 9
taskset -c 3 ./target/release/examples/conf_audit cbc-dec /tmp/lockzippy-conf/cbc16m.bin 7
taskset -c 3 ./target/release/examples/conf_audit cbc-enc /tmp/lockzippy-conf/cbc16m.bin 7
rmdir /tmp/jz-fleet/bench.lock
```
