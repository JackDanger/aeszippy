# lockzippy STATUS

**Current focus:** Phase 1 AES-256-CBC decryptor complete. KDF + AES verified against 7zz oracle.
AES-lane decode is at parity with 7zz on aarch64 since the move to runtime-dispatched ARMv8 AES/SHA2
(census v20 F50; geomean 1.79× → 1.07× on Neoverse-V2), see [docs/AES_DECODE_ATTRIBUTION.md](docs/AES_DECODE_ATTRIBUTION.md).

| Piece | Status |
|---|---|
| KDF (SHA-256 with NumCyclesPower) | ✅ |
| AES-256-CBC decrypt | ✅ (zero-copy `decrypt_aes256_cbc_in_place` added by the confidence audit) |
| Properties parsing | ✅ |
| Oracle (decrypt 7zz-generated archive) | ✅ (verified in Python; see 7zippy layer5_cross) |
| Encrypt (AES-256-CBC) | ✅ (0.0.2; plus additive zero-copy `encrypt_aes256_cbc_in_place` and hot-path `HotCbc256`/`encrypt_aes256_cbc_in_place_hot`) |
| Confidence audit vs vendored C oracles (OpenSSL/mbedTLS/tiny-AES) | ✅ receipt: [study/confidence-audit-lockzippy.md](study/confidence-audit-lockzippy.md) — KDF and CBC-decrypt ours-under vs all competitors; CBC encrypt within noise of OpenSSL EVP's armv8 asm ceiling (the serial-chain band 1.40-1.44 GB/s is reached by `HotCbc256` — grid3 follow-up) — the audit NO-GO (hand asm required) is superseded |
| Streaming decrypt | ⬜ |
| Bench | 🟡 criterion benches + `examples/aes_attrib` (KDF / CBC walls) + `examples/conf_audit` (ffi-anchor, bench-only) |
| Fuzz | ⬜ |

**Backend:** RustCrypto `aes = "0.9"`, `sha2 = "0.11"`, `cbc = "0.2"`, `cipher = "0.5"`. These pick ARMv8 AES/SHA2
(and AES-NI/SHA-NI) at runtime. aes 0.8 / sha2 0.10 ran software on aarch64 unless built with `--cfg aes_armv8` / `asm`.
MSRV 1.89.

Symbols: ⬜ not started, 🟡 in progress, ✅ done, ❌ blocked.
