# AES decode lane — where the wall lives (7zippy census v20, review F50)

**Date:** 2026-12-05 · **Box:** AWS Graviton, Neoverse-**V2** (4 cores; `aes pmull sha2 sha512 sha3` in /proc/cpuinfo),
Linux 6.8, rustc 1.100.1, 7zz **23.01** (arm64, system install). The census v20 numbers came from a Neoverse-V1
box; V1 has the same ARMv8 AES/SHA2 extensions, so the diagnosis carries over, but the absolute ratios here
(before-fix geomean 1.79×) are lower than the census's 2.1×.

Lane: `7zz a -t7z -m0=lzma2 -md=1m -mmt=1 -mx=5 -p7zippy-census` (7zz adds BCJ on the executables) per member,
then `7zz t -mmt=1 -p…` vs `7zippy t -p…` on the same archive. Median of 5 runs, wall clock, 12 census members.

## Verdict

The gap was **our crypto crates running software code on aarch64**. It was not the post-AES chain, and it was
not copying.

- `aes 0.8.4` only compiles its ARMv8 backend under `RUSTFLAGS=--cfg aes_armv8`. Without the flag you get the
  bitsliced `soft` (fixslice) AES. Nobody in the family sets the flag.
- `sha2 0.10.9` only compiles its aarch64 SHA2-instruction backend with the crate's `asm` feature, and lockzippy
  didn't enable it. So the 2^19-round KDF ran software SHA-256.
- `aes 0.9.4` and `sha2 0.11.3` (current majors) choose the hardware path **at runtime** from the CPU feature
  bits (`cpufeatures`) by default, with no cfg or feature needed.

## The pieces, timed separately

| piece | ours before (aes 0.8 / sha2 0.10) | 7zz 23.01 | ours after (aes 0.9 / sha2 0.11) |
|---|---:|---:|---:|
| KDF, NumCyclesPower=19, pw `7zippy-census` (`examples/aes_attrib kdf`, median of 9) | **50.8 ms** | ≈14.0 ms ¹ | **14.3 ms** |
| AES-256-CBC decrypt, 16 MB file-backed ciphertext (`aes_attrib decrypt`) | **149 MB/s** (107.6 ms) | 8,304 MB/s ² | **6,612 MB/s** (2.42 ms) |
| SHA-256 throughput (`7zz b -mm=SHA256 -mmt=1`) | — | 1,367 MB/s | — |
| whole-process `t` on a 3-byte AES archive (KDF + startup) | 52.0 ms | 16.3 ms | 15.3 ms |
| whole-process `t` on the same 3-byte archive without `-p` (startup only) | 0.8 ms | 2.3 ms | — |

¹ 7zz's tiny-archive wall minus its no-password startup (16.3 − 2.3). This agrees with 17.8 MB of KDF input
(524,288 × 34 bytes) ÷ 1,367 MB/s ≈ 13 ms.
² `7zz b -mm=AES256CBC -mmt=1`, decode column (CBC decrypt runs in parallel across blocks; encode is 1,393 MB/s).

## Attribution of the AES-lane excess (before fix)

The KDF Δ is the fixed +37.2 ms (51.2 − 14.0) every archive pays. The AES-CBC Δ is packed bytes × (1/149 − 1/8304) s/MB.
The chain Δ is the same member's no-password LZMA2(+BCJ) lane, ours − 7zz.

| member | packed MB | 7zz AES ms | ours before | ratio before | Δ before | KDF Δ | AES-CBC Δ | chain Δ (plain lane) | ours after | ratio after |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| ooffice | 2.46 | 112.4 | 177.2 | 1.58 | +64.8 | +37.2 | +16.2 | +9.3 | 125.4 | 1.12 |
| reymont | 1.39 | 64.7 | 117.0 | 1.81 | +52.3 | +37.2 | +9.2 | +4.1 | 71.6 | 1.10 |
| sao | 4.44 | 195.8 | 260.4 | 1.33 | +64.6 | +37.2 | +29.3 | -6.0 | 197.1 | 1.01 |
| x-ray | 4.49 | 204.1 | 313.0 | 1.53 | +108.9 | +37.2 | +29.6 | +38.3 | 250.6 | 1.23 |
| xml | 0.48 | 36.5 | 77.9 | 2.13 | +41.4 | +37.2 | +3.2 | +0.6 | 38.3 | 1.05 |
| armexe.elf | 0.44 | 34.6 | 76.2 | 2.20 | +41.6 | +37.2 | +2.9 | +1.2 | 36.8 | 1.06 |
| engine.wasm | 0.34 | 29.9 | 70.0 | 2.34 | +40.1 | +37.2 | +2.3 | +0.3 | 31.1 | 1.04 |
| markup.xml | 1.76 | 75.2 | 130.2 | 1.73 | +55.0 | +37.2 | +11.6 | +4.5 | 82.8 | 1.10 |
| minjs.min.js | 0.86 | 50.3 | 96.3 | 1.91 | +46.0 | +37.2 | +5.7 | +2.4 | 54.5 | 1.08 |
| photo.jpg | 6.47 | 275.4 | 317.7 | 1.15 | +42.3 | +37.2 | +42.7 | -43.6 | 243.1 | 0.88 |
| symbols.dwarf | 0.29 | 28.9 | 68.5 | 2.37 | +39.6 | +37.2 | +1.9 | +0.3 | 30.2 | 1.04 |
| winexe.exe | 1.10 | 63.3 | 117.2 | 1.85 | +53.9 | +37.2 | +7.2 | +8.8 | 73.8 | 1.17 |
| **sum** | | | | | **+650** | **+446** (69%) | **+162** (25%) | **+20** (3%) | | |

geomean ours/7zz: AES lane before 1.789, after 1.070; plain LZMA2 lane (no -p) 1.047

**Where the 1.79× went:** ≈69% of the summed excess wall is the software SHA-256 KDF (a fixed ~37 ms per
archive, which is why the small members show the worst ratios: symbols.dwarf, engine.wasm, armexe.elf all
had ratios of 2.2–2.4×). ≈25% is software AES-CBC (~6.6 ns per packed byte; it dominates on the large members). ≈3% is
the post-AES chain decode (the plain lane is already 1.05× geomean). What's left is in the noise, about 3%, and
includes our `to_vec` + trim copies.

## After the fix (this PR)

Geomean ours/7zz on the AES lane: **1.789 → 1.070**. The plain no-password LZMA2 lane on the same members is
1.047, so AES now costs us about what it costs 7zz. The remaining per-member ratios follow the chain-decode
gaps (x-ray 1.23, winexe 1.17, ooffice 1.12), which belong to the LZMA2/BCJ lanes, not lockzippy.

Byte identity: `src/tests/fixed_fixture.rs` pins were captured from the aes 0.8 / sha2 0.10 build before the
swap and pass unchanged after it: the census KDF key `89fb9e7f…`, a salted UTF-16-surrogate KDF, the SHA-256 of a 1 MiB
fixture CBC decrypt plus its encrypt round trip, the `decrypt_7z` props path, and NIST SP 800-38A F.2.6.
End to end, `7zippy t` passes CRC on all 12 lane archives, and `7zippy x` of winexe.exe (BCJ chain) and
x-ray is byte-identical to the source.

## Not done / plan

- **Remaining AES-CBC throughput gap** (6.6 vs 8.3 GB/s) is now ~0.5 ms on the largest member. Not worth
  chasing. If it ever matters, an *additive* in-place API (`decrypt_aes256_cbc_in_place(&mut [u8])`) would
  remove the `ciphertext.to_vec()` copy without moving the existing entry points.
- **KDF** is at parity with 7zz (14.3 vs ≈14.0 ms) and bounded by SHA-256 instruction throughput. Batching the
  34-byte round records into whole 64-byte blocks for `sha2::block_api::compress256` might save the buffer
  bookkeeping (≈1 ms at most). Not landed.
- 7zippy picks this up through its path dep with no code change. Its `Cargo.lock` updates
  (aes 0.8.4→0.9.4, new sha2 0.11.3) on the next build.
- The family MSRV becomes Rust **1.89** (aes 0.9 / sha2 0.11). The pinned toolchain is `stable`.

## Reproduce

```sh
cargo run --release --example aes_attrib -- kdf 7zippy-census 19 9
cargo run --release --example aes_attrib -- decrypt <any ≥16 MB file> 9
7zz b -mm=AES256CBC -mmt=1; 7zz b -mm=SHA256 -mmt=1
python3 scripts/aes_lane_walls.py <7zippy-binary> <archive-dir> 5 /tmp/7zippy-corpora/{silesia,squishy}/<member>…
```
