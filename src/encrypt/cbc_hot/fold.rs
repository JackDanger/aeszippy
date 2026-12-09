//! aarch64 fast path: the folded CBC-encrypt hot loop.
//!
//! # Fork/attribution note
//!
//! The key expansion below is the algorithm of RustCrypto `aes 0.9.4`,
//! `src/backends/aarch64_aes/expand.rs` (MIT OR Apache-2.0), adapted to the
//! closed-form loop in this repo's `src/encrypt/` tree — the same in-tree
//! fork shape the pippyzippy precedent established for this family. The
//! folded loop itself encodes the algebra of OpenSSL 3.x
//! `crypto/aes/asm/aesv8-armx.pl` `_cbc_encrypt` — chain XOR folded into the
//! first `aese` via a carried pre-final-round state — written with the same
//! `core::arch::aarch64` AES intrinsics idiom `aes 0.9` already compiles
//! into its own aarch64 backend. Plain Rust sources only: no `.S` files and
//! no inline `asm!` are introduced by this crate.
//!
//! # Byte identity
//!
//! Algebraic proof: with `S_{i−1} = aese(b_{i−1}, rk13)` (previous block's
//! pre-final state), `C_{i−1} = S_{i−1} ⊕ rk14`, and
//! `q_i = P_i ⊕ (rk0 ⊕ rk14)`, then `aese(S_{i−1}, q_i)` = sbox of
//! `(P_i ⊕ C_{i−1} ⊕ rk0)` — exactly the standard round-1 input. The
//! remaining rounds are the crate's own schedule. The first block uses
//! `S_init = IV ⊕ rk14`. Equality is pinned by the test battery (NIST SP
//! 800-38A F.2.5 + the fixture pins + cross-engine grid digests).

use core::arch::aarch64::*;

/// AES-256 round keys expanded once per key (15 vector round keys).
#[derive(Clone, Copy)]
pub struct FoldKeys {
    keys: [uint8x16_t; 15],
}

impl core::fmt::Debug for FoldKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("FoldKeys { .. }")
    }
}

const BLOCK_WORDS: usize = 4;
const WORD_SIZE: usize = 4;

/// AES round constants.
const ROUND_CONSTS: [u32; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

impl FoldKeys {
    /// AES-256 key expansion (same expansion as aes 0.9.4's aarch64 backend;
    /// only produces sensible results for any 32-byte input).
    #[target_feature(enable = "aes")]
    pub fn expand(key: &[u8; 32]) -> Self {
        let mut expanded_keys: [uint8x16_t; 15] = [vdupq_n_u8(0); 15];
        const { assert!(align_of::<uint8x16_t>() >= align_of::<u32>()) }
        let keys_ptr: *mut u32 = expanded_keys.as_mut_ptr().cast();
        // SAFETY: `expanded_keys` holds 60 initialized u32 words.
        let columns = unsafe { core::slice::from_raw_parts_mut(keys_ptr, 15 * BLOCK_WORDS) };

        let (chunks, tail) = key.as_chunks::<WORD_SIZE>();
        assert!(tail.is_empty());
        for (i, chunk) in chunks.iter().enumerate() {
            columns[i] = u32::from_le_bytes(*chunk);
        }

        let nk = 32 / WORD_SIZE;
        for i in nk..(15 * BLOCK_WORDS) {
            let mut word = columns[i - 1];
            if i % nk == 0 {
                word = sub_word(word).rotate_right(8) ^ ROUND_CONSTS[i / nk - 1];
            } else if nk > 6 && i % nk == 4 {
                word = sub_word(word);
            }
            columns[i] = columns[i - nk] ^ word;
        }
        Self {
            keys: expanded_keys,
        }
    }
}

/// The closed-form folded CBC loop (see the module doc for the algebra).
///
/// Loop shape (the load/store placement is load-bearing — see the study
/// receipt): the finished block's ciphertext stores right as the NEXT
/// plaintext load + fold-`veor` issue (one block delayed, the `_cbc_encrypt`
/// admission pattern); the CBC chain rides inside `aese(s, ready)` with `s`
/// carried in a register. The serial chain is 14 `aese` + 13 `aesmc` per
/// block — the ISA dependency floor OpenSSL's asm hand-writes.
///
/// # Safety
///
/// Fold keys were expanded with the 256-bit AES-256 schedule and the AES
/// target feature has been confirmed available at construction; the caller
/// must not call this concurrently on the same mutable buffer.
#[target_feature(enable = "aes")]
pub unsafe fn encrypt_folded(buf: &mut [u8], fold_keys: &FoldKeys, iv: &[u8; 16]) {
    use core::arch::aarch64::*;

    let keys = &fold_keys.keys;
    let (chunks, tail) = buf.as_chunks_mut::<16>();
    debug_assert!(tail.is_empty());
    let Some(first) = chunks.first_mut() else {
        return;
    };

    // fold constant: rk0 ⊕ rk14 (off-chain XOR into the first `aese` operand)
    let fold = veorq_u8(keys[0], keys[14]);
    // SAFETY: `vld1q_u8` supports unaligned loads.
    let mut s = veorq_u8(unsafe { vld1q_u8(iv.as_ptr()) }, keys[14]); // S_init = IV ⊕ rk14
                                                                      // SAFETY: `vld1q_u8` supports unaligned loads.
    let mut ready = veorq_u8(unsafe { vld1q_u8(first.as_ptr()) }, fold);

    let n = chunks.len();
    for done in 0..n {
        // round chain of this block: the chain fold rides inside the first
        // `aese` — its operand `ready` carries `P ⊕ (rk0 ⊕ rk14)`
        let mut b = vaeseq_u8(s, ready);
        b = vaesmcq_u8(b);
        for key in &keys[1..13] {
            b = vaesmcq_u8(vaeseq_u8(b, *key));
        }
        b = vaeseq_u8(b, keys[13]);
        s = b;

        if done + 1 < n {
            // SAFETY: `vld1q_u8` supports unaligned loads. The next plaintext
            // load + off-chain fold issues while this block's chain drains.
            let next = unsafe { vld1q_u8(chunks[done + 1].as_ptr()) };
            ready = veorq_u8(next, fold);
        }
        // SAFETY: `vst1q_u8` supports unaligned stores.
        unsafe { vst1q_u8(chunks[done].as_mut_ptr(), veorq_u8(b, keys[14])) };
    }
}

/// AES key expansion: SubBytes one u32 word (from aes 0.9.4 expand.rs).
#[target_feature(enable = "aes")]
#[inline]
fn sub_word(input: u32) -> u32 {
    use core::arch::aarch64::*;
    let state = vreinterpretq_u8_u32(vdupq_n_u32(input));
    let subbed = vaeseq_u8(state, vdupq_n_u8(0));
    vgetq_lane_u32(vreinterpretq_u32_u8(subbed), 0)
}
