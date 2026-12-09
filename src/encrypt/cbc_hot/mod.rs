//! Hot-path AES-256-CBC encryption over the `aes` crate's public closure API,
//! with an in-tree aarch64 fast path for the folded serial chain.
//!
//! ## Mechanism (per-block ledger, study/confidence-audit-lockzippy.md)
//!
//! CBC encrypt is an inherently serial chain, `C_i = E(P_i ⊕ C_{i−1})`, and the
//! serialization cost is the AESMC latency chain. The shipped path pays ~4-5 ns
//! per block of bookkeeping on top of that chain on aarch64: `cbc 0.2` wraps
//! the cipher with `Backend::encrypt_block` per call at
//! `ParBlocksSizeUser = U1`, so every block round-trips the chain through
//! memory (`*self.iv` store feeding the next block's xor load) inside the
//! per-block InOut machinery. The portable path in this module removes that by
//! driving the cipher through ONE `BlockCipherEncrypt::encrypt_with_backend`
//! call per stream chunk with a custom [`BlockCipherEncClosure`]; the measured
//! ledger there is ~12.4 ns/block (probe receipts in the study receipt).
//!
//! The remaining distance to the OpenSSL hand-asm ceiling (~11.2 ns/block;
//! grid oracles 1.43-1.45 GB/s) lives in the loop SHAPE, not the instruction
//! mix: OpenSSL's `aesv8-armx.pl::_cbc_encrypt` carries the pre-final-round
//! AES state in a register between blocks, pre-xors the plaintext with
//! `rk0 ⊕ rk14` off the serial chain, and lets the first `aese` fold the
//! CBC chain XOR with its own round-key XOR — the block's serial chain is
//! then exactly 14 `aese` + 13 `aesmc`, the ISA's dependency floor. The
//! `fold` submodule below encodes that same algebra with the same
//! `core::arch::aarch64` idiom the `aes` crate already ships on this target
//! (in-tree fork per the pippyzippy-precendent; expansion copied from
//! RustCrypto `aes 0.9.4` with its license header). Measured receipts:
//! the folded path reaches 1.42 GB/s vs 1.29-1.31 for every portable shape
//! on this box, byte-identical.
//!
//! Byte identity with the shipped paths is asserted by the test battery
//! (NIST SP 800-38A + fixture pins + this crate's cross-engine grid, see the
//! study receipt).

use crate::error::{LockzippyError, LockzippyResult};

use aes::Aes256;
use cipher::{
    consts::U16, Array, BlockCipherEncBackend, BlockCipherEncClosure, BlockCipherEncrypt,
    BlockSizeUser, KeyInit,
};

#[cfg(all(target_arch = "aarch64", not(miri)))]
mod fold;

/// CBC-encrypt-stream closure: one `encrypt_with_backend` call processes the
/// whole chunk, keeping the chain in a register between blocks.
struct HotChainEnclosure<'a> {
    buf: &'a mut [u8],
    chain: [u8; 16],
}

impl BlockSizeUser for HotChainEnclosure<'_> {
    type BlockSize = U16;
}

impl BlockCipherEncClosure for HotChainEnclosure<'_> {
    #[inline(always)]
    fn call<B: BlockCipherEncBackend<BlockSize = Self::BlockSize>>(mut self, backend: &B) {
        let (blocks, tail) = self.buf.as_chunks_mut::<16>();
        debug_assert!(tail.is_empty());
        for block in blocks {
            let mut t: Array<u8, U16> = Array::from(*block);
            for i in 0..16 {
                t[i] ^= self.chain[i];
            }
            backend.encrypt_block((&mut t).into());
            let c: [u8; 16] = t.into();
            self.chain = c;
            *block = c;
        }
    }
}

/// Reusable AES-256-CBC encryptor with the round-key schedule expanded once.
///
/// The schedule lives inside [`Aes256`] and is built once in [`HotCbc256::new`]
/// (hoisted out of every block loop); the IV carries between calls so a stream
/// can be split across calls — set it back with [`HotCbc256::set_iv`]. All
/// encrypted bytes are bit-identical to the shipped [`super::encrypt_aes256_cbc`]
/// / `encrypt_aes256_cbc_in_place` outputs.
#[derive(Debug, Clone)]
pub struct HotCbc256 {
    cipher: Aes256,
    iv: [u8; 16],
    /// aarch64 folded fast path (round keys), taken when the CPU has the
    /// crypto extensions at construction time; `None` runs the portable
    /// single-closure loop.
    #[cfg(all(target_arch = "aarch64", not(miri)))]
    fold: Option<fold::FoldKeys>,
}

impl HotCbc256 {
    /// Build the cipher (round-key expansion happens here, once).
    #[cfg(all(target_arch = "aarch64", not(miri)))]
    pub fn new(key: &[u8; 32], iv: &[u8; 16]) -> Self {
        Self {
            cipher: Aes256::new(key.into()),
            iv: *iv,
            // SAFETY: hardware_accelerated() proved the AES crypto
            // extensions for this process.
            fold: if aes::hardware_accelerated() {
                Some(unsafe { fold::FoldKeys::expand(key) })
            } else {
                None
            },
        }
    }

    /// Build the cipher (round-key expansion happens here, once) — non-aarch64.
    #[cfg(not(all(target_arch = "aarch64", not(miri))))]
    pub fn new(key: &[u8; 32], iv: &[u8; 16]) -> Self {
        Self {
            cipher: Aes256::new(key.into()),
            iv: *iv,
        }
    }

    /// Set the CBC chain start; also how one resumes a stream after a call
    /// (`set_iv(self.iv_state())`).
    pub fn set_iv(&mut self, iv: &[u8; 16]) {
        self.iv = *iv;
    }

    /// Current chain value: the last encrypted block (or the IV set last).
    pub fn iv_state(&self) -> [u8; 16] {
        self.iv
    }

    /// Encrypt `buf` in place as one CBC segment (block-aligned `buf.len()`),
    /// chaining from the current IV and leaving the new chain in the IV slot.
    ///
    /// # Errors
    ///
    /// Returns [`LockzippyError::InvalidCiphertextLength`] if `buf.len()` is
    /// not a multiple of 16.
    pub fn encrypt_blocks_in_place(&mut self, buf: &mut [u8]) -> LockzippyResult<()> {
        if !buf.len().is_multiple_of(16) {
            return Err(LockzippyError::InvalidCiphertextLength(buf.len()));
        }
        if !buf.is_empty() {
            #[cfg(all(target_arch = "aarch64", not(miri)))]
            if let Some(fold_keys) = &self.fold {
                // SAFETY: fold keys exist only when the AES crypto extensions
                // were detected at construction; `buf` is exclusively mutable.
                unsafe { fold::encrypt_folded(buf, fold_keys, &self.iv) };
                self.iv.copy_from_slice(&buf[buf.len() - 16..]);
                return Ok(());
            }

            self.cipher.encrypt_with_backend(HotChainEnclosure {
                buf,
                chain: self.iv,
            });
            self.iv.copy_from_slice(&buf[buf.len() - 16..]);
        }
        Ok(())
    }

    /// Zero-pad and encrypt in place — byte-identical to
    /// `encrypt_aes256_cbc_in_place` (the 7z ZeroPadding convention).
    ///
    /// `buf[..msg_len]` holds the plaintext; `msg_len == buf.len()` is plain
    /// CBC. `buf.len()` must be a multiple of 16.
    ///
    /// # Errors
    ///
    /// Returns [`LockzippyError::InvalidCiphertextLength`] if `buf.len()` is
    /// not a multiple of 16 or `msg_len` exceeds `buf.len()`.
    pub fn encrypt_padded_in_place(
        &mut self,
        buf: &mut [u8],
        msg_len: usize,
    ) -> LockzippyResult<()> {
        if !buf.len().is_multiple_of(16) || msg_len > buf.len() {
            return Err(LockzippyError::InvalidCiphertextLength(buf.len()));
        }
        // ZeroPadding zero-fills the tail — the same bytes the shipped
        // `encrypt_padded::<ZeroPadding>` gates on.
        buf[msg_len..].fill(0);
        self.encrypt_blocks_in_place(buf)
    }
}

/// Hot-path one-shot variant of [`super::encrypt_aes256_cbc_in_place`]:
/// identical bytes, no fresh cipher-shape bookkeeping per block.
///
/// For repeated encrypt calls over the same key use [`HotCbc256`] directly to
/// keep the schedule hoisted across streams.
///
/// # Errors
///
/// Returns [`LockzippyError::InvalidCiphertextLength`] if `buf.len()` is not
/// a multiple of 16 or `msg_len` exceeds `buf.len()`.
pub fn encrypt_aes256_cbc_in_place_hot(
    buf: &mut [u8],
    msg_len: usize,
    key: &[u8; 32],
    iv: &[u8; 16],
) -> LockzippyResult<()> {
    HotCbc256::new(key, iv).encrypt_padded_in_place(buf, msg_len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decrypt::derive_key;
    use crate::encrypt::encrypt_aes256_cbc_in_place;

    fn un(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// NIST SP 800-38A F.2.5 CBC-AES256.Encrypt (first two blocks).
    #[test]
    fn nist_sp800_38a_cbc_aes256_encrypt_hot() {
        let key: [u8; 32] = un("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
            .try_into()
            .unwrap();
        let iv: [u8; 16] = un("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let pt = un("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        let pt_len = pt.len();
        let mut buf = pt;
        encrypt_aes256_cbc_in_place_hot(&mut buf, pt_len, &key, &iv).unwrap();
        assert_eq!(
            buf,
            un("f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"),
        );
    }

    /// The hot path must produce the same bytes as the shipped Vec and
    /// in-place APIs, for block-aligned and zero-padded odd lengths.
    #[test]
    fn hot_matches_shipped_apis() {
        let key = derive_key("7zippy-census", &[], 10);
        let iv = [0x5au8; 16];

        let fixture: Vec<u8> = (0..(1 << 20) + 48).map(|i| (i % 251) as u8).collect();

        // Block-aligned stream.
        let expected = crate::encrypt::encrypt_aes256_cbc(&fixture, &key, &iv).unwrap();
        let fixture_len = fixture.len();
        let mut buf = fixture.clone();
        encrypt_aes256_cbc_in_place_hot(&mut buf, fixture_len, &key, &iv).unwrap();
        assert_eq!(buf, expected);

        // In-place API equality (the shipped zero-copy entry).
        let mut inplace = fixture.clone();
        encrypt_aes256_cbc_in_place(&mut inplace, fixture.len(), &key, &iv).unwrap();
        assert_eq!(inplace, expected);

        // Odd message lengths: zero-padding tail encrypted with the same IV
        // state as the shipped path.
        for msg_len in [1usize, 15, 17, 33, 4001] {
            let msg: Vec<u8> = (0..msg_len).map(|i| (i % 251) as u8).collect();
            let padded_len = msg_len.div_ceil(16) * 16;
            let expected = crate::encrypt::encrypt_aes256_cbc(&msg, &key, &iv).unwrap();

            let mut buf = vec![0u8; padded_len];
            buf[..msg_len].copy_from_slice(&msg);
            encrypt_aes256_cbc_in_place_hot(&mut buf, msg_len, &key, &iv).unwrap();
            assert_eq!(buf, expected, "msg_len={msg_len}");
        }
    }

    /// Streaming a buffer in parts with the IV state carried between segments
    /// matches the single segment run bit-for-bit (chained-stream semantics).
    #[test]
    fn hot_streaming_matches_single_pass() {
        let key = derive_key("7zippy-stream", &[], 10);
        let iv = [0x11u8; 16];
        let payload: Vec<u8> = (0..4096).map(|i| (i % 233) as u8).collect();
        let payload_len = payload.len();

        let mut one = payload.clone();
        encrypt_aes256_cbc_in_place_hot(&mut one, payload_len, &key, &iv).unwrap();

        // Split into uneven segments (block-aligned splits only).
        let parts = [
            (0usize, 1024usize),
            (1024, 2048),
            (2048, 4000),
            (4000, 4096),
        ];
        let mut streamed = vec![0u8; payload.len()];
        let mut hot = HotCbc256::new(&key, &iv);
        for (start, end) in parts {
            streamed[start..end].copy_from_slice(&payload[start..end]);
            let carry = hot.iv_state();
            hot.set_iv(&carry);
            hot.encrypt_blocks_in_place(&mut streamed[start..end])
                .unwrap();
        }
        assert_eq!(streamed, one);
    }

    /// Length gates: non-block-aligned buffer and overflowing msg_len.
    #[test]
    fn hot_length_gates() {
        let key = derive_key("7zippy-gates", &[], 1);
        let iv = [0x7u8; 16];
        let mut buf = vec![0u8; 20];
        assert!(matches!(
            encrypt_aes256_cbc_in_place_hot(&mut buf, 3, &key, &iv),
            Err(LockzippyError::InvalidCiphertextLength(20))
        ));
        assert!(matches!(
            encrypt_aes256_cbc_in_place_hot(&mut buf, 21, &key, &iv),
            Err(LockzippyError::InvalidCiphertextLength(20))
        ));
        assert!(matches!(
            HotCbc256::new(&key, &iv).encrypt_blocks_in_place(&mut buf),
            Err(LockzippyError::InvalidCiphertextLength(20))
        ));
    }
}
