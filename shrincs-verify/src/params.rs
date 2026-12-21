//! Sizes fixed by the SHRINCS draft. Names follow `impl/shrincs.py`.

/// Hash output and node size in bytes.
pub const N: usize = 16;
pub const PUBLIC_KEY_SIZE: usize = 3 * N;
pub const MAX_CONTEXT_SIZE: usize = 255;

/// Winternitz chains run from index 0 to this index (4-bit digits).
pub const CHAIN_END: u32 = 15;

// Stateless path (SLH-DSA algorithms, non-standard parameter set).
pub const WOTS_TW_CHAIN_COUNT1: usize = 32;
pub const WOTS_TW_CHAIN_COUNT2: usize = 3;
pub const WOTS_TW_CHAIN_COUNT: usize = WOTS_TW_CHAIN_COUNT1 + WOTS_TW_CHAIN_COUNT2;
pub const WOTS_TW_CHECKSUM_MAX: u32 = 480;
pub const WOTS_TW_CHAINS_SIZE: usize = WOTS_TW_CHAIN_COUNT * N;
pub const SPHX_LAYER_COUNT: usize = 5;
pub const SPHX_XMSS_HEIGHT: usize = 9;
pub const SPHX_FORS_HEIGHT: usize = 13;
pub const SPHX_FORS_COUNT: usize = 10;
pub const SPHX_TREE_INDEX_BITS: u32 = 36;
pub const FORS_DIGEST_SIZE: usize = 17;
pub const FORS_TREE_SIG_SIZE: usize = N * (SPHX_FORS_HEIGHT + 1);
pub const FORS_SIGNATURE_SIZE: usize = SPHX_FORS_COUNT * FORS_TREE_SIG_SIZE;
pub const SPHX_XMSS_SIGNATURE_SIZE: usize = WOTS_TW_CHAINS_SIZE + N * SPHX_XMSS_HEIGHT;
pub const HYPERTREE_SIGNATURE_SIZE: usize = SPHX_LAYER_COUNT * SPHX_XMSS_SIGNATURE_SIZE;
pub const SPHX_SIGNATURE_SIZE: usize = N + FORS_SIGNATURE_SIZE + HYPERTREE_SIGNATURE_SIZE;
pub const SHRINCS_SL_SIGNATURE_SIZE: usize = 1 + SPHX_SIGNATURE_SIZE;

// Stateful path (WOTS+C under a flexible XMSS tree).
// TRIAL: the draft with `WOTS_C_CHAIN_BITS = 5` in place of 4. Its reference derives
// the rest: 26 chains of 31 steps in place of 32 chains of 15, and a digit sum of 402 in
// place of 240. The 26th digit has only three bits of hash behind it; the reference
// reads the missing two as zero.
pub const WOTS_C_DIGIT_BITS: u32 = 5;
pub const WOTS_C_CHAIN_END: u32 = (1 << WOTS_C_DIGIT_BITS) - 1;
pub const WOTS_C_CHAIN_COUNT: usize = 26;
pub const WOTS_C_CHAINS_SIZE: usize = WOTS_C_CHAIN_COUNT * N;
pub const WOTS_C_CONSTANT_SUM: u32 = 402;
pub const WOTS_C_SIGNATURE_SIZE: usize = 2 + WOTS_C_CHAINS_SIZE;
pub const FXMSS_HEIGHT: u8 = 255;
pub const FXMSS_INDEX_BITS: usize = 64;
pub const SHRINCS_SF_SIGNATURE_SIZE_MIN: usize = 1 + N + 1 + WOTS_C_SIGNATURE_SIZE + N;
pub const SHRINCS_SF_SIGNATURE_SIZE_MAX: usize = 1 + N + 8 + WOTS_C_SIGNATURE_SIZE + N * 255;

// Address type bytes used by a verifier.
pub const SL_WOTS_TW_HASH: u8 = 0;
pub const SL_WOTS_TW_PK: u8 = 1;
pub const SL_XMSS_TREE: u8 = 2;
pub const SL_FORS_TREE: u8 = 3;
pub const SL_FORS_ROOTS: u8 = 4;
pub const SF_WOTS_C_HASH: u8 = 16;
pub const SF_WOTS_C_PK: u8 = 17;
pub const SF_FXMSS_TREE: u8 = 18;
pub const SF_WOTS_C_GRIND: u8 = 22;

// The draft's own derived figures, checked at compile time.
const _: () = assert!(SHRINCS_SL_SIGNATURE_SIZE == 5777);
const _: () = assert!(SHRINCS_SF_SIGNATURE_SIZE_MIN == 452);
const _: () = assert!(SHRINCS_SF_SIGNATURE_SIZE_MAX == 4523);
const _: () = assert!(WOTS_C_CHAIN_COUNT * WOTS_C_DIGIT_BITS as usize >= 8 * N);
const _: () = assert!(FORS_SIGNATURE_SIZE == 2240 && HYPERTREE_SIGNATURE_SIZE == 3520);
