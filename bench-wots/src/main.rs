//! WOTS+C verification with the chain length, chain count and digit sum chosen per
//! case, to find where a stateful SHRINCS-style signature is cheapest on CKB.
//!
//! Each case is a one-time signature under a tree of depth 1, shaped like the smallest
//! SHRINCS stateful signature: `R (16) | counter | chains (16 each) | sibling (16)`.
//! The hashes are those of `shrincs-verify` (SHA-256, 16-byte nodes, one compression
//! per chain step), except that digits are read from the full 32-byte grinding hash,
//! because 19 seven-bit digits do not fit in 16 bytes.
//!
//! argv[0] names a case, or `base` for startup cost. Exit 0 = accepted, 1 = rejected,
//! 3 = no such case.
#![no_std]
#![no_main]

mod vectors;

use ckb_std::{default_alloc, entry};
use sha2::{Digest, Sha256};

default_alloc!(16384, 1048576, 64);
entry!(program_entry);

const N: usize = 16;
const MAX_CHAINS: usize = 64;
const HEIGHT: u8 = 254;
const TYPE_HASH: u8 = 16;
const TYPE_PK: u8 = 17;
const TYPE_TREE: u8 = 18;
const TYPE_GRIND: u8 = 22;

pub struct Case {
    pub name: &'static [u8],
    /// Bits per digit: chains run from 0 to `2^bits - 1`.
    pub bits: u32,
    pub chains: usize,
    /// The digits of an acceptable signature add up to exactly this.
    pub sum: u32,
    pub counter_size: usize,
    pub pk_seed: [u8; N],
    pub sl_root: [u8; N],
    pub root: [u8; N],
    pub message: &'static [u8],
    pub signature: &'static [u8],
}

fn adrs(height: u8, ty: u8, chain: u32, step: u32) -> [u8; 22] {
    let mut a = [0u8; 22];
    a[0] = height;
    a[9] = ty;
    a[14..18].copy_from_slice(&chain.to_be_bytes());
    a[18..22].copy_from_slice(&step.to_be_bytes());
    a
}

fn node(h: Sha256) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&h.finalize()[..N]);
    out
}

fn verify(case: &Case) -> bool {
    let sig = case.signature;
    let chains_at = N + case.counter_size;
    let auth_at = chains_at + case.chains * N;
    if case.chains > MAX_CHAINS || case.counter_size > 4 || sig.len() != auth_at + N {
        return false;
    }
    let r = &sig[..N];
    let mut leaf = [0u8; 9];
    leaf[0] = HEIGHT;

    // The message digest, as in SHRINCS: it commits to both halves of the key.
    let mut inner = Sha256::new();
    inner.update(r);
    inner.update(case.pk_seed);
    inner.update(case.root);
    inner.update(leaf);
    inner.update([0u8, 0u8]);
    inner.update(case.sl_root);
    inner.update(case.message);
    let mut outer = Sha256::new();
    outer.update(r);
    outer.update(case.pk_seed);
    outer.update(inner.finalize());
    outer.update(leaf);
    let digest = outer.finalize();

    let mut midstate = Sha256::new();
    midstate.update(case.pk_seed);
    midstate.update([0u8; 48]);

    let mut counter = [0u8; 4];
    counter[4 - case.counter_size..].copy_from_slice(&sig[N..chains_at]);
    let mut h = midstate.clone();
    h.update(&adrs(HEIGHT, TYPE_GRIND, 0, 0)[..10]);
    h.update(digest);
    h.update([0u8; 8]);
    h.update(counter);
    let grind = h.finalize();

    // Digits, most significant bit first.
    let mut digits = [0u32; MAX_CHAINS];
    let (mut acc, mut have, mut next) = (0u32, 0u32, 0usize);
    for digit in digits[..case.chains].iter_mut() {
        while have < case.bits {
            acc = (acc << 8) | u32::from(grind[next]);
            next += 1;
            have += 8;
        }
        have -= case.bits;
        *digit = acc >> have;
        acc &= (1u32 << have) - 1;
    }
    if digits[..case.chains].iter().sum::<u32>() != case.sum {
        return false;
    }

    let end = (1u32 << case.bits) - 1;
    let mut tips = [0u8; MAX_CHAINS * N];
    for i in 0..case.chains {
        let mut n = [0u8; N];
        n.copy_from_slice(&sig[chains_at + i * N..chains_at + (i + 1) * N]);
        for j in digits[i]..end {
            let mut h = midstate.clone();
            h.update(adrs(HEIGHT, TYPE_HASH, i as u32, j));
            h.update(n);
            n = node(h);
        }
        tips[i * N..(i + 1) * N].copy_from_slice(&n);
    }
    let mut h = midstate.clone();
    h.update(adrs(HEIGHT, TYPE_PK, 0, 0));
    h.update(&tips[..case.chains * N]);
    let public = node(h);

    let mut h = midstate.clone();
    h.update(adrs(HEIGHT + 1, TYPE_TREE, 0, 0));
    h.update(public);
    h.update(&sig[auth_at..]);
    node(h) == case.root
}

fn program_entry() -> i8 {
    let argv = ckb_std::env::argv();
    let Some(wanted) = argv.first().map(|a| a.to_bytes()) else { return 3 };
    if wanted == b"base" {
        return 0;
    }
    let Some(case) = vectors::CASES.iter().find(|c| c.name == wanted) else { return 3 };
    if verify(case) {
        0
    } else {
        1
    }
}
