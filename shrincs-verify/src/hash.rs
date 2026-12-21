//! SHA-256 instantiations of the SHRINCS tweakable hashes and message hashes.

use crate::params::{N, WOTS_C_CHAIN_COUNT, WOTS_C_DIGIT_BITS};
use sha2::{Digest, Sha256};

pub type Node = [u8; N];

/// A 22-byte hash address: height (1) | index (8, BE) | type (1) | three BE words.
pub struct Adrs([u8; 22]);

impl Adrs {
    pub fn new(height: u8, index: u64, ty: u8, w1: u32, w2: u32, w3: u32) -> Self {
        let mut a = [0u8; 22];
        a[0] = height;
        a[1..9].copy_from_slice(&index.to_be_bytes());
        a[9] = ty;
        a[10..14].copy_from_slice(&w1.to_be_bytes());
        a[14..18].copy_from_slice(&w2.to_be_bytes());
        a[18..22].copy_from_slice(&w3.to_be_bytes());
        Self(a)
    }
}

fn truncate(digest: &[u8]) -> Node {
    let mut out = [0u8; N];
    out.copy_from_slice(&digest[..N]);
    out
}

/// Holds the SHA-256 state after absorbing `pk_seed || zeros(48)`, one full block.
/// Every tweakable hash starts from it, so F and H cost one compression each.
pub struct Tweak {
    midstate: Sha256,
}

impl Tweak {
    pub fn new(pk_seed: &Node) -> Self {
        let mut midstate = Sha256::new();
        midstate.update(pk_seed);
        midstate.update([0u8; 48]);
        Self { midstate }
    }

    /// F, H, T_sl, T_sf and T_k: they differ only in address type and input length.
    pub fn hash(&self, adrs: &Adrs, input: &[u8]) -> Node {
        let mut h = self.midstate.clone();
        h.update(adrs.0);
        h.update(input);
        truncate(&h.finalize())
    }

    /// H: parent of two sibling nodes.
    pub fn parent(&self, adrs: &Adrs, left: &Node, right: &Node) -> Node {
        let mut h = self.midstate.clone();
        h.update(adrs.0);
        h.update(left);
        h.update(right);
        truncate(&h.finalize())
    }

    /// H_grind: only the first 10 address bytes are hashed.
    /// H_grind, split into WOTS+C digits. TRIAL: 26 five-bit digits need 130 bits and
    /// the hash gives 128, so the last two are zero, as in the reference's `base_2b`.
    pub fn grind(&self, adrs: &Adrs, digest: &[u8; 32], counter: u16) -> [u32; WOTS_C_CHAIN_COUNT] {
        let mut h = self.midstate.clone();
        h.update(&adrs.0[..10]);
        h.update(digest);
        h.update([0u8; 8]);
        h.update(counter.to_be_bytes());
        let mut padded = [0u8; N + 1];
        padded[..N].copy_from_slice(&h.finalize()[..N]);
        base_2b(&padded, WOTS_C_DIGIT_BITS)
    }
}

/// Shared shape of H_msg_sl and H_msg_sf:
/// `sha256(R || pk_seed || sha256(R || pk_seed || root || body...) || tail)`.
/// `pk_seed` is not padded here.
pub fn message_digest(r: &Node, pk_seed: &Node, root: &Node, body: &[&[u8]], tail: &[u8]) -> [u8; 32] {
    let mut inner = Sha256::new();
    inner.update(r);
    inner.update(pk_seed);
    inner.update(root);
    for part in body {
        inner.update(part);
    }
    let mut outer = Sha256::new();
    outer.update(r);
    outer.update(pk_seed);
    outer.update(inner.finalize());
    outer.update(tail);
    outer.finalize().into()
}

/// base_2b with 4-bit digits over a full node: high nibble first.
pub fn nibbles(x: &Node) -> [u8; 2 * N] {
    let mut out = [0u8; 2 * N];
    for (i, byte) in x.iter().enumerate() {
        out[2 * i] = byte >> 4;
        out[2 * i + 1] = byte & 0x0F;
    }
    out
}

/// base_2b for any digit width up to 16 bits: reads the leading `OUT * bits` bits of
/// `x`, most significant bit first. The caller supplies enough input bytes.
pub fn base_2b<const OUT: usize>(x: &[u8], bits: u32) -> [u32; OUT] {
    let mut out = [0u32; OUT];
    let (mut acc, mut have, mut next) = (0u32, 0u32, 0usize);
    for digit in out.iter_mut() {
        while have < bits {
            acc = (acc << 8) | u32::from(x[next]);
            next += 1;
            have += 8;
        }
        have -= bits;
        *digit = acc >> have;
        acc &= (1u32 << have) - 1;
    }
    out
}

/// The `i`-th 16-byte node of `bytes`. Callers have already checked the length.
pub fn node(bytes: &[u8], i: usize) -> &Node {
    bytes[i * N..(i + 1) * N].try_into().expect("slice is N bytes")
}
