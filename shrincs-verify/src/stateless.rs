//! Stateless path: SLH-DSA verification (FIPS 205 Algorithms 8, 11, 13, 17, 24) with
//! the SHRINCS parameter set. Returns the recomputed hypertree root.

use crate::hash::{base_2b, message_digest, nibbles, node, Adrs, Node, Tweak};
use crate::params::*;

/// Recovers a WOTS-TW public key from a signature on a 16-byte message.
fn wots_tw_pubkey(sig: &[u8], msg: &Node, t: &Tweak, layer: u8, tree: u64, keypair: u32) -> Node {
    let digits = nibbles(msg);
    let sum: u32 = digits.iter().map(|d| u32::from(*d)).sum();
    let checksum = WOTS_TW_CHECKSUM_MAX - sum;

    let mut indexes = [0u8; WOTS_TW_CHAIN_COUNT];
    indexes[..WOTS_TW_CHAIN_COUNT1].copy_from_slice(&digits);
    // Three base-16 checksum digits, most significant first.
    indexes[32] = ((checksum >> 8) & 0x0F) as u8;
    indexes[33] = ((checksum >> 4) & 0x0F) as u8;
    indexes[34] = (checksum & 0x0F) as u8;

    let mut tips = [0u8; WOTS_TW_CHAINS_SIZE];
    for (i, start) in indexes.iter().enumerate() {
        let mut n = *node(sig, i);
        for j in u32::from(*start)..CHAIN_END {
            n = t.hash(&Adrs::new(layer, tree, SL_WOTS_TW_HASH, keypair, i as u32, j), &n);
        }
        tips[i * N..(i + 1) * N].copy_from_slice(&n);
    }
    t.hash(&Adrs::new(layer, tree, SL_WOTS_TW_PK, keypair, 0, 0), &tips)
}

/// Recovers an XMSS root from one hypertree layer's signature.
fn xmss_root(sig: &[u8], msg: &Node, t: &Tweak, layer: u8, tree: u64, keypair: u32) -> Node {
    let (wots, auth) = sig.split_at(WOTS_TW_CHAINS_SIZE);
    let mut n = wots_tw_pubkey(wots, msg, t, layer, tree, keypair);
    for k in 0..SPHX_XMSS_HEIGHT {
        let parent = Adrs::new(layer, tree, SL_XMSS_TREE, 0, k as u32 + 1, keypair >> (k + 1));
        let sibling = node(auth, k);
        n = if (keypair >> k) & 1 == 1 {
            t.parent(&parent, sibling, &n)
        } else {
            t.parent(&parent, &n, sibling)
        };
    }
    n
}

/// Recovers the FORS public key from a FORS signature.
fn fors_pubkey(sig: &[u8], digest: &[u8], t: &Tweak, tree: u64, keypair: u32) -> Node {
    let index_set: [u32; SPHX_FORS_COUNT] = base_2b(digest, SPHX_FORS_HEIGHT as u32);
    let mut roots = [0u8; SPHX_FORS_COUNT * N];
    for (i, leaf) in index_set.iter().enumerate() {
        let tree_sig = &sig[i * FORS_TREE_SIG_SIZE..(i + 1) * FORS_TREE_SIG_SIZE];
        // Node indexes run across the whole forest, not within one tree.
        let index = ((i as u32) << SPHX_FORS_HEIGHT) + leaf;
        let mut n = t.hash(&Adrs::new(0, tree, SL_FORS_TREE, keypair, 0, index), node(tree_sig, 0));
        for j in 0..SPHX_FORS_HEIGHT {
            let parent = Adrs::new(0, tree, SL_FORS_TREE, keypair, j as u32 + 1, index >> (j + 1));
            let sibling = node(tree_sig, j + 1);
            n = if (index >> j) & 1 == 1 {
                t.parent(&parent, sibling, &n)
            } else {
                t.parent(&parent, &n, sibling)
            };
        }
        roots[i * N..(i + 1) * N].copy_from_slice(&n);
    }
    t.hash(&Adrs::new(0, tree, SL_FORS_ROOTS, keypair, 0, 0), &roots)
}

/// `sig` is the SHRINCS signature without its indicator byte and must be exactly
/// `SPHX_SIGNATURE_SIZE` bytes. The signed message is `sf_root || message`, which binds
/// a stateless signature to the stateful half of the key.
pub fn recover_root(
    sig: &[u8; SPHX_SIGNATURE_SIZE],
    pk_seed: &Node,
    sl_root: &Node,
    sf_root: &Node,
    ctx: &[u8],
    message: &[u8],
) -> Node {
    let r = node(sig, 0);
    let fors_sig = &sig[N..N + FORS_SIGNATURE_SIZE];
    let hypertree_sig = &sig[N + FORS_SIGNATURE_SIZE..];

    // ctx.len() <= 255 is checked by the caller.
    let header = [0u8, ctx.len() as u8];
    // The trailing four zero bytes match the MGF1 counter in FIPS 205's H_msg.
    let digest = message_digest(r, pk_seed, sl_root, &[&header, ctx, sf_root, message], &[0u8; 4]);

    let fors_digest = &digest[..FORS_DIGEST_SIZE];
    let mut tree_bytes = [0u8; 8];
    tree_bytes[3..8].copy_from_slice(&digest[17..22]);
    let mut tree = u64::from_be_bytes(tree_bytes) & ((1u64 << SPHX_TREE_INDEX_BITS) - 1);
    let leaf_mask = (1u32 << SPHX_XMSS_HEIGHT) - 1;
    let mut leaf = u32::from(u16::from_be_bytes([digest[22], digest[23]])) & leaf_mask;

    let t = Tweak::new(pk_seed);
    let mut n = fors_pubkey(fors_sig, fors_digest, &t, tree, leaf);
    for layer in 0..SPHX_LAYER_COUNT {
        let layer_sig = &hypertree_sig[layer * SPHX_XMSS_SIGNATURE_SIZE..(layer + 1) * SPHX_XMSS_SIGNATURE_SIZE];
        n = xmss_root(layer_sig, &n, &t, layer as u8, tree, leaf);
        leaf = (tree as u32) & leaf_mask;
        tree >>= SPHX_XMSS_HEIGHT;
    }
    n
}
