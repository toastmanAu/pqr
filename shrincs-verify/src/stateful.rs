//! Stateful path: a WOTS+C one-time signature under a flexible XMSS tree. The verifier
//! does not know or care whether the signer's tree is balanced.

use crate::hash::{message_digest, nibbles, node, Adrs, Node, Tweak};
use crate::params::*;
use crate::Error;

/// Recovers a WOTS+C public key. Fails if the grinding counter does not give digits
/// that sum to the required constant, which is what replaces a checksum.
fn wots_c_pubkey(sig: &[u8], digest: &[u8; 32], t: &Tweak, height: u8, index: u64) -> Result<Node, Error> {
    let counter = u16::from_be_bytes([sig[0], sig[1]]);
    let chains = &sig[2..];
    let grind = Adrs::new(height, index, SF_WOTS_C_GRIND, 0, 0, 0);
    let digits = nibbles(&t.grind(&grind, digest, counter));
    let sum: u32 = digits.iter().map(|d| u32::from(*d)).sum();
    if sum != WOTS_C_CONSTANT_SUM {
        return Err(Error::GrindingCounter);
    }

    let mut tips = [0u8; WOTS_C_CHAINS_SIZE];
    for (i, start) in digits.iter().enumerate() {
        let mut n = *node(chains, i);
        for j in u32::from(*start)..CHAIN_END {
            n = t.hash(&Adrs::new(height, index, SF_WOTS_C_HASH, 0, i as u32, j), &n);
        }
        tips[i * N..(i + 1) * N].copy_from_slice(&n);
    }
    Ok(t.hash(&Adrs::new(height, index, SF_WOTS_C_PK, 0, 0, 0), &tips))
}

/// `sig` is the whole SHRINCS signature; `sig[0]` is the leaf height (0..=254).
/// The signed message is `0x00 || len(ctx) || ctx || sl_root || message`, which binds a
/// stateful signature to the stateless half of the key.
pub fn recover_root(
    sig: &[u8],
    pk_seed: &Node,
    sl_root: &Node,
    sf_root: &Node,
    ctx: &[u8],
    message: &[u8],
) -> Result<Node, Error> {
    let height = sig[0];
    let depth = usize::from(FXMSS_HEIGHT - height);
    let index_size = depth.min(FXMSS_INDEX_BITS).div_ceil(8);
    let auth_start = 1 + N + index_size + WOTS_C_SIGNATURE_SIZE;
    // The indicator byte fixes the one acceptable length.
    if sig.len() != auth_start + depth * N {
        return Err(Error::SignatureLength);
    }

    let r = node(&sig[1..], 0);
    let mut index_bytes = [0u8; 8];
    index_bytes[8 - index_size..].copy_from_slice(&sig[1 + N..1 + N + index_size]);
    let index = u64::from_be_bytes(index_bytes);
    // From depth 64 up every encodable index is in range, and 1 << depth would overflow.
    if depth < FXMSS_INDEX_BITS && index >> depth != 0 {
        return Err(Error::LeafIndex);
    }

    let mut leaf = [0u8; 9];
    leaf[0] = height;
    leaf[1..].copy_from_slice(&index.to_be_bytes());
    // ctx.len() <= 255 is checked by the caller.
    let header = [0u8, ctx.len() as u8];
    let digest = message_digest(r, pk_seed, sf_root, &[&leaf, &header, ctx, sl_root, message], &leaf);

    let t = Tweak::new(pk_seed);
    let wots_sig = &sig[1 + N + index_size..auth_start];
    let auth = &sig[auth_start..];
    let mut n = wots_c_pubkey(wots_sig, &digest, &t, height, index)?;
    for level in 0..depth {
        // A u64 shifted by 64 or more is zero here; Rust's `>>` would panic instead.
        let ancestor = index.checked_shr(level as u32).unwrap_or(0);
        let parent_height = height + level as u8 + 1;
        let parent = Adrs::new(parent_height, ancestor >> 1, SF_FXMSS_TREE, 0, 0, 0);
        let sibling = node(auth, level);
        n = if ancestor & 1 == 0 {
            t.parent(&parent, &n, sibling)
        } else {
            t.parent(&parent, sibling, &n)
        };
    }
    Ok(n)
}
