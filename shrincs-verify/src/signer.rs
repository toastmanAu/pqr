//! Key generation and signing, ported from `impl/shrincs.py`. Behind the `signer`
//! feature and meant for tests and tooling only:
//!
//! - it does NOT track which stateful leaves were used. Signing twice with the same
//!   `state_ctr` breaks the key, and nothing here stops the caller doing it;
//! - it is not constant-time and does not wipe secrets.
//!
//! It shares the hash primitives with the verifier but none of its tree walking: roots
//! are computed top-down from the secret seed, never recovered from a signature.

extern crate alloc;

use crate::hash::{base_2b, message_digest, nibbles, Adrs, Node, Tweak};
use crate::params::*;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

pub const SEED_SIZE: usize = 48;
pub const SECRET_KEY_SIZE: usize = 82;
pub const SHAPE_UNBALANCED: u8 = 0;
pub const SHAPE_BALANCED: u8 = 1;
const BXMSS_MAX_DEPTH: u8 = 64;

// Address types only a signer uses.
const SL_WOTS_TW_PRF: u8 = 5;
const SL_FORS_PRF: u8 = 6;
const SF_WOTS_C_PRF: u8 = 21;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignError {
    /// Unknown tree shape, or a balanced tree deeper than 64.
    InvalidStructure,
    /// No 16-bit counter gave the constant digit sum (practically impossible).
    GrindExhausted,
    ContextLength,
}

struct Secret {
    t: Tweak,
    sk_seed: Node,
    sk_prf: Node,
    pk_seed: Node,
    sl_root: Node,
    balanced: bool,
    depth: u8,
    sf_root: Node,
}

fn node_at(bytes: &[u8], offset: usize) -> Node {
    bytes[offset..offset + N].try_into().expect("N bytes")
}

fn structure(shape: u8, depth: u8) -> Result<bool, SignError> {
    let balanced = match shape {
        SHAPE_UNBALANCED => false,
        SHAPE_BALANCED => true,
        _ => return Err(SignError::InvalidStructure),
    };
    if balanced && depth > BXMSS_MAX_DEPTH {
        return Err(SignError::InvalidStructure);
    }
    Ok(balanced)
}

impl Secret {
    fn parse(key: &[u8; SECRET_KEY_SIZE]) -> Result<Self, SignError> {
        let pk_seed = node_at(key, 32);
        Ok(Self {
            t: Tweak::new(&pk_seed),
            sk_seed: node_at(key, 0),
            sk_prf: node_at(key, 16),
            pk_seed,
            sl_root: node_at(key, 48),
            balanced: structure(key[64], key[65])?,
            depth: key[65],
            sf_root: node_at(key, 66),
        })
    }

    fn prf(&self, adrs: &Adrs) -> Node {
        self.t.hash(adrs, &self.sk_seed)
    }

    // ---- stateless path -------------------------------------------------------

    fn wots_tw_chain(&self, start: Node, to: u32, layer: u8, tree: u64, kp: u32, chain: u32) -> Node {
        (0..to).fold(start, |n, j| {
            self.t.hash(&Adrs::new(layer, tree, SL_WOTS_TW_HASH, kp, chain, j), &n)
        })
    }

    fn wots_tw_secret(&self, layer: u8, tree: u64, kp: u32, chain: u32) -> Node {
        self.prf(&Adrs::new(layer, tree, SL_WOTS_TW_PRF, kp, chain, 0))
    }

    fn wots_tw_pubkey(&self, layer: u8, tree: u64, kp: u32) -> Node {
        let tips: Vec<u8> = (0..WOTS_TW_CHAIN_COUNT as u32)
            .flat_map(|i| {
                let sk = self.wots_tw_secret(layer, tree, kp, i);
                self.wots_tw_chain(sk, CHAIN_END, layer, tree, kp, i)
            })
            .collect();
        self.t.hash(&Adrs::new(layer, tree, SL_WOTS_TW_PK, kp, 0, 0), &tips)
    }

    fn wots_tw_sign(&self, msg: &Node, layer: u8, tree: u64, kp: u32) -> Vec<u8> {
        let digits = nibbles(msg);
        let checksum = WOTS_TW_CHECKSUM_MAX - digits.iter().map(|d| u32::from(*d)).sum::<u32>();
        let checksum_digits = [(checksum >> 8) & 15, (checksum >> 4) & 15, checksum & 15];
        digits
            .iter()
            .map(|d| u32::from(*d))
            .chain(checksum_digits)
            .enumerate()
            .flat_map(|(i, steps)| {
                let sk = self.wots_tw_secret(layer, tree, kp, i as u32);
                self.wots_tw_chain(sk, steps, layer, tree, kp, i as u32)
            })
            .collect()
    }

    /// Every level of one XMSS tree, leaves first.
    fn xmss_levels(&self, layer: u8, tree: u64) -> Vec<Vec<Node>> {
        let leaves = (0..1u32 << SPHX_XMSS_HEIGHT)
            .map(|kp| self.wots_tw_pubkey(layer, tree, kp))
            .collect();
        build_levels(leaves, |height, index, l, r| {
            self.t
                .parent(&Adrs::new(layer, tree, SL_XMSS_TREE, 0, height, index), l, r)
        })
    }

    /// Every level of FORS tree `i`, leaves first. Node indexes run across the forest.
    fn fors_levels(&self, tree: u64, kp: u32, i: u32) -> Vec<Vec<Node>> {
        let first = i << SPHX_FORS_HEIGHT;
        let leaves = (0..1u32 << SPHX_FORS_HEIGHT)
            .map(|k| {
                let secret = self.prf(&Adrs::new(0, tree, SL_FORS_PRF, kp, 0, first + k));
                self.t
                    .hash(&Adrs::new(0, tree, SL_FORS_TREE, kp, 0, first + k), &secret)
            })
            .collect();
        build_levels(leaves, |height, index, l, r| {
            let forest_index = (first >> height) + index;
            self.t
                .parent(&Adrs::new(0, tree, SL_FORS_TREE, kp, height, forest_index), l, r)
        })
    }

    fn sign_stateless(&self, ctx: &[u8], message: &[u8], opt_rand: Option<&Node>) -> Vec<u8> {
        let header = [0u8, ctx.len() as u8];
        let opt_rand = opt_rand.unwrap_or(&self.pk_seed);
        let m: [&[u8]; 4] = [&header, ctx, &self.sf_root, message];
        let r = truncated_hmac(&self.sk_prf, &[], &[&[opt_rand.as_slice()], &m[..]].concat());
        let digest = message_digest(&r, &self.pk_seed, &self.sl_root, &m, &[0u8; 4]);

        let mut tree = u64::from_be_bytes([0, 0, 0, digest[17], digest[18], digest[19], digest[20], digest[21]])
            & ((1u64 << SPHX_TREE_INDEX_BITS) - 1);
        let leaf_mask = (1u32 << SPHX_XMSS_HEIGHT) - 1;
        let mut leaf = u32::from(u16::from_be_bytes([digest[22], digest[23]])) & leaf_mask;

        let mut sig = Vec::with_capacity(SHRINCS_SL_SIGNATURE_SIZE);
        sig.push(FXMSS_HEIGHT);
        sig.extend_from_slice(&r);

        let index_set: [u32; SPHX_FORS_COUNT] = base_2b(&digest[..FORS_DIGEST_SIZE], SPHX_FORS_HEIGHT as u32);
        let mut roots = Vec::with_capacity(SPHX_FORS_COUNT * N);
        for (i, k) in index_set.iter().enumerate() {
            let forest_index = ((i as u32) << SPHX_FORS_HEIGHT) + k;
            sig.extend_from_slice(&self.prf(&Adrs::new(0, tree, SL_FORS_PRF, leaf, 0, forest_index)));
            let levels = self.fors_levels(tree, leaf, i as u32);
            sig.extend(auth_path(&levels, *k as usize).into_iter().flatten());
            roots.extend_from_slice(&levels[SPHX_FORS_HEIGHT][0]);
        }
        let mut msg = self.t.hash(&Adrs::new(0, tree, SL_FORS_ROOTS, leaf, 0, 0), &roots);

        for layer in 0..SPHX_LAYER_COUNT as u8 {
            sig.extend(self.wots_tw_sign(&msg, layer, tree, leaf));
            let levels = self.xmss_levels(layer, tree);
            sig.extend(auth_path(&levels, leaf as usize).into_iter().flatten());
            msg = levels[SPHX_XMSS_HEIGHT][0];
            leaf = (tree as u32) & leaf_mask;
            tree >>= SPHX_XMSS_HEIGHT;
        }
        sig
    }

    // ---- stateful path --------------------------------------------------------

    fn wots_c_secret(&self, height: u8, index: u64, chain: u32) -> Node {
        let shape = (u32::from(self.balanced) << 24) + (u32::from(self.depth) << 16);
        self.prf(&Adrs::new(height, index, SF_WOTS_C_PRF, shape, chain, 0))
    }

    fn wots_c_chain(&self, start: Node, to: u32, height: u8, index: u64, chain: u32) -> Node {
        (0..to).fold(start, |n, j| {
            self.t.hash(&Adrs::new(height, index, SF_WOTS_C_HASH, 0, chain, j), &n)
        })
    }

    fn wots_c_pubkey(&self, height: u8, index: u64) -> Node {
        let tips: Vec<u8> = (0..WOTS_C_CHAIN_COUNT as u32)
            .flat_map(|i| self.wots_c_chain(self.wots_c_secret(height, index, i), CHAIN_END, height, index, i))
            .collect();
        self.t.hash(&Adrs::new(height, index, SF_WOTS_C_PK, 0, 0, 0), &tips)
    }

    /// The node at (`height`, `index`) of the flexible XMSS tree. A leaf sits at the
    /// tree's full depth or, in an unbalanced tree, at index 1 of any level.
    fn fxmss_node(&self, height: u8, index: u64) -> Node {
        let node_depth = FXMSS_HEIGHT - height;
        if node_depth == self.depth || (!self.balanced && index == 1) {
            return self.wots_c_pubkey(height, index);
        }
        let left = self.fxmss_node(height - 1, index << 1);
        let right = self.fxmss_node(height - 1, (index << 1) + 1);
        self.t
            .parent(&Adrs::new(height, index, SF_FXMSS_TREE, 0, 0, 0), &left, &right)
    }

    /// Maps a state counter to (leaf index, leaf height); `None` selects the stateless path.
    fn leaf_select(&self, state_ctr: Option<u64>) -> Option<(u64, u8)> {
        let ctr = state_ctr?;
        let depth = u64::from(self.depth);
        if depth == 0 {
            return None;
        }
        if !self.balanced {
            return match ctr {
                c if c == depth => Some((0, FXMSS_HEIGHT - self.depth)),
                c if c < depth => Some((1, FXMSS_HEIGHT - 1 - c as u8)),
                _ => None,
            };
        }
        (depth >= 64 || ctr < 1u64 << depth).then_some((ctr, FXMSS_HEIGHT - self.depth))
    }

    /// `forced_counter` skips the grind and signs with that counter whatever digit sum
    /// it gives: the result is a signature only a verifier missing the sum check accepts.
    fn sign_stateful(
        &self,
        ctx: &[u8],
        message: &[u8],
        index: u64,
        height: u8,
        forced_counter: Option<u16>,
    ) -> Result<Vec<u8>, SignError> {
        let mut leaf = [0u8; 9];
        leaf[0] = height;
        leaf[1..].copy_from_slice(&index.to_be_bytes());
        let header = [0u8, ctx.len() as u8];
        let bound: [&[u8]; 4] = [&header, ctx, &self.sl_root, message];

        let r = truncated_hmac(
            &self.sk_prf,
            &[0xFF; 48],
            &[&[&self.pk_seed[..], &leaf[..]], &bound[..]].concat(),
        );
        let body: [&[u8]; 5] = [&leaf, bound[0], bound[1], bound[2], bound[3]];
        let digest = message_digest(&r, &self.pk_seed, &self.sf_root, &body, &leaf);

        let grind = Adrs::new(height, index, SF_WOTS_C_GRIND, 0, 0, 0);
        let digits_for = |c: u16| nibbles(&self.t.grind(&grind, &digest, c));
        let (counter, digits) = match forced_counter {
            Some(c) => (c, digits_for(c)),
            None => (0..=u16::MAX)
                .map(|c| (c, digits_for(c)))
                .find(|(_, d)| d.iter().map(|x| u32::from(*x)).sum::<u32>() == WOTS_C_CONSTANT_SUM)
                .ok_or(SignError::GrindExhausted)?,
        };

        let leaf_depth = usize::from(FXMSS_HEIGHT - height);
        let index_size = leaf_depth.min(FXMSS_INDEX_BITS).div_ceil(8);
        let mut sig = Vec::new();
        sig.push(height);
        sig.extend_from_slice(&r);
        sig.extend_from_slice(&index.to_be_bytes()[8 - index_size..]);
        sig.extend_from_slice(&counter.to_be_bytes());
        for (i, steps) in digits.iter().enumerate() {
            let sk = self.wots_c_secret(height, index, i as u32);
            sig.extend_from_slice(&self.wots_c_chain(sk, u32::from(*steps), height, index, i as u32));
        }
        for level in 0..leaf_depth {
            let sibling = index.checked_shr(level as u32).unwrap_or(0) ^ 1;
            sig.extend_from_slice(&self.fxmss_node(height + level as u8, sibling));
        }
        Ok(sig)
    }
}

/// All levels of a binary tree. `parent(height, index, left, right)` hashes one node.
fn build_levels(leaves: Vec<Node>, parent: impl Fn(u32, u32, &Node, &Node) -> Node) -> Vec<Vec<Node>> {
    let mut levels = alloc::vec![leaves];
    while levels.last().expect("non-empty").len() > 1 {
        let height = levels.len() as u32;
        let below = levels.last().expect("non-empty");
        let next = below
            .chunks(2)
            .enumerate()
            .map(|(i, pair)| parent(height, i as u32, &pair[0], &pair[1]))
            .collect();
        levels.push(next);
    }
    levels
}

fn auth_path(levels: &[Vec<Node>], leaf: usize) -> Vec<Node> {
    (0..levels.len() - 1).map(|j| levels[j][(leaf >> j) ^ 1]).collect()
}

/// `hmac_sha256(key || key_pad, message)[..16]`; the padded key must fit one block.
fn truncated_hmac(key: &Node, key_pad: &[u8], message: &[&[u8]]) -> Node {
    let mut block = [0u8; 64];
    block[..N].copy_from_slice(key);
    block[N..N + key_pad.len()].copy_from_slice(key_pad);
    let mut inner = Sha256::new();
    inner.update(block.map(|b| b ^ 0x36));
    for part in message {
        inner.update(part);
    }
    let mut outer = Sha256::new();
    outer.update(block.map(|b| b ^ 0x5C));
    outer.update(inner.finalize());
    node_at(&outer.finalize(), 0)
}

/// `shrincs_keygen`: returns (secret key, public key).
pub fn keygen(
    seed: &[u8; SEED_SIZE],
    shape: u8,
    depth: u8,
) -> Result<([u8; SECRET_KEY_SIZE], [u8; PUBLIC_KEY_SIZE]), SignError> {
    structure(shape, depth)?;
    let mut key = [0u8; SECRET_KEY_SIZE];
    key[..48].copy_from_slice(seed);
    key[64] = shape;
    key[65] = depth;
    // The roots are filled in below; `parse` reads only the seeds and the structure here.
    let secret = Secret::parse(&key)?;
    let top_layer = (SPHX_LAYER_COUNT - 1) as u8;
    let sl_root = secret.xmss_levels(top_layer, 0)[SPHX_XMSS_HEIGHT][0];
    let sf_root = secret.fxmss_node(FXMSS_HEIGHT, 0);
    key[48..64].copy_from_slice(&sl_root);
    key[66..82].copy_from_slice(&sf_root);
    Ok((key, public_key(&key)))
}

/// `shrincs_pubkey_from_seckey`.
pub fn public_key(key: &[u8; SECRET_KEY_SIZE]) -> [u8; PUBLIC_KEY_SIZE] {
    let mut pk = [0u8; PUBLIC_KEY_SIZE];
    pk[..32].copy_from_slice(&key[32..64]);
    pk[32..].copy_from_slice(&key[66..82]);
    pk
}

/// `shrincs_sign`. `state_ctr` picks a one-time stateful leaf; `None`, or a counter
/// past the tree's last leaf, signs on the stateless path. `opt_rand` only affects
/// stateless signatures (`None` is the deterministic variant).
pub fn sign(
    message: &[u8],
    ctx: &[u8],
    key: &[u8; SECRET_KEY_SIZE],
    state_ctr: Option<u64>,
    opt_rand: Option<&Node>,
) -> Result<Vec<u8>, SignError> {
    if ctx.len() > MAX_CONTEXT_SIZE {
        return Err(SignError::ContextLength);
    }
    let secret = Secret::parse(key)?;
    match secret.leaf_select(state_ctr) {
        None => Ok(secret.sign_stateless(ctx, message, opt_rand)),
        Some((index, height)) => secret.sign_stateful(ctx, message, index, height, None),
    }
}

/// For verifier tests only: a stateful signature made with `counter` instead of a ground
/// one. Unless `counter` happens to give the constant digit sum, the result is INVALID,
/// and it is exactly the forgery-enabling shape the sum check exists to refuse: every
/// chain and the tree path are right for the digits that counter gives.
pub fn sign_stateful_with_counter(
    message: &[u8],
    ctx: &[u8],
    key: &[u8; SECRET_KEY_SIZE],
    state_ctr: u64,
    counter: u16,
) -> Result<Vec<u8>, SignError> {
    let secret = Secret::parse(key)?;
    let (index, height) = secret.leaf_select(Some(state_ctr)).ok_or(SignError::InvalidStructure)?;
    secret.sign_stateful(ctx, message, index, height, Some(counter))
}
