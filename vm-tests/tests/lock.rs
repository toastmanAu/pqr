//! The lock, run as the real RISC-V binary. Every refusal is asserted by exit code.

use pqr_core::Error;
use pqr_vm_tests::keys::{secp256k1_key, secp256k1_sign_both};
use pqr_vm_tests::*;

const SECP256K1_KEYS: usize = 1 + 33;

fn secp256k1_leaf() -> Leaf {
    Leaf::Secp256k1(secp256k1_key(b"owner"))
}

fn stateful_leaf() -> Leaf {
    Leaf::Shrincs(ShrincsSigner::new(1, 3, Some(0)))
}

fn stateless_leaf() -> Leaf {
    Leaf::Shrincs(ShrincsSigner::new(1, 3, None))
}

fn hybrid_leaf(state: Option<u64>) -> Leaf {
    Leaf::Hybrid(ShrincsSigner::new(2, 3, state), secp256k1_key(b"hybrid"))
}

fn single(leaf: &Leaf) -> Tree {
    Tree::new(&[leaf.bytes()])
}

/// One input under `leaf` alone, signed correctly.
fn signed_spend(
    world: &mut World,
    leaf: &Leaf,
    deps: &[ckb_testtool::ckb_types::packed::CellDep],
) -> ckb_testtool::ckb_types::core::TransactionView {
    let tree = single(leaf);
    let tx = world.spend(&tree.root(), 1, deps);
    sign_lock(&tx, &[0], &tree, 0, leaf, None)
}

/// Replaces the spend inside witness 0 with `edit(spend)`.
fn edit_spend(
    tx: &ckb_testtool::ckb_types::core::TransactionView,
    edit: impl Fn(&mut Vec<u8>),
) -> ckb_testtool::ckb_types::core::TransactionView {
    let witness = &witnesses_of(tx)[0];
    let mut spend = witness[LOCK_CONTENT_OFFSET..].to_vec();
    edit(&mut spend);
    set_witness(tx, 0, witness_args(Some(&spend), None, None))
}

// ---- each leaf kind spends ---------------------------------------------------

#[test]
fn a_stateful_shrincs_leaf_spends() {
    let mut world = World::new();
    let tx = signed_spend(&mut world, &stateful_leaf(), &[]);
    assert_accepted(world.run(&tx));
}

#[test]
fn a_stateless_shrincs_leaf_spends() {
    let mut world = World::new();
    let tx = signed_spend(&mut world, &stateless_leaf(), &[]);
    assert_accepted(world.run(&tx));
}

#[test]
fn a_secp256k1_leaf_spends_while_the_tripwire_cell_is_a_dep() {
    let mut world = World::new();
    let deps = [world.tripwire_dep()];
    let tx = signed_spend(&mut world, &secp256k1_leaf(), &deps);
    assert_accepted(world.run(&tx));
}

#[test]
fn a_hybrid_leaf_spends_without_the_tripwire() {
    for state in [Some(5), None] {
        let mut world = World::new();
        let tx = signed_spend(&mut world, &hybrid_leaf(state), &[]);
        assert_accepted(world.run(&tx));
    }
}

// ---- the Tripwire gate -------------------------------------------------------

#[test]
fn a_secp256k1_leaf_without_the_tripwire_dep_is_refused() {
    let mut world = World::new();
    let tx = signed_spend(&mut world, &secp256k1_leaf(), &[]);
    assert_rejected(world.run(&tx), Error::TripwireMissing);
}

#[test]
fn a_look_alike_tripwire_cell_does_not_count() {
    let mut world = World::new();
    let always = world.always_lock.clone();
    // Same Tripwire code, different id: a cell anyone could have made.
    let other = world.tripwire_script(&[0x7f; 32]);
    let look_alike = world.cell(ckb(200), &always, Some(&other));
    // A cell with no type script at all, and one whose LOCK hash is irrelevant.
    let untyped = world.cell(ckb(200), &always, None);
    let tx = signed_spend(&mut world, &secp256k1_leaf(), &[dep(&look_alike), dep(&untyped)]);
    assert_rejected(world.run(&tx), Error::TripwireMissing);
}

#[test]
fn the_tripwire_dep_is_found_wherever_it_sits_among_the_deps() {
    let mut world = World::new();
    let always = world.always_lock.clone();
    let untyped = world.cell(ckb(200), &always, None);
    let deps = [dep(&untyped), world.tripwire_dep()];
    let tx = signed_spend(&mut world, &secp256k1_leaf(), &deps);
    assert_accepted(world.run(&tx));
}

// ---- signatures --------------------------------------------------------------

#[test]
fn a_high_s_secp256k1_signature_is_refused() {
    let mut world = World::new();
    let key = secp256k1_key(b"owner");
    let leaf = Leaf::Secp256k1(key.clone());
    let tree = single(&leaf);
    let deps = [world.tripwire_dep()];
    let unsigned = world.spend(&tree.root(), 1, &deps);
    let low_tx = sign_lock(&unsigned, &[0], &tree, 0, &leaf, None);
    // Recompute the digest the signer used and take the other spelling of the signature.
    let digest = sighash(
        &low_tx,
        pqr_core::sighash::LOCK_DOMAIN,
        &[0],
        LOCK_CONTENT_OFFSET + SECP256K1_KEYS + 1..LOCK_CONTENT_OFFSET + SECP256K1_KEYS + 1 + 64,
    );
    let (low, high) = secp256k1_sign_both(&key, &digest);
    assert_eq!(
        &witnesses_of(&low_tx)[0][LOCK_CONTENT_OFFSET + SECP256K1_KEYS + 1..],
        &low,
        "the test recomputed the signer's digest"
    );
    let high_tx = edit_spend(&low_tx, |spend| spend[SECP256K1_KEYS + 1..].copy_from_slice(&high));
    assert_accepted(world.run(&low_tx));
    assert_rejected(world.run(&high_tx), Error::Secp256k1HighS);
}

#[test]
fn a_hybrid_leaf_needs_both_signatures() {
    let mut world = World::new();
    let tx = signed_spend(&mut world, &hybrid_leaf(Some(0)), &[]);
    let keys = 1 + 48 + 33;
    // Flip a bit of r (its last byte keeps r below the group order).
    let bad_secp256k1 = edit_spend(&tx, |s| s[keys + 1 + 31] ^= 1);
    assert_rejected(world.run(&bad_secp256k1), Error::Secp256k1Verify);
    let bad_shrincs = edit_spend(&tx, |s| *s.last_mut().unwrap() ^= 1);
    assert_rejected(world.run(&bad_shrincs), Error::ShrincsVerify);
    // Dropping a byte changes the witness length, which the digest commits to, so the
    // untouched secp256k1 signature is the first thing to fail.
    let short_shrincs = edit_spend(&tx, |s| {
        s.pop();
    });
    assert_rejected(world.run(&short_shrincs), Error::Secp256k1Verify);
    assert_accepted(world.run(&tx));
}

#[test]
fn a_signature_under_another_domain_or_context_is_refused() {
    let mut world = World::new();
    let leaf = stateful_leaf();
    let tree = single(&leaf);
    let tx = world.spend(&tree.root(), 1, &[]);
    let wrong_context = sign_lock_with(
        &tx,
        &[0],
        &tree,
        0,
        &leaf,
        None,
        pqr_core::sighash::LOCK_DOMAIN,
        b"pqr/lock/v1",
    );
    assert_rejected(world.run(&wrong_context), Error::ShrincsVerify);
    let wrong_domain = sign_lock_with(
        &tx,
        &[0],
        &tree,
        0,
        &leaf,
        None,
        pqr_core::sighash::TRIPWIRE_DOMAIN,
        pqr_core::SHRINCS_CONTEXT,
    );
    assert_rejected(world.run(&wrong_domain), Error::ShrincsVerify);

    let leaf = secp256k1_leaf();
    let tree = single(&leaf);
    let deps = [world.tripwire_dep()];
    let tx = world.spend(&tree.root(), 1, &deps);
    let wrong_domain = sign_lock_with(
        &tx,
        &[0],
        &tree,
        0,
        &leaf,
        None,
        pqr_core::sighash::TRIPWIRE_DOMAIN,
        pqr_core::SHRINCS_CONTEXT,
    );
    assert_rejected(world.run(&wrong_domain), Error::Secp256k1Verify);
}

#[test]
fn a_secp256k1_signature_cannot_be_moved_between_leaves_of_the_same_key() {
    // One secp256k1 key sits in a hybrid leaf and in a secp256k1-only leaf of the same tree.
    let mut world = World::new();
    let key = secp256k1_key(b"shared");
    let hybrid = Leaf::Hybrid(ShrincsSigner::new(3, 3, Some(0)), key.clone());
    let alone = Leaf::Secp256k1(key);
    let tree = Tree::new(&[hybrid.bytes(), alone.bytes()]);
    let deps = [world.tripwire_dep()];
    let tx = world.spend(&tree.root(), 1, &deps);
    let via_hybrid = sign_lock(&tx, &[0], &tree, 0, &hybrid, None);
    assert_accepted(world.run(&via_hybrid));

    // Lift the secp256k1 signature out of the hybrid spend into a spend of the other leaf.
    let hybrid_spend = &witnesses_of(&via_hybrid)[0][LOCK_CONTENT_OFFSET..];
    let signature = &hybrid_spend[1 + 48 + 33 + 1 + 32..][..64];
    let lifted = spend_bytes(&alone.bytes(), &tree.proof(1), signature);
    let lifted_tx = set_witness(&tx, 0, witness_args(Some(&lifted), None, None));
    assert_rejected(world.run(&lifted_tx), Error::Secp256k1Verify);
}

// ---- the Merkle commitment ---------------------------------------------------

#[test]
fn every_leaf_of_a_tree_spends_with_its_own_proof() {
    let leaves = [
        secp256k1_leaf(),
        stateful_leaf(),
        hybrid_leaf(Some(1)),
        Leaf::Shrincs(ShrincsSigner::new(4, 1, Some(1))),
        Leaf::Secp256k1(secp256k1_key(b"second")),
    ];
    let tree = Tree::new(&leaves.iter().map(Leaf::bytes).collect::<Vec<_>>());
    // Five leaves: proofs of length 3 for the first four, 1 for the promoted fifth.
    assert_eq!((0..5).map(|i| tree.proof(i).len()).collect::<Vec<_>>(), [3, 3, 3, 3, 1]);
    for (i, leaf) in leaves.iter().enumerate() {
        let mut world = World::new();
        let deps = [world.tripwire_dep()];
        let tx = world.spend(&tree.root(), 1, &deps);
        assert_accepted(world.run(&sign_lock(&tx, &[0], &tree, i, leaf, None)));
    }
}

#[test]
fn a_leaf_outside_the_tree_or_a_wrong_proof_is_refused() {
    let mut world = World::new();
    let (inside, other, outsider) = (
        stateful_leaf(),
        Leaf::Shrincs(ShrincsSigner::new(5, 1, Some(0))),
        Leaf::Shrincs(ShrincsSigner::new(6, 1, Some(0))),
    );
    let tree = Tree::new(&[inside.bytes(), other.bytes()]);
    let tx = world.spend(&tree.root(), 1, &[]);

    // A validly signed spend by a key the root does not commit to.
    let foreign_tree = Tree::new(&[outsider.bytes(), other.bytes()]);
    assert_rejected(
        world.run(&sign_lock(&tx, &[0], &foreign_tree, 0, &outsider, None)),
        Error::RootMismatch,
    );
    // The right leaf with the other leaf's proof.
    let own = sign_lock(&tx, &[0], &tree, 0, &inside, None);
    let wrong_proof = edit_spend(&own, |s| s[50] ^= 1);
    assert_rejected(world.run(&wrong_proof), Error::RootMismatch);
    // The right leaf with no proof at all.
    let alone = sign_lock(&tx, &[0], &single(&inside), 0, &inside, None);
    assert_rejected(world.run(&alone), Error::RootMismatch);
    assert_accepted(world.run(&own));
}

// ---- what the signature commits to -------------------------------------------

#[test]
fn changing_the_transaction_after_signing_is_refused() {
    use ckb_testtool::ckb_types::{packed::CellOutput, prelude::*};
    for (leaf, error) in [
        (stateful_leaf(), Error::ShrincsVerify),
        (secp256k1_leaf(), Error::Secp256k1Verify),
    ] {
        let mut world = World::new();
        let deps = [world.tripwire_dep()];
        let tx = signed_spend(&mut world, &leaf, &deps);
        let thief = world.lock_script(&[9; 32]);
        let redirected = tx
            .as_advanced_builder()
            .set_outputs(vec![CellOutput::new_builder().capacity(ckb(100)).lock(thief).build()])
            .build();
        assert_rejected(world.run(&redirected), error);
    }
}

#[test]
fn every_witness_the_rule_names_is_committed() {
    let mut world = World::new();
    let leaf = stateful_leaf();
    let tree = single(&leaf);
    let lock = world.lock_script(&tree.root());
    let always = world.always_lock.clone();
    // Inputs: [foreign, ours, ours]. Witnesses: one per input, then two extras.
    let inputs = [
        world.cell(ckb(200), &always, None),
        world.cell(ckb(200), &lock, None),
        world.cell(ckb(200), &lock, None),
    ];
    let base = with_witnesses(
        &world.tx(&inputs, &[]),
        vec![vec![0xF0; 9], vec![], vec![0xA1; 40], vec![0xE1; 1500], vec![]],
    );
    let signed = sign_lock(&base, &[1, 2], &tree, 0, &leaf, Some(&[0x17; 33]));
    assert_accepted(world.run(&signed));

    let altered = |index: usize, edit: &dyn Fn(&mut Vec<u8>)| {
        let mut witnesses = witnesses_of(&signed);
        edit(&mut witnesses[index]);
        with_witnesses(&signed, witnesses)
    };
    // The other lock's witness is that lock's business.
    assert_accepted(world.run(&altered(0, &|w| w[0] ^= 1)));
    // input_type sits after the lock field in our own witness.
    assert_rejected(
        world.run(&altered(1, &|w| *w.last_mut().unwrap() ^= 1)),
        Error::ShrincsVerify,
    );
    assert_rejected(world.run(&altered(2, &|w| w[39] ^= 1)), Error::ShrincsVerify);
    assert_rejected(world.run(&altered(2, &|w| w.push(0))), Error::ShrincsVerify);
    assert_rejected(world.run(&altered(3, &|w| w[1499] ^= 1)), Error::ShrincsVerify);
    assert_rejected(world.run(&altered(4, &|w| w.push(0))), Error::ShrincsVerify);
    let mut appended = witnesses_of(&signed);
    appended.push(vec![]);
    assert_rejected(world.run(&with_witnesses(&signed, appended)), Error::ShrincsVerify);
    let mut dropped = witnesses_of(&signed);
    dropped.pop();
    assert_rejected(world.run(&with_witnesses(&signed, dropped)), Error::ShrincsVerify);
}

#[test]
fn one_signature_covers_every_input_of_the_lock() {
    let mut world = World::new();
    let leaf = stateful_leaf();
    let tree = single(&leaf);
    let tx = world.spend(&tree.root(), 3, &[]);
    assert_accepted(world.run(&sign_lock(&tx, &[0, 1, 2], &tree, 0, &leaf, None)));
}

// ---- malformed input ---------------------------------------------------------

#[test]
fn malformed_witnesses_are_refused() {
    let mut world = World::new();
    let leaf = stateful_leaf();
    let tree = single(&leaf);
    let tx = world.spend(&tree.root(), 1, &[]);
    let good = sign_lock(&tx, &[0], &tree, 0, &leaf, None);
    let with = |w: Vec<u8>| set_witness(&tx, 0, w);
    let good_witness = witnesses_of(&good)[0].clone();

    assert_rejected(world.run(&tx), Error::WitnessMissing);
    assert_rejected(world.run(&with(vec![])), Error::WitnessMalformed);
    assert_rejected(
        world.run(&with(good_witness[..good_witness.len() - 1].to_vec())),
        Error::WitnessMalformed,
    );
    assert_rejected(
        world.run(&with([&good_witness[..], &[0]].concat())),
        Error::WitnessMalformed,
    );
    // The good witness with four bytes inserted after the header and every offset moved
    // to match: self-consistent, and still a valid spend if the fields may start late.
    let gapped = {
        let shift = |at: usize| (u32::from_le_bytes(good_witness[at..at + 4].try_into().unwrap()) + 4).to_le_bytes();
        [&shift(0)[..], &shift(4), &shift(8), &shift(12), &[0; 4], &good_witness[16..]].concat()
    };
    assert_rejected(world.run(&with(gapped)), Error::WitnessMalformed);
    // A lock field two bytes long cannot hold its own four-byte length. Without the
    // guard the contract would stop on an arithmetic overflow, not with this code.
    let short_field = [&[18u32, 16, 18, 18].map(u32::to_le_bytes).concat()[..], &[0, 0]].concat();
    assert_rejected(world.run(&with(short_field)), Error::WitnessMalformed);
    assert_rejected(
        world.run(&with(witness_args(None, Some(&[1; 600]), None))),
        Error::FieldAbsent,
    );
    assert_rejected(
        world.run(&with(witness_args(Some(&[]), None, None))),
        Error::SpendMalformed,
    );
    assert_rejected(
        world.run(&with(witness_args(
            Some(&vec![2; pqr_core::spend::MAX_SPEND_SIZE + 1]),
            None,
            None,
        ))),
        Error::FieldTooLarge,
    );
    assert_rejected(
        world.run(&edit_spend(&good, |s| s[0] = 0x04)),
        Error::UnknownLeafVersion,
    );
    assert_rejected(
        world.run(&edit_spend(&good, |s| s[0] = 0x00)),
        Error::UnknownLeafVersion,
    );
    assert_rejected(world.run(&edit_spend(&good, |s| s[49] = 33)), Error::ProofTooDeep);
    assert_rejected(world.run(&edit_spend(&good, |s| s.truncate(40))), Error::SpendMalformed);
    assert_accepted(world.run(&good));
}

#[test]
fn a_secp256k1_spend_must_be_exactly_its_size() {
    let mut world = World::new();
    let deps = [world.tripwire_dep()];
    let tx = signed_spend(&mut world, &secp256k1_leaf(), &deps);
    assert_rejected(world.run(&edit_spend(&tx, |s| s.push(0))), Error::SpendMalformed);
    assert_rejected(
        world.run(&edit_spend(&tx, |s| {
            s.pop();
        })),
        Error::SpendMalformed,
    );
}

#[test]
fn lock_args_must_be_a_32_byte_root() {
    let leaf = stateful_leaf();
    let tree = single(&leaf);
    for args in [&tree.root()[..31], &[&tree.root()[..], &[0]].concat(), &[]] {
        let mut world = World::new();
        let lock = world.lock_script(args);
        let input = world.cell(ckb(200), &lock, None);
        let tx = sign_lock(&world.tx(&[input], &[]), &[0], &tree, 0, &leaf, None);
        assert_rejected(world.run(&tx), Error::ArgsLength);
    }
}

// ---- cost --------------------------------------------------------------------

/// Not an assertion of exact figures: prints them, and fails if the dearest spend this
/// lock allows would not fit in a transaction the pool relays.
#[test]
fn the_dearest_spend_fits_the_pool_limit() {
    let mut report = vec![];
    let mut measure = |name: &str, leaf: Leaf, siblings: usize| {
        let mut world = World::new();
        // Pad the tree so the proof has `siblings` hashes.
        let mut leaves = vec![leaf.bytes()];
        leaves.extend((1..1usize << siblings).map(|i| vec![0x02, i as u8, (i >> 8) as u8]));
        let tree = Tree::new(&leaves);
        assert_eq!(tree.proof(0).len(), siblings);
        let deps = [world.tripwire_dep()];
        let tx = world.spend(&tree.root(), 1, &deps);
        let signed = sign_lock(&tx, &[0], &tree, 0, &leaf, None);
        let cycles = assert_accepted(world.run(&signed));
        report.push(format!(
            "{name:<34} witness {:>5} B  tx {:>5} B  {cycles:>10} cycles",
            witnesses_of(&signed)[0].len(),
            signed.data().total_size()
        ));
        cycles
    };
    measure("shrincs stateful (depth 3)", stateful_leaf(), 0);
    measure("shrincs stateless", stateless_leaf(), 0);
    measure("secp256k1 only", secp256k1_leaf(), 0);
    measure("hybrid, stateful shrincs", hybrid_leaf(Some(0)), 0);
    measure("hybrid, stateless shrincs", hybrid_leaf(None), 0);
    let dearest = measure("hybrid, stateless, 10-hash proof", hybrid_leaf(None), 10);
    println!("\n{}\n", report.join("\n"));
    assert!(
        dearest < MAX_CYCLES / 2,
        "{dearest} cycles leaves too little room for other scripts"
    );
}
