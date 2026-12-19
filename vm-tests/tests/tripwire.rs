//! The Tripwire type script, run as the real RISC-V binary.

use ckb_testtool::ckb_types::{
    core::TransactionView,
    packed::{CellInput, CellOutput, OutPoint, Script},
    prelude::*,
};
use pqr_core::sighash::{LOCK_DOMAIN, TRIPWIRE_DOMAIN};
use pqr_core::Error;
use pqr_vm_tests::keys::{secp256k1_key, secp256k1_sign_both, tripwire_test_key};
use pqr_vm_tests::*;

/// Where the content of `WitnessArgs.input_type` starts when the lock field is absent.
const INPUT_TYPE_OFFSET: usize = 20;

/// The id rule, written out again: tagged hash of the first input and the output index.
fn type_id(first_input: &CellInput, output_index: u64) -> [u8; 32] {
    tagged(
        b"pqr/tripwire/id/v0",
        &[first_input.as_slice(), &output_index.to_le_bytes()],
    )
}

/// A plain output, or a Tripwire cell locked by its own script as the rule requires.
fn output(world: &World, tripwire: Option<&Script>) -> CellOutput {
    locked(tripwire.unwrap_or(&world.always_lock), tripwire)
}

fn locked(lock: &Script, type_: Option<&Script>) -> CellOutput {
    CellOutput::new_builder()
        .capacity(ckb(100))
        .lock(lock.clone())
        .type_(type_.cloned().pack())
        .build()
}

/// Replaces the outputs, keeping one (empty) data entry per output.
fn with_outputs(tx: &TransactionView, outputs: Vec<CellOutput>) -> TransactionView {
    let data: Vec<_> = outputs
        .iter()
        .map(|_| ckb_testtool::ckb_types::bytes::Bytes::new().pack())
        .collect();
    tx.as_advanced_builder()
        .set_outputs(outputs)
        .set_outputs_data(data)
        .build()
}

/// A transaction funded by one plain cell, and that cell as a `CellInput`.
fn funded(world: &mut World) -> (TransactionView, CellInput) {
    let always = world.always_lock.clone();
    let funding = world.cell(ckb(1000), &always, None);
    let input = CellInput::new(funding.clone(), 0);
    (world.tx(&[funding], &[]), input)
}

/// Destroys the Tripwire cell, with `sign` producing the signature over the digest.
fn destruction(
    world: &World,
    cell: &OutPoint,
    domain: &[u8; 16],
    sign: impl Fn(&[u8; 32]) -> [u8; 64],
) -> TransactionView {
    let tx = world.tx(std::slice::from_ref(cell), &[]);
    let placeholder = set_witness(&tx, 0, witness_args(None, Some(&[0; 64]), None));
    let digest = sighash(&placeholder, domain, &[0], INPUT_TYPE_OFFSET..INPUT_TYPE_OFFSET + 64);
    set_witness(&tx, 0, witness_args(None, Some(&sign(&digest)), None))
}

// ---- creation ----------------------------------------------------------------

#[test]
fn a_tripwire_is_created_with_the_id_of_its_transaction() {
    for index in [0u64, 1] {
        let mut world = World::new();
        let (draft, input) = funded(&mut world);
        let tripwire = world.tripwire_script(&type_id(&input, index));
        let mut outputs = vec![output(&world, None), output(&world, None)];
        outputs[index as usize] = output(&world, Some(&tripwire));
        let tx = with_outputs(&draft, outputs);
        assert_accepted(world.run(&tx));
    }
}

#[test]
fn an_id_from_anything_else_is_refused() {
    let mut world = World::new();
    let (draft, input) = funded(&mut world);
    let other_input = CellInput::new(world.tripwire_cell.clone(), 0);
    for id in [type_id(&input, 1), type_id(&other_input, 0), TEST_TRIPWIRE_ARGS] {
        let tripwire = world.tripwire_script(&id);
        let tx = with_outputs(&draft, vec![output(&world, Some(&tripwire))]);
        assert_rejected(world.run(&tx), Error::TripwireTypeId);
    }
    let tripwire = world.tripwire_script(&type_id(&input, 0)[..31]);
    let tx = with_outputs(&draft, vec![output(&world, Some(&tripwire))]);
    assert_rejected(world.run(&tx), Error::ArgsLength);
}

#[test]
fn a_tripwire_under_anyone_elses_lock_is_refused() {
    // Whoever held that lock could refuse to let the cell be destroyed.
    let mut world = World::new();
    let (draft, input) = funded(&mut world);
    let tripwire = world.tripwire_script(&type_id(&input, 0));
    let same_code_other_id = world.tripwire_script(&[1; 32]);
    for lock in [world.always_lock.clone(), same_code_other_id] {
        let tx = with_outputs(&draft, vec![locked(&lock, Some(&tripwire))]);
        assert_rejected(world.run(&tx), Error::TripwireLock);
    }
    assert_accepted(world.run(&with_outputs(&draft, vec![locked(&tripwire, Some(&tripwire))])));
}

#[test]
fn two_cells_cannot_be_created_under_one_id() {
    let mut world = World::new();
    let (draft, input) = funded(&mut world);
    let tripwire = world.tripwire_script(&type_id(&input, 0));
    let outputs = vec![output(&world, Some(&tripwire)), output(&world, Some(&tripwire))];
    let tx = with_outputs(&draft, outputs);
    assert_rejected(world.run(&tx), Error::TripwireShape);
}

// ---- destruction -------------------------------------------------------------

#[test]
fn a_signature_under_the_tripwire_key_destroys_the_cell() {
    let world = World::new();
    let key = tripwire_test_key();
    let tx = destruction(&world, &world.tripwire_cell, TRIPWIRE_DOMAIN, |d| {
        secp256k1_sign_both(&key, d).0
    });
    assert_accepted(world.run(&tx));
}

#[test]
fn any_other_signature_is_refused() {
    let world = World::new();
    let key = tripwire_test_key();
    let cell = &world.tripwire_cell;

    let stranger = secp256k1_key(b"stranger");
    let by_stranger = destruction(&world, cell, TRIPWIRE_DOMAIN, |d| secp256k1_sign_both(&stranger, d).0);
    assert_rejected(world.run(&by_stranger), Error::Secp256k1Verify);
    let high_s = destruction(&world, cell, TRIPWIRE_DOMAIN, |d| secp256k1_sign_both(&key, d).1);
    assert_rejected(world.run(&high_s), Error::Secp256k1HighS);
    // A signature the same key made for the lock's domain proves nothing here.
    let lock_domain = destruction(&world, cell, LOCK_DOMAIN, |d| secp256k1_sign_both(&key, d).0);
    assert_rejected(world.run(&lock_domain), Error::Secp256k1Verify);
}

#[test]
fn the_signature_is_bound_to_the_transaction() {
    let mut world = World::new();
    let key = tripwire_test_key();
    let tx = destruction(&world, &world.tripwire_cell.clone(), TRIPWIRE_DOMAIN, |d| {
        secp256k1_sign_both(&key, d).0
    });
    // Someone watching the pool redirects the bounty to themselves.
    let thief = world.lock_script(&[9; 32]);
    let redirected = tx
        .as_advanced_builder()
        .set_outputs(vec![CellOutput::new_builder().capacity(ckb(100)).lock(thief).build()])
        .build();
    assert_rejected(world.run(&redirected), Error::Secp256k1Verify);
}

#[test]
fn destruction_without_a_well_formed_signature_is_refused() {
    let world = World::new();
    let tx = world.tx(std::slice::from_ref(&world.tripwire_cell), &[]);
    assert_rejected(world.run(&tx), Error::WitnessMissing);
    assert_rejected(
        world.run(&set_witness(&tx, 0, witness_args(Some(&[0; 64]), None, None))),
        Error::FieldAbsent,
    );
    for size in [63, 65] {
        let w = witness_args(None, Some(&vec![1; size]), None);
        assert_rejected(world.run(&set_witness(&tx, 0, w)), Error::SpendMalformed);
    }
}

#[test]
fn the_cell_cannot_be_moved_even_with_a_valid_signature() {
    let mut world = World::new();
    let key = tripwire_test_key();
    let tripwire = world.tripwire_script(&TEST_TRIPWIRE_ARGS);
    let kept_alive = with_outputs(
        &world.tx(&[world.tripwire_cell.clone()], &[]),
        vec![output(&world, Some(&tripwire))],
    );
    let placeholder = set_witness(&kept_alive, 0, witness_args(None, Some(&[0; 64]), None));
    let digest = sighash(
        &placeholder,
        TRIPWIRE_DOMAIN,
        &[0],
        INPUT_TYPE_OFFSET..INPUT_TYPE_OFFSET + 64,
    );
    let signed = set_witness(
        &kept_alive,
        0,
        witness_args(None, Some(&secp256k1_sign_both(&key, &digest).0), None),
    );
    assert_rejected(world.run(&signed), Error::TripwireShape);
}

// ---- the release build -------------------------------------------------------

#[test]
fn the_release_tripwire_refuses_the_test_key() {
    let world = World::with_tripwire_binary("release");
    let key = tripwire_test_key();
    let tx = destruction(&world, &world.tripwire_cell, TRIPWIRE_DOMAIN, |d| {
        secp256k1_sign_both(&key, d).0
    });
    assert_rejected(world.run(&tx), Error::Secp256k1Verify);
}

#[test]
fn each_build_carries_its_own_key_and_not_the_other() {
    let contains = |binary: &[u8], key: &[u8]| binary.windows(key.len()).any(|w| w == key);
    let (test, release) = (read_bin("test", "tripwire"), read_bin("release", "tripwire"));
    let (nums, test_key) = (&pqr_core::tripwire::NUMS_KEY[..], &pqr_core::tripwire::TEST_KEY[..]);
    assert!(contains(&release, nums) && !contains(&release, test_key));
    assert!(contains(&test, test_key) && !contains(&test, nums));
}
