//! One exit code per refusal, so a test can tell which guard said no.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i8)]
pub enum Error {
    /// A syscall failed in a way no valid transaction produces.
    Syscall = 1,
    /// Script args are not the expected length.
    ArgsLength = 2,
    /// The first input of the script group has no witness.
    WitnessMissing = 3,
    /// The witness is not a three-field WitnessArgs table.
    WitnessMalformed = 4,
    /// The WitnessArgs field carrying the proof is absent.
    FieldAbsent = 5,
    /// The proof field is longer than any valid spend.
    FieldTooLarge = 6,
    /// The leaf version byte is not one this lock knows.
    UnknownLeafVersion = 7,
    /// The spend is truncated, or has bytes left over.
    SpendMalformed = 8,
    /// The Merkle proof is deeper than `MAX_DEPTH`.
    ProofTooDeep = 9,
    /// Leaf and proof do not hash to the root in the lock args.
    RootMismatch = 10,
    /// An elliptic-curve leaf was used without the live Tripwire cell as a dep.
    TripwireMissing = 11,
    /// The secp256k1 public key is not a compressed point on the curve.
    Secp256k1Key = 12,
    /// r or s is zero or not below the group order.
    Secp256k1Signature = 13,
    /// s is in the upper half of the group order.
    Secp256k1HighS = 14,
    /// The secp256k1 signature does not verify.
    Secp256k1Verify = 15,
    /// The SHRINCS signature does not verify.
    ShrincsVerify = 16,

    /// Tripwire: the group is neither one creation nor one destruction.
    TripwireShape = 20,
    /// Tripwire: the args are not the Type ID of this creation.
    TripwireTypeId = 21,
    /// Tripwire: the new cell is not locked by the Tripwire script itself.
    TripwireLock = 22,
}

impl Error {
    pub const fn code(self) -> i8 {
        self as i8
    }
}
