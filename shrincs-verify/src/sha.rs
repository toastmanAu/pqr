//! The one SHA-256 the verifier uses: `new`, `update`, `finalize`, and `Clone` so a
//! hash can resume from a saved midstate. Pure Rust by default; the `opt-sha256` feature
//! swaps in the C implementation from `ckb-opt-sha256`. Exported so a contract built on
//! this crate hashes with the same one and links a single implementation.
//!
//! The C code (166 lines, read for this trial) keeps its buffer in bounds and pads
//! correctly. It also reads its state and writes its output through 64-bit pointers,
//! which C only allows for suitably aligned memory of that type: build it with
//! `-fno-strict-aliasing` (the build scripts here do), and see `finalize` for alignment.
//! It assumes a little-endian machine and inputs under 4 GiB.

#[cfg(not(feature = "opt-sha256"))]
mod imp {
    use sha2::Digest;

    #[derive(Clone)]
    pub struct Sha256(sha2::Sha256);

    impl Sha256 {
        #[inline(always)]
        pub fn new() -> Self {
            Self(sha2::Sha256::new())
        }

        #[inline(always)]
        pub fn update(&mut self, data: impl AsRef<[u8]>) {
            self.0.update(data);
        }

        #[inline(always)]
        pub fn finalize(self) -> [u8; 32] {
            self.0.finalize().into()
        }
    }
}

#[cfg(feature = "opt-sha256")]
#[allow(unsafe_code)]
mod imp {
    use core::ffi::{c_uchar, c_uint, c_ulonglong};

    // Links the C object the crate's build script compiles.
    use ckb_opt_sha256 as _;

    /// `SHA256_CTX` in the crate's `sha256.h`. The crate's own wrapper keeps it private
    /// and not `Clone`, so it is declared again here; `layout_matches_the_c_header`
    /// below fails if the two drift apart.
    #[repr(C)]
    #[derive(Clone)]
    pub struct Sha256 {
        data: [c_uchar; 64],
        datalen: c_uint,
        bitlen: c_ulonglong,
        state: [c_uint; 8],
    }

    extern "C" {
        fn sha256_init(ctx: *mut Sha256);
        fn sha256_update(ctx: *mut Sha256, data: *const c_uchar, len: c_ulonglong);
        fn sha256_final(ctx: *mut Sha256, hash: *mut c_uchar);
    }

    impl Sha256 {
        #[inline(always)]
        pub fn new() -> Self {
            let mut ctx = Self { data: [0; 64], datalen: 0, bitlen: 0, state: [0; 8] };
            // SAFETY: `ctx` is a valid, exclusively borrowed SHA256_CTX.
            unsafe { sha256_init(&mut ctx) };
            ctx
        }

        #[inline(always)]
        pub fn update(&mut self, data: impl AsRef<[u8]>) {
            let data = data.as_ref();
            // SAFETY: the pointer and length describe `data`, which outlives the call;
            // the C code only reads it.
            unsafe { sha256_update(self, data.as_ptr(), data.len() as c_ulonglong) };
        }

        #[inline(always)]
        pub fn finalize(mut self) -> [u8; 32] {
            // The C code stores the digest as four 64-bit words, so give it a buffer
            // aligned for that.
            #[repr(align(8))]
            struct Aligned([u8; 32]);
            let mut out = Aligned([0u8; 32]);
            // SAFETY: `out` has room for the 32 bytes the C code writes and is aligned
            // for its 64-bit stores.
            unsafe { sha256_final(&mut self, out.0.as_mut_ptr()) };
            out.0
        }
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn layout_matches_the_c_header() {
            assert_eq!(core::mem::size_of::<super::Sha256>(), 112);
            assert_eq!(core::mem::offset_of!(super::Sha256, bitlen), 72);
            assert_eq!(core::mem::offset_of!(super::Sha256, state), 80);
        }
    }
}

pub use imp::Sha256;

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// The digest of `data` in one call.
    pub fn digest(data: impl AsRef<[u8]>) -> [u8; 32] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

#[cfg(test)]
mod tests {
    use super::Sha256;

    /// Whichever implementation is compiled in must be SHA-256, including across a
    /// block boundary and from a cloned midstate.
    #[test]
    fn matches_known_digests() {
        let mut h = Sha256::new();
        h.update(b"abc");
        assert_eq!(
            h.finalize()[..8],
            [0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea]
        );
        // 119 bytes: more than one block, and the padding spills into another.
        let long = [0x61u8; 119];
        let mut whole = Sha256::new();
        whole.update(long);
        let mut first = Sha256::new();
        first.update(&long[..64]);
        let mut resumed = first.clone();
        resumed.update(&long[64..]);
        let mut again = first;
        again.update(&long[64..]);
        let expected = whole.finalize();
        assert_eq!(resumed.finalize(), expected);
        assert_eq!(again.finalize(), expected);
        assert_eq!(expected, sha2_reference(&long));
    }

    fn sha2_reference(data: &[u8]) -> [u8; 32] {
        use sha2::Digest;
        sha2::Sha256::digest(data).into()
    }
}
