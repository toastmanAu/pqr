//! Glue for the PQClean C verifier: the entry point, and the three libc functions its
//! fips202.c wants (it keeps each SHAKE state in a malloc'ed block).
use core::alloc::Layout;

extern "C" {
    fn bench_falcon_verify(sig: *const u8, sig_len: usize, m: *const u8, m_len: usize, pk: *const u8) -> i32;
}

/// `pubkey` must have the full public key length of the compiled degree.
pub fn verify(sig: &[u8], message: &[u8], pubkey: &[u8]) -> bool {
    // SAFETY: the C side reads sig[..sig_len], m[..m_len] and a full-length public key.
    unsafe { bench_falcon_verify(sig.as_ptr(), sig.len(), message.as_ptr(), message.len(), pubkey.as_ptr()) == 0 }
}

const HEADER: usize = 16;

#[no_mangle]
unsafe extern "C" fn malloc(size: usize) -> *mut u8 {
    let Ok(layout) = Layout::from_size_align(size + HEADER, HEADER) else { return core::ptr::null_mut() };
    let base = alloc::alloc::alloc(layout);
    if base.is_null() {
        return base;
    }
    (base as *mut usize).write(size);
    base.add(HEADER)
}

#[no_mangle]
unsafe extern "C" fn free(ptr: *mut u8) {
    if ptr.is_null() {
        return;
    }
    let base = ptr.sub(HEADER);
    let size = (base as *const usize).read();
    alloc::alloc::dealloc(base, Layout::from_size_align_unchecked(size + HEADER, HEADER));
}

#[no_mangle]
extern "C" fn exit(code: i32) -> ! {
    ckb_std::syscalls::exit(code as i8)
}
