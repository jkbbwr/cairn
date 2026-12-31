//! Cairn OS `std::random` / `HashMap` `RandomState` backend (`OP_RANDOM` ChaCha20 CSPRNG).

use crate::sys::pal::ffi;

pub fn fill_bytes(bytes: &mut [u8]) {
    if bytes.is_empty() {
        return;
    }
    let rc = unsafe { ffi::cairn_random_fill(bytes.as_mut_ptr(), bytes.len()) };
    if rc < 0 {
        // Fallback deterministic mix only if CSPRNG is unreachable.
        let mut s = unsafe { ffi::cairn_clock_ns() } ^ 0x9E37_79B9_7F4A_7C15u64;
        for b in bytes.iter_mut() {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *b = (s >> 32) as u8;
        }
    }
}
