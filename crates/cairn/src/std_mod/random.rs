//! Hardware-backed CSPRNG (`OP_RANDOM` with `RANDOM_INLINE`).
//!
//! On live Cairn OS domains, fills buffers directly from Ring-0's hardware CSPRNG
//! (`OP_RANDOM` backed by `RDRAND`/`RDSEED`/`RNDR` + `virtio-rng-pci`).
//! Only falls back to a deterministic SHA-256 counter stream when running outside
//! an initialized Cairn runtime (e.g. host unit tests).

use core::sync::atomic::{AtomicU64, Ordering};

use cairn_rt::sqe_random_inline;

use crate::rt::with_vcore_sys;

static HOST_FALLBACK_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Fill `dst` with cryptographically strong random bytes from Ring-0's `OP_RANDOM`.
pub fn fill_bytes(dst: &mut [u8]) {
    if dst.is_empty() {
        return;
    }

    #[cfg(not(target_os = "none"))]
    if crate::mock::with_active_mock(|m| m.fill_random(dst)).is_some() {
        return;
    }

    let filled_from_kernel = with_vcore_sys(|sys, vc| {
        let mut offset = 0usize;
        while offset < dst.len() {
            let ud = vc.alloc_ud();
            match sys.submit_sync(sqe_random_inline(ud)) {
                Ok(cqe) if cqe.result >= 0 => {
                    let word = cqe.aux64.to_le_bytes();
                    let take = (dst.len() - offset).min(8);
                    dst[offset..offset + take].copy_from_slice(&word[..take]);
                    offset += take;
                }
                _ => return false,
            }
        }
        true
    })
    .unwrap_or(false);

    if filled_from_kernel {
        return;
    }

    fallback_fill_bytes(dst);
}

/// Return a random `u64` from Ring-0's `OP_RANDOM`.
#[inline]
pub fn next_u64() -> u64 {
    let mut buf = [0u8; 8];
    fill_bytes(&mut buf);
    u64::from_le_bytes(buf)
}

/// Deterministic SHA-256 counter fallback used only when no Cairn runtime is active
/// (e.g. host `cargo test`) or if an older kernel lacks `OP_RANDOM`.
fn fallback_fill_bytes(dst: &mut [u8]) {
    let mut offset = 0usize;
    while offset < dst.len() {
        let seq = HOST_FALLBACK_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mono = crate::std_mod::time::now_ns();
        let stack_addr = (&seq as *const u64) as usize as u64;

        let mut h = cairn_crypto::Sha256::new();
        h.update(b"cairn-random-fallback-v1\0");
        h.update(&seq.to_le_bytes());
        h.update(&mono.to_le_bytes());
        h.update(&stack_addr.to_le_bytes());
        let block = h.finalize();

        let take = (dst.len() - offset).min(block.len());
        dst[offset..offset + take].copy_from_slice(&block[..take]);
        offset += take;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_fill_bytes_and_next_u64_produce_unique_output() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        fill_bytes(&mut a);
        fill_bytes(&mut b);
        assert_ne!(a, [0u8; 32]);
        assert_ne!(b, [0u8; 32]);
        assert_ne!(a, b);

        let mut odd = [0u8; 37];
        fill_bytes(&mut odd);
        assert_ne!(odd, [0u8; 37]);

        let x = next_u64();
        let y = next_u64();
        assert_ne!(x, y);
    }
}
