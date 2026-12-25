//! Kernel-RW / Consumer-RW atomic `ActiveBitmap` wakeup page (§4).
//!
//! Kernel marks rings active via atomic `fetch_or`; consumer claims and clears
//! pending rings in userspace via atomic `swap(0)` with zero syscall traps and
//! O(1) `trailing_zeros()` dispatch.

use core::sync::atomic::{AtomicU64, Ordering};

/// Number of `u64` words in a 4096-byte `ActiveBitmap` page (512 * 64 = 32,768 rings).
pub const ACTIVE_BITMAP_WORDS: usize = 512;
pub const MAX_WATCHED_RINGS: usize = ACTIVE_BITMAP_WORDS * 64;

#[repr(C, align(4096))]
pub struct ActiveBitmap {
    words: [AtomicU64; ACTIVE_BITMAP_WORDS],
}

impl ActiveBitmap {
    /// Creates a zero-initialized `ActiveBitmap`.
    pub const fn new() -> Self {
        Self {
            words: [const { AtomicU64::new(0) }; ACTIVE_BITMAP_WORDS],
        }
    }

    /// Marks `ring_idx` active (called by kernel on doorbell kick).
    /// Returns `true` if the bit transitioned from 0 -> 1.
    #[inline]
    pub fn mark_active(&self, ring_idx: usize) -> bool {
        debug_assert!(ring_idx < MAX_WATCHED_RINGS);
        let word = ring_idx / 64;
        let bit = 1u64 << (ring_idx % 64);
        let prev = self.words[word].fetch_or(bit, Ordering::Release);
        (prev & bit) == 0
    }

    /// Atomically claims and clears all active bits in `word_idx` (called by consumer).
    #[inline]
    pub fn take_word(&self, word_idx: usize) -> u64 {
        debug_assert!(word_idx < ACTIVE_BITMAP_WORDS);
        self.words[word_idx].swap(0, Ordering::AcqRel)
    }

    /// Drains all active bits across `0..word_limit`, invoking `f(ring_idx)` in O(active bits).
    #[inline]
    pub fn drain_range(&self, word_limit: usize, mut f: impl FnMut(usize)) -> usize {
        let limit = word_limit.min(ACTIVE_BITMAP_WORDS);
        let mut count = 0usize;
        for w in 0..limit {
            // Cheap relaxed pre-check avoids dirtying cache lines of empty words.
            if self.words[w].load(Ordering::Relaxed) == 0 {
                continue;
            }
            let mut bits = self.take_word(w);
            while bits != 0 {
                let tz = bits.trailing_zeros() as usize;
                f(w * 64 + tz);
                bits &= bits - 1;
                count += 1;
            }
        }
        count
    }

    /// Checks whether any bit in `0..word_limit` is currently set (non-destructive).
    #[inline]
    pub fn any_pending(&self, word_limit: usize) -> bool {
        let limit = word_limit.min(ACTIVE_BITMAP_WORDS);
        for w in 0..limit {
            if self.words[w].load(Ordering::Acquire) != 0 {
                return true;
            }
        }
        false
    }
}

impl Default for ActiveBitmap {
    fn default() -> Self {
        Self::new()
    }
}

const _: () = {
    assert!(core::mem::size_of::<ActiveBitmap>() == crate::PAGE_SIZE);
    assert!(core::mem::align_of::<ActiveBitmap>() == crate::PAGE_SIZE);
};
