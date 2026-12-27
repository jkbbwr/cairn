//! Architecture-independent kernel HAL primitives shared across `aarch64`, `x86_64`, and `riscv64`.

#![allow(dead_code)]

use core::sync::atomic::{AtomicU64, Ordering};

/// Lock-free atomic bitmap of pending external hardware IRQs (`WORDS * 64` IRQ lines).
///
/// Interrupt handlers mask the hardware IRQ line first and then publish it via [`Self::set`]
/// with `Release` ordering; consumers atomically claim and clear the lowest pending IRQ via
/// [`Self::take_next`] or [`Self::drain`] using `AcqRel` CAS.
pub struct PendingIrqBitmap<const WORDS: usize = 4> {
    words: [AtomicU64; WORDS],
}

impl<const WORDS: usize> PendingIrqBitmap<WORDS> {
    /// Exclusive upper bound of IRQ numbers tracked by this bitmap.
    pub const MAX_IRQS: u32 = (WORDS * 64) as u32;

    /// Creates an empty bitmap with all IRQ bits cleared.
    pub const fn new() -> Self {
        Self {
            words: [const { AtomicU64::new(0) }; WORDS],
        }
    }

    /// Marks `irq` as pending with `Release` ordering.
    ///
    /// Returns `false` if `irq >= Self::MAX_IRQS`.
    #[inline]
    pub fn set(&self, irq: u32) -> bool {
        let word = (irq as usize) / 64;
        if word >= WORDS {
            return false;
        }
        let mask = 1u64 << (irq % 64);
        self.words[word].fetch_or(mask, Ordering::Release);
        true
    }

    /// Atomically clears `irq` from the bitmap, returning `true` if it was previously pending.
    #[inline]
    pub fn clear(&self, irq: u32) -> bool {
        let word = (irq as usize) / 64;
        if word >= WORDS {
            return false;
        }
        let mask = 1u64 << (irq % 64);
        (self.words[word].fetch_and(!mask, Ordering::AcqRel) & mask) != 0
    }

    /// Returns `true` if `irq` is currently marked pending.
    #[inline]
    pub fn is_pending(&self, irq: u32) -> bool {
        let word = (irq as usize) / 64;
        if word >= WORDS {
            return false;
        }
        let mask = 1u64 << (irq % 64);
        (self.words[word].load(Ordering::Acquire) & mask) != 0
    }

    /// Returns `true` if no IRQ bits are currently set.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.words
            .iter()
            .all(|slot| slot.load(Ordering::Acquire) == 0)
    }

    /// Atomically claims, clears, and returns the lowest pending IRQ number, if any.
    #[inline]
    pub fn take_next(&self) -> Option<u32> {
        for (word_idx, slot) in self.words.iter().enumerate() {
            loop {
                let bits = slot.load(Ordering::Acquire);
                if bits == 0 {
                    break;
                }
                let bit = bits.trailing_zeros();
                let mask = 1u64 << bit;
                if slot
                    .compare_exchange_weak(bits, bits & !mask, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return Some((word_idx as u32) * 64 + bit);
                }
            }
        }
        None
    }

    /// Drains all currently pending IRQs in ascending numerical order, invoking `f` for each,
    /// and returns the total number of IRQs drained.
    #[inline]
    pub fn drain(&self, mut f: impl FnMut(u32)) -> usize {
        let mut count = 0usize;
        while let Some(irq) = self.take_next() {
            f(irq);
            count += 1;
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_take_clear_across_words_and_bounds() {
        let bm = PendingIrqBitmap::<4>::new();
        assert!(bm.is_empty());
        assert_eq!(bm.take_next(), None);
        assert!(!bm.set(256));
        assert!(!bm.set(u32::MAX));
        assert!(!bm.is_pending(256));
        assert!(!bm.clear(256));

        assert!(bm.set(255));
        assert!(bm.set(64));
        assert!(bm.set(63));
        assert!(bm.set(0));
        assert!(bm.set(64)); // idempotent duplicate set
        assert!(!bm.is_empty());
        assert!(bm.is_pending(63));
        assert!(!bm.is_pending(62));

        assert!(bm.clear(63));
        assert!(!bm.clear(63));
        assert!(!bm.is_pending(63));

        assert_eq!(bm.take_next(), Some(0));
        assert_eq!(bm.take_next(), Some(64));
        assert_eq!(bm.take_next(), Some(255));
        assert_eq!(bm.take_next(), None);
        assert!(bm.is_empty());
    }

    #[test]
    fn drain_yields_ascending_order() {
        let bm = PendingIrqBitmap::<4>::new();
        for irq in [200u32, 33, 129, 10, 128, 63] {
            assert!(bm.set(irq));
        }
        let mut out = [0u32; 8];
        let mut len = 0usize;
        let drained = bm.drain(|irq| {
            out[len] = irq;
            len += 1;
        });
        assert_eq!(drained, 6);
        assert_eq!(&out[..len], &[10, 33, 63, 128, 129, 200]);
        assert!(bm.is_empty());
    }
}
