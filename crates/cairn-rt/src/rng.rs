//! Ring-0 hardware CSPRNG (`OP_RANDOM`) entropy helpers.

use crate::{SyncSqeRunner, bump_ud, sqe_random_inline};

/// Fills `dst` with cryptographically strong random bytes drawn from Ring-0's
/// hardware-backed CSPRNG (`OP_RANDOM` with `sqe_flags::RANDOM_INLINE`).
///
/// Fails closed with the kernel error code if `OP_RANDOM` is unavailable or returns an error.
pub fn fill_random_csprng<S: SyncSqeRunner + ?Sized>(
    sys: &mut S,
    next_ud: &mut u64,
    dst: &mut [u8],
) -> Result<(), i64> {
    let mut offset = 0usize;
    while offset < dst.len() {
        let cqe = sys.submit_sqe_sync(sqe_random_inline(bump_ud(next_ud)))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        let chunk = cqe.aux64.to_le_bytes();
        let take = (dst.len() - offset).min(8);
        dst[offset..offset + take].copy_from_slice(&chunk[..take]);
        offset += take;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cairn_abi::{Cqe, Sqe, errno, opcode, sqe_flags};

    struct MockRng {
        words: &'static [u64],
        fail_at: Option<usize>,
        idx: usize,
    }

    impl SyncSqeRunner for MockRng {
        fn submit_sqe_sync(&mut self, sqe: Sqe) -> Result<Cqe, i64> {
            assert_eq!(sqe.opcode, opcode::OP_RANDOM);
            assert_eq!(sqe.flags, sqe_flags::RANDOM_INLINE);
            if self.fail_at == Some(self.idx) {
                return Ok(Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0));
            }
            let word = self.words[self.idx % self.words.len()];
            self.idx += 1;
            Ok(Cqe {
                user_data: sqe.user_data,
                result: 0,
                flags: 0,
                aux32: 0,
                aux64: word,
            })
        }
    }

    #[test]
    fn fill_random_csprng_handles_arbitrary_lengths_and_fails_closed() {
        let mut rng = MockRng {
            words: &[0x0807_0605_0403_0201, 0x100F_0E0D_0C0B_0A09],
            fail_at: None,
            idx: 0,
        };
        let mut ud = 0u64;

        let mut empty = [];
        assert_eq!(fill_random_csprng(&mut rng, &mut ud, &mut empty), Ok(()));
        assert_eq!(rng.idx, 0);

        let mut buf = [0u8; 11];
        assert_eq!(fill_random_csprng(&mut rng, &mut ud, &mut buf), Ok(()));
        assert_eq!(buf, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
        assert_eq!(ud, 2);

        let mut failing = MockRng {
            words: &[0x1111_1111_1111_1111],
            fail_at: Some(1),
            idx: 0,
        };
        let mut buf2 = [0u8; 16];
        assert_eq!(
            fill_random_csprng(&mut failing, &mut ud, &mut buf2),
            Err(errno::ERR_NOSYS)
        );
    }
}
