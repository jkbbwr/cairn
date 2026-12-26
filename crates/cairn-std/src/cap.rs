//! Phantom-typed, compile-time rights-checked capabilities (`Cap<K, const RIGHTS: u32>`).
//!
//! Capabilities in Cairn OS are 32-bit CSpace indices (`CapId`) whose kind and rights
//! are enforced by the kernel's Capability Derivation Tree (CDT). `Cap<K, RIGHTS>`
//! mirrors both the object kind `K` and the rights bitmask `RIGHTS` in the Rust type
//! system at zero runtime cost (`size_of == 4`), preventing:
//!
//! - Passing the wrong capability kind to an operation (phantom marker `K`).
//! - Widening rights during attenuation or minting (compile-time `const` assertion).
//! - Minting without `cap_rights::GRANT` (compile-time `const` assertion).
//! - Use-after-close (`Cap` is non-`Copy` and [`Cap::close`] consumes `self`).

use core::fmt;
use core::marker::PhantomData;

use cairn_abi::{CapId, Cqe, Sqe, cap_rights, opcode, sqe_flags};
use cairn_rt::SystemRing;

/// Marker type for a Domain capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct Domain;

/// Marker type for a MemoryQuota capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct MemoryQuota;

/// Marker type for a RingEndpoint capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct RingEndpoint;

/// Marker type for a Doorbell capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct Doorbell;

/// Marker type for a BufferSlab capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct BufferSlab;

/// Marker type for an IommuDomain capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct IommuDomain;

/// Marker type for a PciDevice capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct PciDevice;

/// Marker type for a CapEndpoint capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct CapEndpoint;

/// A statically typed, rights-tracked handle to a Cairn capability slot.
///
/// Intentionally non-`Copy` so that [`Cap::close`] consumes the handle linearly
/// and prevents accidental reuse after closing the CSpace slot.
#[repr(transparent)]
pub struct Cap<K, const RIGHTS: u32> {
    id: CapId,
    _marker: PhantomData<K>,
}

const _: () = {
    assert!(core::mem::size_of::<Cap<Domain, { cap_rights::ALL }>>() == 4);
    assert!(core::mem::align_of::<Cap<Domain, { cap_rights::ALL }>>() == 4);
};

impl<K, const RIGHTS: u32> fmt::Debug for Cap<K, RIGHTS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cap")
            .field("id", &self.id.raw())
            .field("rights", &RIGHTS)
            .finish()
    }
}

impl<K, const RIGHTS: u32> PartialEq for Cap<K, RIGHTS> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl<K, const RIGHTS: u32> Eq for Cap<K, RIGHTS> {}

impl<K, const RIGHTS: u32> Cap<K, RIGHTS> {
    /// Wraps a raw [`CapId`] in a typed `Cap<K, RIGHTS>`.
    ///
    /// # Safety
    /// The caller must ensure `id` refers to a live capability of kind `K` in the
    /// current Domain's CSpace whose actual kernel rights are a superset of `RIGHTS`.
    #[inline]
    pub const unsafe fn from_raw(id: CapId) -> Self {
        Self {
            id,
            _marker: PhantomData,
        }
    }

    /// Returns the underlying [`CapId`].
    #[inline]
    pub const fn id(&self) -> CapId {
        self.id
    }

    /// Returns the raw `u32` CSpace slot index.
    #[inline]
    pub const fn raw(&self) -> u32 {
        self.id.raw()
    }

    /// Returns the compile-time rights bitmask tracked by this handle.
    #[inline]
    pub const fn rights(&self) -> u32 {
        RIGHTS
    }

    /// Returns `true` if all bits in `mask` are present in `RIGHTS`.
    #[inline]
    pub const fn has_rights(&self, mask: u32) -> bool {
        (RIGHTS & mask) == mask
    }

    /// Produces a statically attenuated capability handle for the same CSpace slot.
    ///
    /// Fails to compile if `NEW_RIGHTS` contains any bit not present in `RIGHTS`:
    ///
    /// ```compile_fail
    /// use cairn_std::{Cap, CapId, MemoryQuota, cap_rights};
    /// let ro: Cap<MemoryQuota, { cap_rights::READ }> = unsafe { Cap::from_raw(CapId(1)) };
    /// let _illegal: Cap<MemoryQuota, { cap_rights::READ | cap_rights::WRITE }> =
    ///     ro.attenuate::<{ cap_rights::READ | cap_rights::WRITE }>();
    /// ```
    #[inline]
    pub const fn attenuate<const NEW_RIGHTS: u32>(&self) -> Cap<K, NEW_RIGHTS> {
        const {
            assert!(
                (NEW_RIGHTS & !RIGHTS) == 0,
                "cannot widen capability rights"
            );
        }
        Cap {
            id: self.id,
            _marker: PhantomData,
        }
    }

    /// Builds an `OP_CAP_MINT` SQE deriving a new CSpace slot `dst` with `NEW_RIGHTS`.
    ///
    /// Fails to compile if `RIGHTS` lacks [`cap_rights::GRANT`] or if `NEW_RIGHTS`
    /// widens `RIGHTS`:
    ///
    /// ```compile_fail
    /// use cairn_std::{Cap, CapId, BufferSlab, cap_rights};
    /// let no_grant: Cap<BufferSlab, { cap_rights::READ }> = unsafe { Cap::from_raw(CapId(2)) };
    /// let _ = no_grant.mint_sqe::<{ cap_rights::READ }>(CapId(3), 1);
    /// ```
    #[inline]
    pub const fn mint_sqe<const NEW_RIGHTS: u32>(&self, dst: CapId, ud: u64) -> Sqe {
        const {
            assert!(
                (RIGHTS & cap_rights::GRANT) != 0,
                "cannot mint capability without GRANT right"
            );
            assert!(
                (NEW_RIGHTS & !RIGHTS) == 0,
                "cannot widen capability rights"
            );
        }
        Sqe {
            opcode: opcode::OP_CAP_MINT,
            flags: 0,
            cap_or_grant: self.id.raw(),
            user_data: ud,
            slab_slot: 0,
            slab_gen: 0,
            slot_idx: 0,
            slab_offset: 0,
            len: 0,
            args: [NEW_RIGHTS as u64, dst.raw() as u64, 0, 0],
        }
    }

    /// Mints an attenuated child capability into CSpace slot `dst` via `sys` (`OP_CAP_MINT`).
    ///
    /// Fails to compile if `RIGHTS` lacks [`cap_rights::GRANT`] or if `NEW_RIGHTS`
    /// widens `RIGHTS`.
    pub fn mint_via<const NEW_RIGHTS: u32>(
        &self,
        sys: &mut SystemRing,
        dst: CapId,
        ud: u64,
    ) -> Result<Cap<K, NEW_RIGHTS>, i64> {
        const {
            assert!(
                (RIGHTS & cap_rights::GRANT) != 0,
                "cannot mint capability without GRANT right"
            );
            assert!(
                (NEW_RIGHTS & !RIGHTS) == 0,
                "cannot widen capability rights"
            );
        }
        let sqe = self.mint_sqe::<NEW_RIGHTS>(dst, ud);
        let cqe = sys.submit_sync(sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(Cap {
                id: dst,
                _marker: PhantomData,
            })
        }
    }

    /// Builds an `OP_CAP_REVOKE` SQE for this capability.
    ///
    /// Fails to compile if `RIGHTS` lacks [`cap_rights::REVOKE`].
    #[inline]
    pub const fn revoke_sqe(&self, force_cascade: bool, ud: u64) -> Sqe {
        const {
            assert!(
                (RIGHTS & cap_rights::REVOKE) != 0,
                "cannot revoke capability without REVOKE right"
            );
        }
        Sqe {
            opcode: opcode::OP_CAP_REVOKE,
            flags: if force_cascade {
                sqe_flags::FORCE_CASCADE
            } else {
                0
            },
            cap_or_grant: self.id.raw(),
            user_data: ud,
            slab_slot: 0,
            slab_gen: 0,
            slot_idx: 0,
            slab_offset: 0,
            len: 0,
            args: [0; 4],
        }
    }

    /// Revokes all CDT descendants of this capability via `sys` (`OP_CAP_REVOKE`).
    pub fn revoke(
        &self,
        sys: &mut SystemRing,
        force_cascade: bool,
        ud: u64,
    ) -> Result<(), i64> {
        let sqe = self.revoke_sqe(force_cascade, ud);
        let cqe = sys.submit_sync(sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Builds an `OP_CAP_CLOSE` SQE closing this capability's CSpace slot.
    #[inline]
    pub const fn close_sqe(&self, ud: u64) -> Sqe {
        Sqe {
            opcode: opcode::OP_CAP_CLOSE,
            flags: 0,
            cap_or_grant: self.id.raw(),
            user_data: ud,
            slab_slot: 0,
            slab_gen: 0,
            slot_idx: 0,
            slab_offset: 0,
            len: 0,
            args: [0; 4],
        }
    }

    /// Explicitly closes this capability slot via `sys` (`OP_CAP_CLOSE`), consuming `self`
    /// so the handle cannot be reused afterwards:
    ///
    /// ```compile_fail
    /// use cairn_std::{Cap, CapId, Domain, SystemRing, cap_rights};
    /// fn use_after_close(sys: &mut SystemRing) {
    ///     let cap: Cap<Domain, { cap_rights::ALL }> = unsafe { Cap::from_raw(CapId(4)) };
    ///     let _ = cap.close(sys, 1);
    ///     let _ = cap.raw();
    /// }
    /// ```
    pub fn close(self, sys: &mut SystemRing, ud: u64) -> Result<(), i64> {
        let sqe = self.close_sqe(ud);
        let cqe = sys.submit_sync(sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }
}

impl<const RIGHTS: u32> Cap<Doorbell, RIGHTS> {
    /// Rings this doorbell via `sys` (`OP_DOORBELL_RING`).
    ///
    /// Fails to compile if `RIGHTS` lacks [`cap_rights::SIGNAL`].
    pub fn ring(&self, sys: &mut SystemRing, ud: u64) -> Result<Cqe, i64> {
        const {
            assert!(
                (RIGHTS & cap_rights::SIGNAL) != 0,
                "cannot ring doorbell without SIGNAL right"
            );
        }
        sys.doorbell_ring(self.id, ud)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cairn_abi::{ConsumerControl, ProducerControl, RingConsumer, RingProducer, errno};
    use core::ptr::NonNull;
    use std::boxed::Box;
    use std::vec;

    #[test]
    fn cap_size_and_accessors() {
        assert_eq!(core::mem::size_of::<Cap<Domain, { cap_rights::ALL }>>(), 4);
        assert_eq!(
            core::mem::size_of::<Cap<BufferSlab, { cap_rights::READ | cap_rights::WRITE }>>(),
            4
        );

        let cap: Cap<BufferSlab, { cap_rights::READ | cap_rights::WRITE | cap_rights::GRANT }> =
            unsafe { Cap::from_raw(CapId(7)) };
        assert_eq!(cap.id(), CapId(7));
        assert_eq!(cap.raw(), 7);
        assert_eq!(
            cap.rights(),
            cap_rights::READ | cap_rights::WRITE | cap_rights::GRANT
        );
        assert!(cap.has_rights(cap_rights::READ | cap_rights::WRITE));
        assert!(!cap.has_rights(cap_rights::REVOKE));

        // All 8 capability marker kinds are zero-cost 4-byte handles.
        assert_eq!(core::mem::size_of::<Cap<MemoryQuota, 0>>(), 4);
        assert_eq!(core::mem::size_of::<Cap<RingEndpoint, 0>>(), 4);
        assert_eq!(core::mem::size_of::<Cap<Doorbell, 0>>(), 4);
        assert_eq!(core::mem::size_of::<Cap<IommuDomain, 0>>(), 4);
        assert_eq!(core::mem::size_of::<Cap<PciDevice, 0>>(), 4);
        assert_eq!(core::mem::size_of::<Cap<CapEndpoint, 0>>(), 4);
    }

    #[test]
    fn cap_attenuation_preserves_id_and_narrows_rights() {
        const FULL: u32 = cap_rights::READ | cap_rights::WRITE | cap_rights::GRANT;
        const RO: u32 = cap_rights::READ;

        let full: Cap<MemoryQuota, FULL> = unsafe { Cap::from_raw(CapId(12)) };
        let ro: Cap<MemoryQuota, RO> = full.attenuate::<RO>();
        let empty: Cap<MemoryQuota, 0> = ro.attenuate::<0>();

        assert_eq!(ro.id(), CapId(12));
        assert_eq!(ro.rights(), RO);
        assert_eq!(empty.id(), CapId(12));
        assert_eq!(empty.rights(), 0);
    }

    #[test]
    fn cap_mint_and_close_sqe_encoding_and_ring_staging() {
        const SRC_RIGHTS: u32 = cap_rights::READ | cap_rights::WRITE | cap_rights::GRANT;
        const DST_RIGHTS: u32 = cap_rights::READ;

        let cap: Cap<RingEndpoint, SRC_RIGHTS> = unsafe { Cap::from_raw(CapId(5)) };
        let mint_sqe = cap.mint_sqe::<DST_RIGHTS>(CapId(19), 0x1234);
        assert_eq!(mint_sqe.opcode, opcode::OP_CAP_MINT);
        assert_eq!(mint_sqe.cap_or_grant, 5);
        assert_eq!(mint_sqe.user_data, 0x1234);
        assert_eq!(mint_sqe.args[0], DST_RIGHTS as u64);
        assert_eq!(mint_sqe.args[1], 19);

        let close_sqe = cap.close_sqe(0x5678);
        assert_eq!(close_sqe.opcode, opcode::OP_CAP_CLOSE);
        assert_eq!(close_sqe.cap_or_grant, 5);
        assert_eq!(close_sqe.user_data, 0x5678);

        // Verify `mint_via` and `close` actually push & flush the expected SQEs onto SystemRing.
        let prod_ctrl = Box::into_raw(Box::new(ProducerControl::new()));
        let cons_ctrl = Box::into_raw(Box::new(ConsumerControl::new()));
        let mut sq = vec![Sqe::default(); 8].into_boxed_slice();
        let mut cq = vec![Cqe::default(); 8].into_boxed_slice();
        let prod_nn = NonNull::new(prod_ctrl).unwrap();
        let cons_nn = NonNull::new(cons_ctrl).unwrap();
        let sq_nn = NonNull::new(sq.as_mut_ptr()).unwrap();
        let cq_nn = NonNull::new(cq.as_mut_ptr()).unwrap();

        let producer = unsafe { RingProducer::new(prod_nn, cons_nn, sq_nn, 8, cq_nn, 8) };
        let mut consumer = unsafe { RingConsumer::new(prod_nn, cons_nn, sq_nn, 8, cq_nn, 8) };
        let mut sys = SystemRing::new(producer);

        // On host, `ring_enter` returns ERR_NOSYS after staging and flushing the SQE.
        assert_eq!(
            cap.mint_via::<DST_RIGHTS>(&mut sys, CapId(19), 0xaaa),
            Err(errno::ERR_NOSYS)
        );
        let staged_mint = consumer.pop_sqe().expect("mint SQE should be staged");
        assert_eq!(staged_mint.opcode, opcode::OP_CAP_MINT);
        assert_eq!(staged_mint.cap_or_grant, 5);
        assert_eq!(staged_mint.args[0], DST_RIGHTS as u64);
        assert_eq!(staged_mint.args[1], 19);
        assert_eq!(staged_mint.user_data, 0xaaa);

        // `close` consumes `cap` by value.
        assert_eq!(cap.close(&mut sys, 0xbbb), Err(errno::ERR_NOSYS));
        let staged_close = consumer.pop_sqe().expect("close SQE should be staged");
        assert_eq!(staged_close.opcode, opcode::OP_CAP_CLOSE);
        assert_eq!(staged_close.cap_or_grant, 5);
        assert_eq!(staged_close.user_data, 0xbbb);

        unsafe {
            drop(Box::from_raw(prod_ctrl));
            drop(Box::from_raw(cons_ctrl));
        }
    }
}
