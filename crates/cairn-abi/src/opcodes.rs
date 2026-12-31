//! Opcodes, capability identifiers, trust tiers, flags, and error codes.

/// Index into a Domain's 2-level L1->L2 capability table (CSpace).
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct CapId(pub u32);

impl CapId {
    pub const INVALID: Self = Self(u32::MAX);
    pub const SELF_DOMAIN: Self = Self(0);
    pub const SELF_CSPACE: Self = Self(1);
    pub const SELF_QUOTA: Self = Self(2);
    pub const SELF_SYSTEM_RING: Self = Self(3);
    /// Well-known child CSpace slot populated with the peer wakeup `Doorbell` when spawned
    /// with a capability `Endpoint` binding.
    pub const BOOTSTRAP_DOORBELL: Self = Self(10);
    /// Well-known child CSpace slot populated with the derived `CapEndpoint` when spawned
    /// with a capability `Endpoint` binding.
    pub const BOOTSTRAP_ENDPOINT: Self = Self(11);

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Immutable minimum trust tier assigned to a Domain at spawn time.
/// Lower numeric value == higher privilege. One-way narrowing only.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrustTier {
    Kernel = 0,
    System = 1,
    User = 2,
    Untrusted = 3,
}

impl TrustTier {
    /// Static O(1) DAG trust-inversion check for `park_wait`:
    /// A higher-trust domain may NEVER block waiting on a lower-trust domain.
    /// Equal-tier peer dependencies are allowed here and verified by the off-path cycle watchdog.
    #[inline]
    pub const fn can_park_wait_on(self, target: TrustTier) -> bool {
        (self as u8) >= (target as u8)
    }

    /// True if `child` is a legal (same or narrowed) trust tier derived from `self`.
    #[inline]
    pub const fn can_spawn(self, child: TrustTier) -> bool {
        (child as u8) >= (self as u8)
    }
}

/// Capability rights bitmask (attenuated monotonically along CDT derivations).
pub mod cap_rights {
    pub const READ: u32 = 1 << 0;
    pub const WRITE: u32 = 1 << 1;
    pub const EXEC: u32 = 1 << 2;
    pub const MAP: u32 = 1 << 3;
    pub const GRANT: u32 = 1 << 4;
    pub const REVOKE: u32 = 1 << 5;
    pub const SIGNAL: u32 = 1 << 6;
    pub const WAIT: u32 = 1 << 7;
    pub const DMA: u32 = 1 << 8;
    pub const INSPECT: u32 = 1 << 9;
    pub const TAP: u32 = 1 << 10;
    pub const SQPOLL: u32 = 1 << 11;
    pub const ALL: u32 = (1 << 12) - 1;
}

/// Fine-grained, monotonically attenuable privilege mask splitting `TrustTier::System`.
///
/// The Root Supervisor (`init`, domain 1) boots with [`ALL_SYSTEM`]. Any child domain
/// created via `OP_DOMAIN_CREATE` derives its mask monotonically from its parent:
/// - `User` and `Untrusted` domains always receive `0`.
/// - `System` (or `Kernel`) domains receive:
///   - `caller.priv_caps & (args[3] & ALL_SYSTEM)` when `(args[3] & EXPLICIT_MASK) != 0`
///   - `caller.priv_caps & DEFAULT_CHILD_SYSTEM` when `args[3] == 0` (automatically
///     stripping [`SYSTEM_POWER`] and [`BOOT_MODULES`] so child services cannot reboot,
///     power off, or map raw boot modules unless explicitly granted by a parent that
///     holds those bits).
pub mod domain_priv {
    /// PCI enumeration, BAR mapping, IOMMU domains/mappings, and platform MMIO mapping
    /// (`OP_PCI_ENUM_INFO`, `OP_PCI_BAR_MAP`, `OP_IOMMU_*`, `OP_PLATFORM_MMIO_MAP`).
    pub const PCI_IOMMU: u64 = 1 << 0;
    /// Hardware IRQ claiming (`OP_IRQ_CLAIM`).
    pub const IRQ: u64 = 1 << 1;
    /// Inter-domain ring creation and live ring tap attachment
    /// (`OP_RING_CREATE`, `OP_RING_TAP_ATTACH`).
    pub const RING_CREATE: u64 = 1 << 2;
    /// System power-off and reboot (`OP_SYSTEM_SHUTDOWN`).
    pub const SYSTEM_POWER: u64 = 1 << 3;
    /// Boot module inspection and mapping (`OP_BOOT_MODULE_INFO`, `OP_BOOT_MODULE_MAP`).
    pub const BOOT_MODULES: u64 = 1 << 4;
    /// Full kernel root privilege mask held by the Root Supervisor (`init`, domain 1).
    pub const ALL_SYSTEM: u64 = PCI_IOMMU | IRQ | RING_CREATE | SYSTEM_POWER | BOOT_MODULES;
    /// Safe default mask inherited by `TrustTier::System` children when `OP_DOMAIN_CREATE`
    /// `args[3] == 0` (strips `SYSTEM_POWER` and `BOOT_MODULES`).
    pub const DEFAULT_CHILD_SYSTEM: u64 = ALL_SYSTEM & !(SYSTEM_POWER | BOOT_MODULES);
    /// Bit 63 sentinel in `OP_DOMAIN_CREATE` `args[3]` selecting an explicit privilege mask
    /// (enables explicitly granting zero privileges via `EXPLICIT_MASK | 0`).
    pub const EXPLICIT_MASK: u64 = 1 << 63;

    /// Monotonically attenuates `caller_caps` for a newly created child domain.
    ///
    /// Guarantees `(derive_child(caller_caps, tier, arg3) & !caller_caps) == 0` and
    /// `(derive_child(caller_caps, tier, arg3) & !ALL_SYSTEM) == 0` for all inputs.
    #[inline]
    pub const fn derive_child(
        caller_caps: u64,
        child_tier: super::TrustTier,
        requested_arg: u64,
    ) -> u64 {
        if (child_tier as u8) > (super::TrustTier::System as u8) {
            return 0;
        }
        let caller_valid = caller_caps & ALL_SYSTEM;
        let requested = if (requested_arg & EXPLICIT_MASK) != 0 {
            requested_arg & ALL_SYSTEM
        } else {
            DEFAULT_CHILD_SYSTEM
        };
        caller_valid & requested
    }
}

/// System SQ opcodes (fixed 16-bit namespace).
pub mod opcode {
    pub const OP_NOP: u16 = 0x0000;

    // Memory & BufferSlab operations
    pub const OP_MEM_ALLOC: u16 = 0x0010;
    pub const OP_MEM_MAP: u16 = 0x0011;
    pub const OP_MEM_UNMAP: u16 = 0x0012;
    pub const OP_SLAB_CREATE: u16 = 0x0013;
    pub const OP_SLAB_MAP: u16 = 0x0014;
    pub const OP_SLAB_UNMAP: u16 = 0x0015;

    // Capability, CSpace & Transfer operations
    pub const OP_CAP_MINT: u16 = 0x0020;
    pub const OP_CAP_REVOKE: u16 = 0x0021;
    pub const OP_CAP_CLOSE: u16 = 0x0022;
    pub const OP_CAP_SEND: u16 = 0x0023;
    pub const OP_CAP_RECV: u16 = 0x0024;
    pub const OP_CAP_CANCEL_GRANT: u16 = 0x0025;
    pub const OP_QUOTA_SPLIT: u16 = 0x0026;

    // Rings, Doorbells & Multishot Watches
    pub const OP_RING_CREATE: u16 = 0x0030;
    pub const OP_DOORBELL_RING: u16 = 0x0031;
    pub const OP_WATCH_ADD: u16 = 0x0032;
    pub const OP_WATCH_DEL: u16 = 0x0033;
    pub const OP_TIMER_ARM: u16 = 0x0034;
    pub const OP_DOORBELL_CREATE: u16 = 0x0035;
    pub const OP_ENDPOINT_CREATE: u16 = 0x0036;
    pub const OP_SQPOLL_ENABLE: u16 = 0x0037;
    pub const OP_WAIT_ANY: u16 = 0x0038;
    pub const OP_RANDOM: u16 = 0x0039;
    pub const OP_CLOCK_VDSO_MAP: u16 = 0x003A;
    pub const OP_FUTEX: u16 = 0x003B;
    pub const OP_DOORBELL_BIND_VCORE: u16 = 0x003C;

    // Domain & VCore lifecycle
    pub const OP_DOMAIN_CREATE: u16 = 0x0040;
    pub const OP_VCORE_CREATE: u16 = 0x0041;
    pub const OP_VCORE_START: u16 = 0x0042;
    pub const OP_VCORE_STOP: u16 = 0x0043;
    pub const OP_DOMAIN_SPAWN_ELF: u16 = 0x0044;
    pub const OP_VCORE_EXIT: u16 = 0x0045;
    pub const OP_VCORE_SET_TLS: u16 = 0x0046;
    pub const OP_VCORE_WAKE: u16 = 0x0047;
    /// Sets a domain's kernel debug name (up to 24 ASCII bytes packed LE in `args[0..3]`).
    pub const OP_DOMAIN_SET_NAME: u16 = 0x0048;

    // Hardware, IRQ & IOMMU DMA
    pub const OP_IOMMU_MAP: u16 = 0x0050;
    pub const OP_IOMMU_UNMAP: u16 = 0x0051;
    pub const OP_IRQ_ACK: u16 = 0x0052;
    pub const OP_DMA_DRAIN_CONFIRM: u16 = 0x0053;
    pub const OP_PCI_ENUM_INFO: u16 = 0x0054;
    pub const OP_PCI_BAR_MAP: u16 = 0x0055;
    pub const OP_IOMMU_DOMAIN_CREATE: u16 = 0x0056;
    pub const OP_IRQ_CLAIM: u16 = 0x0057;
    pub const OP_PLATFORM_MMIO_MAP: u16 = 0x0058;

    // Faults, Inspection & Live Interposition
    pub const OP_FAULT_REPLY: u16 = 0x0060;
    pub const OP_INSPECT: u16 = 0x0061;
    pub const OP_RING_TAP_ATTACH: u16 = 0x0062;
    pub const OP_RING_TAP_DETACH: u16 = 0x0063;
    pub const OP_PAGER_REGISTER: u16 = 0x0064;
    pub const OP_ANON_RANGE_ADD: u16 = 0x0065;
    pub const OP_TELEMETRY_MAP: u16 = 0x0066;
    pub const OP_FLIGHT_RECORDER_MAP: u16 = 0x0067;
    pub const OP_PARK_WAIT_TARGET: u16 = 0x0068;
    pub const OP_CAP_INSPECT: u16 = 0x0069;
    pub const OP_KMSG_MAP: u16 = 0x006A;
    pub const OP_SYS_TELEMETRY_MAP: u16 = 0x006B;
    pub const OP_SYSCALL_TRAP_REGISTER: u16 = 0x006C;
    pub const OP_SYSCALL_REPLY: u16 = 0x006D;

    // Root Supervisor bootstrap & early console (System/Kernel tier capability-gated)
    pub const OP_CONSOLE_WRITE: u16 = 0x0070;
    pub const OP_SYSTEM_SHUTDOWN: u16 = 0x0071;
    pub const OP_BOOT_MODULE_INFO: u16 = 0x0072;
    pub const OP_SYS_INFO: u16 = 0x0073;
    pub const OP_CONSOLE_READ: u16 = 0x0074;
    pub const OP_BOOT_MODULE_MAP: u16 = 0x0075;
    /// Capability-gated (`SYSTEM_POWER`) intentional fatal panic trigger for testing CAIRN TOPPLED.
    pub const OP_DEBUG_TOPPLE: u16 = 0x007E;
}

/// Maximum byte length of a kernel domain debug name set via `OP_DOMAIN_SET_NAME`.
pub const DOMAIN_DEBUG_NAME_MAX_LEN: usize = 24;

/// Packs up to 24 printable ASCII bytes from `name` into 3 little-endian `u64` SQE args
/// for zero-copy `OP_DOMAIN_SET_NAME`.
///
/// Stops at the first NUL byte (if any), truncates cleanly at 24 bytes, replaces
/// non-printable ASCII bytes with `'?'`, and zero-pads unused trailing bytes.
/// Returns `(args_0_to_2, byte_len)`.
#[inline]
pub const fn pack_domain_debug_name(name: &str) -> ([u64; 3], u8) {
    let bytes = name.as_bytes();
    let mut buf = [0u8; DOMAIN_DEBUG_NAME_MAX_LEN];
    let mut len = 0usize;
    while len < bytes.len() && len < DOMAIN_DEBUG_NAME_MAX_LEN {
        let b = bytes[len];
        if b == 0 {
            break;
        }
        buf[len] = if b >= 0x20 && b <= 0x7E { b } else { b'?' };
        len += 1;
    }
    let w0 = u64::from_le_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ]);
    let w1 = u64::from_le_bytes([
        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
    ]);
    let w2 = u64::from_le_bytes([
        buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
    ]);
    ([w0, w1, w2], len as u8)
}

/// Unpacks a domain debug name from `OP_DOMAIN_SET_NAME` `args[0..3]` and optional
/// `explicit_len` (when `0`, scans up to 24 bytes until the first NUL byte).
///
/// Guarantees every returned byte in `buf[..len]` is printable ASCII (`0x20..=0x7E`),
/// replacing invalid bytes with `'?'`.
#[inline]
pub const fn unpack_domain_debug_name(args: [u64; 3], explicit_len: u8) -> ([u8; 24], u8) {
    let b0 = args[0].to_le_bytes();
    let b1 = args[1].to_le_bytes();
    let b2 = args[2].to_le_bytes();
    let mut raw = [0u8; DOMAIN_DEBUG_NAME_MAX_LEN];
    let mut i = 0usize;
    while i < 8 {
        raw[i] = b0[i];
        raw[8 + i] = b1[i];
        raw[16 + i] = b2[i];
        i += 1;
    }
    let limit = if explicit_len == 0 {
        DOMAIN_DEBUG_NAME_MAX_LEN
    } else if (explicit_len as usize) > DOMAIN_DEBUG_NAME_MAX_LEN {
        DOMAIN_DEBUG_NAME_MAX_LEN
    } else {
        explicit_len as usize
    };
    let mut out = [0u8; DOMAIN_DEBUG_NAME_MAX_LEN];
    let mut len = 0usize;
    while len < limit {
        let b = raw[len];
        if b == 0 {
            break;
        }
        out[len] = if b >= 0x20 && b <= 0x7E { b } else { b'?' };
        len += 1;
    }
    (out, len as u8)
}

/// SQE flags.
pub mod sqe_flags {
    /// Request force-cascade teardown when revoking a `MemoryQuota` cap.
    pub const FORCE_CASCADE: u16 = 1 << 0;
    /// Arm a multishot watch (continues emitting CQEs until unwatched or revoked).
    pub const MULTISHOT: u16 = 1 << 1;
    /// Attach an `OP_RING_TAP` in explicit `RESYNC_COUNTERS` mode rather than strict 1:1 mode.
    pub const TAP_RESYNC_MODE: u16 = 1 << 2;
    /// Request 8 inline CSPRNG bytes returned directly in `Cqe.aux64` for `OP_RANDOM`.
    pub const RANDOM_INLINE: u16 = 1 << 0;
    /// Request a clean system reboot instead of power-off in `OP_SYSTEM_SHUTDOWN`.
    pub const SHUTDOWN_REBOOT: u16 = 1 << 3;
    /// `OP_RING_CREATE`: zero `ProducerControl` & `ConsumerControl` pages on attach.
    pub const RING_CREATE_RESET: u16 = 1 << 0;
    /// `OP_RING_CREATE`: map the ring into a supervised child domain (`args[2]` = child `Domain` cap)
    /// rather than the calling domain, returning the child's newly allocated peer `Doorbell` cap.
    pub const RING_CREATE_TARGET_CHILD: u16 = 1 << 1;
}

/// `OP_FUTEX` operations (`sqe.args[1]`).
pub mod futex_op {
    /// Sleep while `*(u32*)uaddr == expected_val` (up to `timeout_ns`, 0 = indefinite).
    pub const WAIT: u64 = 0;
    /// Wake up to `val` VCores parked on `uaddr` within the calling domain.
    pub const WAKE: u64 = 1;
}

/// CQE flags (invariant at byte offset 16 of `Cqe`).
pub mod cqe_flags {
    /// Payload encodes a `BufferSlab` reference in `aux32`/`aux64`.
    pub const SLAB: u32 = 1 << 0;
    /// Multishot watch remains armed; more CQEs may follow.
    pub const MORE: u32 = 1 << 1;
    /// CQE is an `OP_FAULT` pager notification (`result = fault_addr`, `aux64 = fault_pc`).
    pub const FAULT: u32 = 1 << 2;
    /// CQE is a coalesced `ActiveBitmap` or watch notification.
    pub const WATCH: u32 = 1 << 3;
    /// CQE notifies a driver that a DMA-mapped memory region is being revoked (graceful drain).
    pub const REVOKED: u32 = 1 << 4;
    /// CQE is a foreign-ABI syscall trap notification from a supervised child domain
    /// (`result = syscall_nr`, `aux32 = child_domain_id`, `aux64 = pc`).
    pub const SYSCALL_TRAP: u32 = 1 << 5;
    /// When set alongside `SLAB` on a negative `Cqe.result`, the referenced `BufferSlab`
    /// slice (`slot_idx`, length `slab_extra()`) carries a binary TLV-encoded
    /// [`ErrorDetail`](crate::error::ErrorDetail) diagnostic payload.
    pub const ERROR_DETAIL: u32 = 1 << 6;
    /// Fault access modifiers (valid when `FAULT` is set).
    pub const FAULT_READ: u32 = 1 << 8;
    pub const FAULT_WRITE: u32 = 1 << 9;
    pub const FAULT_EXEC: u32 = 1 << 10;
}

/// Negative error codes returned in `Cqe.result` or `ring_enter`.
pub mod errno {
    pub const OK: i64 = 0;
    pub const ERR_INVAL: i64 = -1;
    pub const ERR_PERM: i64 = -2;
    pub const ERR_BADCAP: i64 = -3;
    pub const ERR_REVOKED: i64 = -4;
    pub const ERR_NOMEM: i64 = -5;
    pub const ERR_QUOTA: i64 = -6;
    pub const ERR_AGAIN: i64 = -7;
    pub const ERR_BUSY: i64 = -8;
    pub const ERR_DEADLOCK: i64 = -9;
    pub const ERR_GRANT_EXPIRED: i64 = -10;
    pub const ERR_DUP_SLOT: i64 = -11;
    pub const ERR_TIMEOUT: i64 = -12;
    pub const ERR_OVERFLOW: i64 = -13;
    pub const ERR_NOSYS: i64 = -14;
}

/// `OP_FAULT_REPLY` action codes (`Sqe.args[0]`).
pub mod fault_reply {
    /// Resume the frozen faulting VCore without mapping a page (pager mapped it directly).
    pub const RESUME: u64 = 0;
    /// Map a fresh zeroed page (billed to domain quota) at the faulting VA and resume.
    pub const RESUME_MAP_ZERO: u64 = 1;
    /// Terminate the faulting domain.
    pub const TERMINATE: u64 = 2;
}

/// `OP_SYSCALL_REPLY` action codes (`Sqe.args[0]`).
pub mod syscall_reply {
    /// Write `ret_val` into the trapped child VCore's return register and resume execution.
    pub const RESUME: u64 = 0;
    /// Write `ret_val` and update architectural TLS base (`tpidr_el0`/`fs_base`/`tp`), then resume.
    pub const RESUME_SET_TLS: u64 = 1;
    /// Terminate the trapped child domain cleanly with exit code `ret_val`.
    pub const TERMINATE: u64 = 2;
    /// Clone the trapped source VCore's full register context into a `Created` destination
    /// domain's VCore 0 (`args[1]` = destination domain CapId, `args[2]` = optional child SP
    /// override or `0` to inherit), set child return register to `0`, and start it runnable.
    /// The source VCore remains `SyscallTrapped` until a subsequent `RESUME` reply.
    pub const CLONE_CONTEXT: u64 = 3;
}

/// Architecture identifiers stored in [`SyscallTrapFrame::arch_id`].
pub mod trap_arch {
    pub const AARCH64: u32 = 1;
    pub const X86_64: u32 = 2;
    pub const RISCV64: u32 = 3;
}

/// Byte stride between per-VCore [`SyscallTrapFrame`] slots inside the 4 KiB trap frame page.
/// 2 cache lines (128 bytes) per VCore avoids false sharing and fits all 32 VCores in one page.
pub const SYSCALL_TRAP_FRAME_STRIDE: usize = 128;

/// Maximum number of per-VCore [`SyscallTrapFrame`] slots inside one 4 KiB trap frame page.
pub const SYSCALL_TRAP_FRAME_SLOTS: usize = crate::PAGE_SIZE / SYSCALL_TRAP_FRAME_STRIDE;

/// Shared 1-page per-VCore register snapshot array mapped RW into the foreign-syscall supervisor by
/// `OP_SYSCALL_TRAP_REGISTER`. Slot `vcore_id` (`0..SYSCALL_TRAP_FRAME_SLOTS`) lives at byte offset
/// `vcore_id * SYSCALL_TRAP_FRAME_STRIDE`, and each `SYSCALL_TRAP` CQE carries `vcore_id` in
/// `cqe.user_data`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyscallTrapFrame {
    pub nr: u64,
    pub args: [u64; 6],
    pub pc: u64,
    pub sp: u64,
    pub tls_base: u64,
    pub ret: i64,
    pub child_domain_id: u32,
    pub child_vcore_id: u32,
    pub arch_id: u32,
    pub _pad: u32,
}

const _: () = {
    assert!(core::mem::size_of::<SyscallTrapFrame>() == 104);
    assert!(core::mem::align_of::<SyscallTrapFrame>() == 8);
    assert!(core::mem::size_of::<SyscallTrapFrame>() <= SYSCALL_TRAP_FRAME_STRIDE);
    assert!(SYSCALL_TRAP_FRAME_SLOTS == 32);
    assert!(SYSCALL_TRAP_FRAME_SLOTS * SYSCALL_TRAP_FRAME_STRIDE == crate::PAGE_SIZE);
};

/// Hardware IOMMU backend identifiers returned by `OP_IOMMU_DOMAIN_CREATE` (`Cqe.aux32`).
pub mod iommu_kind {
    pub const IDENTITY_FALLBACK: u32 = 0;
    pub const ARM_SMMUV3: u32 = 1;
    pub const INTEL_VTD: u32 = 2;
    pub const RISCV_IOMMU: u32 = 3;
}

/// Platform MMIO device selectors and UART controller identifiers for `OP_PLATFORM_MMIO_MAP`.
pub mod platform_mmio {
    /// Platform serial console UART MMIO device (`args[0]`).
    pub const CONSOLE_UART: u64 = 0;

    /// ARM PL011 UART (`aarch64` QEMU `virt` @ `0x0900_0000`).
    pub const UART_KIND_PL011: u32 = 1;
    /// NS16550A UART (`riscv64` QEMU `virt` @ `0x1000_0000`).
    pub const UART_KIND_NS16550A: u32 = 2;
}

/// `OP_PCI_ENUM_INFO` sub-query selectors (`Sqe.args[1]`).
pub mod pci_query {
    /// Returns `(vendor_id << 16) | device_id` in `result`, packed BDF+IRQ in `aux32`,
    /// class/subclass/prog_if in `aux64`.
    pub const IDENTITY: u64 = 0;
    /// Returns BAR size in `result`, BAR flags in `aux32`, BAR physical base in `aux64` (`args[2] = bar_idx`).
    pub const BAR_INFO: u64 = 1;
    /// Returns VirtIO-PCI modern cap BAR index in `result`, cap offset in `aux32`, notify multiplier in `aux64`
    /// (`args[2] = virtio_cfg_type`: 1=common, 2=notify, 3=isr, 4=device).
    pub const VIRTIO_CAP: u64 = 2;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wait_any_opcode_value() {
        assert_eq!(opcode::OP_WAIT_ANY, 0x0038);
        assert_ne!(opcode::OP_WAIT_ANY, opcode::OP_SQPOLL_ENABLE);
        assert_eq!(opcode::OP_DOORBELL_BIND_VCORE, 0x003C);
        assert_eq!(opcode::OP_VCORE_EXIT, 0x0045);
        assert_eq!(opcode::OP_VCORE_SET_TLS, 0x0046);
        assert_eq!(opcode::OP_VCORE_WAKE, 0x0047);
        assert_eq!(opcode::OP_DOMAIN_SET_NAME, 0x0048);
    }

    #[test]
    fn domain_debug_name_pack_unpack_roundtrip() {
        // Empty string
        let (w, len) = pack_domain_debug_name("");
        assert_eq!(w, [0, 0, 0]);
        assert_eq!(len, 0);
        let (buf, ulen) = unpack_domain_debug_name(w, len);
        assert_eq!(ulen, 0);
        assert_eq!(&buf[..ulen as usize], b"");

        // Short service name
        let (w, len) = pack_domain_debug_name("fb-svc");
        assert_eq!(len, 6);
        let (buf, ulen) = unpack_domain_debug_name(w, len);
        assert_eq!(ulen, 6);
        assert_eq!(&buf[..ulen as usize], b"fb-svc");
        // Zero explicit_len fallback reads NUL-terminated bytes cleanly
        let (buf0, ulen0) = unpack_domain_debug_name(w, 0);
        assert_eq!(ulen0, 6);
        assert_eq!(&buf0[..ulen0 as usize], b"fb-svc");

        // Exact 24-byte boundary and >24-byte truncation
        let exact = "0123456789abcdefghijklmn";
        assert_eq!(exact.len(), DOMAIN_DEBUG_NAME_MAX_LEN);
        let (w, len) = pack_domain_debug_name(exact);
        assert_eq!(len, 24);
        let (buf, ulen) = unpack_domain_debug_name(w, len);
        assert_eq!(ulen, 24);
        assert_eq!(&buf[..24], exact.as_bytes());

        let long = "0123456789abcdefghijklmnOPQRST";
        let (w, len) = pack_domain_debug_name(long);
        assert_eq!(len, 24);
        let (buf, ulen) = unpack_domain_debug_name(w, 99);
        assert_eq!(ulen, 24);
        assert_eq!(&buf[..24], exact.as_bytes());

        // Control chars and NUL bytes sanitized cleanly
        let (w, len) = pack_domain_debug_name("hi\x1b!\0ignored");
        assert_eq!(len, 4);
        let (buf, ulen) = unpack_domain_debug_name(w, len);
        assert_eq!(&buf[..ulen as usize], b"hi?!");
    }

    #[test]
    fn syscall_trap_abi_layout_and_constants() {
        assert_eq!(opcode::OP_SYSCALL_TRAP_REGISTER, 0x006C);
        assert_eq!(opcode::OP_SYSCALL_REPLY, 0x006D);
        assert_eq!(cqe_flags::SYSCALL_TRAP, 1 << 5);
        assert_eq!(syscall_reply::RESUME, 0);
        assert_eq!(syscall_reply::RESUME_SET_TLS, 1);
        assert_eq!(syscall_reply::TERMINATE, 2);
        assert_eq!(trap_arch::AARCH64, 1);
        assert_eq!(trap_arch::X86_64, 2);
        assert_eq!(trap_arch::RISCV64, 3);
        assert_eq!(core::mem::size_of::<SyscallTrapFrame>(), 104);
        assert_eq!(core::mem::align_of::<SyscallTrapFrame>(), 8);
        assert_eq!(core::mem::offset_of!(SyscallTrapFrame, nr), 0);
        assert_eq!(core::mem::offset_of!(SyscallTrapFrame, args), 8);
        assert_eq!(core::mem::offset_of!(SyscallTrapFrame, pc), 56);
        assert_eq!(core::mem::offset_of!(SyscallTrapFrame, sp), 64);
        assert_eq!(core::mem::offset_of!(SyscallTrapFrame, tls_base), 72);
        assert_eq!(core::mem::offset_of!(SyscallTrapFrame, ret), 80);
        assert_eq!(core::mem::offset_of!(SyscallTrapFrame, child_domain_id), 88);
        assert_eq!(core::mem::offset_of!(SyscallTrapFrame, child_vcore_id), 92);
        assert_eq!(core::mem::offset_of!(SyscallTrapFrame, arch_id), 96);
        assert_eq!(core::mem::offset_of!(SyscallTrapFrame, _pad), 100);
    }

    #[test]
    fn domain_priv_masks_and_monotonic_attenuation() {
        let bits = [
            domain_priv::PCI_IOMMU,
            domain_priv::IRQ,
            domain_priv::RING_CREATE,
            domain_priv::SYSTEM_POWER,
            domain_priv::BOOT_MODULES,
        ];
        // All individual privilege bits are single non-overlapping bits inside ALL_SYSTEM.
        let mut combined = 0u64;
        for b in bits {
            assert_eq!(b.count_ones(), 1);
            assert_eq!(combined & b, 0);
            assert_eq!(b & domain_priv::EXPLICIT_MASK, 0);
            combined |= b;
        }
        assert_eq!(combined, domain_priv::ALL_SYSTEM);
        assert_eq!(domain_priv::EXPLICIT_MASK, 1u64 << 63);
        assert_eq!(
            domain_priv::DEFAULT_CHILD_SYSTEM,
            domain_priv::PCI_IOMMU | domain_priv::IRQ | domain_priv::RING_CREATE
        );
        assert_eq!(
            domain_priv::DEFAULT_CHILD_SYSTEM & domain_priv::SYSTEM_POWER,
            0
        );
        assert_eq!(
            domain_priv::DEFAULT_CHILD_SYSTEM & domain_priv::BOOT_MODULES,
            0
        );

        // Default inheritance (args[3] == 0) from init strips SYSTEM_POWER & BOOT_MODULES.
        let default_child =
            domain_priv::derive_child(domain_priv::ALL_SYSTEM, TrustTier::System, 0);
        assert_eq!(default_child, domain_priv::DEFAULT_CHILD_SYSTEM);

        // Explicit zero mask grants zero kernel privileges even at TrustTier::System.
        let zero_sys = domain_priv::derive_child(
            domain_priv::ALL_SYSTEM,
            TrustTier::System,
            domain_priv::EXPLICIT_MASK,
        );
        assert_eq!(zero_sys, 0);

        // Explicit subset mask grants exactly the requested bits held by the parent.
        let pci_only = domain_priv::derive_child(
            domain_priv::ALL_SYSTEM,
            TrustTier::System,
            domain_priv::EXPLICIT_MASK | domain_priv::PCI_IOMMU,
        );
        assert_eq!(pci_only, domain_priv::PCI_IOMMU);

        // Root supervisor can explicitly delegate SYSTEM_POWER or BOOT_MODULES if desired.
        let power_child = domain_priv::derive_child(
            domain_priv::ALL_SYSTEM,
            TrustTier::System,
            domain_priv::EXPLICIT_MASK | domain_priv::SYSTEM_POWER | domain_priv::BOOT_MODULES,
        );
        assert_eq!(
            power_child,
            domain_priv::SYSTEM_POWER | domain_priv::BOOT_MODULES
        );

        // User and Untrusted domains ALWAYS receive 0 regardless of caller caps or args[3].
        for tier in [TrustTier::User, TrustTier::Untrusted] {
            assert_eq!(domain_priv::derive_child(domain_priv::ALL_SYSTEM, tier, 0), 0);
            assert_eq!(
                domain_priv::derive_child(
                    domain_priv::ALL_SYSTEM,
                    tier,
                    domain_priv::EXPLICIT_MASK | domain_priv::ALL_SYSTEM,
                ),
                0
            );
        }

        // Exhaustive monotonic attenuation invariant across all 32 caller subsets & requests:
        // a child can NEVER acquire any bit the parent does not hold, nor any unknown bit.
        for caller in 0u64..=domain_priv::ALL_SYSTEM {
            let def_child = domain_priv::derive_child(caller, TrustTier::System, 0);
            assert_eq!(def_child & !caller, 0);
            assert_eq!(def_child & !domain_priv::ALL_SYSTEM, 0);
            assert_eq!(def_child & domain_priv::SYSTEM_POWER, 0);
            assert_eq!(def_child & domain_priv::BOOT_MODULES, 0);

            for req in 0u64..=domain_priv::ALL_SYSTEM {
                // Also inject undefined high bits to verify they are masked out.
                let arg = domain_priv::EXPLICIT_MASK | req | (1u64 << 42);
                let child = domain_priv::derive_child(caller, TrustTier::System, arg);
                assert_eq!(child, caller & req);
                assert_eq!(child & !caller, 0);
                assert_eq!(child & !domain_priv::ALL_SYSTEM, 0);
            }
        }
    }
}
