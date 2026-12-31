#![no_std]

//! Cairn OS userspace structured testing framework (`cairn-test`).
//!
//! Keeps all integration test orchestration, reporting, and assertions in userspace
//! so that zero test logic is hardcoded inside the microkernel.
//!
//! # System SQ ABI Contract
//!
//! 1. **`OP_CONSOLE_WRITE` (`0x0070`)**:
//!    - Slab-backed (primary, zero-copy): `flags = 0`, `slab_slot`, `slab_gen`,
//!      `slot_idx = 0`, `slab_offset = 0`, `len <= 4096`.
//!    - Inline fallback: `flags = 1`, `len <= 24`, UTF-8 bytes packed little-endian
//!      in `args[0..3]`.
//!    - Returns `Cqe.result = len as i64` on success.
//! 2. **`OP_SYSTEM_SHUTDOWN` (`0x0071`)**:
//!    - `args[0] = exit_code as u64` (`0` = pass, non-zero = failure).
//! 3. **`OP_BOOT_MODULE_INFO` (`0x0072`)**:
//!    - `args[0] = module_index as u64`.
//!    - Returns `module_size_bytes as i64` in `Cqe.result` (or `ERR_INVAL`) and
//!      `module_id` in `Cqe.aux32`.
//! 4. **`OP_SYS_INFO` (`0x0073`)**:
//!    - `args[0] = 0`: `Cqe.result = online_cpus as i64`, `Cqe.aux64 = total_frames`.
//!    - `args[0] = 1`: `Cqe.result = free_frames as i64`, `Cqe.aux64 = sqpoll_serviced`.
//! 5. **`OP_QUOTA_SPLIT` (`0x0026`)**:
//!    - `cap_or_grant = parent_quota.raw()`, `args[0] = child_limit_bytes`,
//!      `args[1] = dst_cap_slot as u64`.
//!    - Returns `dst_cap_slot as i64` on success or `ERR_QUOTA` / `ERR_REVOKED`.
//! 6. **`OP_CAP_MINT` (`0x0020`)**:
//!    - `cap_or_grant = src_cap.raw()`, `args[0] = attenuated_rights as u64`,
//!      `args[1] = dst_cap_slot as u64`.
//!    - Returns `dst_cap_slot as i64` on success or `ERR_PERM` / `ERR_REVOKED`.
//! 7. **`OP_CAP_REVOKE` (`0x0021`)**:
//!    - `cap_or_grant = root_cap.raw()`, `flags = 0 | sqe_flags::FORCE_CASCADE`.
//!    - Returns `total_revoked as i64` in `Cqe.result`.
//! 8. **`OP_SQPOLL_ENABLE` (`0x0037`)**:
//!    - `cap_or_grant = CapId::SELF_SYSTEM_RING.raw()`.
//!    - Returns `0` on SMP success or `ERR_AGAIN` on single-core UP.
//! 9. **`OP_DOMAIN_SPAWN_ELF` (`0x0044`)**:
//!    - `cap_or_grant = endpoint_cap.raw()`, `args[0] = module_index`,
//!      `args[1] = quota_cap.raw()`, `args[2] = trust_tier as u8`,
//!      `args[3] = role_flags` (`0 = standalone`, `1 = ipc_producer`, `2 = ipc_consumer`).
//!    - Returns newly allocated child `domain_cap` in `Cqe.result`.
//! 10. **`OP_INSPECT` (`0x0061`)**:
//!     - `cap_or_grant = child_domain_cap.raw()`.
//!     - Returns `state` in `Cqe.result` (`0 = running`, `1 = parked`, `2 = faulted`, `3 = exited`)
//!       and `last_nop_user_data` in `Cqe.aux64`.
//! 11. **`OP_PAGER_REGISTER` (`0x0064`)**:
//!     - `cap_or_grant = domain_cap.raw()`, `args[0] = pager_cookie`.
//! 12. **`OP_FAULT_REPLY` (`0x0060`)**:
//!     - `cap_or_grant = domain_cap.raw()`, `args[0] = action` (`fault_reply::*`).
//! 13. **`OP_ANON_RANGE_ADD` (`0x0065`)**:
//!     - `cap_or_grant = domain_cap.raw()`, `args[0] = start_va`, `args[1] = len`.
//! 14. **`OP_TELEMETRY_MAP` (`0x0066`)**:
//!     - `cap_or_grant = domain_cap.raw()`, `args[0] = dst_va`.
//! 15. **`OP_FLIGHT_RECORDER_MAP` (`0x0067`)**:
//!     - `cap_or_grant = domain_cap.raw()`, `args[0] = dst_va`.
//! 16. **`OP_PARK_WAIT_TARGET` (`0x0068`)**:
//!     - `cap_or_grant = target_cap.raw()` (`CapId::INVALID` clears), `args[0] = waiter_cap.raw()`.
//! 17. **`OP_RING_TAP_ATTACH` (`0x0062`)**:
//!     - `cap_or_grant = endpoint_cap.raw()`, `flags = 0 | sqe_flags::TAP_RESYNC_MODE`, `args[0] = tap_base_va`.
//! 18. **`OP_RING_TAP_DETACH` (`0x0063`)**:
//!     - `cap_or_grant = endpoint_cap.raw()`.
//! 19. **`OP_PCI_ENUM_INFO` (`0x0054`)**:
//!     - `args[0] = dev_idx`, `args[1] = query` (`pci_query::*`), `args[2] = sub_idx`.

#[cfg(test)]
extern crate std;

use core::fmt::{self, Write};

pub use cairn_abi::{
    CapId, ConsumerControl, Cqe, DomainTelemetry, FLIGHT_RECORDER_SLOTS, FlightRecord,
    FlightRecorderPage, PAGE_SIZE, ProducerControl, Sqe, TrustTier, cap_rights, cqe_flags,
    enter_flags, errno, fault_reply, flight_event, iommu_kind, opcode, pci_query, sqe_flags,
};
pub use cairn_rt::{SlabView, SystemRing, UserBootstrap, ring_enter, sqe_domain_set_name};

/// Dedicated `BufferSlab` slot index reserved for zero-copy `OP_CONSOLE_WRITE`.
pub const CONSOLE_SLAB_SLOT_IDX: u32 = 0;

/// Maximum single slab-backed `OP_CONSOLE_WRITE` payload length (4 KiB).
pub const MAX_CONSOLE_WRITE_LEN: usize = PAGE_SIZE;

/// Maximum inline `OP_CONSOLE_WRITE` payload length (`flags = 1`, `args[0..3]`).
pub const MAX_CONSOLE_INLINE_LEN: usize = 24;

/// `Sqe.flags` value selecting inline short write (`args[0..3]`, `len <= 24`).
pub const CONSOLE_WRITE_FLAG_INLINE: u16 = 1;

/// `OP_SYS_INFO` query identifiers (`Sqe.args[0]`).
pub mod sys_info_query {
    /// Returns `online_cpus` in `Cqe.result` and `total_frames` in `Cqe.aux64`.
    pub const CPUS_AND_FRAMES: u64 = 0;
    /// Returns `free_frames` in `Cqe.result` and `sqpoll_serviced` in `Cqe.aux64`.
    pub const FREE_AND_SQPOLL: u64 = 1;
    /// Returns `boot_mode` (`0` = CI test, `1` = interactive shell) in `Cqe.result`,
    /// active `iommu_kind` in `Cqe.aux32`, and monotonic uptime ns in `Cqe.aux64`.
    pub const BOOT_MODE_AND_CLOCK: u64 = 3;
}

/// Well-known boot module IDs returned in `Cqe.aux32` by `OP_BOOT_MODULE_INFO`.
pub mod boot_module_id {
    pub const UNKNOWN: u32 = 0;
    pub const INIT: u32 = 1;
    pub const PING: u32 = 2;
    pub const PONG: u32 = 3;
    pub const FAULT_PROBE: u32 = 4;
    pub const VIRTIO_BLK: u32 = 5;
    pub const INITRD: u32 = 6;
}

/// `OP_DOMAIN_SPAWN_ELF` role flags (`Sqe.args[3]`).
pub mod spawn_role {
    pub const STANDALONE: u64 = 0;
    pub const IPC_PRODUCER: u64 = 1;
    pub const IPC_CONSUMER: u64 = 2;
}

/// Child domain execution states returned by `OP_INSPECT` in `Cqe.result`.
pub mod domain_state {
    pub const RUNNING: i64 = 0;
    pub const PARKED: i64 = 1;
    pub const FAULTED: i64 = 2;
    pub const EXITED: i64 = 3;
}

/// Asserts a boolean condition inside a `cairn-test` test closure, returning `Err(...)` on failure.
#[macro_export]
macro_rules! cairn_check {
    ($cond:expr $(,)?) => {
        if !($cond) {
            return ::core::result::Result::Err(::core::concat!(
                "check failed: ",
                ::core::stringify!($cond)
            ));
        }
    };
    ($cond:expr, $msg:expr $(,)?) => {
        if !($cond) {
            return ::core::result::Result::Err($msg);
        }
    };
}

/// Asserts equality of two values inside a `cairn-test` test closure, returning `Err(...)` on failure.
#[macro_export]
macro_rules! cairn_check_eq {
    ($left:expr, $right:expr $(,)?) => {
        match (&($left), &($right)) {
            (left_val, right_val) => {
                if *left_val != *right_val {
                    return ::core::result::Result::Err(::core::concat!(
                        "check_eq failed: ",
                        ::core::stringify!($left),
                        " == ",
                        ::core::stringify!($right)
                    ));
                }
            }
        }
    };
    ($left:expr, $right:expr, $msg:expr $(,)?) => {
        match (&($left), &($right)) {
            (left_val, right_val) => {
                if *left_val != *right_val {
                    return ::core::result::Result::Err($msg);
                }
            }
        }
    };
}

// ---------------------------------------------------------------------------
// Pure System SQE builders (exact ABI contract)
// ---------------------------------------------------------------------------

/// Builds a zero-copy slab-backed `OP_CONSOLE_WRITE` SQE.
#[inline]
pub const fn sqe_console_write_slab(
    slab_slot: u16,
    slab_gen: u16,
    slot_idx: u32,
    slab_offset: u32,
    len: u32,
    user_data: u64,
) -> Sqe {
    Sqe {
        opcode: opcode::OP_CONSOLE_WRITE,
        flags: 0,
        cap_or_grant: 0,
        user_data,
        slab_slot,
        slab_gen,
        slot_idx,
        slab_offset,
        len,
        args: [0; 4],
    }
}

/// Builds an inline `OP_CONSOLE_WRITE` SQE (`flags = 1`, up to 24 bytes packed LE in `args[0..3]`).
#[inline]
pub fn sqe_console_write_inline(bytes: &[u8], user_data: u64) -> Sqe {
    let clamped = bytes.len().min(MAX_CONSOLE_INLINE_LEN);
    let mut raw = [0u8; MAX_CONSOLE_INLINE_LEN];
    raw[..clamped].copy_from_slice(&bytes[..clamped]);
    let a0 = u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let a1 = u64::from_le_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    let a2 = u64::from_le_bytes([
        raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
    ]);
    Sqe {
        opcode: opcode::OP_CONSOLE_WRITE,
        flags: CONSOLE_WRITE_FLAG_INLINE,
        cap_or_grant: 0,
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: clamped as u32,
        args: [a0, a1, a2, 0],
    }
}

/// Builds an `OP_SYSTEM_SHUTDOWN` SQE (`args[0] = exit_code`).
#[inline]
pub const fn sqe_system_shutdown(exit_code: u32, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_SYSTEM_SHUTDOWN,
        flags: 0,
        cap_or_grant: 0,
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [exit_code as u64, 0, 0, 0],
    }
}

/// Builds an `OP_SYS_INFO` SQE (`args[0] = query_id`).
#[inline]
pub const fn sqe_sys_info(query_id: u64, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_SYS_INFO,
        flags: 0,
        cap_or_grant: 0,
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [query_id, 0, 0, 0],
    }
}

/// Builds an `OP_BOOT_MODULE_INFO` SQE (`args[0] = module_index`).
#[inline]
pub const fn sqe_boot_module_info(module_index: u32, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_BOOT_MODULE_INFO,
        flags: 0,
        cap_or_grant: 0,
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [module_index as u64, 0, 0, 0],
    }
}

/// Builds an `OP_BOOT_MODULE_MAP` SQE mapping boot module `mod_idx` read-only at `dst_va`.
#[inline]
pub const fn sqe_boot_module_map(mod_idx: u32, dst_va: u64, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_BOOT_MODULE_MAP,
        flags: 0,
        cap_or_grant: 0,
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [mod_idx as u64, dst_va, 0, 0],
    }
}

/// Builds an inline non-blocking `OP_CONSOLE_READ` SQE (`flags = 1`, up to 8 bytes in `Cqe.aux64`).
#[inline]
pub const fn sqe_console_read_inline(user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_CONSOLE_READ,
        flags: CONSOLE_WRITE_FLAG_INLINE,
        cap_or_grant: 0,
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [0; 4],
    }
}

/// Builds an `OP_CAP_INSPECT` SQE inspecting CSpace slot `slot_idx` inside `domain_cap`.
#[inline]
pub const fn sqe_cap_inspect(domain_cap: CapId, slot_idx: u32, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_CAP_INSPECT,
        flags: 0,
        cap_or_grant: domain_cap.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [slot_idx as u64, 0, 0, 0],
    }
}

/// Builds an `OP_TIMER_ARM` SQE arming a relative (`relative = true`, `flags = 1`) or
/// absolute (`relative = false`, `flags = 0`) kernel timer deadline in nanoseconds.
#[inline]
pub const fn sqe_timer_arm(delay_ns: u64, relative: bool, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_TIMER_ARM,
        flags: if relative { 1 } else { 0 },
        cap_or_grant: 0,
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [delay_ns, 0, 0, 0],
    }
}

/// Builds an `OP_QUOTA_SPLIT` SQE.
#[inline]
pub const fn sqe_quota_split(
    parent_quota: CapId,
    child_limit_bytes: u64,
    dst_cap: CapId,
    user_data: u64,
) -> Sqe {
    Sqe {
        opcode: opcode::OP_QUOTA_SPLIT,
        flags: 0,
        cap_or_grant: parent_quota.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [child_limit_bytes, dst_cap.raw() as u64, 0, 0],
    }
}

/// Builds an `OP_CAP_MINT` SQE.
#[inline]
pub const fn sqe_cap_mint(
    src_cap: CapId,
    attenuated_rights: u32,
    dst_cap: CapId,
    user_data: u64,
) -> Sqe {
    Sqe {
        opcode: opcode::OP_CAP_MINT,
        flags: 0,
        cap_or_grant: src_cap.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [attenuated_rights as u64, dst_cap.raw() as u64, 0, 0],
    }
}

/// Builds an `OP_CAP_REVOKE` SQE.
#[inline]
pub const fn sqe_cap_revoke(root_cap: CapId, flags: u16, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_CAP_REVOKE,
        flags,
        cap_or_grant: root_cap.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [0; 4],
    }
}

/// Builds an `OP_SQPOLL_ENABLE` SQE targeting `CapId::SELF_SYSTEM_RING`.
#[inline]
pub const fn sqe_sqpoll_enable(user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_SQPOLL_ENABLE,
        flags: 0,
        cap_or_grant: CapId::SELF_SYSTEM_RING.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [0; 4],
    }
}

/// Builds an `OP_DOMAIN_SPAWN_ELF` SQE.
#[inline]
pub const fn sqe_domain_spawn_elf(
    endpoint_cap: CapId,
    module_index: u32,
    quota_cap: CapId,
    trust_tier: TrustTier,
    role_flags: u64,
    user_data: u64,
) -> Sqe {
    Sqe {
        opcode: opcode::OP_DOMAIN_SPAWN_ELF,
        flags: 0,
        cap_or_grant: endpoint_cap.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [
            module_index as u64,
            quota_cap.raw() as u64,
            trust_tier as u8 as u64,
            role_flags,
        ],
    }
}

/// Builds an `OP_INSPECT` SQE querying a child domain's state and last `OP_NOP` marker.
#[inline]
pub const fn sqe_inspect_domain(domain_cap: CapId, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_INSPECT,
        flags: 0,
        cap_or_grant: domain_cap.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [0; 4],
    }
}

/// Builds an `OP_PAGER_REGISTER` SQE registering the caller as `domain_cap`'s pager.
#[inline]
pub const fn sqe_pager_register(domain_cap: CapId, pager_cookie: u64, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_PAGER_REGISTER,
        flags: 0,
        cap_or_grant: domain_cap.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [pager_cookie, 0, 0, 0],
    }
}

/// Builds an `OP_FAULT_REPLY` SQE replying to a frozen faulting domain.
#[inline]
pub const fn sqe_fault_reply(domain_cap: CapId, action: u64, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_FAULT_REPLY,
        flags: 0,
        cap_or_grant: domain_cap.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [action, 0, 0, 0],
    }
}

/// Builds an `OP_ANON_RANGE_ADD` SQE registering a kernel-approved demand-zero anonymous range.
#[inline]
pub const fn sqe_anon_range_add(
    domain_cap: CapId,
    start_va: u64,
    len: u64,
    user_data: u64,
) -> Sqe {
    Sqe {
        opcode: opcode::OP_ANON_RANGE_ADD,
        flags: 0,
        cap_or_grant: domain_cap.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [start_va, len, 0, 0],
    }
}

/// Builds an `OP_TELEMETRY_MAP` SQE mapping a domain's RO `DomainTelemetry` page at `dst_va`.
#[inline]
pub const fn sqe_telemetry_map(domain_cap: CapId, dst_va: u64, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_TELEMETRY_MAP,
        flags: 0,
        cap_or_grant: domain_cap.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [dst_va, 0, 0, 0],
    }
}

/// Builds an `OP_FLIGHT_RECORDER_MAP` SQE mapping a domain's RO `FlightRecorderPage` at `dst_va`.
#[inline]
pub const fn sqe_flight_recorder_map(domain_cap: CapId, dst_va: u64, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_FLIGHT_RECORDER_MAP,
        flags: 0,
        cap_or_grant: domain_cap.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [dst_va, 0, 0, 0],
    }
}

/// Builds an `OP_PARK_WAIT_TARGET` SQE setting or clearing (`target_cap = CapId::INVALID`)
/// a DAG-checked wait edge from `waiter_cap` to `target_cap`.
#[inline]
pub const fn sqe_park_wait_target(waiter_cap: CapId, target_cap: CapId, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_PARK_WAIT_TARGET,
        flags: 0,
        cap_or_grant: target_cap.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [waiter_cap.raw() as u64, 0, 0, 0],
    }
}

/// Builds an `OP_RING_TAP_ATTACH` SQE attaching a live ring tap to `endpoint_cap` at `tap_base_va`.
#[inline]
pub const fn sqe_ring_tap_attach(
    endpoint_cap: CapId,
    tap_base_va: u64,
    flags: u16,
    user_data: u64,
) -> Sqe {
    Sqe {
        opcode: opcode::OP_RING_TAP_ATTACH,
        flags,
        cap_or_grant: endpoint_cap.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [tap_base_va, 0, 0, 0],
    }
}

/// Builds an `OP_RING_TAP_DETACH` SQE detaching an active ring tap from `endpoint_cap`.
#[inline]
pub const fn sqe_ring_tap_detach(endpoint_cap: CapId, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_RING_TAP_DETACH,
        flags: 0,
        cap_or_grant: endpoint_cap.raw(),
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [0; 4],
    }
}

/// Builds an `OP_PCI_ENUM_INFO` SQE querying discovered PCIe devices from userspace.
#[inline]
pub const fn sqe_pci_enum_info(dev_idx: u32, query: u64, sub_idx: u64, user_data: u64) -> Sqe {
    Sqe {
        opcode: opcode::OP_PCI_ENUM_INFO,
        flags: 0,
        cap_or_grant: 0,
        user_data,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
        args: [dev_idx as u64, query, sub_idx, 0],
    }
}

// ---------------------------------------------------------------------------
// Console writer backed by SystemRing + reserved BufferSlab slot 0
// ---------------------------------------------------------------------------

/// Splits an incoming byte slice into flushable segments bounded by `max_chunk`
/// and breaking right after each newline (`\n`).
#[inline]
fn next_line_chunk(bytes: &[u8], remaining_cap: usize) -> (&[u8], bool) {
    let limit = bytes.len().min(remaining_cap);
    let mut i = 0;
    while i < limit {
        if bytes[i] == b'\n' {
            return (&bytes[..=i], true);
        }
        i += 1;
    }
    let hit_cap = limit == remaining_cap && limit > 0;
    (&bytes[..limit], hit_cap)
}

/// Line-buffered userspace console writer backed by `SystemRing` and a reserved
/// `BufferSlab` scratch slot (slot 0 by default), flushing lines via `OP_CONSOLE_WRITE`.
pub struct Console<'a> {
    sys: &'a mut SystemRing,
    slab: SlabView,
    slot_idx: u32,
    used: usize,
    next_ud: &'a mut u64,
}

impl<'a> Console<'a> {
    /// Creates a `Console` using the default reserved `BufferSlab` slot (`CONSOLE_SLAB_SLOT_IDX = 0`).
    #[inline]
    pub fn new(sys: &'a mut SystemRing, slab: SlabView, next_ud: &'a mut u64) -> Self {
        Self::with_slot(sys, slab, CONSOLE_SLAB_SLOT_IDX, next_ud)
    }

    /// Creates a `Console` using an explicit `BufferSlab` `slot_idx`.
    #[inline]
    pub fn with_slot(
        sys: &'a mut SystemRing,
        slab: SlabView,
        slot_idx: u32,
        next_ud: &'a mut u64,
    ) -> Self {
        Self {
            sys,
            slab,
            slot_idx,
            used: 0,
            next_ud,
        }
    }

    #[inline]
    fn alloc_ud(&mut self) -> u64 {
        let ud = *self.next_ud;
        *self.next_ud = ud.wrapping_add(1);
        ud
    }

    #[inline]
    fn slab_capacity(&self) -> usize {
        if self.slot_idx >= self.slab.slot_count() {
            return 0;
        }
        let max_len = (self.slab.slot_size() as usize).min(MAX_CONSOLE_WRITE_LEN);
        if self.slab.validate_range(self.slot_idx, 0, max_len as u32).is_some() {
            max_len
        } else {
            0
        }
    }

    /// Flushes any currently buffered bytes in the slab slot via `OP_CONSOLE_WRITE`.
    pub fn flush(&mut self) {
        if self.used == 0 {
            return;
        }
        let len = self.used as u32;
        let ud = self.alloc_ud();
        let sqe = sqe_console_write_slab(
            self.slab.slab_slot(),
            self.slab.slab_gen(),
            self.slot_idx,
            0,
            len,
            ud,
        );
        let _ = self.sys.submit_sync(sqe);
        self.used = 0;
    }

    fn write_inline_bytes(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let take = bytes.len().min(MAX_CONSOLE_INLINE_LEN);
            let ud = self.alloc_ud();
            let sqe = sqe_console_write_inline(&bytes[..take], ud);
            let _ = self.sys.submit_sync(sqe);
            bytes = &bytes[take..];
        }
    }
}

impl Write for Console<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let cap = self.slab_capacity();
        if cap == 0 {
            self.write_inline_bytes(s.as_bytes());
            return Ok(());
        }

        let mut rest = s.as_bytes();
        while !rest.is_empty() {
            let avail = cap.saturating_sub(self.used);
            if avail == 0 {
                self.flush();
                continue;
            }
            let (chunk, should_flush) = next_line_chunk(rest, avail);
            if !self.slab.write_from(self.slot_idx, self.used as u32, chunk) {
                self.flush();
                self.write_inline_bytes(chunk);
            } else {
                self.used += chunk.len();
                if should_flush {
                    self.flush();
                }
            }
            rest = &rest[chunk.len()..];
        }
        Ok(())
    }
}

impl Drop for Console<'_> {
    fn drop(&mut self) {
        self.flush();
    }
}

// ---------------------------------------------------------------------------
// Structured test suite state, formatting, and generic runner
// ---------------------------------------------------------------------------

/// Aggregate pass/fail/skip counters for a `TestSuite`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TestCounts {
    pub passed: u32,
    pub failed: u32,
    pub skipped: u32,
}

impl TestCounts {
    /// Returns the QEMU exit code: `0` when no tests failed, `1` otherwise.
    #[inline]
    pub const fn exit_code(self) -> u32 {
        if self.failed == 0 { 0 } else { 1 }
    }

    #[inline]
    pub const fn total(self) -> u32 {
        self.passed + self.failed + self.skipped
    }
}

/// Formats `[TEST] <name> ... PASS\n`.
pub fn format_test_pass(out: &mut impl Write, name: &str) -> fmt::Result {
    writeln!(out, "[TEST] {name} ... PASS")
}

/// Formats `[TEST] <name> ... FAIL (<reason>)\n`.
pub fn format_test_fail(out: &mut impl Write, name: &str, reason: &str) -> fmt::Result {
    writeln!(out, "[TEST] {name} ... FAIL ({reason})")
}

/// Formats `[TEST] <name> ... SKIP (<reason>)\n`.
pub fn format_test_skip(out: &mut impl Write, name: &str, reason: &str) -> fmt::Result {
    writeln!(out, "[TEST] {name} ... SKIP ({reason})")
}

/// Formats `[TEST-SUMMARY] passed=<P> failed=<F> skipped=<S>\n`.
pub fn format_test_summary(out: &mut impl Write, counts: TestCounts) -> fmt::Result {
    writeln!(
        out,
        "[TEST-SUMMARY] passed={} failed={} skipped={}",
        counts.passed, counts.failed, counts.skipped
    )
}

/// Generic, writer-parameterized test runner used for host unit testing and reusable reporting.
pub struct TestRunner<W: Write> {
    out: W,
    counts: TestCounts,
}

impl<W: Write> TestRunner<W> {
    #[inline]
    pub const fn new(out: W) -> Self {
        Self {
            out,
            counts: TestCounts {
                passed: 0,
                failed: 0,
                skipped: 0,
            },
        }
    }

    #[inline]
    pub const fn counts(&self) -> TestCounts {
        self.counts
    }

    #[inline]
    pub fn into_inner(self) -> W {
        self.out
    }

    /// Runs a test closure, updates counts, and prints PASS/FAIL.
    pub fn run(&mut self, name: &str, f: impl FnOnce() -> Result<(), &'static str>) -> bool {
        match f() {
            Ok(()) => {
                self.counts.passed += 1;
                let _ = format_test_pass(&mut self.out, name);
                true
            }
            Err(reason) => {
                self.counts.failed += 1;
                let _ = format_test_fail(&mut self.out, name, reason);
                false
            }
        }
    }

    /// Records a skipped test and prints SKIP.
    pub fn skip(&mut self, name: &str, reason: &str) {
        self.counts.skipped += 1;
        let _ = format_test_skip(&mut self.out, name, reason);
    }

    /// Writes the `[TEST-SUMMARY]` line and returns `(counts, exit_code)`.
    pub fn finish_report(&mut self) -> (TestCounts, u32) {
        let _ = format_test_summary(&mut self.out, self.counts);
        (self.counts, self.counts.exit_code())
    }
}

// ---------------------------------------------------------------------------
// Typed responses and TestCtx / TestSuite for Cairn userspace
// ---------------------------------------------------------------------------

/// Result of `OP_SYS_INFO(0)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SysCpuFrameInfo {
    pub online_cpus: u64,
    pub total_frames: u64,
}

/// Result of `OP_SYS_INFO(1)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SysFreeSqpollInfo {
    pub free_frames: u64,
    pub sqpoll_serviced: u64,
}

/// Result of `OP_BOOT_MODULE_INFO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootModuleInfo {
    pub size_bytes: u64,
    pub module_id: u32,
}

/// Result of `OP_INSPECT` on a child domain capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainInspectInfo {
    pub state: i64,
    pub last_nop_user_data: u64,
}

/// Per-test execution context providing System SQ helpers, slab access, and console output.
pub struct TestCtx<'a> {
    sys: &'a mut SystemRing,
    slab: SlabView,
    boot: UserBootstrap,
    console_slot: u32,
    next_ud: &'a mut u64,
    pending_fault: &'a mut Option<Cqe>,
}

impl<'a> TestCtx<'a> {
    /// Mutable access to the domain's `SystemRing`.
    #[inline]
    pub fn sys(&mut self) -> &mut SystemRing {
        self.sys
    }

    /// Simultaneous mutable access to the domain's `SystemRing` and monotonic `user_data` counter.
    #[inline]
    pub fn sys_and_next_ud(&mut self) -> (&mut SystemRing, &mut u64) {
        (self.sys, self.next_ud)
    }

    /// Copy of the domain's `SlabView`.
    #[inline]
    pub const fn slab(&self) -> SlabView {
        self.slab
    }

    /// Copy of the initial `UserBootstrap` descriptor.
    #[inline]
    pub const fn boot(&self) -> UserBootstrap {
        self.boot
    }

    /// Allocates a unique monotonic `user_data` cookie for System SQ submissions.
    #[inline]
    pub fn next_ud(&mut self) -> u64 {
        let ud = *self.next_ud;
        *self.next_ud = ud.wrapping_add(1);
        ud
    }

    /// Borrows a line-buffered `Console` backed by slot 0 of the domain's `BufferSlab`.
    #[inline]
    pub fn console(&mut self) -> Console<'_> {
        Console::with_slot(self.sys, self.slab, self.console_slot, self.next_ud)
    }

    /// Submits a raw `Sqe` synchronously on the System SQ and returns its `Cqe`.
    ///
    /// Preserves any interleaved `cqe_flags::FAULT` CQE in `pending_fault` so that
    /// pager fault notifications are never silently dropped during synchronous ops.
    pub fn submit_sync(&mut self, sqe: Sqe) -> Result<Cqe, i64> {
        let target_ud = sqe.user_data;
        if self.sys.push_sqe(sqe).is_err() {
            return Err(errno::ERR_AGAIN);
        }
        let rc = self.sys.submit_and_wait(1, 0);
        if rc < 0 {
            return Err(rc);
        }
        loop {
            let mut found = None;
            let mut popped = false;
            while let Some(cqe) = self.sys.pop_cqe() {
                popped = true;
                if (cqe.flags & cqe_flags::FAULT) != 0 {
                    if self.pending_fault.is_none() {
                        *self.pending_fault = Some(cqe);
                    }
                    continue;
                }
                if (cqe.flags & cqe_flags::WATCH) == 0 && cqe.user_data == target_ud {
                    found = Some(cqe);
                    break;
                }
            }
            if popped {
                self.sys.commit_cq();
            }
            if let Some(cqe) = found {
                return Ok(cqe);
            }
            let rc = self.sys.wait(1, 0);
            if rc < 0 {
                return Err(rc);
            }
        }
    }

    /// Submits a raw `Sqe` synchronously on the System SQ and returns its `Cqe`.
    #[inline]
    pub fn submit_sqe(&mut self, sqe: Sqe) -> Result<Cqe, i64> {
        self.submit_sync(sqe)
    }

    /// Drains the System CQ looking for an `OP_FAULT` CQE (`(cqe.flags & cqe_flags::FAULT) != 0`),
    /// yielding between polls up to `max_yields` times if none is currently queued.
    pub fn wait_for_fault(&mut self, max_yields: usize) -> Result<Cqe, &'static str> {
        if let Some(cqe) = self.pending_fault.take() {
            return Ok(cqe);
        }
        for _ in 0..max_yields {
            let mut found = None;
            let mut popped = false;
            while let Some(cqe) = self.sys.pop_cqe() {
                popped = true;
                if (cqe.flags & cqe_flags::FAULT) != 0 {
                    found = Some(cqe);
                    break;
                }
            }
            if popped {
                self.sys.commit_cq();
            }
            if let Some(cqe) = found {
                return Ok(cqe);
            }
            let _ = self.sys.yield_now();
        }
        Err("timed out waiting for OP_FAULT CQE")
    }

    /// Queries `OP_SYS_INFO(0)` (`online_cpus`, `total_frames`).
    pub fn sys_info_cpus_and_frames(&mut self) -> Result<SysCpuFrameInfo, i64> {
        let ud = self.next_ud();
        let cqe = self.submit_sync(sqe_sys_info(sys_info_query::CPUS_AND_FRAMES, ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(SysCpuFrameInfo {
            online_cpus: cqe.result as u64,
            total_frames: cqe.aux64,
        })
    }

    /// Queries `OP_SYS_INFO(1)` (`free_frames`, `sqpoll_serviced`).
    pub fn sys_info_free_and_sqpoll(&mut self) -> Result<SysFreeSqpollInfo, i64> {
        let ud = self.next_ud();
        let cqe = self.submit_sync(sqe_sys_info(sys_info_query::FREE_AND_SQPOLL, ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(SysFreeSqpollInfo {
            free_frames: cqe.result as u64,
            sqpoll_serviced: cqe.aux64,
        })
    }

    /// Queries `OP_SYS_INFO(3)` (`boot_mode`, `iommu_kind`, `monotonic_ns`).
    pub fn sys_info_boot_mode(&mut self) -> Result<(i64, u32, u64), i64> {
        let ud = self.next_ud();
        let cqe = self.submit_sync(sqe_sys_info(sys_info_query::BOOT_MODE_AND_CLOCK, ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok((cqe.result, cqe.aux32, cqe.aux64))
    }

    /// Queries `OP_BOOT_MODULE_INFO(module_index)`.
    pub fn boot_module_info(&mut self, module_index: u32) -> Result<BootModuleInfo, i64> {
        let ud = self.next_ud();
        let cqe = self.submit_sync(sqe_boot_module_info(module_index, ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(BootModuleInfo {
            size_bytes: cqe.result as u64,
            module_id: cqe.aux32,
        })
    }

    /// Invokes `OP_BOOT_MODULE_MAP(mod_idx, dst_va)`, returning the mapped byte length.
    pub fn boot_module_map(&mut self, mod_idx: u32, dst_va: u64) -> Result<usize, i64> {
        let ud = self.next_ud();
        let cqe = self.submit_sync(sqe_boot_module_map(mod_idx, dst_va, ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(cqe.result as usize)
    }

    /// Invokes non-blocking inline `OP_CONSOLE_READ`, returning `(byte_count, bytes)`.
    pub fn console_read_inline(&mut self) -> Result<(usize, [u8; 8]), i64> {
        let ud = self.next_ud();
        let cqe = self.submit_sync(sqe_console_read_inline(ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        let count = (cqe.result as usize).min(8);
        Ok((count, cqe.aux64.to_le_bytes()))
    }

    /// Invokes `OP_CAP_INSPECT(domain_cap, slot_idx)` and returns the raw `Cqe`.
    pub fn cap_inspect(&mut self, domain_cap: CapId, slot_idx: u32) -> Result<Cqe, i64> {
        let ud = self.next_ud();
        let cqe = self.submit_sync(sqe_cap_inspect(domain_cap, slot_idx, ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(cqe)
    }

    /// Invokes `OP_QUOTA_SPLIT`, returning the destination `CapId` on success.
    pub fn quota_split(
        &mut self,
        parent_quota: CapId,
        child_limit_bytes: u64,
        dst_cap: CapId,
    ) -> Result<CapId, i64> {
        let ud = self.next_ud();
        let cqe = self.submit_sync(sqe_quota_split(
            parent_quota,
            child_limit_bytes,
            dst_cap,
            ud,
        ))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(CapId(cqe.result as u32))
    }

    /// Invokes `OP_CAP_MINT`, returning the destination `CapId` on success.
    pub fn cap_mint(
        &mut self,
        src_cap: CapId,
        attenuated_rights: u32,
        dst_cap: CapId,
    ) -> Result<CapId, i64> {
        let ud = self.next_ud();
        let cqe = self.submit_sync(sqe_cap_mint(src_cap, attenuated_rights, dst_cap, ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(CapId(cqe.result as u32))
    }

    /// Invokes `OP_CAP_REVOKE`, returning `total_revoked` on success.
    pub fn cap_revoke(&mut self, root_cap: CapId, flags: u16) -> Result<u64, i64> {
        let ud = self.next_ud();
        let cqe = self.submit_sync(sqe_cap_revoke(root_cap, flags, ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(cqe.result as u64)
    }

    /// Invokes `OP_SQPOLL_ENABLE` on `CapId::SELF_SYSTEM_RING`.
    pub fn sqpoll_enable(&mut self) -> Result<(), i64> {
        let ud = self.next_ud();
        let cqe = self.submit_sync(sqe_sqpoll_enable(ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(())
    }

    /// Invokes `OP_DOMAIN_SPAWN_ELF`, returning the newly allocated child `domain_cap`.
    pub fn domain_spawn_elf(
        &mut self,
        endpoint_cap: CapId,
        module_index: u32,
        quota_cap: CapId,
        trust_tier: TrustTier,
        role_flags: u64,
    ) -> Result<CapId, i64> {
        let ud = self.next_ud();
        let cqe = self.submit_sync(sqe_domain_spawn_elf(
            endpoint_cap,
            module_index,
            quota_cap,
            trust_tier,
            role_flags,
            ud,
        ))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(CapId(cqe.result as u32))
    }

    /// Invokes `OP_INSPECT` on `domain_cap`, returning `(state, last_nop_user_data)`.
    pub fn inspect_domain(&mut self, domain_cap: CapId) -> Result<DomainInspectInfo, i64> {
        let ud = self.next_ud();
        let cqe = self.submit_sync(sqe_inspect_domain(domain_cap, ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(DomainInspectInfo {
            state: cqe.result,
            last_nop_user_data: cqe.aux64,
        })
    }

    /// Invokes `OP_PAGER_REGISTER`, registering the caller as `domain_cap`'s pager.
    pub fn pager_register(&mut self, domain_cap: CapId, pager_cookie: u64) -> Result<(), i64> {
        let ud = self.next_ud();
        let cqe = self.submit_sync(sqe_pager_register(domain_cap, pager_cookie, ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(())
    }

    /// Invokes `OP_FAULT_REPLY` for a frozen faulting domain.
    pub fn fault_reply(&mut self, domain_cap: CapId, action: u64) -> Result<(), i64> {
        let ud = self.next_ud();
        let cqe = self.submit_sync(sqe_fault_reply(domain_cap, action, ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(())
    }

    /// Invokes `OP_ANON_RANGE_ADD` to authorize a demand-zero anonymous virtual range.
    pub fn anon_range_add(
        &mut self,
        domain_cap: CapId,
        start_va: u64,
        len: u64,
    ) -> Result<(), i64> {
        let ud = self.next_ud();
        let cqe = self.submit_sync(sqe_anon_range_add(domain_cap, start_va, len, ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(())
    }

    /// Invokes `OP_TELEMETRY_MAP` to map `domain_cap`'s RO `DomainTelemetry` page at `dst_va`.
    pub fn telemetry_map(&mut self, domain_cap: CapId, dst_va: u64) -> Result<(), i64> {
        let ud = self.next_ud();
        let cqe = self.submit_sync(sqe_telemetry_map(domain_cap, dst_va, ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(())
    }

    /// Invokes `OP_FLIGHT_RECORDER_MAP` to map `domain_cap`'s RO `FlightRecorderPage` at `dst_va`.
    pub fn flight_recorder_map(&mut self, domain_cap: CapId, dst_va: u64) -> Result<(), i64> {
        let ud = self.next_ud();
        let cqe = self.submit_sync(sqe_flight_recorder_map(domain_cap, dst_va, ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(())
    }

    /// Invokes `OP_PARK_WAIT_TARGET`, registering or clearing (`target_cap = CapId::INVALID`)
    /// a DAG-checked wait edge from `waiter_cap` to `target_cap`.
    pub fn park_wait_target(
        &mut self,
        waiter_cap: CapId,
        target_cap: CapId,
    ) -> Result<(), i64> {
        let ud = self.next_ud();
        let cqe = self.submit_sync(sqe_park_wait_target(waiter_cap, target_cap, ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(())
    }

    /// Invokes `OP_RING_TAP_ATTACH` on `endpoint_cap`, mapping tap pages starting at `tap_base_va`.
    pub fn ring_tap_attach(
        &mut self,
        endpoint_cap: CapId,
        tap_base_va: u64,
        flags: u16,
    ) -> Result<(), i64> {
        let ud = self.next_ud();
        let cqe = self.submit_sync(sqe_ring_tap_attach(endpoint_cap, tap_base_va, flags, ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(())
    }

    /// Invokes `OP_RING_TAP_DETACH` on `endpoint_cap`.
    pub fn ring_tap_detach(&mut self, endpoint_cap: CapId) -> Result<(), i64> {
        let ud = self.next_ud();
        let cqe = self.submit_sync(sqe_ring_tap_detach(endpoint_cap, ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(())
    }

    /// Invokes `OP_PCI_ENUM_INFO(dev_idx, query, sub_idx)` and returns the raw `Cqe`.
    pub fn pci_enum_info(
        &mut self,
        dev_idx: u32,
        query: u64,
        sub_idx: u64,
    ) -> Result<Cqe, i64> {
        let ud = self.next_ud();
        let cqe = self.submit_sync(sqe_pci_enum_info(dev_idx, query, sub_idx, ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(cqe)
    }
}

/// Structured Cairn userspace test suite driving `Console` output and `OP_SYSTEM_SHUTDOWN`.
pub struct TestSuite {
    sys: SystemRing,
    slab: SlabView,
    boot: UserBootstrap,
    console_slot: u32,
    counts: TestCounts,
    next_ud: u64,
    pending_fault: Option<Cqe>,
}

impl TestSuite {
    /// Creates a new `TestSuite` using `CONSOLE_SLAB_SLOT_IDX` (slot 0) for console writes.
    #[inline]
    pub const fn new(boot: UserBootstrap, sys: SystemRing, slab: SlabView) -> Self {
        Self::with_next_ud(boot, sys, slab, 0x1000)
    }

    /// Creates a new `TestSuite` with an explicit initial `user_data` sequence counter.
    #[inline]
    pub const fn with_next_ud(
        boot: UserBootstrap,
        sys: SystemRing,
        slab: SlabView,
        next_ud: u64,
    ) -> Self {
        Self {
            sys,
            slab,
            boot,
            console_slot: CONSOLE_SLAB_SLOT_IDX,
            counts: TestCounts {
                passed: 0,
                failed: 0,
                skipped: 0,
            },
            next_ud,
            pending_fault: None,
        }
    }

    /// Constructs a `TestSuite` directly from the domain's `UserBootstrap` descriptor.
    ///
    /// # Safety
    /// Must be called at most once per VCore with valid mapped system ring and slab descriptors.
    #[inline]
    pub unsafe fn from_bootstrap(boot: UserBootstrap) -> Self {
        let sys = unsafe { boot.system_ring() };
        let slab = unsafe { boot.slab_view() };
        Self::new(boot, sys, slab)
    }

    /// Returns the current pass/fail/skip counters.
    #[inline]
    pub const fn counts(&self) -> TestCounts {
        self.counts
    }

    /// Borrows a line-buffered `Console` backed by slot 0 of the suite's `BufferSlab`.
    #[inline]
    pub fn console(&mut self) -> Console<'_> {
        Console::with_slot(&mut self.sys, self.slab, self.console_slot, &mut self.next_ud)
    }

    /// Runs a single named test case and reports `[TEST] <name> ... PASS` or `FAIL (<reason>)`.
    pub fn run(
        &mut self,
        name: &str,
        f: impl FnOnce(&mut TestCtx<'_>) -> Result<(), &'static str>,
    ) -> bool {
        let outcome = {
            let mut ctx = TestCtx {
                sys: &mut self.sys,
                slab: self.slab,
                boot: self.boot,
                console_slot: self.console_slot,
                next_ud: &mut self.next_ud,
                pending_fault: &mut self.pending_fault,
            };
            f(&mut ctx)
        };

        match outcome {
            Ok(()) => {
                self.counts.passed += 1;
                let mut console = self.console();
                let _ = format_test_pass(&mut console, name);
                true
            }
            Err(reason) => {
                self.counts.failed += 1;
                let mut console = self.console();
                let _ = format_test_fail(&mut console, name, reason);
                false
            }
        }
    }

    /// Marks a test case skipped and prints `[TEST] <name> ... SKIP (<reason>)`.
    pub fn skip(&mut self, name: &str, reason: &str) {
        self.counts.skipped += 1;
        let mut console = self.console();
        let _ = format_test_skip(&mut console, name, reason);
    }

    /// Prints `[TEST-SUMMARY] passed=<P> failed=<F> skipped=<S>` without shutting down QEMU,
    /// returning `(counts, sys, next_ud)` so interactive callers (like `cairn-sh`) can resume.
    pub fn finish_without_shutdown(mut self) -> (TestCounts, SystemRing, u64) {
        let counts = self.counts;
        {
            let mut console = self.console();
            let _ = format_test_summary(&mut console, counts);
            console.flush();
        }
        (counts, self.sys, self.next_ud)
    }

    /// Prints `[TEST-SUMMARY] passed=<P> failed=<F> skipped=<S>` and invokes
    /// `OP_SYSTEM_SHUTDOWN(if failed == 0 { 0 } else { 1 })`.
    pub fn finish(mut self) -> ! {
        let counts = self.counts;
        let exit_code = counts.exit_code();
        {
            let mut console = self.console();
            let _ = format_test_summary(&mut console, counts);
            console.flush();
        }

        let ud = self.next_ud;
        self.next_ud = ud.wrapping_add(1);
        let sqe = sqe_system_shutdown(exit_code, ud);
        let _ = self.sys.push_sqe(sqe);
        let _ = self.sys.submit();

        loop {
            let _ = ring_enter(enter_flags::WAIT, 1, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    #[test]
    fn test_runner_formats_pass_fail_skip_and_summary() {
        let mut runner = TestRunner::new(String::new());
        assert!(runner.run("alpha", || Ok(())));
        assert!(!runner.run("beta", || Err("boom")));
        runner.skip("gamma", "single-core");
        let (counts, exit_code) = runner.finish_report();

        assert_eq!(
            counts,
            TestCounts {
                passed: 1,
                failed: 1,
                skipped: 1,
            }
        );
        assert_eq!(counts.total(), 3);
        assert_eq!(exit_code, 1);

        let output = runner.into_inner();
        assert_eq!(
            output,
            "[TEST] alpha ... PASS\n\
             [TEST] beta ... FAIL (boom)\n\
             [TEST] gamma ... SKIP (single-core)\n\
             [TEST-SUMMARY] passed=1 failed=1 skipped=1\n"
        );
    }

    #[test]
    fn test_runner_exit_code_zero_when_only_pass_and_skip() {
        let mut runner = TestRunner::new(String::new());
        assert!(runner.run("one", || Ok(())));
        runner.skip("two", "not supported");
        let (counts, exit_code) = runner.finish_report();
        assert_eq!(exit_code, 0);
        assert_eq!(counts.passed, 1);
        assert_eq!(counts.failed, 0);
        assert_eq!(counts.skipped, 1);
        assert!(
            runner
                .into_inner()
                .ends_with("[TEST-SUMMARY] passed=1 failed=0 skipped=1\n")
        );
    }

    #[test]
    fn check_macros_pass_and_fail_cleanly() {
        fn check_pass() -> Result<(), &'static str> {
            let mut calls = 0u32;
            let mut bump = || {
                calls += 1;
                calls
            };
            cairn_check!(true);
            cairn_check!(1 + 1 == 2, "math works");
            cairn_check_eq!(bump(), 1);
            cairn_check_eq!(bump(), 2, "evaluated once");
            Ok(())
        }

        fn check_fail_default() -> Result<(), &'static str> {
            cairn_check!(2 + 2 == 5);
            Ok(())
        }

        fn check_fail_custom() -> Result<(), &'static str> {
            cairn_check!(false, "custom check failure");
            Ok(())
        }

        fn check_eq_fail_default() -> Result<(), &'static str> {
            cairn_check_eq!(10, 20);
            Ok(())
        }

        fn check_eq_fail_custom() -> Result<(), &'static str> {
            cairn_check_eq!(10, 20, "mismatch");
            Ok(())
        }

        assert_eq!(check_pass(), Ok(()));
        assert_eq!(check_fail_default(), Err("check failed: 2 + 2 == 5"));
        assert_eq!(check_fail_custom(), Err("custom check failure"));
        assert_eq!(check_eq_fail_default(), Err("check_eq failed: 10 == 20"));
        assert_eq!(check_eq_fail_custom(), Err("mismatch"));
    }

    #[test]
    fn line_chunking_splits_on_newlines_and_capacity() {
        let mut chunks: Vec<(&[u8], bool)> = Vec::new();
        let mut rest: &[u8] = b"hello\nworld12345\nend";
        while !rest.is_empty() {
            let (chunk, flush) = next_line_chunk(rest, 8);
            chunks.push((chunk, flush));
            rest = &rest[chunk.len()..];
        }
        assert_eq!(
            chunks,
            std::vec![
                (&b"hello\n"[..], true),
                (&b"world123"[..], true),
                (&b"45\n"[..], true),
                (&b"end"[..], false),
            ]
        );
    }

    #[test]
    fn system_sqe_abi_encodings_match_contract() {
        let cw = sqe_console_write_slab(3, 9, CONSOLE_SLAB_SLOT_IDX, 0, 42, 0x11);
        assert_eq!(cw.opcode, opcode::OP_CONSOLE_WRITE);
        assert_eq!(cw.flags, 0);
        assert_eq!(cw.slab_slot, 3);
        assert_eq!(cw.slab_gen, 9);
        assert_eq!(cw.slot_idx, 0);
        assert_eq!(cw.slab_offset, 0);
        assert_eq!(cw.len, 42);
        assert_eq!(cw.user_data, 0x11);

        let cwi = sqe_console_write_inline(b"hi!", 0x12);
        assert_eq!(cwi.opcode, opcode::OP_CONSOLE_WRITE);
        assert_eq!(cwi.flags, CONSOLE_WRITE_FLAG_INLINE);
        assert_eq!(cwi.len, 3);
        assert_eq!(cwi.args[0] & 0xFF_FFFF, u64::from_le_bytes(*b"hi!\0\0\0\0\0"));

        let sd = sqe_system_shutdown(1, 0x13);
        assert_eq!(sd.opcode, opcode::OP_SYSTEM_SHUTDOWN);
        assert_eq!(sd.args[0], 1);

        let si = sqe_sys_info(sys_info_query::FREE_AND_SQPOLL, 0x14);
        assert_eq!(si.opcode, opcode::OP_SYS_INFO);
        assert_eq!(si.args[0], 1);

        let bm = sqe_boot_module_info(2, 0x15);
        assert_eq!(bm.opcode, opcode::OP_BOOT_MODULE_INFO);
        assert_eq!(bm.args[0], 2);

        let qs = sqe_quota_split(CapId::SELF_QUOTA, 8192, CapId(32), 0x16);
        assert_eq!(qs.opcode, opcode::OP_QUOTA_SPLIT);
        assert_eq!(qs.cap_or_grant, CapId::SELF_QUOTA.raw());
        assert_eq!(qs.args[0], 8192);
        assert_eq!(qs.args[1], 32);

        let cm = sqe_cap_mint(CapId(40), cap_rights::READ | cap_rights::GRANT, CapId(41), 0x17);
        assert_eq!(cm.opcode, opcode::OP_CAP_MINT);
        assert_eq!(cm.cap_or_grant, 40);
        assert_eq!(cm.args[0], (cap_rights::READ | cap_rights::GRANT) as u64);
        assert_eq!(cm.args[1], 41);

        let cr = sqe_cap_revoke(CapId(40), sqe_flags::FORCE_CASCADE, 0x18);
        assert_eq!(cr.opcode, opcode::OP_CAP_REVOKE);
        assert_eq!(cr.flags, sqe_flags::FORCE_CASCADE);
        assert_eq!(cr.cap_or_grant, 40);

        let sqp = sqe_sqpoll_enable(0x19);
        assert_eq!(sqp.opcode, opcode::OP_SQPOLL_ENABLE);
        assert_eq!(sqp.cap_or_grant, CapId::SELF_SYSTEM_RING.raw());

        let sp = sqe_domain_spawn_elf(CapId(7), 1, CapId(48), TrustTier::User, spawn_role::IPC_PRODUCER, 0x1A);
        assert_eq!(sp.opcode, opcode::OP_DOMAIN_SPAWN_ELF);
        assert_eq!(sp.cap_or_grant, 7);
        assert_eq!(sp.args[0], 1);
        assert_eq!(sp.args[1], 48);
        assert_eq!(sp.args[2], TrustTier::User as u8 as u64);
        assert_eq!(sp.args[3], spawn_role::IPC_PRODUCER);

        let ins = sqe_inspect_domain(CapId(50), 0x1B);
        assert_eq!(ins.opcode, opcode::OP_INSPECT);
        assert_eq!(ins.cap_or_grant, 50);

        assert_eq!(boot_module_id::FAULT_PROBE, 4);
        assert_eq!(boot_module_id::VIRTIO_BLK, 5);

        let pr = sqe_pager_register(CapId(12), 0xFACE_0001, 0x20);
        assert_eq!(pr.opcode, opcode::OP_PAGER_REGISTER);
        assert_eq!(pr.cap_or_grant, 12);
        assert_eq!(pr.args[0], 0xFACE_0001);
        assert_eq!(pr.user_data, 0x20);

        let fr = sqe_fault_reply(CapId(12), fault_reply::RESUME_MAP_ZERO, 0x21);
        assert_eq!(fr.opcode, opcode::OP_FAULT_REPLY);
        assert_eq!(fr.cap_or_grant, 12);
        assert_eq!(fr.args[0], fault_reply::RESUME_MAP_ZERO);

        let ar = sqe_anon_range_add(CapId::SELF_DOMAIN, 0x0500_0000, 0x1000, 0x22);
        assert_eq!(ar.opcode, opcode::OP_ANON_RANGE_ADD);
        assert_eq!(ar.cap_or_grant, CapId::SELF_DOMAIN.raw());
        assert_eq!(ar.args[0], 0x0500_0000);
        assert_eq!(ar.args[1], 0x1000);

        let tm = sqe_telemetry_map(CapId(12), 0x0400_0000, 0x23);
        assert_eq!(tm.opcode, opcode::OP_TELEMETRY_MAP);
        assert_eq!(tm.cap_or_grant, 12);
        assert_eq!(tm.args[0], 0x0400_0000);

        let fm = sqe_flight_recorder_map(CapId::SELF_DOMAIN, 0x0402_0000, 0x24);
        assert_eq!(fm.opcode, opcode::OP_FLIGHT_RECORDER_MAP);
        assert_eq!(fm.cap_or_grant, CapId::SELF_DOMAIN.raw());
        assert_eq!(fm.args[0], 0x0402_0000);

        let pw = sqe_park_wait_target(CapId(14), CapId(15), 0x25);
        assert_eq!(pw.opcode, opcode::OP_PARK_WAIT_TARGET);
        assert_eq!(pw.cap_or_grant, 15);
        assert_eq!(pw.args[0], 14);

        let pw_clear = sqe_park_wait_target(CapId(14), CapId::INVALID, 0x26);
        assert_eq!(pw_clear.cap_or_grant, u32::MAX);
        assert_eq!(pw_clear.args[0], 14);

        let ta = sqe_ring_tap_attach(CapId(1), 0x0410_0000, sqe_flags::TAP_RESYNC_MODE, 0x27);
        assert_eq!(ta.opcode, opcode::OP_RING_TAP_ATTACH);
        assert_eq!(ta.cap_or_grant, 1);
        assert_eq!(ta.flags, sqe_flags::TAP_RESYNC_MODE);
        assert_eq!(ta.args[0], 0x0410_0000);

        let td = sqe_ring_tap_detach(CapId(1), 0x28);
        assert_eq!(td.opcode, opcode::OP_RING_TAP_DETACH);
        assert_eq!(td.cap_or_grant, 1);

        let pci = sqe_pci_enum_info(2, pci_query::BAR_INFO, 4, 0x29);
        assert_eq!(pci.opcode, opcode::OP_PCI_ENUM_INFO);
        assert_eq!(pci.args[0], 2);
        assert_eq!(pci.args[1], pci_query::BAR_INFO);
        assert_eq!(pci.args[2], 4);

        assert_eq!(boot_module_id::INITRD, 6);
        assert_eq!(sys_info_query::BOOT_MODE_AND_CLOCK, 3);

        let bmm = sqe_boot_module_map(1, 0x0C00_0000, 0x2A);
        assert_eq!(bmm.opcode, opcode::OP_BOOT_MODULE_MAP);
        assert_eq!(bmm.args[0], 1);
        assert_eq!(bmm.args[1], 0x0C00_0000);
        assert_eq!(bmm.user_data, 0x2A);

        let cri = sqe_console_read_inline(0x2B);
        assert_eq!(cri.opcode, opcode::OP_CONSOLE_READ);
        assert_eq!(cri.flags, CONSOLE_WRITE_FLAG_INLINE);
        assert_eq!(cri.user_data, 0x2B);

        let ci = sqe_cap_inspect(CapId::SELF_DOMAIN, 3, 0x2C);
        assert_eq!(ci.opcode, opcode::OP_CAP_INSPECT);
        assert_eq!(ci.cap_or_grant, CapId::SELF_DOMAIN.raw());
        assert_eq!(ci.args[0], 3);
        assert_eq!(ci.user_data, 0x2C);

        let tr = sqe_timer_arm(5_000_000, true, 0x2D);
        assert_eq!(tr.opcode, opcode::OP_TIMER_ARM);
        assert_eq!(tr.flags, 1);
        assert_eq!(tr.args[0], 5_000_000);
        assert_eq!(tr.user_data, 0x2D);

        let ta_abs = sqe_timer_arm(1_000_000_000, false, 0x2E);
        assert_eq!(ta_abs.opcode, opcode::OP_TIMER_ARM);
        assert_eq!(ta_abs.flags, 0);
        assert_eq!(ta_abs.args[0], 1_000_000_000);
    }

    #[test]
    fn wait_for_fault_extracts_fault_cqe_and_skips_watches() {
        use cairn_abi::{RingConsumer, RingProducer};
        use core::ptr::NonNull;
        use std::boxed::Box;

        let prod_ctrl = Box::into_raw(Box::new(ProducerControl::new()));
        let cons_ctrl = Box::into_raw(Box::new(ConsumerControl::new()));
        let mut sq = std::vec![Sqe::default(); 8].into_boxed_slice();
        let mut cq = std::vec![Cqe::default(); 8].into_boxed_slice();
        let prod_nn = NonNull::new(prod_ctrl).unwrap();
        let cons_nn = NonNull::new(cons_ctrl).unwrap();
        let sq_nn = NonNull::new(sq.as_mut_ptr()).unwrap();
        let cq_nn = NonNull::new(cq.as_mut_ptr()).unwrap();

        let producer = unsafe { RingProducer::new(prod_nn, cons_nn, sq_nn, 8, cq_nn, 8) };
        let mut mock_kernel = unsafe { RingConsumer::new(prod_nn, cons_nn, sq_nn, 8, cq_nn, 8) };
        let mut sys = SystemRing::new(producer);
        let mut slab_backing = [0u8; 64];
        let slab = unsafe { SlabView::new(slab_backing.as_mut_ptr(), 1, 1, 64, 1) };
        let boot = UserBootstrap {
            sys_prod_va: 0,
            sys_cons_va: 0,
            sys_sq_va: 0,
            sys_cq_va: 0,
            sys_sq_len: 8,
            sys_cq_len: 8,
            active_bitmap_va: 0,
            peer_prod_va: 0,
            peer_cons_va: 0,
            peer_sq_va: 0,
            peer_cq_va: 0,
            peer_ring_len: 0,
            slab_va: 0,
            slab_slot: 1,
            slab_gen: 1,
            slab_slot_size: 64,
            slab_slot_count: 1,
            peer_doorbell_cap: 0,
            cap_endpoint_cap: 0,
            peer_watch_idx: 0,
            domain_id: 1,
            is_producer: 0,
        };

        mock_kernel
            .push_cqe(Cqe::watch(0x99, 0, cqe_flags::MORE, 0, 1))
            .unwrap();
        mock_kernel
            .push_cqe(Cqe::fault(
                0xFACE_0001,
                0x0000_0000_0600_0000,
                cqe_flags::FAULT_WRITE,
                2,
                0,
                0x40_1000,
            ))
            .unwrap();
        mock_kernel.flush_cq();

        let mut next_ud = 0x1000u64;
        let mut pending_fault = None;
        let mut ctx = TestCtx {
            sys: &mut sys,
            slab,
            boot,
            console_slot: 0,
            next_ud: &mut next_ud,
            pending_fault: &mut pending_fault,
        };

        let cqe = ctx.wait_for_fault(4).expect("should find queued FAULT CQE");
        assert_eq!(cqe.user_data, 0xFACE_0001);
        assert_eq!(cqe.fault_addr(), 0x0000_0000_0600_0000);
        assert_ne!(cqe.flags & cqe_flags::FAULT, 0);
        assert_ne!(cqe.flags & cqe_flags::FAULT_WRITE, 0);

        // No second fault -> times out cleanly.
        assert!(ctx.wait_for_fault(2).is_err());

        unsafe {
            drop(Box::from_raw(prod_ctrl));
            drop(Box::from_raw(cons_ctrl));
        }
    }
}
