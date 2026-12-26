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
//!    - `cap_or_grant = ipc_group`, `args[0] = module_index`,
//!      `args[1] = quota_cap.raw()`, `args[2] = trust_tier as u8`,
//!      `args[3] = role_flags` (`0 = standalone`, `1 = ipc_producer`, `2 = ipc_consumer`).
//!    - Returns newly allocated child `domain_cap` in `Cqe.result`.
//! 10. **`OP_INSPECT` (`0x0061`)**:
//!     - `cap_or_grant = child_domain_cap.raw()`.
//!     - Returns `state` in `Cqe.result` (`0 = running`, `1 = parked`, `2 = faulted`, `3 = exited`)
//!       and `last_nop_user_data` in `Cqe.aux64`.

#[cfg(test)]
extern crate std;

use core::fmt::{self, Write};

pub use cairn_abi::{
    CapId, Cqe, PAGE_SIZE, Sqe, TrustTier, cap_rights, cqe_flags, enter_flags, errno, opcode,
    sqe_flags,
};
pub use cairn_rt::{SlabView, SystemRing, UserBootstrap, ring_enter};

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
}

/// Well-known boot module IDs returned in `Cqe.aux32` by `OP_BOOT_MODULE_INFO`.
pub mod boot_module_id {
    pub const UNKNOWN: u32 = 0;
    pub const INIT: u32 = 1;
    pub const PING: u32 = 2;
    pub const PONG: u32 = 3;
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
    ipc_group: u32,
    module_index: u32,
    quota_cap: CapId,
    trust_tier: TrustTier,
    role_flags: u64,
    user_data: u64,
) -> Sqe {
    Sqe {
        opcode: opcode::OP_DOMAIN_SPAWN_ELF,
        flags: 0,
        cap_or_grant: ipc_group,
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
}

impl<'a> TestCtx<'a> {
    /// Mutable access to the domain's `SystemRing`.
    #[inline]
    pub fn sys(&mut self) -> &mut SystemRing {
        self.sys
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
    #[inline]
    pub fn submit_sqe(&mut self, sqe: Sqe) -> Result<Cqe, i64> {
        self.sys.submit_sync(sqe)
    }

    /// Queries `OP_SYS_INFO(0)` (`online_cpus`, `total_frames`).
    pub fn sys_info_cpus_and_frames(&mut self) -> Result<SysCpuFrameInfo, i64> {
        let ud = self.next_ud();
        let cqe = self
            .sys
            .submit_sync(sqe_sys_info(sys_info_query::CPUS_AND_FRAMES, ud))?;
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
        let cqe = self
            .sys
            .submit_sync(sqe_sys_info(sys_info_query::FREE_AND_SQPOLL, ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(SysFreeSqpollInfo {
            free_frames: cqe.result as u64,
            sqpoll_serviced: cqe.aux64,
        })
    }

    /// Queries `OP_BOOT_MODULE_INFO(module_index)`.
    pub fn boot_module_info(&mut self, module_index: u32) -> Result<BootModuleInfo, i64> {
        let ud = self.next_ud();
        let cqe = self
            .sys
            .submit_sync(sqe_boot_module_info(module_index, ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(BootModuleInfo {
            size_bytes: cqe.result as u64,
            module_id: cqe.aux32,
        })
    }

    /// Invokes `OP_QUOTA_SPLIT`, returning the destination `CapId` on success.
    pub fn quota_split(
        &mut self,
        parent_quota: CapId,
        child_limit_bytes: u64,
        dst_cap: CapId,
    ) -> Result<CapId, i64> {
        let ud = self.next_ud();
        let cqe = self.sys.submit_sync(sqe_quota_split(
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
        let cqe = self
            .sys
            .submit_sync(sqe_cap_mint(src_cap, attenuated_rights, dst_cap, ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(CapId(cqe.result as u32))
    }

    /// Invokes `OP_CAP_REVOKE`, returning `total_revoked` on success.
    pub fn cap_revoke(&mut self, root_cap: CapId, flags: u16) -> Result<u64, i64> {
        let ud = self.next_ud();
        let cqe = self
            .sys
            .submit_sync(sqe_cap_revoke(root_cap, flags, ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(cqe.result as u64)
    }

    /// Invokes `OP_SQPOLL_ENABLE` on `CapId::SELF_SYSTEM_RING`.
    pub fn sqpoll_enable(&mut self) -> Result<(), i64> {
        let ud = self.next_ud();
        let cqe = self.sys.submit_sync(sqe_sqpoll_enable(ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(())
    }

    /// Invokes `OP_DOMAIN_SPAWN_ELF`, returning the newly allocated child `domain_cap`.
    pub fn domain_spawn_elf(
        &mut self,
        ipc_group: u32,
        module_index: u32,
        quota_cap: CapId,
        trust_tier: TrustTier,
        role_flags: u64,
    ) -> Result<CapId, i64> {
        let ud = self.next_ud();
        let cqe = self.sys.submit_sync(sqe_domain_spawn_elf(
            ipc_group,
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
        let cqe = self
            .sys
            .submit_sync(sqe_inspect_domain(domain_cap, ud))?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(DomainInspectInfo {
            state: cqe.result,
            last_nop_user_data: cqe.aux64,
        })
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
}

impl TestSuite {
    /// Creates a new `TestSuite` using `CONSOLE_SLAB_SLOT_IDX` (slot 0) for console writes.
    #[inline]
    pub const fn new(boot: UserBootstrap, sys: SystemRing, slab: SlabView) -> Self {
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
            next_ud: 0x1000,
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

        let sp = sqe_domain_spawn_elf(7, 1, CapId(48), TrustTier::User, spawn_role::IPC_PRODUCER, 0x1A);
        assert_eq!(sp.opcode, opcode::OP_DOMAIN_SPAWN_ELF);
        assert_eq!(sp.cap_or_grant, 7);
        assert_eq!(sp.args[0], 1);
        assert_eq!(sp.args[1], 48);
        assert_eq!(sp.args[2], TrustTier::User as u8 as u64);
        assert_eq!(sp.args[3], spawn_role::IPC_PRODUCER);

        let ins = sqe_inspect_domain(CapId(50), 0x1B);
        assert_eq!(ins.opcode, opcode::OP_INSPECT);
        assert_eq!(ins.cap_or_grant, 50);
    }
}
