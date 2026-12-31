//! Child program lifecycle: channel attachment, capability escrow staging,
//! LaunchBlock encoding, polling loop, and teardown.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use cairn_rt::{InflightSlotSet, RingConsumer};
use cairn_std::elf::{parse_elf64, resolve_elf_symbol, resolve_elf_symbol_with_bias};
use cairn_std::{
    DEFAULT_LOADER_SCRATCH_VA, SpawnConfig, spawn_elf_from_bytes_with_hook,
};
use cairn_svc::crash::{CrashSymbols, format_symbol_offset};
use cairn_svc::proc::EXIT_INTERRUPTED;
use cairn_svc::{
    LAUNCH_FLAG_INTERACTIVE, LAUNCH_SLAB_SLOT_IDX, LaunchGrant, LaunchProp, LaunchPropValue,
    LifecycleEvent, LifecycleState, NET_CLIENT_CHILD_VA, NET_CLIENT_SLAB_SLOT_SIZE,
    encode_launch_block_with_props, lifecycle_mailbox_from_slab, proc_op,
};
use cairn_test::{
    CapId, Cqe, FLIGHT_RECORDER_SLOTS, FlightRecorderPage, PAGE_SIZE, SlabView, Sqe, SystemRing,
    TrustTier, domain_state, errno, opcode, spawn_role, sqe_cap_revoke, sqe_domain_set_name,
    sqe_flags, sqe_flight_recorder_map, sqe_inspect_domain, sqe_quota_split, sqe_sys_info,
    sys_info_query,
};

use super::async_ipc::AsyncIpcTable;
use super::dispatch::dispatch_proc_sqe;
use super::io_trait::{DomainFaultSnapshot, EscrowGrantReq, ProcCaps, ProcIo, ProcRunResult};
use crate::sh_host::encode_flight_tail;
use crate::supervisor::{create_consumer_ring, unmap_peer_ring};
use crate::{
    CHILD_DOMAIN_QUOTA_BYTES, EXEC_RING_VA, FAIL_MARKER_MASK, FAIL_MARKER_PREFIX,
    MAX_IPC_POLL_ITERS, SHELL_FLIGHT_SCRATCH_VA, SUCCESS_MARKER_MASK, SUCCESS_MARKER_PREFIX,
    bump_ud, proportional_child_quota, submit_checked,
};

/// Grace period (500 ms) during which an interactive child that is actively polling
/// `READ_STDIN` owns `Ctrl+C` (`0x03`) itself before the supervisor sends a lifecycle interrupt.
const CTRL_C_STDIN_GRACE_NS: u64 = 500_000_000;

/// Grace period (1500 ms) after posting `LifecycleEvent::Interrupt` for an unacknowledged child
/// to exit before escalating to capability revocation (`OP_CAP_REVOKE`).
const INTERRUPT_UNACKED_GRACE_NS: u64 = 1_500_000_000;

/// Extended grace period (3000 ms) once a child acknowledges `Interrupt` in `Draining` or
/// `ReadyToExit` state before escalating to hard capability revocation.
const INTERRUPT_DRAIN_GRACE_NS: u64 = 3_000_000_000;

/// Kernel `OP_INSPECT` `args[0]` selectors for post-mortem fault diagnostics.
pub(crate) const INSPECT_QUERY_FAULT_PC: u64 = 1;
pub(crate) const INSPECT_QUERY_FAULT_FAR: u64 = 2;
pub(crate) const INSPECT_QUERY_FAULT_ESR: u64 = 3;
pub(crate) const INSPECT_QUERY_ENTRY_VA: u64 = 4;
pub(crate) const INSPECT_QUERY_RING_ENTERS: u64 = 5;
pub(crate) const INSPECT_QUERY_FAULT_SP: u64 = 6;
pub(crate) const INSPECT_QUERY_FAULT_FP: u64 = 7;
pub(crate) const INSPECT_QUERY_FAULT_LR: u64 = 8;
const INSPECT_QUERY_FAULT_BT_BASE: u64 = 16;
const INSPECT_QUERY_FAULT_BT_MAX: u64 = 8;

/// Best-effort sets a domain's 24-byte kernel debug name (`OP_DOMAIN_SET_NAME`) so Ring-0
/// `[FAULT]` logs include the human-readable service or program name.
pub(crate) fn set_domain_debug_name(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    dom_cap: CapId,
    name: &str,
) {
    let clean = name.strip_suffix(".elf").unwrap_or(name);
    if clean.is_empty() {
        return;
    }
    let _ = sys.submit_sync(sqe_domain_set_name(dom_cap, clean, bump_ud(next_ud)));
}

static CHILD_QUOTA_CACHE: AtomicU64 = AtomicU64::new(0);
/// Cached read-only ClockVdsoPage VA for `init`'s `runner::monotonic_ns` (`0` = unprobed, `1` = unavailable).
static RUNNER_CLOCK_VDSO_VA: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Wall-clock timeout for non-interactive child programs (30 seconds), independent of
/// `yield_now()` latency.
const NON_INTERACTIVE_TIMEOUT_NS: u64 = 30_000_000_000;

pub(crate) fn effective_child_quota(sys: &mut SystemRing, next_ud: &mut u64) -> u64 {
    let cached = CHILD_QUOTA_CACHE.load(Ordering::Acquire);
    if cached != 0 {
        return cached;
    }
    let bytes =
        match sys.submit_sync(sqe_sys_info(sys_info_query::CPUS_AND_FRAMES, bump_ud(next_ud))) {
            Ok(cqe) if cqe.result > 0 && cqe.aux64 > 0 => proportional_child_quota(cqe.aux64),
            _ => CHILD_DOMAIN_QUOTA_BYTES,
        };
    CHILD_QUOTA_CACHE.store(bytes, Ordering::Release);
    bytes
}

#[inline]
fn monotonic_ns(sys: &mut SystemRing, next_ud: &mut u64) -> u64 {
    let mut va = RUNNER_CLOCK_VDSO_VA.load(Ordering::Acquire);
    if va == 0 {
        let vdso = cairn_rt::ClockVdso::map(sys, next_ud);
        va = vdso
            .page()
            .map_or(1, |p| p as *const cairn_abi::ClockVdsoPage as usize);
        RUNNER_CLOCK_VDSO_VA.store(va, Ordering::Release);
    }
    if va > 1 {
        let vdso = unsafe { cairn_rt::ClockVdso::from_raw(va as *const cairn_abi::ClockVdsoPage) };
        if let Some(ns) = vdso.try_mono_ns() {
            return ns;
        }
    }
    match submit_checked(
        sys,
        sqe_sys_info(sys_info_query::BOOT_MODE_AND_CLOCK, bump_ud(next_ud)),
    ) {
        Ok(cqe) => cqe.aux64,
        Err(_) => 0,
    }
}

pub(crate) fn inspect_domain_field(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    dom_cap: CapId,
    query: u64,
) -> u64 {
    let mut sqe = sqe_inspect_domain(dom_cap, bump_ud(next_ud));
    sqe.args[0] = query;
    match submit_checked(sys, sqe) {
        Ok(cqe) => cqe.aux64,
        Err(_) => 0,
    }
}

pub(crate) fn compute_load_bias(elf_bytes: &[u8], runtime_entry_va: u64) -> u64 {
    match parse_elf64(elf_bytes) {
        Ok(parsed) if parsed.is_pie() && runtime_entry_va >= parsed.entry => {
            runtime_entry_va - parsed.entry
        }
        _ => 0,
    }
}

/// Best-effort captures the tail of a faulted domain's `FlightRecorder` page before teardown.
fn capture_domain_flight_tail(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    dom_cap: CapId,
) -> Vec<u8> {
    if submit_checked(
        sys,
        sqe_flight_recorder_map(dom_cap, SHELL_FLIGHT_SCRATCH_VA, bump_ud(next_ud)),
    )
    .is_err()
    {
        return Vec::new();
    }
    let flight = unsafe { &*(SHELL_FLIGHT_SCRATCH_VA as *const FlightRecorderPage) };
    let write_seq = flight.write_seq.load(Ordering::Acquire);
    let mut cursor = write_seq.saturating_sub(FLIGHT_RECORDER_SLOTS as u64);
    let mut records = Vec::new();
    while let Some((rec, _dropped)) = flight.read_next(&mut cursor) {
        if rec.event_kind != 0 {
            records.push(rec);
        }
    }
    let _ = sys.submit_sync(cairn_std::elf::sqe_mem_unmap(
        CapId::SELF_DOMAIN,
        SHELL_FLIGHT_SCRATCH_VA,
        PAGE_SIZE as u64,
        bump_ud(next_ud),
    ));
    encode_flight_tail(&records)
}

/// Queries PC, FAR, ESR, SP, FP, LR, and up to 8 kernel-captured backtrace frames from
/// a faulted domain via `OP_INSPECT` before teardown.
pub(crate) fn capture_domain_fault_snapshot(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    dom_cap: CapId,
) -> DomainFaultSnapshot {
    let pc = inspect_domain_field(sys, next_ud, dom_cap, INSPECT_QUERY_FAULT_PC);
    let far = inspect_domain_field(sys, next_ud, dom_cap, INSPECT_QUERY_FAULT_FAR);
    let esr = inspect_domain_field(sys, next_ud, dom_cap, INSPECT_QUERY_FAULT_ESR);
    let sp = inspect_domain_field(sys, next_ud, dom_cap, INSPECT_QUERY_FAULT_SP);
    let fp = inspect_domain_field(sys, next_ud, dom_cap, INSPECT_QUERY_FAULT_FP);
    let lr = inspect_domain_field(sys, next_ud, dom_cap, INSPECT_QUERY_FAULT_LR);
    let mut backtrace = Vec::new();
    for i in 0..INSPECT_QUERY_FAULT_BT_MAX {
        let frame = inspect_domain_field(sys, next_ud, dom_cap, INSPECT_QUERY_FAULT_BT_BASE + i);
        if frame == 0 {
            break;
        }
        backtrace.push(frame);
    }
    if backtrace.is_empty() {
        if pc != 0 {
            backtrace.push(pc);
        }
        if lr != 0 && lr != pc {
            backtrace.push(lr);
        }
    }
    DomainFaultSnapshot {
        pc,
        far,
        esr,
        sp,
        fp,
        lr,
        backtrace,
    }
}

/// Resolves PC, LR, and backtrace return addresses in `snap` against `elf_bytes`
/// `.symtab`/`.strtab` (accounting for PIE ASLR `load_bias`).
pub(crate) fn resolve_crash_symbols(
    elf_bytes: &[u8],
    load_bias: u64,
    snap: &DomainFaultSnapshot,
) -> CrashSymbols {
    if elf_bytes.is_empty() {
        return CrashSymbols::default();
    }
    let resolve_addr = |addr: u64| -> String {
        if addr == 0 {
            return String::new();
        }
        resolve_elf_symbol_with_bias(elf_bytes, addr, load_bias)
            .or_else(|| {
                if load_bias != 0 {
                    resolve_elf_symbol(elf_bytes, addr)
                } else {
                    None
                }
            })
            .map(|(sym, off)| format_symbol_offset(sym, off))
            .unwrap_or_default()
    };
    let pc_sym = resolve_addr(snap.pc);
    let lr_sym = resolve_addr(snap.lr);
    let backtrace_syms = snap.backtrace.iter().map(|&a| resolve_addr(a)).collect();
    CrashSymbols {
        pc_sym,
        lr_sym,
        backtrace_syms,
    }
}

/// Formats a crash summary for a faulted domain, resolving `fault_pc` (and caller `fault_lr`
/// when available) against `elf_bytes` `.symtab`/`.strtab` (accounting for PIE ASLR `load_bias`).
pub(crate) fn format_crash_summary(prog: &str, elf_bytes: &[u8], res: &ProcRunResult) -> String {
    let resolve = |addr: u64| {
        if addr == 0 {
            return None;
        }
        resolve_elf_symbol_with_bias(elf_bytes, addr, res.load_bias).or_else(|| {
            if res.load_bias != 0 {
                resolve_elf_symbol(elf_bytes, addr)
            } else {
                None
            }
        })
    };
    let lr_suffix = if res.fault_lr != 0 && res.fault_lr != res.fault_pc {
        match resolve(res.fault_lr) {
            Some((sym, off)) => format!(", lr={sym}+{off:#x}"),
            None => format!(", lr={:#x}", res.fault_lr),
        }
    } else {
        String::new()
    };
    match resolve(res.fault_pc) {
        Some((sym, off)) => format!(
            "crash: {prog} (dom {}) faulted at {sym}+{off:#x} (pc={:#x}, far={:#x}{lr_suffix})",
            res.domain_id, res.fault_pc, res.fault_far
        ),
        None => format!(
            "crash: {prog} (dom {}) faulted at pc={:#x}, far={:#x}{lr_suffix}",
            res.domain_id, res.fault_pc, res.fault_far
        ),
    }
}

/// Maximum number of SQEs drained from one peer ring per supervisor tick.
pub(crate) const MAX_PROC_SQE_BATCH: usize = 32;

/// Maximum yield retries when pushing a CQE onto a peer's full completion queue before
/// declaring the peer stalled/misbehaving.
const MAX_CQE_PUSH_RETRIES: usize = 1024;

/// Attempts to enqueue `cqe` onto `peer`'s completion queue with a bounded retry budget.
/// Returns `true` if enqueued, or `false` if the peer failed to drain its CQ in time.
pub(crate) fn push_proc_cqe(peer: &mut RingConsumer, sys: &mut SystemRing, cqe: Cqe) -> bool {
    for _ in 0..MAX_CQE_PUSH_RETRIES {
        if peer.push_cqe(cqe).is_ok() {
            return true;
        }
        peer.flush_cq();
        let _ = sys.yield_now();
    }
    false
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_proc_program<IO: ProcIo>(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    elf_bytes: &[u8],
    args: &[&str],
    escrow_reqs: &[EscrowGrantReq],
    quota_cap: CapId,
    tier: TrustTier,
    interactive: bool,
    io: &mut IO,
) -> Result<ProcRunResult, i64> {
    let default_caps = if tier == TrustTier::System {
        ProcCaps::ALL_SYSTEM
    } else {
        ProcCaps::ALL_USER
    };
    run_proc_program_with_props(
        sys,
        next_ud,
        elf_bytes,
        args,
        &[],
        escrow_reqs,
        quota_cap,
        tier,
        interactive,
        default_caps,
        io,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_proc_program_with_props<IO: ProcIo>(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    elf_bytes: &[u8],
    args: &[&str],
    props: &[LaunchProp<'_>],
    escrow_reqs: &[EscrowGrantReq],
    quota_cap: CapId,
    tier: TrustTier,
    interactive: bool,
    caps: ProcCaps,
    io: &mut IO,
) -> Result<ProcRunResult, i64> {
    run_proc_program_on_channel(
        sys,
        next_ud,
        elf_bytes,
        args,
        props,
        escrow_reqs,
        quota_cap,
        tier,
        interactive,
        caps,
        EXEC_RING_VA,
        io,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_proc_program_on_channel<IO: ProcIo>(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    elf_bytes: &[u8],
    args: &[&str],
    props: &[LaunchProp<'_>],
    escrow_reqs: &[EscrowGrantReq],
    quota_cap: CapId,
    tier: TrustTier,
    interactive: bool,
    caps: ProcCaps,
    ring_va: u64,
    io: &mut IO,
) -> Result<ProcRunResult, i64> {
    let (mut peer_cons, mut slab, db_cap, endpoint_cap, _ep_id) =
        create_consumer_ring(sys, next_ud, ring_va)?;

    let cleanup_ring_and_ep =
        |sys: &mut SystemRing, next_ud: &mut u64, db_cap: CapId, grants: &[LaunchGrant]| {
            for g in grants {
                let _ = sys.submit_sync(Sqe {
                    opcode: opcode::OP_CAP_CANCEL_GRANT,
                    cap_or_grant: g.grant_id,
                    user_data: bump_ud(next_ud),
                    ..Sqe::default()
                });
            }
            let _ = sys.submit_sync(sqe_cap_revoke(
                endpoint_cap,
                sqe_flags::FORCE_CASCADE,
                bump_ud(next_ud),
            ));
            let _ = sys.submit_sync(sqe_cap_revoke(
                db_cap,
                sqe_flags::FORCE_CASCADE,
                bump_ud(next_ud),
            ));
            unmap_peer_ring(sys, next_ud, ring_va);
        };

    // Pre-stage any capability escrow grants on endpoint_cap before starting the child.
    let mut staged_grants: Vec<LaunchGrant> = Vec::with_capacity(escrow_reqs.len());
    for req in escrow_reqs {
        match submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_CAP_SEND,
                cap_or_grant: endpoint_cap.raw(),
                user_data: bump_ud(next_ud),
                args: [req.src_cap.raw() as u64, req.rights as u64, req.seq_token, 0],
                ..Sqe::default()
            },
        ) {
            Ok(cqe) => staged_grants.push(LaunchGrant {
                tag: req.tag,
                grant_id: cqe.result as u32,
                seq_token: req.seq_token,
            }),
            Err(e) => {
                cleanup_ring_and_ep(sys, next_ud, db_cap, &staged_grants);
                return Err(e);
            }
        }
    }

    // Encode LaunchBlock (args, flags, grants, typed props + supervisor-attested CAIRN_CAPS)
    // into shared BufferSlab slot 15. Strip any caller-supplied `CAIRN_CAPS` to prevent spoofing.
    let caps_summary = caps.format_summary();
    let mut base_props: Vec<LaunchProp<'_>> = Vec::with_capacity(props.len() + 2);
    for p in props {
        if p.key != "CAIRN_CAPS" {
            base_props.push(*p);
        }
    }
    for g in &staged_grants {
        if g.tag == 0x5054_5900 {
            base_props.push(LaunchProp {
                key: "PTY_GRANT_ID",
                value: LaunchPropValue::Int(g.grant_id as i64),
            });
        } else if g.tag == 0x4155_4449 {
            base_props.push(LaunchProp {
                key: "AUDIO_GRANT_ID",
                value: LaunchPropValue::Int(g.grant_id as i64),
            });
        }
    }
    base_props.push(LaunchProp {
        key: "CAIRN_CAPS",
        value: LaunchPropValue::Str(caps_summary.as_str()),
    });

    let launch_flags = if interactive {
        LAUNCH_FLAG_INTERACTIVE
    } else {
        0
    };
    let encode_res = match slab.slot_slice_mut(LAUNCH_SLAB_SLOT_IDX, 0, slab.slot_size()) {
        Some(dst) => {
            encode_launch_block_with_props(dst, launch_flags, args, &staged_grants, &base_props)
        }
        None => Err(errno::ERR_INVAL),
    };
    if let Err(e) = encode_res {
        cleanup_ring_and_ep(sys, next_ud, db_cap, &staged_grants);
        return Err(e);
    }

    // Only attach a direct 32 KiB `net-svc` client ring when this child holds `ProcCaps::NET`.
    let direct_net = if caps.contains(ProcCaps::NET) {
        io.attach_direct_net_client(sys, next_ud)
    } else {
        None
    };

    // Split dedicated child quota (scaled proportionally to system RAM) and spawn the child as IPC_PRODUCER.
    // When `quota_cap == CapId::INVALID`, the kernel auto-allocates a collision-free CSpace slot.
    let child_quota_bytes = effective_child_quota(sys, next_ud);
    let actual_quota_cap = match submit_checked(
        sys,
        sqe_quota_split(
            CapId::SELF_QUOTA,
            child_quota_bytes,
            quota_cap,
            bump_ud(next_ud),
        ),
    ) {
        Ok(cqe) => {
            if quota_cap == CapId::INVALID {
                CapId(cqe.result as u32)
            } else {
                quota_cap
            }
        }
        Err(e) => {
            if let Some((net_ep_cap, net_slot)) = direct_net {
                io.detach_direct_net_client(sys, net_slot);
                let _ = sys.submit_sync(sqe_cap_revoke(
                    net_ep_cap,
                    sqe_flags::FORCE_CASCADE,
                    bump_ud(next_ud),
                ));
            }
            cleanup_ring_and_ep(sys, next_ud, db_cap, &staged_grants);
            return Err(e);
        }
    };
    let quota_cap = actual_quota_cap;

    let cfg = SpawnConfig {
        quota_cap,
        trust_tier: tier,
        endpoint_cap,
        role: spawn_role::IPC_PRODUCER,
        loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
    };
    let prog_debug_name = io.prog_name().or_else(|| args.first().copied());
    let (dom_cap, dom_id) = match spawn_elf_from_bytes_with_hook(
        sys,
        elf_bytes,
        cfg,
        next_ud,
        |sys, next_ud, child_dom_cap| {
            if let Some(name) = prog_debug_name {
                set_domain_debug_name(sys, next_ud, child_dom_cap, name);
            }
            if let Some((net_ep_cap, _)) = direct_net {
                if let Ok(cqe) = submit_checked(
                    sys,
                    Sqe {
                        opcode: opcode::OP_RING_CREATE,
                        flags: sqe_flags::RING_CREATE_RESET | sqe_flags::RING_CREATE_TARGET_CHILD,
                        cap_or_grant: net_ep_cap.raw(),
                        user_data: bump_ud(next_ud),
                        args: [
                            NET_CLIENT_CHILD_VA,
                            1, // is_producer
                            child_dom_cap.raw() as u64,
                            NET_CLIENT_SLAB_SLOT_SIZE as u64,
                        ],
                        ..Sqe::default()
                    },
                ) {
                    let child_db_cap = cqe.result as i64;
                    let slab_slot = (cqe.aux32 & 0xFFFF) as i64;
                    let slab_gen = (cqe.aux32 >> 16) as i64;
                    let slot_size = (cqe.aux64 >> 32) as i64;
                    let ring_len = (cqe.aux64 & 0xFFFF_FFFF) as i64;
                    let mut full_props: Vec<LaunchProp<'_>> =
                        Vec::with_capacity(base_props.len() + 6);
                    full_props.extend_from_slice(&base_props);
                    full_props.push(LaunchProp {
                        key: "NET_PROD_VA",
                        value: LaunchPropValue::Int(NET_CLIENT_CHILD_VA as i64),
                    });
                    full_props.push(LaunchProp {
                        key: "NET_SLAB_SLOT",
                        value: LaunchPropValue::Int(slab_slot),
                    });
                    full_props.push(LaunchProp {
                        key: "NET_SLAB_GEN",
                        value: LaunchPropValue::Int(slab_gen),
                    });
                    full_props.push(LaunchProp {
                        key: "NET_SLAB_SLOT_SIZE",
                        value: LaunchPropValue::Int(slot_size),
                    });
                    full_props.push(LaunchProp {
                        key: "NET_RING_LEN",
                        value: LaunchPropValue::Int(ring_len),
                    });
                    full_props.push(LaunchProp {
                        key: "NET_DB_CAP",
                        value: LaunchPropValue::Int(child_db_cap),
                    });
                    if let Some(dst) =
                        slab.slot_slice_mut(LAUNCH_SLAB_SLOT_IDX, 0, slab.slot_size())
                    {
                        let _ = encode_launch_block_with_props(
                            dst,
                            launch_flags,
                            args,
                            &staged_grants,
                            &full_props,
                        );
                    }
                }
            }
            Ok(())
        },
    ) {
        Ok(v) => v,
        Err(e) => {
            if let Some((net_ep_cap, net_slot)) = direct_net {
                io.detach_direct_net_client(sys, net_slot);
                let _ = sys.submit_sync(sqe_cap_revoke(
                    net_ep_cap,
                    sqe_flags::FORCE_CASCADE,
                    bump_ud(next_ud),
                ));
            }
            let _ = sys.submit_sync(sqe_cap_revoke(
                quota_cap,
                sqe_flags::FORCE_CASCADE,
                bump_ud(next_ud),
            ));
            cleanup_ring_and_ep(sys, next_ud, db_cap, &staged_grants);
            return Err(e);
        }
    };

    let mut inflight = InflightSlotSet::new();
    let mut exit_code: i64 = 0;
    let mut faulted = false;
    let mut fault_pc: u64 = 0;
    let mut fault_far: u64 = 0;
    let mut fault_lr: u64 = 0;
    let mut load_bias: u64 = 0;
    let mut extra_net_slots: Vec<(CapId, u32)> = Vec::new();
    let mut async_ipc = AsyncIpcTable::new();
    let mut timed_out = false;
    let mut used_proc_ipc = false;
    let mut idle_iters: usize = 0;
    let mut loop_iters: usize = 0;
    let start_ns = monotonic_ns(sys, next_ud);
    let mut last_stdin_ns = if interactive { start_ns } else { 0 };
    let mut interrupt_sent_ns: Option<u64> = None;
    let mut interrupt_seq: u32 = 0;
    let mut parked_tick = false;
    let expected_slab_slot = slab.slab_slot();
    let expected_slab_gen = slab.slab_gen();

    let mut drain_peer_sq = |peer_cons: &mut RingConsumer,
                             slab: &mut SlabView,
                             sys: &mut SystemRing,
                             next_ud: &mut u64,
                             io: &mut IO,
                             async_ipc: &mut AsyncIpcTable,
                             exit_code: &mut i64,
                             used_proc_ipc: &mut bool,
                             saw_stdin_read: &mut bool|
     -> (bool, bool, bool) {
        peer_cons.clear_notify_on_empty();
        let mut handled = false;
        let mut exited = false;
        let mut stalled = false;
        let mut batch = 0usize;

        while batch < MAX_PROC_SQE_BATCH
            && let Some(sqe) = peer_cons.pop_sqe()
        {
            batch += 1;
            handled = true;
            *used_proc_ipc = true;
            if sqe.opcode == proc_op::READ_STDIN {
                *saw_stdin_read = true;
            }
            let (reply_opt, sqe_exited) = if sqe.opcode == proc_op::PROC_SPAWN_IPC {
                let rep = async_ipc.handle_spawn(
                    sqe,
                    dom_cap,
                    dom_id,
                    slab,
                    &mut inflight,
                    expected_slab_slot,
                    expected_slab_gen,
                    caps,
                    sys,
                    next_ud,
                    io,
                );
                (Some(rep), false)
            } else if sqe.opcode == proc_op::PROC_WAIT_IPC {
                let rep = async_ipc.handle_wait(sqe, sys, next_ud);
                (rep, false)
            } else if sqe.opcode == proc_op::NET_OPEN_CHANNEL {
                let target_va = sqe.args[0];
                let rep = if !caps.contains(ProcCaps::NET) {
                    io.on_cap_denied(sys, next_ud, sqe.opcode, ProcCaps::NET);
                    Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
                } else if target_va == 0
                    || (target_va & ((cairn_abi::PAGE_SIZE as u64) - 1)) != 0
                {
                    Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                } else if let Some((net_ep_cap, net_slot)) =
                    io.attach_direct_net_client(sys, next_ud)
                {
                    match submit_checked(
                        sys,
                        Sqe {
                            opcode: opcode::OP_RING_CREATE,
                            flags: sqe_flags::RING_CREATE_RESET
                                | sqe_flags::RING_CREATE_TARGET_CHILD,
                            cap_or_grant: net_ep_cap.raw(),
                            user_data: bump_ud(next_ud),
                            args: [
                                target_va,
                                1, // is_producer
                                dom_cap.raw() as u64,
                                NET_CLIENT_SLAB_SLOT_SIZE as u64,
                            ],
                            ..Sqe::default()
                        },
                    ) {
                        Ok(cqe) => {
                            extra_net_slots.push((net_ep_cap, net_slot));
                            Cqe {
                                user_data: sqe.user_data,
                                result: cqe.result,
                                flags: 0,
                                aux32: cqe.aux32,
                                aux64: cqe.aux64,
                            }
                        }
                        Err(e) => {
                            io.detach_direct_net_client(sys, net_slot);
                            let _ = sys.submit_sync(sqe_cap_revoke(
                                net_ep_cap,
                                sqe_flags::FORCE_CASCADE,
                                bump_ud(next_ud),
                            ));
                            Cqe::simple(sqe.user_data, e, 0)
                        }
                    }
                } else {
                    Cqe::simple(sqe.user_data, errno::ERR_BUSY, 0)
                };
                (Some(rep), false)
            } else {
                let (rep, ex) = dispatch_proc_sqe(
                    sqe,
                    slab,
                    &mut inflight,
                    expected_slab_slot,
                    expected_slab_gen,
                    interactive,
                    caps,
                    sys,
                    next_ud,
                    io,
                    exit_code,
                );
                (Some(rep), ex)
            };
            if sqe_exited {
                exited = true;
            }
            if let Some(reply) = reply_opt
                && !push_proc_cqe(peer_cons, sys, reply)
            {
                stalled = true;
                break;
            }
            if exited {
                break;
            }
        }

        if handled {
            peer_cons.commit_sq();
            let needs_notify = peer_cons.flush_cq_needs_notify();
            if needs_notify && db_cap != CapId::INVALID {
                let db_ud = bump_ud(next_ud);
                if sys.push_doorbell_ring(db_cap, db_ud).is_ok() {
                    let _ = sys.submit();
                    let _ = sys.drain_cq(|_| {});
                }
            }
        }

        (handled, exited, stalled)
    };

    loop {
        loop_iters = loop_iters.wrapping_add(1);
        let mut saw_stdin_read = false;
        let (mut handled, exited, stalled) = drain_peer_sq(
            &mut peer_cons,
            &mut slab,
            sys,
            next_ud,
            io,
            &mut async_ipc,
            &mut exit_code,
            &mut used_proc_ipc,
            &mut saw_stdin_read,
        );
        if stalled {
            exit_code = -1;
            faulted = true;
            break;
        }
        if exited {
            break;
        }
        if async_ipc.has_live_children() {
            let (child_work, wait_cqe) = async_ipc.poll_all(sys, next_ud, io);
            if child_work {
                handled = true;
            }
            if let Some(reply) = wait_cqe {
                if !push_proc_cqe(&mut peer_cons, sys, reply) {
                    exit_code = -1;
                    faulted = true;
                    break;
                }
                if peer_cons.flush_cq_needs_notify() && db_cap != CapId::INVALID {
                    let db_ud = bump_ud(next_ud);
                    if sys.push_doorbell_ring(db_cap, db_ud).is_ok() {
                        let _ = sys.submit();
                        let _ = sys.drain_cq(|_| {});
                    }
                }
                handled = true;
            }
        }
        if saw_stdin_read {
            last_stdin_ns = monotonic_ns(sys, next_ud);
        }

        // Check for `Ctrl+C` (0x03) and graceful-interrupt escalation:
        // - First `Ctrl+C` (when non-interactive or interactive child hasn't polled `READ_STDIN`
        //   within `CTRL_C_STDIN_GRACE_NS`): post `LifecycleEvent::Interrupt` into slot 15's
        //   `LifecycleMailbox` and ring the child's `Doorbell` so cooperative apps drain cleanly.
        // - Second `Ctrl+C` OR grace timeout (1500 ms unacked / 3000 ms acked `Draining`):
        //   escalate to hard-kill via `OP_CAP_REVOKE(dom_cap, FORCE_CASCADE)` with `EXIT_INTERRUPTED`.
        if (loop_iters & 255) == 0
            || parked_tick
            || (interrupt_sent_ns.is_some() && (loop_iters & 31) == 0)
        {
            parked_tick = false;
            if let Some(sent_ns) = interrupt_sent_ns {
                if io.poll_ctrl_c(sys, next_ud) {
                    exit_code = EXIT_INTERRUPTED;
                    io.write_interrupt_notice(sys, next_ud);
                    break;
                }
                let grace_ns = match lifecycle_mailbox_from_slab(&slab) {
                    Some(mb)
                        if mb.is_acked(interrupt_seq)
                            && matches!(
                                mb.state(),
                                LifecycleState::Draining | LifecycleState::ReadyToExit
                            ) =>
                    {
                        INTERRUPT_DRAIN_GRACE_NS
                    }
                    _ => INTERRUPT_UNACKED_GRACE_NS,
                };
                if monotonic_ns(sys, next_ud).saturating_sub(sent_ns) >= grace_ns {
                    exit_code = EXIT_INTERRUPTED;
                    break;
                }
            } else {
                let allow_preempt = !interactive
                    || monotonic_ns(sys, next_ud).saturating_sub(last_stdin_ns)
                        >= CTRL_C_STDIN_GRACE_NS;
                if allow_preempt && io.poll_ctrl_c(sys, next_ud) {
                    io.write_interrupt_notice(sys, next_ud);
                    if let Some(mb) = lifecycle_mailbox_from_slab(&slab) {
                        interrupt_seq = mb.post(LifecycleEvent::Interrupt);
                        if db_cap != CapId::INVALID {
                            let db_ud = bump_ud(next_ud);
                            if sys.push_doorbell_ring(db_cap, db_ud).is_ok() {
                                let _ = sys.submit();
                                let _ = sys.drain_cq(|_| {});
                            }
                        }
                        interrupt_sent_ns = Some(monotonic_ns(sys, next_ud));
                    } else {
                        exit_code = EXIT_INTERRUPTED;
                        break;
                    }
                }
            }
        }

        if handled {
            idle_iters = 0;
            continue;
        }

        idle_iters += 1;
        let _ = sys.drain_cq(|_| {});

        // Periodically inspect the child domain to detect faults, clean exits,
        // and completion-marker probes without blocking interactive I/O.
        if (idle_iters & 15) == 0 {
            if let Ok(info) = submit_checked(sys, sqe_inspect_domain(dom_cap, bump_ud(next_ud))) {
                let mut done = false;
                if info.result == domain_state::FAULTED {
                    exit_code = -1;
                    faulted = true;
                    let fault_snap = capture_domain_fault_snapshot(sys, next_ud, dom_cap);
                    fault_pc = fault_snap.pc;
                    fault_far = fault_snap.far;
                    fault_lr = fault_snap.lr;
                    let runtime_entry =
                        inspect_domain_field(sys, next_ud, dom_cap, INSPECT_QUERY_ENTRY_VA);
                    load_bias = compute_load_bias(elf_bytes, runtime_entry);
                    let symbols = resolve_crash_symbols(elf_bytes, load_bias, &fault_snap);
                    let flight_tail = capture_domain_flight_tail(sys, next_ud, dom_cap);
                    io.on_domain_fault(
                        sys,
                        next_ud,
                        dom_cap,
                        dom_id,
                        &fault_snap,
                        load_bias,
                        &symbols,
                        &flight_tail,
                    );
                    done = true;
                } else if info.result == domain_state::EXITED {
                    exit_code = 0;
                    done = true;
                } else {
                    let marker = info.aux64;
                    if (marker & FAIL_MARKER_MASK) == FAIL_MARKER_PREFIX {
                        let mut code = (marker & 0xFFFF) as i64;
                        if code == 0 {
                            code = 1;
                        }
                        exit_code = code;
                        done = true;
                    } else if (marker & SUCCESS_MARKER_MASK) == SUCCESS_MARKER_PREFIX {
                        exit_code = 0;
                        done = true;
                    }
                }
                if done {
                    // Drain any final buffered stdout/exit SQE before tearing down.
                    let mut final_stdin = false;
                    let _ = drain_peer_sq(
                        &mut peer_cons,
                        &mut slab,
                        sys,
                        next_ud,
                        io,
                        &mut async_ipc,
                        &mut exit_code,
                        &mut used_proc_ipc,
                        &mut final_stdin,
                    );
                    break;
                }
            }
        }

        if !interactive
            && (idle_iters >= MAX_IPC_POLL_ITERS
                || monotonic_ns(sys, next_ud).saturating_sub(start_ns) >= NON_INTERACTIVE_TIMEOUT_NS)
        {
            if monotonic_ns(sys, next_ud).saturating_sub(start_ns) >= NON_INTERACTIVE_TIMEOUT_NS {
                exit_code = -2;
                timed_out = true;
                break;
            }
            idle_iters = 64;
        }

        if used_proc_ipc && idle_iters < 32 {
            core::hint::spin_loop();
        } else if idle_iters >= 64 {
            // Child is quiet on `proc`: park cleanly via tickless `sys.wait(1, deadline)` so
            // `init` frees its CPU core while waking instantly on any child `proc` doorbell
            // (`WRITE_STDOUT`/`EXIT`) or every 2 ms (non-interactive) / 5 ms (interactive)
            // for `Ctrl+C` / fault inspection.
            if peer_cons.arm_notify_and_check_empty() {
                let _ = sys.drain_cq(|_| {});
                let poll_step_ns = if interactive { 5_000_000 } else { 2_000_000 };
                let deadline = monotonic_ns(sys, next_ud).saturating_add(poll_step_ns);
                let _ = sys.wait(1, deadline);
                let _ = sys.drain_cq(|_| {});
                peer_cons.clear_notify_on_empty();
                parked_tick = true;
            }
        } else {
            let _ = sys.yield_now();
        }
    }

    // Flush any buffered/staged store write if the child exited cleanly without `proc_op::EXIT`.
    if !faulted && !timed_out {
        let _ = io.flush_pending_store_put(sys, next_ud);
    }

    // Clean teardown: tear down any remaining async IPC children, detach net-svc slots, revoke resources.
    async_ipc.teardown_all(sys, next_ud);
    if let Some((net_ep_cap, net_slot)) = direct_net {
        io.detach_direct_net_client(sys, net_slot);
        let _ = sys.submit_sync(sqe_cap_revoke(
            net_ep_cap,
            sqe_flags::FORCE_CASCADE,
            bump_ud(next_ud),
        ));
    }
    for (net_ep_cap, net_slot) in extra_net_slots {
        io.detach_direct_net_client(sys, net_slot);
        let _ = sys.submit_sync(sqe_cap_revoke(
            net_ep_cap,
            sqe_flags::FORCE_CASCADE,
            bump_ud(next_ud),
        ));
    }
    let _ = sys.submit_sync(sqe_cap_revoke(
        dom_cap,
        sqe_flags::FORCE_CASCADE,
        bump_ud(next_ud),
    ));
    let _ = sys.submit_sync(sqe_cap_revoke(
        db_cap,
        sqe_flags::FORCE_CASCADE,
        bump_ud(next_ud),
    ));
    let _ = sys.submit_sync(sqe_cap_revoke(
        endpoint_cap,
        sqe_flags::FORCE_CASCADE,
        bump_ud(next_ud),
    ));
    let _ = sys.submit_sync(sqe_cap_revoke(
        quota_cap,
        sqe_flags::FORCE_CASCADE,
        bump_ud(next_ud),
    ));
    unmap_peer_ring(sys, next_ud, ring_va);

    Ok(ProcRunResult {
        exit_code,
        faulted,
        timed_out,
        used_proc_ipc,
        domain_id: dom_id,
        fault_pc,
        fault_far,
        fault_lr,
        load_bias,
    })
}
