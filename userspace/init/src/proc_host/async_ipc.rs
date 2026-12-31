//! Concurrent parent<->child IPC domain supervision (`proc_op::PROC_SPAWN_IPC` / `PROC_WAIT_IPC`).
//!
//! Implements Cairn-style process spawning without ambient `fork()` or POSIX pipes:
//! `init` allocates a fresh kernel `CapEndpoint`, spawns the child ELF concurrently on its
//! own `cairn.proc.v1` channel, maps the zero-copy SPSC consumer ring + shared `BufferSlab`
//! + `Doorbell` into the child (`IPC_*` LaunchBlock properties), and maps the producer side
//! directly into the parent at `parent_ring_va`. Data messages flow directly between parent
//! and child with zero supervisor involvement; `init` only multiplexes child stdout/exit
//! and enforces monotonic capability attenuation and clean teardown.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use cairn_rt::{InflightSlotSet, RingConsumer};
use cairn_std::{DEFAULT_LOADER_SCRATCH_VA, SpawnConfig, spawn_elf_from_bytes_with_hook};
use cairn_svc::proc::{
    IPC_CHANNEL_DEFAULT_VA, PROC_WAIT_FLAG_KILL, PROC_WAIT_FLAG_NONBLOCK, ProcSpawnIpcReply,
    decode_proc_spawn_arg, decode_proc_spawn_env_count, decode_proc_spawn_env_pair,
    decode_proc_spawn_header,
};
use cairn_svc::{
    LAUNCH_MAX_ARGS, LAUNCH_SLAB_SLOT_IDX, LaunchProp, LaunchPropValue, WireReader,
    encode_launch_block_with_props,
};
use cairn_test::{
    CapId, Cqe, PAGE_SIZE, SlabView, Sqe, SystemRing, TrustTier, domain_state, errno, opcode,
    spawn_role, sqe_cap_revoke, sqe_flags, sqe_inspect_domain, sqe_quota_split,
};

use super::dispatch::dispatch_proc_sqe;
use super::io_trait::{ProcCaps, ProcIo, ProcStoreObj};
use super::runner::{MAX_PROC_SQE_BATCH, effective_child_quota, push_proc_cqe};
use super::sub_io::{cached_initrd_archive, find_initrd_elf};
use crate::sh_host::{eval_program_policy, lookup_archive_policy_tags};
use crate::supervisor::{create_consumer_ring, unmap_peer_ring};
use crate::{
    FAIL_MARKER_MASK, FAIL_MARKER_PREFIX, SUCCESS_MARKER_MASK, SUCCESS_MARKER_PREFIX, bump_ud,
    submit_checked,
};

const MAX_ASYNC_IPC_CHILDREN: usize = 4;
const MAX_SPAWN_ENV: usize = 64;
const ASYNC_IPC_PROC_RING_VA_BASE: u64 = 0x0000_0000_0E90_0000;
const ASYNC_IPC_PROC_RING_VA_STRIDE: u64 = 0x0010_0000;

struct AsyncIpcChild {
    dom_cap: CapId,
    quota_cap: CapId,
    proc_ep_cap: CapId,
    proc_db_cap: CapId,
    proc_ring_va: u64,
    peer_cons: RingConsumer,
    slab: SlabView,
    expected_slab_slot: u16,
    expected_slab_gen: u16,
    inflight: InflightSlotSet,
    ipc_ep_cap: CapId,
    caps: ProcCaps,
    exited: bool,
    exit_code: i64,
    faulted: bool,
    domain_torn_down: bool,
}

impl AsyncIpcChild {
    fn teardown_domain_resources(&mut self, sys: &mut SystemRing, next_ud: &mut u64) {
        if self.domain_torn_down {
            return;
        }
        self.domain_torn_down = true;
        let _ = sys.submit_sync(sqe_cap_revoke(
            self.dom_cap,
            sqe_flags::FORCE_CASCADE,
            bump_ud(next_ud),
        ));
        let _ = sys.submit_sync(sqe_cap_revoke(
            self.proc_db_cap,
            sqe_flags::FORCE_CASCADE,
            bump_ud(next_ud),
        ));
        let _ = sys.submit_sync(sqe_cap_revoke(
            self.proc_ep_cap,
            sqe_flags::FORCE_CASCADE,
            bump_ud(next_ud),
        ));
        let _ = sys.submit_sync(sqe_cap_revoke(
            self.quota_cap,
            sqe_flags::FORCE_CASCADE,
            bump_ud(next_ud),
        ));
        unmap_peer_ring(sys, next_ud, self.proc_ring_va);
    }

    fn teardown_all(mut self, sys: &mut SystemRing, next_ud: &mut u64) {
        self.teardown_domain_resources(sys, next_ud);
        let _ = sys.submit_sync(sqe_cap_revoke(
            self.ipc_ep_cap,
            sqe_flags::FORCE_CASCADE,
            bump_ud(next_ud),
        ));
    }
}

/// Per-parent table tracking up to [`MAX_ASYNC_IPC_CHILDREN`] concurrent IPC child domains.
pub(super) struct AsyncIpcTable {
    slots: [Option<AsyncIpcChild>; MAX_ASYNC_IPC_CHILDREN],
    pending_wait: Option<(u64, usize)>,
    poll_ticks: u32,
}

impl AsyncIpcTable {
    pub(super) const fn new() -> Self {
        Self {
            slots: [None, None, None, None],
            pending_wait: None,
            poll_ticks: 0,
        }
    }

    #[inline]
    pub(super) fn has_live_children(&self) -> bool {
        self.slots
            .iter()
            .any(|s| s.as_ref().is_some_and(|c| !c.exited))
    }

    /// Handles `proc_op::PROC_SPAWN_IPC`, spawning a concurrent child domain and mapping
    /// both ends of a fresh zero-copy SPSC IPC ring + `BufferSlab` + `Doorbell`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_spawn<IO: ProcIo>(
        &mut self,
        sqe: Sqe,
        parent_dom_cap: CapId,
        parent_dom_id: u32,
        parent_slab: &mut SlabView,
        parent_inflight: &mut InflightSlotSet,
        expected_slab_slot: u16,
        expected_slab_gen: u16,
        parent_caps: ProcCaps,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        io: &mut IO,
    ) -> Cqe {
        let parent_ring_va = sqe.args[0];
        let dst_slot = sqe.args[1] as u32;
        if !parent_caps.contains(ProcCaps::PROC_SPAWN) {
            io.on_cap_denied(sys, next_ud, sqe.opcode, ProcCaps::PROC_SPAWN);
            return Cqe::simple(sqe.user_data, errno::ERR_PERM, 0);
        }
        if parent_ring_va == 0
            || (parent_ring_va & ((PAGE_SIZE as u64) - 1)) != 0
            || sqe.slab_slot != expected_slab_slot
            || sqe.slab_gen != expected_slab_gen
            || parent_slab
                .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                .is_none()
            || parent_slab
                .validate_range(dst_slot, 0, ProcSpawnIpcReply::WIRE_LEN as u32)
                .is_none()
        {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }
        if !parent_inflight.acquire(sqe.slot_idx) {
            return Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0);
        }
        if dst_slot != sqe.slot_idx && !parent_inflight.acquire(dst_slot) {
            let _ = parent_inflight.release(sqe.slot_idx);
            return Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0);
        }

        let reply = self.spawn_inner(
            sqe,
            parent_ring_va,
            dst_slot,
            parent_dom_cap,
            parent_dom_id,
            parent_slab,
            expected_slab_slot,
            expected_slab_gen,
            parent_caps,
            sys,
            next_ud,
            io,
        );

        if dst_slot != sqe.slot_idx {
            let _ = parent_inflight.release(dst_slot);
        }
        let _ = parent_inflight.release(sqe.slot_idx);
        reply
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_inner<IO: ProcIo>(
        &mut self,
        sqe: Sqe,
        parent_ring_va: u64,
        dst_slot: u32,
        parent_dom_cap: CapId,
        parent_dom_id: u32,
        parent_slab: &mut SlabView,
        expected_slab_slot: u16,
        expected_slab_gen: u16,
        parent_caps: ProcCaps,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        io: &mut IO,
    ) -> Cqe {
        let Some(slot_idx) = self.slots.iter().position(|s| s.is_none()) else {
            return Cqe::simple(sqe.user_data, errno::ERR_BUSY, 0);
        };

        let parsed = parent_slab
            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
            .and_then(|req| {
                let mut r = WireReader::new(req);
                let (name, argc) = decode_proc_spawn_header(&mut r)?;
                if (argc as usize) > LAUNCH_MAX_ARGS {
                    return None;
                }
                let mut arg_list = Vec::with_capacity(argc as usize);
                for _ in 0..argc {
                    arg_list.push(String::from(decode_proc_spawn_arg(&mut r)?));
                }
                let envc = decode_proc_spawn_env_count(&mut r)?;
                if (envc as usize) > MAX_SPAWN_ENV {
                    return None;
                }
                let mut env_list = Vec::with_capacity(envc as usize);
                for _ in 0..envc {
                    let (k, v) = decode_proc_spawn_env_pair(&mut r)?;
                    env_list.push((String::from(k), String::from(v)));
                }
                Some((String::from(name), arg_list, env_list))
            });
        let Some((name, args, env)) = parsed else {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        };

        let stem = name.strip_suffix(".elf").unwrap_or(name.as_str());
        if stem.is_empty() {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }

        let owned_elf: Vec<u8>;
        let (elf_slice, meta_tags, trusted_sys, trusted_pkg): (
            &[u8],
            Vec<(String, String)>,
            bool,
            bool,
        ) = if let Some(arch) = cached_initrd_archive(sys, next_ud)
            && let Some(bytes) = find_initrd_elf(arch, &name)
        {
            let tags = lookup_archive_policy_tags(arch, stem);
            (bytes, tags, true, false)
        } else {
            let scoped_filter = format!("kind=bin name={stem}");
            let has_owner = |o: &ProcStoreObj, want: &str| {
                o.tags.iter().any(|(k, v)| k == "owner" && v == want)
            };
            let matched = io
                .store_query(sys, next_ud, Some(&scoped_filter))
                .ok()
                .and_then(|objs| {
                    if let Some(o) = objs.iter().find(|o| o.sealed && has_owner(o, "sys")) {
                        Some((o.name.clone(), o.tags.clone(), true, false))
                    } else if let Some(o) = objs.iter().find(|o| o.sealed && has_owner(o, "stone")) {
                        Some((o.name.clone(), o.tags.clone(), false, true))
                    } else {
                        objs.first()
                            .map(|o| (o.name.clone(), o.tags.clone(), false, false))
                    }
                });
            let Some((obj_name, tags, t_sys, t_pkg)) = matched else {
                return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
            };
            let Some(b) = io
                .store_get(sys, next_ud, &obj_name)
                .ok()
                .filter(|b| b.starts_with(b"\x7fELF"))
            else {
                return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
            };
            owned_elf = b;
            (&owned_elf, tags, t_sys, t_pkg)
        };

        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let child_caps = eval_program_policy(&meta_tags, trusted_sys, trusted_pkg, &arg_refs)
            .caps
            .intersection(parent_caps)
            .without(ProcCaps::PROC_SPAWN | ProcCaps::SYS_INSPECT);
        let caps_summary = child_caps.format_summary();

        // 1. Allocate a fresh CapEndpoint for the direct parent<->child SPSC IPC ring.
        let ipc_ep_cap = match submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_ENDPOINT_CREATE,
                user_data: bump_ud(next_ud),
                ..Sqe::default()
            },
        ) {
            Ok(cqe) => CapId(cqe.result as u32),
            Err(e) => return Cqe::simple(sqe.user_data, e, 0),
        };

        // 2. Create the child's supervisor `cairn.proc.v1` consumer ring.
        let proc_ring_va =
            ASYNC_IPC_PROC_RING_VA_BASE + (slot_idx as u64) * ASYNC_IPC_PROC_RING_VA_STRIDE;
        let (peer_cons, mut child_slab, proc_db_cap, proc_ep_cap, _) =
            match create_consumer_ring(sys, next_ud, proc_ring_va) {
                Ok(v) => v,
                Err(e) => {
                    let _ = sys.submit_sync(sqe_cap_revoke(
                        ipc_ep_cap,
                        sqe_flags::FORCE_CASCADE,
                        bump_ud(next_ud),
                    ));
                    return Cqe::simple(sqe.user_data, e, 0);
                }
            };

        // 3. Split a dedicated child memory quota (auto-allocated CSpace slot).
        let child_quota_bytes = effective_child_quota(sys, next_ud);
        let quota_cap = match submit_checked(
            sys,
            sqe_quota_split(
                CapId::SELF_QUOTA,
                child_quota_bytes,
                CapId::INVALID,
                bump_ud(next_ud),
            ),
        ) {
            Ok(cqe) => CapId(cqe.result as u32),
            Err(e) => {
                let _ = sys.submit_sync(sqe_cap_revoke(
                    proc_db_cap,
                    sqe_flags::FORCE_CASCADE,
                    bump_ud(next_ud),
                ));
                let _ = sys.submit_sync(sqe_cap_revoke(
                    proc_ep_cap,
                    sqe_flags::FORCE_CASCADE,
                    bump_ud(next_ud),
                ));
                unmap_peer_ring(sys, next_ud, proc_ring_va);
                let _ = sys.submit_sync(sqe_cap_revoke(
                    ipc_ep_cap,
                    sqe_flags::FORCE_CASCADE,
                    bump_ud(next_ud),
                ));
                return Cqe::simple(sqe.user_data, e, 0);
            }
        };

        // 4. Spawn child domain and map the CONSUMER side of `ipc_ep_cap` before its VCore starts.
        let cfg = SpawnConfig {
            quota_cap,
            trust_tier: TrustTier::User,
            endpoint_cap: proc_ep_cap,
            role: spawn_role::IPC_PRODUCER,
            loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
        };
        let (dom_cap, dom_id) = match spawn_elf_from_bytes_with_hook(
            sys,
            elf_slice,
            cfg,
            next_ud,
            |sys, next_ud, child_dom_cap| {
                super::runner::set_domain_debug_name(sys, next_ud, child_dom_cap, &name);
                let ipc_cqe = submit_checked(
                    sys,
                    Sqe {
                        opcode: opcode::OP_RING_CREATE,
                        flags: sqe_flags::RING_CREATE_RESET | sqe_flags::RING_CREATE_TARGET_CHILD,
                        cap_or_grant: ipc_ep_cap.raw(),
                        user_data: bump_ud(next_ud),
                        args: [
                            IPC_CHANNEL_DEFAULT_VA,
                            0, // is_producer = 0 (consumer)
                            child_dom_cap.raw() as u64,
                            0, // default 4 KiB slot size
                        ],
                        ..Sqe::default()
                    },
                )?;
                let child_ipc_db = ipc_cqe.result as i64;
                let ipc_slab_slot = (ipc_cqe.aux32 & 0xFFFF) as i64;
                let ipc_slab_gen = (ipc_cqe.aux32 >> 16) as i64;
                let ipc_slot_size = (ipc_cqe.aux64 >> 32) as i64;
                let ipc_ring_len = (ipc_cqe.aux64 & 0xFFFF_FFFF) as i64;

                let mut props: Vec<LaunchProp<'_>> = Vec::with_capacity(env.len() + 9);
                for (k, v) in &env {
                    props.push(LaunchProp {
                        key: k.as_str(),
                        value: LaunchPropValue::Str(v.as_str()),
                    });
                }
                props.push(LaunchProp {
                    key: "CAIRN_CAPS",
                    value: LaunchPropValue::Str(caps_summary.as_str()),
                });
                props.push(LaunchProp {
                    key: "IPC_RING_VA",
                    value: LaunchPropValue::Int(IPC_CHANNEL_DEFAULT_VA as i64),
                });
                props.push(LaunchProp {
                    key: "IPC_SLAB_SLOT",
                    value: LaunchPropValue::Int(ipc_slab_slot),
                });
                props.push(LaunchProp {
                    key: "IPC_SLAB_GEN",
                    value: LaunchPropValue::Int(ipc_slab_gen),
                });
                props.push(LaunchProp {
                    key: "IPC_SLAB_SLOT_SIZE",
                    value: LaunchPropValue::Int(ipc_slot_size),
                });
                props.push(LaunchProp {
                    key: "IPC_RING_LEN",
                    value: LaunchPropValue::Int(ipc_ring_len),
                });
                props.push(LaunchProp {
                    key: "IPC_DB_CAP",
                    value: LaunchPropValue::Int(child_ipc_db),
                });
                props.push(LaunchProp {
                    key: "IPC_IS_PRODUCER",
                    value: LaunchPropValue::Int(0),
                });
                props.push(LaunchProp {
                    key: "IPC_PARENT_DOM_ID",
                    value: LaunchPropValue::Int(parent_dom_id as i64),
                });

                let slot_cap = child_slab.slot_size();
                let dst = child_slab
                    .slot_slice_mut(LAUNCH_SLAB_SLOT_IDX, 0, slot_cap)
                    .ok_or(errno::ERR_INVAL)?;
                encode_launch_block_with_props(dst, 0, &arg_refs, &[], &props).map(|_| ())
            },
        ) {
            Ok(v) => v,
            Err(e) => {
                let _ = sys.submit_sync(sqe_cap_revoke(
                    quota_cap,
                    sqe_flags::FORCE_CASCADE,
                    bump_ud(next_ud),
                ));
                let _ = sys.submit_sync(sqe_cap_revoke(
                    proc_db_cap,
                    sqe_flags::FORCE_CASCADE,
                    bump_ud(next_ud),
                ));
                let _ = sys.submit_sync(sqe_cap_revoke(
                    proc_ep_cap,
                    sqe_flags::FORCE_CASCADE,
                    bump_ud(next_ud),
                ));
                unmap_peer_ring(sys, next_ud, proc_ring_va);
                let _ = sys.submit_sync(sqe_cap_revoke(
                    ipc_ep_cap,
                    sqe_flags::FORCE_CASCADE,
                    bump_ud(next_ud),
                ));
                return Cqe::simple(sqe.user_data, e, 0);
            }
        };

        // 5. Map the PRODUCER side of `ipc_ep_cap` directly into the parent domain.
        let parent_ipc_cqe = match submit_checked(
            sys,
            Sqe {
                opcode: opcode::OP_RING_CREATE,
                flags: sqe_flags::RING_CREATE_TARGET_CHILD,
                cap_or_grant: ipc_ep_cap.raw(),
                user_data: bump_ud(next_ud),
                args: [
                    parent_ring_va,
                    1, // is_producer = 1 (producer)
                    parent_dom_cap.raw() as u64,
                    0,
                ],
                ..Sqe::default()
            },
        ) {
            Ok(cqe) => cqe,
            Err(e) => {
                let mut child = AsyncIpcChild {
                    dom_cap,
                    quota_cap,
                    proc_ep_cap,
                    proc_db_cap,
                    proc_ring_va,
                    peer_cons,
                    slab: child_slab,
                    expected_slab_slot: 0,
                    expected_slab_gen: 0,
                    inflight: InflightSlotSet::new(),
                    ipc_ep_cap,
                    caps: child_caps,
                    exited: true,
                    exit_code: e,
                    faulted: false,
                    domain_torn_down: false,
                };
                child.teardown_domain_resources(sys, next_ud);
                let _ = sys.submit_sync(sqe_cap_revoke(
                    ipc_ep_cap,
                    sqe_flags::FORCE_CASCADE,
                    bump_ud(next_ud),
                ));
                return Cqe::simple(sqe.user_data, e, 0);
            }
        };

        let expected_child_slab_slot = child_slab.slab_slot();
        let expected_child_slab_gen = child_slab.slab_gen();
        self.slots[slot_idx] = Some(AsyncIpcChild {
            dom_cap,
            quota_cap,
            proc_ep_cap,
            proc_db_cap,
            proc_ring_va,
            peer_cons,
            slab: child_slab,
            expected_slab_slot: expected_child_slab_slot,
            expected_slab_gen: expected_child_slab_gen,
            inflight: InflightSlotSet::new(),
            ipc_ep_cap,
            caps: child_caps,
            exited: false,
            exit_code: 0,
            faulted: false,
            domain_torn_down: false,
        });

        let handle = (slot_idx as u32) + 1;
        let reply_wire = ProcSpawnIpcReply {
            child_handle: handle,
            child_domain_id: dom_id,
            parent_db_cap: parent_ipc_cqe.result as u32,
            ring_len: (parent_ipc_cqe.aux64 & 0xFFFF_FFFF) as u32,
            slot_size: (parent_ipc_cqe.aux64 >> 32) as u32,
            slab_slot: (parent_ipc_cqe.aux32 & 0xFFFF) as u16,
            slab_gen: (parent_ipc_cqe.aux32 >> 16) as u16,
        };
        let mut raw = [0u8; ProcSpawnIpcReply::WIRE_LEN];
        let Some(n) = reply_wire.encode(&mut raw) else {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        };
        if !parent_slab.write_from(dst_slot, 0, &raw[..n]) {
            return Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0);
        }

        Cqe::slab(
            sqe.user_data,
            n as i64,
            0,
            expected_slab_slot,
            expected_slab_gen,
            dst_slot,
            handle,
        )
    }

    /// Handles `proc_op::PROC_WAIT_IPC`. Returns `Some(Cqe)` when an immediate reply is ready,
    /// or `None` when a blocking wait has been parked until the child finishes.
    pub(super) fn handle_wait(
        &mut self,
        sqe: Sqe,
        sys: &mut SystemRing,
        next_ud: &mut u64,
    ) -> Option<Cqe> {
        let handle = sqe.args[0] as usize;
        let flags = sqe.args[1];
        if handle == 0 || handle > MAX_ASYNC_IPC_CHILDREN {
            return Some(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
        }
        let slot_idx = handle - 1;
        let Some(child) = self.slots[slot_idx].as_mut() else {
            return Some(Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0));
        };

        if (flags & PROC_WAIT_FLAG_KILL) != 0 && !child.exited {
            child.exited = true;
            child.exit_code = cairn_svc::proc::EXIT_INTERRUPTED;
            child.teardown_domain_resources(sys, next_ud);
        }

        if child.exited {
            let code = child.exit_code;
            let faulted = child.faulted;
            if let Some(c) = self.slots[slot_idx].take() {
                c.teardown_all(sys, next_ud);
            }
            return Some(Cqe {
                user_data: sqe.user_data,
                result: code,
                flags: 0,
                aux32: u32::from(faulted),
                aux64: 0,
            });
        }

        if (flags & PROC_WAIT_FLAG_NONBLOCK) != 0 {
            return Some(Cqe::simple(sqe.user_data, errno::ERR_AGAIN, 0));
        }

        // Park blocking wait: runner loop continues servicing child stdout/exit and will
        // emit the CQE as soon as `slot_idx` finishes.
        self.pending_wait = Some((sqe.user_data, slot_idx));
        None
    }

    /// Polls all live IPC children's `cairn.proc.v1` rings and domain state.
    /// Returns `(did_work, optional_completed_wait_cqe)`.
    pub(super) fn poll_all<IO: ProcIo>(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        io: &mut IO,
    ) -> (bool, Option<Cqe>) {
        self.poll_ticks = self.poll_ticks.wrapping_add(1);
        let inspect_tick = (self.poll_ticks & 15) == 0;
        let mut any_work = false;

        for slot_idx in 0..MAX_ASYNC_IPC_CHILDREN {
            let Some(child) = self.slots[slot_idx].as_mut() else {
                continue;
            };
            if child.exited {
                continue;
            }

            child.peer_cons.clear_notify_on_empty();
            let mut handled = false;
            let mut batch = 0usize;
            while batch < MAX_PROC_SQE_BATCH
                && let Some(sqe) = child.peer_cons.pop_sqe()
            {
                batch += 1;
                handled = true;
                any_work = true;
                let (reply, sqe_exited) = dispatch_proc_sqe(
                    sqe,
                    &mut child.slab,
                    &mut child.inflight,
                    child.expected_slab_slot,
                    child.expected_slab_gen,
                    false,
                    child.caps,
                    sys,
                    next_ud,
                    io,
                    &mut child.exit_code,
                );
                if !push_proc_cqe(&mut child.peer_cons, sys, reply) {
                    child.exited = true;
                    child.faulted = true;
                    child.exit_code = -1;
                    break;
                }
                if sqe_exited {
                    child.exited = true;
                    break;
                }
            }
            if handled {
                child.peer_cons.commit_sq();
                if child.peer_cons.flush_cq_needs_notify() && child.proc_db_cap != CapId::INVALID {
                    let db_ud = bump_ud(next_ud);
                    if sys.push_doorbell_ring(child.proc_db_cap, db_ud).is_ok() {
                        let _ = sys.submit();
                        let _ = sys.drain_cq(|_| {});
                    }
                }
            }

            if !child.exited && inspect_tick {
                if let Ok(info) =
                    submit_checked(sys, sqe_inspect_domain(child.dom_cap, bump_ud(next_ud)))
                {
                    if info.result == domain_state::FAULTED {
                        child.exited = true;
                        child.faulted = true;
                        child.exit_code = -1;
                        any_work = true;
                    } else if info.result == domain_state::EXITED {
                        child.exited = true;
                        child.exit_code = 0;
                        any_work = true;
                    } else {
                        let marker = info.aux64;
                        if (marker & FAIL_MARKER_MASK) == FAIL_MARKER_PREFIX {
                            child.exited = true;
                            child.exit_code = ((marker & 0xFFFF) as i64).max(1);
                            any_work = true;
                        } else if (marker & SUCCESS_MARKER_MASK) == SUCCESS_MARKER_PREFIX {
                            child.exited = true;
                            child.exit_code = 0;
                            any_work = true;
                        }
                    }
                }
            }

            if child.exited {
                child.teardown_domain_resources(sys, next_ud);
            } else {
                let _ = child.peer_cons.arm_notify_and_check_empty();
            }
        }

        let completed_wait = if let Some((wait_ud, slot_idx)) = self.pending_wait {
            let ready = self.slots[slot_idx].as_ref().is_some_and(|c| c.exited);
            if ready {
                self.pending_wait = None;
                let (code, faulted) = if let Some(c) = self.slots[slot_idx].take() {
                    let res = (c.exit_code, c.faulted);
                    c.teardown_all(sys, next_ud);
                    res
                } else {
                    (0, false)
                };
                any_work = true;
                Some(Cqe {
                    user_data: wait_ud,
                    result: code,
                    flags: 0,
                    aux32: u32::from(faulted),
                    aux64: 0,
                })
            } else {
                None
            }
        } else {
            None
        };

        (any_work, completed_wait)
    }

    /// Revokes all remaining IPC children and their endpoints on parent exit/teardown.
    pub(super) fn teardown_all(&mut self, sys: &mut SystemRing, next_ud: &mut u64) {
        self.pending_wait = None;
        for slot in &mut self.slots {
            if let Some(child) = slot.take() {
                child.teardown_all(sys, next_ud);
            }
        }
    }
}
