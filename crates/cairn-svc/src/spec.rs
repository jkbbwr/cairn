//! Static Cairn OS protocol, opcode, SQE/CQE contract, and capability model
//! reference tables (`cairn-svc::spec`) powering `man`-style `describe` introspection.
//!
//! Every opcode entry binds directly to its authoritative `cairn_abi::opcode::*` or
//! `cairn_svc::*_op::*` constant so the Rust compiler guarantees the specification never
//! drifts from the live wire ABI.

use alloc::string::String;
use core::fmt::{self, Write};

use cairn_abi::{cap_rights, domain_priv, opcode};

use crate::SVC_OP_DESCRIBE;
use crate::audio::{AUDIO_SVC_PROTOCOL, audio_op, audio_rights};
use crate::blk::blk_op;
use crate::broker::broker_op;
use crate::crash::{CRASH_SVC_PROTOCOL, crash_op};
use crate::dev::{DEV_SVC_PROTOCOL, dev_op};
use crate::dns::{DNS_SVC_PROTOCOL, dns_op};
use crate::fb::{FB_SVC_PROTOCOL, fb_op};
use crate::fs::{FS_SVC_PROTOCOL, fs_op};
use crate::log_svc::{LOG_SVC_PROTOCOL, log_op};
use crate::net::net_op;
use crate::proc::{lifecycle_flag, proc_op};
use crate::pty::{PTY_SVC_PROTOCOL, pty_op};
use crate::session::{SESSION_SVC_PROTOCOL, proc_cap, session_op};
use crate::sh_rpc::{SH_RPC_PROTOCOL, sh_op};
use crate::store_svc::{STORE_SVC_PROTOCOL, store_svc_op};
use crate::time::{TIME_SVC_PROTOCOL, time_op};
use crate::tty::tty_op;
use crate::usb::{USB_CLASS_MASK_ALL, USB_CLASS_MASK_HID, USB_CLASS_MASK_MSC, USB_SVC_PROTOCOL, usb_op};
use crate::vault::{VAULT_SVC_PROTOCOL, vault_op};
use crate::wg::{WG_SVC_PROTOCOL, wg_op};

/// One SQE register, flag, or shared `BufferSlab` slot field in a protocol operation contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldSpec {
    pub field: &'static str,
    pub desc: &'static str,
}

/// Complete `man`-style contract for a single Cairn opcode or lifecycle event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpSpec {
    pub opcode: u16,
    pub name: &'static str,
    pub summary: &'static str,
    pub required_cap: &'static str,
    pub sqe_args: &'static [FieldSpec],
    pub cqe_result: &'static str,
    pub errors: &'static [&'static str],
    pub example: &'static str,
}

/// Complete specification of one Cairn kernel or userspace SPSC service protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtocolSpec {
    pub protocol_id: &'static str,
    pub short_name: &'static str,
    pub aliases: &'static [&'static str],
    pub summary: &'static str,
    pub trust_tier: &'static str,
    pub description: &'static str,
    pub ops: &'static [OpSpec],
}

/// One bit or level in a Cairn capability rights mask or privilege tier table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RightBitSpec {
    pub bit: u8,
    pub mask: u32,
    pub name: &'static str,
    pub desc: &'static str,
}

/// Documentation for one Cairn capability domain (kernel rights, `domain_priv`, `TrustTier`,
/// or per-service attenuated capability masks).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapRightSpec {
    pub cap_type: &'static str,
    pub aliases: &'static [&'static str],
    pub summary: &'static str,
    pub attenuation_rule: &'static str,
    pub rights: &'static [RightBitSpec],
}

const fn f(field: &'static str, desc: &'static str) -> FieldSpec {
    FieldSpec { field, desc }
}

const fn op(
    opcode: u16,
    name: &'static str,
    summary: &'static str,
    required_cap: &'static str,
    sqe_args: &'static [FieldSpec],
    cqe_result: &'static str,
    errors: &'static [&'static str],
    example: &'static str,
) -> OpSpec {
    OpSpec {
        opcode,
        name,
        summary,
        required_cap,
        sqe_args,
        cqe_result,
        errors,
        example,
    }
}

const DESCRIBE_SQE_ARGS: &[FieldSpec] = &[
    f("slot_idx", "Target BufferSlab slot for UTF-8 description"),
    f("len", "Maximum response capacity in bytes"),
];

const fn universal_describe_op(proto_short: &'static str, example: &'static str) -> OpSpec {
    OpSpec {
        opcode: SVC_OP_DESCRIBE,
        name: "describe",
        summary: "Query universal service self-description metadata (SVC_OP_DESCRIBE)",
        required_cap: "RingEndpoint(ANY)",
        sqe_args: DESCRIBE_SQE_ARGS,
        cqe_result: "Cqe::slab(result=byte_len, slot_idx) containing UTF-8 service metadata",
        errors: &["ERR_INVAL"],
        example: if example.is_empty() { proto_short } else { example },
    }
}

// ============================================================================
// 1. Kernel System Ring (`cairn.kernel.v1`)
// ============================================================================

const KERNEL_OPS: &[OpSpec] = &[
    op(
        opcode::OP_NOP,
        "nop",
        "No-op ring round-trip / completion marker",
        "SELF_SYSTEM_RING",
        &[f("user_data", "Opaque 64-bit completion correlation token")],
        "Cqe::simple(result=OK)",
        &[],
        "Sqe::nop(user_data)",
    ),
    op(
        opcode::OP_MEM_ALLOC,
        "mem_alloc",
        "Allocate a zeroed page-aligned MemoryObject charged to a MemoryQuota cap",
        "MemoryQuota(WRITE)",
        &[
            f("cap_or_grant", "MemoryQuota CapId (e.g. SELF_QUOTA)"),
            f("args[0]", "page_count (4 KiB pages, >= 1)"),
        ],
        "result = new MemoryObject CapId (u32)",
        &["ERR_BADCAP", "ERR_QUOTA", "ERR_NOMEM", "ERR_INVAL"],
        "OP_MEM_ALLOC cap=SELF_QUOTA args[0]=64 -> MemoryObject cap",
    ),
    op(
        opcode::OP_MEM_MAP,
        "mem_map",
        "Map a MemoryObject into a Domain VSpace with attenuated RWX rights",
        "MemoryObject(MAP) + Domain(WRITE)",
        &[
            f("cap_or_grant", "MemoryObject CapId"),
            f("args[0]", "Target Domain CapId (SELF_DOMAIN or child)"),
            f("args[1]", "Requested VA (0 = kernel chooses aligned VA)"),
            f("args[2]", "cap_rights subset (READ | WRITE | EXEC; W^X enforced)"),
            f("args[3]", "Optional byte offset within MemoryObject"),
        ],
        "result = mapped_bytes, aux64 = mapped_va",
        &["ERR_BADCAP", "ERR_PERM", "ERR_INVAL", "ERR_NOMEM"],
        "OP_MEM_MAP cap=mem_cap args=[SELF_DOMAIN, 0, READ|WRITE, 0]",
    ),
    op(
        opcode::OP_MEM_UNMAP,
        "mem_unmap",
        "Unmap a virtual address range from a Domain VSpace and flush TLB",
        "Domain(WRITE)",
        &[
            f("cap_or_grant", "Target Domain CapId"),
            f("args[0]", "Base virtual address (page-aligned)"),
            f("args[1]", "Length in bytes (page-aligned)"),
        ],
        "result = OK",
        &["ERR_BADCAP", "ERR_PERM", "ERR_INVAL"],
        "OP_MEM_UNMAP cap=SELF_DOMAIN args=[va, len, 0, 0]",
    ),
    op(
        opcode::OP_SLAB_CREATE,
        "slab_create",
        "Create a shared BufferSlab with fixed-size zero-copy slots",
        "MemoryQuota(WRITE)",
        &[
            f("cap_or_grant", "MemoryQuota CapId"),
            f("args[0]", "slot_size (multiple of 4096)"),
            f("args[1]", "slot_count"),
        ],
        "result = BufferSlab CapId",
        &["ERR_BADCAP", "ERR_QUOTA", "ERR_INVAL"],
        "OP_SLAB_CREATE cap=SELF_QUOTA args=[4096, 16, 0, 0]",
    ),
    op(
        opcode::OP_SLAB_MAP,
        "slab_map",
        "Map a BufferSlab capability into a Domain VSpace",
        "BufferSlab(MAP)",
        &[
            f("cap_or_grant", "BufferSlab CapId"),
            f("args[0]", "Target Domain CapId"),
            f("args[1]", "Requested VA (0 = kernel chooses)"),
            f("args[2]", "cap_rights subset (READ | WRITE)"),
        ],
        "result = mapped_bytes, aux32 = (slab_gen<<16)|slab_slot, aux64 = mapped_va",
        &["ERR_BADCAP", "ERR_PERM", "ERR_INVAL"],
        "OP_SLAB_MAP cap=slab_cap args=[SELF_DOMAIN, 0, READ|WRITE, 0]",
    ),
    op(
        opcode::OP_SLAB_UNMAP,
        "slab_unmap",
        "Unmap a mapped BufferSlab from a Domain VSpace",
        "Domain(WRITE)",
        &[
            f("cap_or_grant", "Target Domain CapId"),
            f("args[0]", "Base virtual address"),
        ],
        "result = OK",
        &["ERR_BADCAP", "ERR_INVAL"],
        "OP_SLAB_UNMAP cap=SELF_DOMAIN args=[slab_va, 0, 0, 0]",
    ),
    op(
        opcode::OP_CAP_MINT,
        "cap_mint",
        "Derive a monotonically attenuated child capability in the CDT",
        "SourceCap(GRANT)",
        &[
            f("cap_or_grant", "Source CapId in caller CSpace"),
            f("args[0]", "Requested rights bitmask (masked by source rights)"),
            f("args[1]", "Optional badge value"),
            f("args[2]", "Optional destination slot (0 = auto-allocate)"),
        ],
        "result = derived CapId",
        &["ERR_BADCAP", "ERR_PERM", "ERR_DUP_SLOT", "ERR_NOMEM"],
        "OP_CAP_MINT cap=mem_cap args=[READ|MAP, 0, 0, 0]",
    ),
    op(
        opcode::OP_CAP_REVOKE,
        "cap_revoke",
        "Cascade-revoke a capability and its entire CDT descendant subtree",
        "TargetCap(REVOKE)",
        &[
            f("cap_or_grant", "Target CapId"),
            f("flags", "FORCE_CASCADE (bit 0) for MemoryQuota force teardown"),
        ],
        "result = count of torn-down CDT nodes",
        &["ERR_BADCAP", "ERR_PERM", "ERR_REVOKED"],
        "OP_CAP_REVOKE cap=child_dom_cap",
    ),
    op(
        opcode::OP_CAP_CLOSE,
        "cap_close",
        "Close a single local CSpace slot without revoking sibling derivations",
        "Local CSpace slot",
        &[f("cap_or_grant", "CapId to close in caller CSpace")],
        "result = OK",
        &["ERR_BADCAP"],
        "OP_CAP_CLOSE cap=tmp_mem_cap",
    ),
    op(
        opcode::OP_CAP_SEND,
        "cap_send",
        "Deposit an attenuated capability into CapEndpoint escrow for peer transfer",
        "CapEndpoint(WRITE) + SourceCap(GRANT)",
        &[
            f("cap_or_grant", "CapEndpoint CapId"),
            f("args[0]", "Source CapId to transfer"),
            f("args[1]", "Attenuated rights mask"),
            f("args[2]", "64-bit escrow sequence token"),
        ],
        "result = OK, aux32 = grant_id (non-zero)",
        &["ERR_BADCAP", "ERR_PERM", "ERR_BUSY"],
        "OP_CAP_SEND cap=ep args=[mem_cap, READ|MAP, seq_token, 0]",
    ),
    op(
        opcode::OP_CAP_RECV,
        "cap_recv",
        "Claim an escrowed capability from a CapEndpoint into caller CSpace",
        "CapEndpoint(READ)",
        &[
            f("cap_or_grant", "CapEndpoint CapId"),
            f("args[0]", "grant_id returned by OP_CAP_SEND"),
            f("args[1]", "Optional destination CapId slot (0 = auto-allocate)"),
            f("args[2]", "Expected 64-bit escrow sequence token"),
        ],
        "result = claimed CapId",
        &["ERR_BADCAP", "ERR_PERM", "ERR_GRANT_EXPIRED", "ERR_DUP_SLOT"],
        "OP_CAP_RECV cap=ep args=[grant_id, 0, seq_token, 0]",
    ),
    op(
        opcode::OP_CAP_CANCEL_GRANT,
        "cap_cancel_grant",
        "Cancel an unclaimed CapEndpoint escrow grant before timeout",
        "CapEndpoint(WRITE)",
        &[
            f("cap_or_grant", "CapEndpoint CapId"),
            f("args[0]", "grant_id to cancel"),
        ],
        "result = OK",
        &["ERR_BADCAP", "ERR_GRANT_EXPIRED"],
        "OP_CAP_CANCEL_GRANT cap=ep args=[grant_id, 0, 0, 0]",
    ),
    op(
        opcode::OP_QUOTA_SPLIT,
        "quota_split",
        "Carve a bounded sub-MemoryQuota capability out of caller quota",
        "MemoryQuota(GRANT)",
        &[
            f("cap_or_grant", "Parent MemoryQuota CapId"),
            f("args[0]", "Limit in 4 KiB pages"),
            f("args[1]", "Optional destination CapId slot (0 = auto-allocate)"),
        ],
        "result = child MemoryQuota CapId",
        &["ERR_BADCAP", "ERR_QUOTA", "ERR_INVAL"],
        "OP_QUOTA_SPLIT cap=SELF_QUOTA args=[1024, 0, 0, 0]",
    ),
    op(
        opcode::OP_RING_CREATE,
        "ring_create",
        "Attach an asymmetric SPSC RingPair + BufferSlab on a CapEndpoint",
        "domain_priv::RING_CREATE or CapEndpoint(MAP)",
        &[
            f("cap_or_grant", "CapEndpoint CapId"),
            f("args[0]", "Base VA for ring + slab mapping"),
            f("args[1]", "Optional slab slot_size override (0 = default)"),
            f("args[2]", "Child Domain CapId when RING_CREATE_TARGET_CHILD flag set"),
            f("flags", "RING_CREATE_RESET (bit 0) | RING_CREATE_TARGET_CHILD (bit 1)"),
        ],
        "result = peer Doorbell CapId, aux32 = (slab_gen<<16)|slab_slot, aux64 = (slot_size<<32)|ring_len",
        &["ERR_BADCAP", "ERR_PERM", "ERR_QUOTA", "ERR_INVAL"],
        "OP_RING_CREATE cap=ep args=[ring_va, 4096, 0, 0]",
    ),
    op(
        opcode::OP_DOORBELL_RING,
        "doorbell_ring",
        "Wake a peer VCore parked on a Doorbell capability (Dekker slow-path)",
        "Doorbell(SIGNAL)",
        &[f("cap_or_grant", "Peer Doorbell CapId")],
        "result = OK",
        &["ERR_BADCAP", "ERR_PERM", "ERR_REVOKED"],
        "OP_DOORBELL_RING cap=peer_db",
    ),
    op(
        opcode::OP_WATCH_ADD,
        "watch_add",
        "Arm a one-shot or multishot watch on a Doorbell or IRQ capability",
        "TargetCap(WAIT)",
        &[
            f("cap_or_grant", "Doorbell or IRQ CapId"),
            f("args[0]", "ActiveBitmap index hint"),
            f("flags", "MULTISHOT (bit 1) to stay armed across notifications"),
        ],
        "Emits Cqe::watch(flags=WATCH|MORE) on each trigger",
        &["ERR_BADCAP", "ERR_PERM", "ERR_BUSY"],
        "OP_WATCH_ADD cap=irq_cap flags=MULTISHOT args=[1, 0, 0, 0]",
    ),
    op(
        opcode::OP_WATCH_DEL,
        "watch_del",
        "Disarm an active watch previously armed via OP_WATCH_ADD",
        "TargetCap(WAIT)",
        &[f("cap_or_grant", "Watched Doorbell or IRQ CapId")],
        "result = OK",
        &["ERR_BADCAP", "ERR_INVAL"],
        "OP_WATCH_DEL cap=irq_cap",
    ),
    op(
        opcode::OP_TIMER_ARM,
        "timer_arm",
        "Arm a high-resolution monotonic timer CQE after relative nanoseconds",
        "SELF_SYSTEM_RING",
        &[f("args[0]", "Relative delay in nanoseconds")],
        "Cqe::simple(result=OK) delivered once timer expires",
        &["ERR_INVAL"],
        "OP_TIMER_ARM args=[100_000_000, 0, 0, 0]  # 100 ms",
    ),
    op(
        opcode::OP_DOORBELL_CREATE,
        "doorbell_create",
        "Create a new standalone Doorbell capability in caller CSpace",
        "SELF_CSPACE",
        &[],
        "result = new Doorbell CapId",
        &["ERR_NOMEM"],
        "OP_DOORBELL_CREATE -> Doorbell cap",
    ),
    op(
        opcode::OP_ENDPOINT_CREATE,
        "endpoint_create",
        "Create a new CapEndpoint for inter-domain SPSC ring and cap escrow",
        "SELF_CSPACE",
        &[f("args[0]", "Optional ring entry count (power of two, 0 = default)")],
        "result = new CapEndpoint CapId",
        &["ERR_NOMEM", "ERR_INVAL"],
        "OP_ENDPOINT_CREATE -> CapEndpoint cap",
    ),
    op(
        opcode::OP_SQPOLL_ENABLE,
        "sqpoll_enable",
        "Enable kernel SQPOLL polling thread on the calling domain's System SQ",
        "SELF_SYSTEM_RING(SQPOLL)",
        &[f("args[0]", "Idle timeout in microseconds before SQPOLL parks")],
        "result = OK",
        &["ERR_PERM", "ERR_NOSYS"],
        "OP_SQPOLL_ENABLE args=[1000, 0, 0, 0]",
    ),
    op(
        opcode::OP_WAIT_ANY,
        "wait_any",
        "Park the calling VCore until any of up to 3 caps/rings triggers or timeout elapses",
        "Cap(WAIT) for each supplied slot",
        &[
            f("args[0]", "CapId 0 (e.g. SELF_SYSTEM_RING or Doorbell)"),
            f("args[1]", "CapId 1 (or CapId::INVALID)"),
            f("args[2]", "CapId 2 (or CapId::INVALID)"),
            f("args[3]", "Timeout in nanoseconds (0 = indefinite)"),
        ],
        "result = triggered index (0..2) or ERR_TIMEOUT",
        &["ERR_TIMEOUT", "ERR_BADCAP", "ERR_DEADLOCK"],
        "OP_WAIT_ANY args=[SELF_SYSTEM_RING, peer_db, INVALID, 40_000_000]",
    ),
    op(
        opcode::OP_RANDOM,
        "random",
        "Draw cryptographic entropy from Ring-0 CSPRNG (seeded by virtio-rng / arch RNDR)",
        "SELF_SYSTEM_RING",
        &[
            f("flags", "RANDOM_INLINE (bit 0) for 8 bytes in aux64; 0 to fill slab"),
            f("len", "Requested byte count when writing to BufferSlab"),
        ],
        "result = bytes_written, aux64 = 8 random bytes (when RANDOM_INLINE)",
        &["ERR_INVAL"],
        "OP_RANDOM flags=RANDOM_INLINE -> 8 CSPRNG bytes in Cqe.aux64",
    ),
    op(
        opcode::OP_CLOCK_VDSO_MAP,
        "clock_vdso_map",
        "Map the read-only ClockVdsoPage for zero-syscall monotonic time and hwcap",
        "SELF_DOMAIN",
        &[f("args[0]", "Requested VA (0 = kernel chooses)")],
        "result = PAGE_SIZE, aux64 = mapped ClockVdsoPage VA",
        &["ERR_NOMEM", "ERR_INVAL"],
        "OP_CLOCK_VDSO_MAP args=[0, 0, 0, 0]",
    ),
    op(
        opcode::OP_FUTEX,
        "futex",
        "Intra-domain userspace atomic wait/wake synchronization primitive",
        "SELF_DOMAIN",
        &[
            f("args[0]", "Aligned 32-bit atomic word VA (uaddr)"),
            f("args[1]", "futex_op::WAIT (0) or futex_op::WAKE (1)"),
            f("args[2]", "expected_val (WAIT) or max_wakers (WAKE)"),
            f("args[3]", "timeout_ns (WAIT, 0 = indefinite)"),
        ],
        "result = OK / woken_count (WAKE) / ERR_AGAIN / ERR_TIMEOUT",
        &["ERR_AGAIN", "ERR_TIMEOUT", "ERR_INVAL"],
        "OP_FUTEX args=[uaddr, WAIT, 0, 10_000_000]",
    ),
    op(
        opcode::OP_DOORBELL_BIND_VCORE,
        "doorbell_bind_vcore",
        "Bind a Doorbell capability wakeup target to a specific VCore",
        "Doorbell(WRITE)",
        &[
            f("cap_or_grant", "Doorbell CapId"),
            f("args[0]", "Target VCore index"),
        ],
        "result = OK",
        &["ERR_BADCAP", "ERR_INVAL"],
        "OP_DOORBELL_BIND_VCORE cap=db args=[vcore_id, 0, 0, 0]",
    ),
    op(
        opcode::OP_DOMAIN_CREATE,
        "domain_create",
        "Create a new isolated Domain with narrowed TrustTier, MemoryQuota, and domain_priv",
        "MemoryQuota(GRANT) + TrustTier narrowing",
        &[
            f("cap_or_grant", "MemoryQuota CapId for the new domain"),
            f("args[0]", "TrustTier (0=Kernel..3=Untrusted; must be >= caller tier)"),
            f("args[1]", "Optional initial CapEndpoint CapId"),
            f("args[2]", "Optional pager Domain CapId"),
            f("args[3]", "domain_priv mask (0 = DEFAULT_CHILD_SYSTEM; bit 63 = EXPLICIT_MASK)"),
        ],
        "result = new Domain CapId, aux32 = kernel domain_id",
        &["ERR_PERM", "ERR_QUOTA", "ERR_BADCAP", "ERR_INVAL"],
        "OP_DOMAIN_CREATE cap=quota args=[TrustTier::User, ep, 0, 0]",
    ),
    op(
        opcode::OP_VCORE_CREATE,
        "vcore_create",
        "Allocate an additional VCore execution context within a Domain",
        "Domain(WRITE)",
        &[
            f("cap_or_grant", "Target Domain CapId"),
            f("args[0]", "Initial entry PC"),
            f("args[1]", "Initial stack pointer SP"),
            f("args[2]", "Initial argument register"),
        ],
        "result = new VCore ID",
        &["ERR_BADCAP", "ERR_PERM", "ERR_NOMEM"],
        "OP_VCORE_CREATE cap=SELF_DOMAIN args=[entry_pc, stack_top, arg, 0]",
    ),
    op(
        opcode::OP_VCORE_START,
        "vcore_start",
        "Schedule a created/stopped VCore onto a physical CPU",
        "Domain(WRITE)",
        &[
            f("cap_or_grant", "Target Domain CapId"),
            f("args[0]", "VCore ID"),
        ],
        "result = OK",
        &["ERR_BADCAP", "ERR_INVAL"],
        "OP_VCORE_START cap=dom_cap args=[vcore_id, 0, 0, 0]",
    ),
    op(
        opcode::OP_VCORE_STOP,
        "vcore_stop",
        "Pause a running VCore in a supervised Domain",
        "Domain(WRITE)",
        &[
            f("cap_or_grant", "Target Domain CapId"),
            f("args[0]", "VCore ID"),
        ],
        "result = OK",
        &["ERR_BADCAP", "ERR_INVAL"],
        "OP_VCORE_STOP cap=dom_cap args=[vcore_id, 0, 0, 0]",
    ),
    op(
        opcode::OP_DOMAIN_SPAWN_ELF,
        "domain_spawn_elf",
        "Load a PIE ELF64 image into a freshly created Domain with ASLR and W^X segments",
        "Domain(WRITE) + ELF MemoryObject(READ)",
        &[
            f("cap_or_grant", "Target Domain CapId"),
            f("args[0]", "ELF image MemoryObject CapId (or boot module index)"),
            f("args[1]", "ELF image byte length"),
            f("args[2]", "Optional bootstrap CapEndpoint CapId"),
        ],
        "result = OK, aux64 = ASLR load_bias",
        &["ERR_BADCAP", "ERR_PERM", "ERR_INVAL", "ERR_QUOTA"],
        "OP_DOMAIN_SPAWN_ELF cap=dom_cap args=[elf_mem, elf_len, ep, 0]",
    ),
    op(
        opcode::OP_VCORE_EXIT,
        "vcore_exit",
        "Terminate the calling VCore cleanly (exits domain if last VCore)",
        "SELF_DOMAIN",
        &[f("args[0]", "Exit status code")],
        "Does not return to exiting VCore",
        &[],
        "OP_VCORE_EXIT args=[0, 0, 0, 0]",
    ),
    op(
        opcode::OP_VCORE_SET_TLS,
        "vcore_set_tls",
        "Set the architectural thread-local pointer (TPIDR_EL0 / FS_BASE / tp)",
        "SELF_DOMAIN",
        &[f("args[0]", "TLS base virtual address")],
        "result = OK",
        &["ERR_INVAL"],
        "OP_VCORE_SET_TLS args=[tls_base, 0, 0, 0]",
    ),
    op(
        opcode::OP_VCORE_WAKE,
        "vcore_wake",
        "Wake a parked VCore belonging to a Domain",
        "Domain(SIGNAL)",
        &[
            f("cap_or_grant", "Target Domain CapId"),
            f("args[0]", "VCore ID"),
        ],
        "result = OK",
        &["ERR_BADCAP", "ERR_INVAL"],
        "OP_VCORE_WAKE cap=SELF_DOMAIN args=[vcore_id, 0, 0, 0]",
    ),
    op(
        opcode::OP_DOMAIN_SET_NAME,
        "domain_set_name",
        "Set a Domain's 24-byte kernel debug name for Ring-0 [FAULT] diagnostics",
        "SELF_DOMAIN(READ) or Child Domain(GRANT)",
        &[
            f("cap_or_grant", "Target Domain CapId (SELF_DOMAIN or child)"),
            f("args[0..3]", "Up to 24 ASCII bytes packed as 3 x little-endian u64"),
            f("args[3] / len", "Name byte length (0..=24; 0 = NUL-terminated)"),
        ],
        "result = OK, aux32 = stored_byte_len",
        &["ERR_BADCAP", "ERR_PERM", "ERR_REVOKED"],
        "sqe_domain_set_name(dom_cap, \"fb-svc\", ud)",
    ),
    op(
        opcode::OP_IOMMU_MAP,
        "iommu_map",
        "Map a MemoryObject into a hardware IommuDomain at an explicit IOVA for DMA",
        "domain_priv::PCI_IOMMU + IommuDomain(WRITE) + MemoryObject(DMA)",
        &[
            f("cap_or_grant", "IommuDomain CapId"),
            f("args[0]", "MemoryObject CapId"),
            f("args[1]", "Target IOVA (page-aligned)"),
            f("args[2]", "DMA access rights (READ | WRITE)"),
        ],
        "result = mapped_bytes, aux64 = iova",
        &["ERR_PERM", "ERR_BADCAP", "ERR_INVAL"],
        "OP_IOMMU_MAP cap=iommu_cap args=[dma_mem, iova, READ|WRITE, 0]",
    ),
    op(
        opcode::OP_IOMMU_UNMAP,
        "iommu_unmap",
        "Unmap an IOVA range from a hardware IommuDomain and invalidate IOTLB",
        "domain_priv::PCI_IOMMU + IommuDomain(WRITE)",
        &[
            f("cap_or_grant", "IommuDomain CapId"),
            f("args[0]", "Base IOVA"),
            f("args[1]", "Length in bytes"),
        ],
        "result = OK",
        &["ERR_PERM", "ERR_BADCAP", "ERR_INVAL"],
        "OP_IOMMU_UNMAP cap=iommu_cap args=[iova, len, 0, 0]",
    ),
    op(
        opcode::OP_IRQ_ACK,
        "irq_ack",
        "Acknowledge and unmask a claimed hardware IRQ capability after handling",
        "IrqCap(SIGNAL)",
        &[f("cap_or_grant", "IRQ CapId")],
        "result = OK",
        &["ERR_BADCAP", "ERR_PERM"],
        "OP_IRQ_ACK cap=irq_cap",
    ),
    op(
        opcode::OP_DMA_DRAIN_CONFIRM,
        "dma_drain_confirm",
        "Confirm device DMA quiesce after receiving a cqe_flags::REVOKED notice",
        "IommuDomain(WRITE)",
        &[f("cap_or_grant", "Revoking IommuDomain or MemoryObject CapId")],
        "result = OK",
        &["ERR_BADCAP"],
        "OP_DMA_DRAIN_CONFIRM cap=iommu_cap",
    ),
    op(
        opcode::OP_PCI_ENUM_INFO,
        "pci_enum_info",
        "Query PCIe ECAM device identity, BAR geometry, or VirtIO modern capabilities",
        "domain_priv::PCI_IOMMU",
        &[
            f("args[0]", "PCI device index (0..N)"),
            f("args[1]", "pci_query: IDENTITY (0), BAR_INFO (1), VIRTIO_CAP (2)"),
            f("args[2]", "bar_idx (BAR_INFO) or virtio_cfg_type (VIRTIO_CAP)"),
        ],
        "IDENTITY: result=(vid<<16)|did, aux32=BDF+IRQ, aux64=class; BAR_INFO: result=size, aux64=phys",
        &["ERR_PERM", "ERR_INVAL"],
        "OP_PCI_ENUM_INFO args=[0, pci_query::IDENTITY, 0, 0]",
    ),
    op(
        opcode::OP_PCI_BAR_MAP,
        "pci_bar_map",
        "Map a PCI device MMIO BAR into the driver domain with Device-nGnRnE / UC attributes",
        "domain_priv::PCI_IOMMU",
        &[
            f("args[0]", "PCI device index"),
            f("args[1]", "BAR index (0..5)"),
            f("args[2]", "Requested VA (0 = kernel chooses)"),
        ],
        "result = bar_size, aux64 = mapped_va",
        &["ERR_PERM", "ERR_INVAL", "ERR_NOMEM"],
        "OP_PCI_BAR_MAP args=[dev_idx, 4, 0, 0]",
    ),
    op(
        opcode::OP_IOMMU_DOMAIN_CREATE,
        "iommu_domain_create",
        "Create an isolated hardware IommuDomain bound to a PCIe device (SMMUv3/VT-d/RISC-V)",
        "domain_priv::PCI_IOMMU",
        &[f("args[0]", "PCI device index")],
        "result = IommuDomain CapId, aux32 = iommu_kind (0..3)",
        &["ERR_PERM", "ERR_INVAL", "ERR_BUSY"],
        "OP_IOMMU_DOMAIN_CREATE args=[dev_idx, 0, 0, 0]",
    ),
    op(
        opcode::OP_IRQ_CLAIM,
        "irq_claim",
        "Claim an exclusive hardware interrupt capability for a PCI or platform device",
        "domain_priv::IRQ",
        &[f("args[0]", "IRQ selector (0 = platform console UART, else PCI/HW IRQ)")],
        "result = IRQ CapId, aux32 = hw_irq_number",
        &["ERR_PERM", "ERR_BUSY", "ERR_INVAL"],
        "OP_IRQ_CLAIM args=[hw_irq, 0, 0, 0]",
    ),
    op(
        opcode::OP_PLATFORM_MMIO_MAP,
        "platform_mmio_map",
        "Map a platform MMIO peripheral (e.g. PL011 / NS16550A console UART)",
        "domain_priv::PCI_IOMMU",
        &[
            f("args[0]", "platform_mmio selector (0 = CONSOLE_UART)"),
            f("args[1]", "Requested VA (0 = kernel chooses)"),
        ],
        "result = mapped_bytes, aux32 = uart_kind, aux64 = mapped_va",
        &["ERR_PERM", "ERR_INVAL"],
        "OP_PLATFORM_MMIO_MAP args=[CONSOLE_UART, 0, 0, 0]",
    ),
    op(
        opcode::OP_FAULT_REPLY,
        "fault_reply",
        "Respond to an external pager Cqe::fault notification to resume or kill a VCore",
        "Domain(WRITE) (registered pager)",
        &[
            f("cap_or_grant", "Faulted Domain CapId"),
            f("args[0]", "fault_reply: RESUME (0), RESUME_MAP_ZERO (1), TERMINATE (2)"),
            f("args[1]", "Faulting VCore ID"),
        ],
        "result = OK",
        &["ERR_BADCAP", "ERR_INVAL"],
        "OP_FAULT_REPLY cap=dom args=[fault_reply::RESUME_MAP_ZERO, vcore_id, 0, 0]",
    ),
    op(
        opcode::OP_INSPECT,
        "inspect",
        "Inspect a Domain's execution state, TrustTier, and counters",
        "Domain(INSPECT)",
        &[f("cap_or_grant", "Target Domain CapId")],
        "result = domain_state, aux32 = domain_id, aux64 = packed tier/counters",
        &["ERR_BADCAP", "ERR_PERM"],
        "OP_INSPECT cap=dom_cap",
    ),
    op(
        opcode::OP_RING_TAP_ATTACH,
        "ring_tap_attach",
        "Attach a live observability tap to an inter-domain CapEndpoint ring",
        "domain_priv::RING_CREATE + CapEndpoint(TAP)",
        &[
            f("cap_or_grant", "Target CapEndpoint CapId"),
            f("flags", "0 = strict 1:1 tap, TAP_RESYNC_MODE (bit 2) = counter resync"),
        ],
        "result = Tap CapId",
        &["ERR_PERM", "ERR_BADCAP", "ERR_BUSY"],
        "OP_RING_TAP_ATTACH cap=ep_cap",
    ),
    op(
        opcode::OP_RING_TAP_DETACH,
        "ring_tap_detach",
        "Detach a live ring observability tap cleanly",
        "TapCap(TAP)",
        &[f("cap_or_grant", "Tap CapId")],
        "result = OK",
        &["ERR_BADCAP"],
        "OP_RING_TAP_DETACH cap=tap_cap",
    ),
    op(
        opcode::OP_PAGER_REGISTER,
        "pager_register",
        "Register the calling Domain as external demand-pager for a supervised Domain",
        "Domain(WRITE)",
        &[
            f("cap_or_grant", "Supervised Domain CapId"),
            f("args[0]", "Opaque pager cookie returned in Cqe::fault user_data"),
        ],
        "result = OK",
        &["ERR_BADCAP", "ERR_PERM"],
        "OP_PAGER_REGISTER cap=child_dom args=[cookie, 0, 0, 0]",
    ),
    op(
        opcode::OP_ANON_RANGE_ADD,
        "anon_range_add",
        "Declare a demand-zero anonymous virtual address range (heap/stack)",
        "Domain(WRITE)",
        &[
            f("cap_or_grant", "Target Domain CapId"),
            f("args[0]", "Base VA (page-aligned)"),
            f("args[1]", "Length in bytes (page-aligned)"),
            f("args[2]", "Page rights (READ | WRITE)"),
        ],
        "result = OK",
        &["ERR_BADCAP", "ERR_INVAL", "ERR_QUOTA"],
        "OP_ANON_RANGE_ADD cap=SELF_DOMAIN args=[heap_va, heap_len, READ|WRITE, 0]",
    ),
    op(
        opcode::OP_TELEMETRY_MAP,
        "telemetry_map",
        "Map a Domain's read-only DomainTelemetry page",
        "Domain(INSPECT)",
        &[
            f("cap_or_grant", "Target Domain CapId"),
            f("args[0]", "Requested VA (0 = kernel chooses)"),
        ],
        "result = PAGE_SIZE, aux64 = mapped VA",
        &["ERR_BADCAP", "ERR_PERM"],
        "OP_TELEMETRY_MAP cap=dom_cap args=[0, 0, 0, 0]",
    ),
    op(
        opcode::OP_FLIGHT_RECORDER_MAP,
        "flight_recorder_map",
        "Map a Domain's lock-free FlightRecorderPage ring buffer read-only",
        "Domain(INSPECT)",
        &[
            f("cap_or_grant", "Target Domain CapId"),
            f("args[0]", "Requested VA (0 = kernel chooses)"),
        ],
        "result = PAGE_SIZE, aux64 = mapped VA",
        &["ERR_BADCAP", "ERR_PERM"],
        "OP_FLIGHT_RECORDER_MAP cap=dom_cap args=[0, 0, 0, 0]",
    ),
    op(
        opcode::OP_PARK_WAIT_TARGET,
        "park_wait_target",
        "Declare a DAG-checked downstream wait target for deadlock/inversion prevention",
        "Domain(WAIT) + TrustTier::can_park_wait_on",
        &[f("cap_or_grant", "Target Domain CapId")],
        "result = OK (or ERR_DEADLOCK on trust inversion / wait cycle)",
        &["ERR_BADCAP", "ERR_DEADLOCK", "ERR_PERM"],
        "OP_PARK_WAIT_TARGET cap=svc_dom_cap",
    ),
    op(
        opcode::OP_CAP_INSPECT,
        "cap_inspect",
        "Inspect a single CSpace capability slot's kind, rights, and CDT node metadata",
        "Domain(INSPECT)",
        &[
            f("cap_or_grant", "Target Domain CapId"),
            f("args[0]", "Slot index in target CSpace"),
        ],
        "result = kind_tag, aux32 = rights, aux64 = (cdt_node<<32)|object_id",
        &["ERR_BADCAP", "ERR_PERM"],
        "OP_CAP_INSPECT cap=SELF_DOMAIN args=[slot, 0, 0, 0]",
    ),
    op(
        opcode::OP_KMSG_MAP,
        "kmsg_map",
        "Map the lock-free Ring-0 KernelLogPage (kmsg) read-only",
        "TrustTier::System (or Domain(INSPECT))",
        &[f("args[0]", "Requested VA (0 = kernel chooses)")],
        "result = PAGE_SIZE, aux64 = mapped KernelLogPage VA",
        &["ERR_PERM", "ERR_NOMEM"],
        "OP_KMSG_MAP args=[0, 0, 0, 0]",
    ),
    op(
        opcode::OP_SYS_TELEMETRY_MAP,
        "sys_telemetry_map",
        "Map the global read-only SystemTelemetryPage (per-CPU ticks, frames, QSBR, SQPOLL)",
        "SELF_DOMAIN (read-only)",
        &[f("args[0]", "Requested VA (0 = kernel chooses)")],
        "result = PAGE_SIZE, aux64 = mapped SystemTelemetryPage VA",
        &["ERR_NOMEM"],
        "OP_SYS_TELEMETRY_MAP args=[0, 0, 0, 0]",
    ),
    op(
        opcode::OP_SYSCALL_TRAP_REGISTER,
        "syscall_trap_register",
        "Enable foreign-ABI syscall trapping (e.g. Linux ELF emulation) on a child Domain",
        "Domain(WRITE)",
        &[
            f("cap_or_grant", "Child Domain CapId"),
            f("args[0]", "Requested VA for shared 1-page SyscallTrapFrame (0 = auto)"),
        ],
        "result = PAGE_SIZE, aux64 = mapped SyscallTrapFrame VA",
        &["ERR_BADCAP", "ERR_PERM"],
        "OP_SYSCALL_TRAP_REGISTER cap=guest_dom args=[0, 0, 0, 0]",
    ),
    op(
        opcode::OP_SYSCALL_REPLY,
        "syscall_reply",
        "Resume or terminate a child VCore stopped on a cqe_flags::SYSCALL_TRAP",
        "Domain(WRITE)",
        &[
            f("cap_or_grant", "Child Domain CapId"),
            f("args[0]", "syscall_reply: RESUME (0), RESUME_SET_TLS (1), TERMINATE (2)"),
            f("args[1]", "Return value written to guest register (i64 as u64)"),
            f("args[2]", "New TLS base (when RESUME_SET_TLS)"),
        ],
        "result = OK",
        &["ERR_BADCAP", "ERR_INVAL"],
        "OP_SYSCALL_REPLY cap=guest_dom args=[RESUME, ret_val, 0, 0]",
    ),
    op(
        opcode::OP_CONSOLE_WRITE,
        "console_write",
        "Write early bootstrap bytes directly to kernel serial UART",
        "TrustTier::System",
        &[
            f("args[0]", "Pointer to UTF-8 bytes in caller VSpace"),
            f("args[1]", "Byte length"),
        ],
        "result = bytes_written",
        &["ERR_PERM", "ERR_INVAL"],
        "OP_CONSOLE_WRITE args=[ptr, len, 0, 0]",
    ),
    op(
        opcode::OP_SYSTEM_SHUTDOWN,
        "system_shutdown",
        "Cleanly power off or reboot the machine",
        "domain_priv::SYSTEM_POWER",
        &[
            f("flags", "0 = poweroff, SHUTDOWN_REBOOT (bit 3) = reboot"),
            f("args[0]", "Optional exit code"),
        ],
        "Does not return on success",
        &["ERR_PERM"],
        "OP_SYSTEM_SHUTDOWN flags=SHUTDOWN_REBOOT",
    ),
    op(
        opcode::OP_BOOT_MODULE_INFO,
        "boot_module_info",
        "Query size and physical/module metadata of a bootloader-supplied initrd module",
        "domain_priv::BOOT_MODULES",
        &[f("args[0]", "Boot module index (0 = initrd.tar)")],
        "result = module_size_bytes, aux32 = module_count",
        &["ERR_PERM", "ERR_INVAL"],
        "OP_BOOT_MODULE_INFO args=[0, 0, 0, 0]",
    ),
    op(
        opcode::OP_SYS_INFO,
        "sys_info",
        "Query kernel architecture, online CPU count, and physical memory summary",
        "SELF_SYSTEM_RING",
        &[f("args[0]", "Query selector")],
        "result = online_cpus / metric, aux32 = iommu_kind, aux64 = total_frames",
        &[],
        "OP_SYS_INFO args=[0, 0, 0, 0]",
    ),
    op(
        opcode::OP_CONSOLE_READ,
        "console_read",
        "Non-blocking read of early bootstrap console input bytes",
        "TrustTier::System",
        &[
            f("args[0]", "Destination buffer VA"),
            f("args[1]", "Max bytes to read"),
        ],
        "result = bytes_read (0 if empty)",
        &["ERR_PERM", "ERR_INVAL"],
        "OP_CONSOLE_READ args=[buf_va, 64, 0, 0]",
    ),
    op(
        opcode::OP_BOOT_MODULE_MAP,
        "boot_module_map",
        "Map a bootloader-supplied module read-only into Root Supervisor VSpace",
        "domain_priv::BOOT_MODULES",
        &[
            f("args[0]", "Boot module index"),
            f("args[1]", "Requested VA (0 = kernel chooses)"),
        ],
        "result = mapped_bytes, aux64 = mapped_va",
        &["ERR_PERM", "ERR_INVAL", "ERR_NOMEM"],
        "OP_BOOT_MODULE_MAP args=[0, 0, 0, 0]",
    ),
    op(
        opcode::OP_DEBUG_TOPPLE,
        "debug_topple",
        "Trigger intentional Ring-0 fatal panic screen (CAIRN TOPPLED diagnostic test)",
        "domain_priv::SYSTEM_POWER",
        &[],
        "Halts into CAIRN TOPPLED diagnostic dump",
        &["ERR_PERM"],
        "topple  # Admin Console only",
    ),
];

// ============================================================================
// 2. cairn-store Service (`cairn.store.v1`)
// ============================================================================

const STORE_OPS: &[OpSpec] = &[
    op(
        store_svc_op::INFO,
        "info",
        "Query volume metadata, active TXG, free blocks, and telemetry (48B StoreSvcInfo)",
        "StoreEndpoint(READ)",
        &[f("slot_idx", "Response BufferSlab slot (1), len >= 48")],
        "Cqe::slab(result=48, slot_idx=1) -> StoreSvcInfo",
        &["ERR_INVAL"],
        "store ls",
    ),
    op(
        store_svc_op::GET,
        "get",
        "Read CRC32C-verified payload of a named object",
        "StoreEndpoint(READ)",
        &[
            f("slab[0]", "encode_name_req(name: str16)"),
            f("args[0]", "max_resp_bytes"),
        ],
        "Cqe::slab(result=copied_len, slot_idx=1, extra=total_len) -> raw object bytes",
        &["ERR_INVAL", "ERR_AMBIGUOUS (-15)"],
        "store get net.conf",
    ),
    op(
        store_svc_op::PUT,
        "put",
        "Create or atomically overwrite a named object with KV tags",
        "StoreEndpoint(WRITE)",
        &[f("slab[0]", "encode_put_req(name: str16, tags: kv_list, data: bytes16)")],
        "Cqe::simple(result=obj_id)",
        &["ERR_PERM (sealed)", "ERR_NOMEM", "ERR_INVAL"],
        "put notes \"hello\" kind=doc space=user",
    ),
    op(
        store_svc_op::QUERY,
        "query",
        "Query objects matching (key, val) metadata tag filters",
        "StoreEndpoint(READ)",
        &[
            f("slab[0]", "encode_query_req(filters: kv_list)"),
            f("args[0]", "max_resp_bytes"),
        ],
        "Cqe::slab(result=byte_len, slot_idx=1) -> [count: u16][obj_record...]",
        &["ERR_INVAL"],
        "store find kind=config space=system",
    ),
    op(
        store_svc_op::SEAL,
        "seal",
        "Permanently seal a named object immutable (enables zero-copy MAP_SEALED)",
        "StoreEndpoint(WRITE)",
        &[f("slab[0]", "encode_name_req(name: str16)")],
        "Cqe::simple(result=OK)",
        &["ERR_INVAL", "ERR_AMBIGUOUS (-15)"],
        "seal net.conf",
    ),
    op(
        store_svc_op::DELETE,
        "delete",
        "Delete an unsealed named object (rejected with ERR_PERM if sealed)",
        "StoreEndpoint(WRITE)",
        &[f("slab[0]", "encode_name_req(name: str16)")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL", "ERR_AMBIGUOUS (-15)"],
        "rm scratch",
    ),
    op(
        store_svc_op::SNAP_CREATE,
        "snap_create",
        "Create a named O(1) Copy-on-Write store snapshot",
        "StoreEndpoint(WRITE)",
        &[f("slab[0]", "encode_name_req(label: str16)")],
        "Cqe::simple(result=txg)",
        &["ERR_INVAL", "ERR_NOMEM"],
        "snap baseline",
    ),
    op(
        store_svc_op::SNAP_LIST,
        "snap_list",
        "List all CoW snapshots and their transaction generations",
        "StoreEndpoint(READ)",
        &[f("slab[1]", "len = max_resp_bytes")],
        "Cqe::slab(result=byte_len, slot_idx=1) -> [count: u16][snap_record...]",
        &["ERR_INVAL"],
        "snap ls",
    ),
    op(
        store_svc_op::ROLLBACK,
        "rollback",
        "Atomically roll back store state to a named CoW snapshot",
        "StoreEndpoint(WRITE)",
        &[f("slab[0]", "encode_name_req(label: str16)")],
        "Cqe::simple(result=OK)",
        &["ERR_INVAL"],
        "rollback baseline",
    ),
    op(
        store_svc_op::MAP_SEALED,
        "map_sealed",
        "Obtain a zero-copy RO MemoryObject capability (READ|MAP) for a sealed object",
        "StoreEndpoint(READ) + CapEndpoint",
        &[
            f("slab[0]", "encode_name_req(name: str16)"),
            f("args[0]", "escrow_seq_token: u64"),
        ],
        "result = byte_len, aux32 = grant_id, aux64 = page_count (claim via OP_CAP_RECV)",
        &["ERR_PERM (unsealed)", "ERR_INVAL", "ERR_NOMEM"],
        "OP_CAP_RECV(ep, grant_id, 0, seq_token) -> RO MemoryObject",
    ),
    op(
        store_svc_op::SHUTDOWN,
        "shutdown",
        "Flush store, release cached RO MemoryObjects, emit marker, and park",
        "TrustTier::System (Supervisor)",
        &[],
        "Cqe::simple(result=OK)",
        &["ERR_PERM"],
        "store_client.shutdown(&mut sys)",
    ),
    op(
        store_svc_op::APPEND,
        "append",
        "Append bytes transactionally to an unsealed named object",
        "StoreEndpoint(WRITE)",
        &[f("slab[0]", "encode_append_req(name: str16, data: bytes16)")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM (sealed)", "ERR_INVAL"],
        "append notes \"more text\"",
    ),
    op(
        store_svc_op::TAG_EDIT,
        "tag_edit",
        "Add and/or remove (key, val) metadata tags on an unsealed object",
        "StoreEndpoint(WRITE)",
        &[
            f("slab[0]", "encode_tag_edit_req(name, add_kv, remove_kv)"),
            f("args[0]", "max_resp_bytes"),
        ],
        "Cqe::slab(result=byte_len, slot_idx=1) -> updated kv_list",
        &["ERR_PERM (sealed)", "ERR_INVAL"],
        "tag notes +env=dev -draft",
    ),
    op(
        store_svc_op::GET_CHUNK,
        "get_chunk",
        "Read a CRC32C-verified slice of a named object at arbitrary byte offset",
        "StoreEndpoint(READ)",
        &[
            f("slab[0]", "encode_name_req(name: str16)"),
            f("args[0]", "byte_offset"),
            f("args[1]", "max_resp_bytes (0 = full slot)"),
        ],
        "Cqe::slab(result=written, slot_idx=1, extra=total_size)",
        &["ERR_INVAL", "ERR_AMBIGUOUS (-15)"],
        "store_client.get_chunk(&mut sys, \"term\", 0, 4096)",
    ),
    op(
        store_svc_op::PUT_BEGIN,
        "put_begin",
        "Begin a multi-chunk staged object upload (up to 4 MiB)",
        "StoreEndpoint(WRITE)",
        &[
            f("slab[0]", "encode_put_begin_req(name, tags)"),
            f("args[0]", "expected_total_bytes"),
            f("args[1]", "flags (bit 0 = PUT_BEGIN_FLAG_SCOPED_STRICT)"),
        ],
        "Cqe::simple(result=stage_id)",
        &["ERR_INVAL", "ERR_BUSY", "ERR_NOMEM"],
        "store_client.put_staged(&mut sys, name, tags, bytes)",
    ),
    op(
        store_svc_op::PUT_CHUNK,
        "put_chunk",
        "Append a raw byte chunk to an active PUT_BEGIN upload",
        "StoreEndpoint(WRITE)",
        &[
            f("slab[0]", "raw chunk bytes (len <= slot_size)"),
            f("args[0]", "stage_id"),
            f("args[1]", "byte_offset (must equal current staged length)"),
        ],
        "Cqe::simple(result=new_staged_len)",
        &["ERR_INVAL", "ERR_OVERFLOW"],
        "PUT_CHUNK args=[stage_id, offset]",
    ),
    op(
        store_svc_op::PUT_COMMIT,
        "put_commit",
        "Atomically commit a staged multi-chunk upload into CairnStore",
        "StoreEndpoint(WRITE)",
        &[f("args[0]", "stage_id")],
        "Cqe::simple(result=obj_id)",
        &["ERR_INVAL", "ERR_PERM"],
        "PUT_COMMIT args=[stage_id]",
    ),
    op(
        store_svc_op::UNSEAL,
        "unseal",
        "Unseal a sealed object (Admin-only), revoking cached MAP_SEALED RO caps first",
        "TrustTier::System (Admin)",
        &[f("slab[0]", "encode_name_req(name: str16)")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "unseal net.conf",
    ),
    op(
        store_svc_op::PUT_SCOPED,
        "put_scoped",
        "Policy-enforced upsert keyed by (owner, space, kind, name) with unspoofable tags",
        "StoreEndpoint(WRITE)",
        &[f("slab[0]", "encode_scoped_put_req(owner, space, kind, name, tags, data)")],
        "Cqe::simple(result=obj_id)",
        &["ERR_PERM", "ERR_INVAL", "ERR_NOMEM"],
        "store put net.conf ...",
    ),
    op(
        store_svc_op::GET_SCOPED,
        "get_scoped",
        "Read CRC32C-verified payload uniquely addressed by (owner, space, kind, name)",
        "StoreEndpoint(READ)",
        &[
            f("slab[0]", "encode_scoped_key_req(owner, space, kind, name)"),
            f("args[0]", "max_resp_bytes"),
        ],
        "Cqe::slab(result=copied_len, slot_idx=1, extra=total_len)",
        &["ERR_INVAL"],
        "GET_SCOPED (owner, space, kind, name)",
    ),
    op(
        store_svc_op::GET_BY_ID,
        "get_by_id",
        "Read payload or byte slice directly by unambiguous ObjId",
        "StoreEndpoint(READ)",
        &[
            f("args[0]", "obj_id: u64"),
            f("args[1]", "byte_offset"),
            f("args[2]", "max_resp_bytes (0 = full slot)"),
        ],
        "Cqe::slab(result=copied_len, slot_idx=1, extra=total_len)",
        &["ERR_INVAL"],
        "cat #42",
    ),
    op(
        store_svc_op::META_BY_ID,
        "meta_by_id",
        "Read object metadata record directly by ObjId",
        "StoreEndpoint(READ)",
        &[
            f("args[0]", "obj_id: u64"),
            f("args[1]", "max_resp_bytes"),
        ],
        "Cqe::slab(result=byte_len, slot_idx=1) -> single obj_record",
        &["ERR_INVAL"],
        "META_BY_ID args=[42, 4096]",
    ),
    op(
        store_svc_op::DELETE_BY_ID,
        "delete_by_id",
        "Delete an unsealed object directly by ObjId",
        "StoreEndpoint(WRITE)",
        &[f("args[0]", "obj_id: u64")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM (sealed)", "ERR_INVAL"],
        "DELETE_BY_ID args=[42]",
    ),
    op(
        store_svc_op::FIND_AMBIGUOUS,
        "find_ambiguous",
        "List all (ObjId, owner, space, kind, name) candidates matching a bare name",
        "StoreEndpoint(READ)",
        &[
            f("slab[0]", "encode_name_req(name: str16)"),
            f("args[0]", "max_resp_bytes"),
        ],
        "Cqe::slab(result=byte_len, slot_idx=1, extra=total_matches)",
        &["ERR_INVAL"],
        "FIND_AMBIGUOUS \"config\"",
    ),
    universal_describe_op("store", "describe store"),
];

// ============================================================================
// 3. Filesystem Service (`cairn.fs.v1`)
// ============================================================================

const FS_OPS: &[OpSpec] = &[
    op(
        fs_op::LIST_DIR,
        "list_dir",
        "List directory entries confined within (dir_cap_id, rel_path)",
        "DirCap(LIST)",
        &[
            f("slab[0]", "(dir_cap_id: u32, rel_path: str16)"),
            f("args[0]", "max_resp_bytes"),
        ],
        "Cqe::slab(result=byte_len, slot_idx=1, extra=total_entries) -> [count: u16][FsDirEntry...]",
        &["ERR_PERM", "ERR_BADCAP", "ERR_INVAL"],
        "ls /ext4",
    ),
    op(
        fs_op::STAT,
        "stat",
        "Query file/directory size, kind, and effective rights under DirCap",
        "DirCap(READ | LIST)",
        &[f("slab[0]", "(dir_cap_id: u32, rel_path: str16)")],
        "Cqe::slab(result=13, slot_idx=1) -> FsStat (size:u64, is_dir:u8, rights:u32)",
        &["ERR_PERM", "ERR_BADCAP", "ERR_INVAL"],
        "stat /ext4/hello.txt",
    ),
    op(
        fs_op::READ_CHUNK,
        "read_chunk",
        "Read a byte slice from (dir_cap_id, rel_path) at byte_offset",
        "DirCap(READ)",
        &[
            f("slab[0]", "(dir_cap_id: u32, rel_path: str16)"),
            f("args[0]", "byte_offset"),
            f("args[1]", "max_len (0 = full slot)"),
        ],
        "Cqe::slab(result=copied_len, slot_idx=1, extra=total_file_size)",
        &["ERR_PERM", "ERR_BADCAP", "ERR_INVAL"],
        "cat /ext4/hello.txt",
    ),
    op(
        fs_op::WRITE_SMALL,
        "write_small",
        "Single-shot atomic write for files <= 3.5 KiB (FS_WRITE_SMALL_MAX)",
        "DirCap(WRITE | CREATE)",
        &[f("slab[0]", "(dir_cap_id: u32, rel_path: str16, data: bytes16)")],
        "Cqe::simple(result=written_len)",
        &["ERR_PERM", "ERR_BADCAP", "ERR_INVAL"],
        "write /ext4/note.txt \"hello\"",
    ),
    op(
        fs_op::WRITE_BEGIN,
        "write_begin",
        "Begin a multi-chunk streaming write (up to 16 MiB)",
        "DirCap(WRITE | CREATE)",
        &[
            f("slab[0]", "(dir_cap_id: u32, rel_path: str16)"),
            f("args[0]", "expected_total_bytes (0 = unspecified)"),
        ],
        "Cqe::simple(result=stage_id)",
        &["ERR_PERM", "ERR_BADCAP", "ERR_BUSY"],
        "WRITE_BEGIN (dir_cap, rel_path)",
    ),
    op(
        fs_op::WRITE_CHUNK,
        "write_chunk",
        "Append a raw payload chunk to an active streaming write",
        "DirCap(WRITE)",
        &[
            f("slab[0]", "raw chunk bytes (len <= slot_size)"),
            f("args[0]", "stage_id"),
            f("args[1]", "byte_offset"),
        ],
        "Cqe::simple(result=new_staged_len)",
        &["ERR_INVAL", "ERR_REVOKED", "ERR_OVERFLOW"],
        "WRITE_CHUNK args=[stage_id, offset]",
    ),
    op(
        fs_op::WRITE_COMMIT,
        "write_commit",
        "Atomically commit a staged streaming write into the backing mount",
        "DirCap(WRITE)",
        &[f("args[0]", "stage_id")],
        "Cqe::simple(result=committed_len)",
        &["ERR_INVAL", "ERR_REVOKED", "ERR_PERM"],
        "WRITE_COMMIT args=[stage_id]",
    ),
    op(
        fs_op::MKDIR,
        "mkdir",
        "Create a directory under (dir_cap_id, rel_path)",
        "DirCap(CREATE)",
        &[f("slab[0]", "(dir_cap_id: u32, rel_path: str16)")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_BADCAP", "ERR_INVAL"],
        "mkdir /ext4/work",
    ),
    op(
        fs_op::REMOVE,
        "remove",
        "Remove a file or empty directory under (dir_cap_id, rel_path)",
        "DirCap(DELETE)",
        &[f("slab[0]", "(dir_cap_id: u32, rel_path: str16)")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_BADCAP", "ERR_INVAL"],
        "rm /ext4/note.txt",
    ),
    op(
        fs_op::RENAME,
        "rename",
        "Rename old_rel to new_rel within the same DirCap root",
        "DirCap(WRITE | DELETE)",
        &[f("slab[0]", "(dir_cap_id: u32, old_rel: str16, new_rel: str16)")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_BADCAP", "ERR_INVAL"],
        "mv /ext4/a.txt /ext4/b.txt",
    ),
    op(
        fs_op::SYNC,
        "sync",
        "Flush dirty buffers for dir_cap_id's mount (or all mounts if 0 as Admin)",
        "DirCap(WRITE) or TrustTier::System",
        &[f("args[0]", "dir_cap_id (0 = all mounts for Admin)")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_BADCAP"],
        "SYNC args=[dir_cap_id]",
    ),
    op(
        fs_op::MOUNT,
        "mount",
        "Attach a declarative filesystem mount (ext4/fat32/9p/tmpfs) with cap rights",
        "TrustTier::System (Admin)",
        &[f("slab[0]", "encoded MountSpec (mount_point, source, fs, rights, optional)")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL", "ERR_BUSY"],
        "mount /tmp tmpfs tmpfs rw",
    ),
    op(
        fs_op::UMOUNT,
        "umount",
        "Detach a mount point and cascade-revoke all DirCaps rooted beneath it",
        "TrustTier::System (Admin)",
        &[f("slab[0]", "mount_point: str16")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "umount /tmp",
    ),
    op(
        fs_op::LIST_MOUNTS,
        "list_mounts",
        "List all active mounts, backing sources, fs kinds, and rights",
        "FsEndpoint(ANY)",
        &[f("args[0]", "max_resp_bytes (0 = full slot)")],
        "Cqe::slab(result=byte_len, slot_idx=1, extra=total_mounts) -> [count: u16][MountInfo...]",
        &["ERR_INVAL"],
        "mounts",
    ),
    op(
        fs_op::LOAD_MOUNTS_CONF,
        "load_mounts_conf",
        "Parse and apply a declarative mounts.conf document",
        "TrustTier::System (Admin)",
        &[f("slab[0]", "UTF-8 mounts.conf text (len bytes)")],
        "Cqe::simple(result=newly_mounted_count)",
        &["ERR_PERM", "ERR_INVAL"],
        "LOAD_MOUNTS_CONF (mounts.conf)",
    ),
    op(
        fs_op::MINT_DIR_CAP,
        "mint_dir_cap",
        "Mint a root DirCap handle at canonical path with bounded DirRights",
        "TrustTier::System (Admin)",
        &[f("slab[0]", "(path: str16, rights_bits: u32)")],
        "Cqe::simple(result=dir_cap_id)",
        &["ERR_PERM", "ERR_INVAL"],
        "MINT_DIR_CAP (\"/ext4\", READ|LIST)",
    ),
    op(
        fs_op::ATTENUATE_DIR_CAP,
        "attenuate_dir_cap",
        "Monotonically derive a narrower child DirCap confined to subpath (no '..' escape)",
        "Parent DirCap(ANY)",
        &[f("slab[0]", "(parent_cap_id: u32, subpath: str16, rights_mask: u32)")],
        "Cqe::simple(result=child_dir_cap_id)",
        &["ERR_PERM (widening)", "ERR_BADCAP", "ERR_INVAL"],
        "ATTENUATE_DIR_CAP (root_cap, \"logs\", READ|LIST)",
    ),
    op(
        fs_op::REVOKE_DIR_CAP,
        "revoke_dir_cap",
        "Cascade-revoke a DirCap handle, all derived children, and in-flight staged writes",
        "DirCap owner or Admin",
        &[f("args[0]", "dir_cap_id")],
        "Cqe::simple(result=revoked_count)",
        &["ERR_BADCAP", "ERR_PERM"],
        "REVOKE_DIR_CAP args=[dir_cap_id]",
    ),
    op(
        fs_op::SHUTDOWN,
        "shutdown",
        "Sync all mounts cleanly, emit FS_SVC_SHUTDOWN_MARKER, and park",
        "TrustTier::System (Admin)",
        &[],
        "Cqe::simple(result=OK)",
        &["ERR_PERM"],
        "fs_client.shutdown(&mut sys)",
    ),
    universal_describe_op("fs", "describe fs"),
];

// ============================================================================
// 4. Block Driver Service (`cairn.blk.v1`)
// ============================================================================

const BLK_OPS: &[OpSpec] = &[
    op(
        blk_op::ATTACH,
        "attach",
        "Bind blk-svc to the N-th VirtIO-PCI/NVMe block device inside its own IommuDomain",
        "TrustTier::System (Supervisor)",
        &[f("args[0]", "blk_ordinal (0, 1, 2, ...)")],
        "result = capacity_sectors, aux32 = iommu_kind",
        &["ERR_INVAL", "ERR_BUSY", "ERR_PERM"],
        "blk_client.attach(&mut sys, 0)",
    ),
    op(
        blk_op::INFO,
        "info",
        "Query attached block device sector capacity and hardware IOMMU backend",
        "BlkEndpoint(READ)",
        &[],
        "result = capacity_sectors, aux32 = iommu_kind",
        &["ERR_INVAL"],
        "blk info",
    ),
    op(
        blk_op::READ_SECTOR,
        "read_sector",
        "Read one 512-byte sector at LBA into shared BufferSlab",
        "BlkEndpoint(READ)",
        &[
            f("args[0]", "lba: u64 (512-byte sector index)"),
            f("slab[slot_idx]", "Destination slice (len = 512)"),
        ],
        "Cqe::slab(result=512, slot_idx)",
        &["ERR_INVAL", "ERR_PERM"],
        "blk read 0",
    ),
    op(
        blk_op::WRITE_SECTOR,
        "write_sector",
        "Write one 512-byte sector at LBA from shared BufferSlab",
        "BlkEndpoint(WRITE)",
        &[
            f("args[0]", "lba: u64 (512-byte sector index)"),
            f("slab[slot_idx]", "Source 512-byte sector payload (len = 512)"),
        ],
        "Cqe::slab(result=512, slot_idx)",
        &["ERR_INVAL", "ERR_PERM"],
        "blk_client.write_sector(&mut sys, lba, &buf)",
    ),
    op(
        blk_op::FLUSH,
        "flush",
        "Flush volatile block device write caches (VIRTIO_BLK_T_FLUSH / NVMe Flush)",
        "BlkEndpoint(WRITE)",
        &[],
        "Cqe::simple(result=OK)",
        &["ERR_INVAL"],
        "blk_client.flush(&mut sys)",
    ),
    op(
        blk_op::SHUTDOWN,
        "shutdown",
        "Quiesce block device, unmap IOMMU DMA region, emit shutdown marker, and park",
        "TrustTier::System (Supervisor)",
        &[],
        "Cqe::simple(result=OK)",
        &["ERR_PERM"],
        "blk_client.shutdown(&mut sys)",
    ),
    universal_describe_op("blk", "describe blk"),
];

// ============================================================================
// 5. Network Service (`cairn.net.v1`)
// ============================================================================

const NET_OPS: &[OpSpec] = &[
    op(
        net_op::INFO,
        "info",
        "Query VirtIO-Net MAC, IPv4, gateway, DNS, link status, and IOMMU backend",
        "NetEndpoint(ANY)",
        &[f("slab[0]", "Destination for 32-byte NetInfo")],
        "Cqe::slab(result=32, slot_idx=0) -> NetInfo",
        &["ERR_INVAL"],
        "net",
    ),
    op(
        net_op::PING,
        "ping",
        "Send an ICMPv4 Echo Request and await reply",
        "NetPolicy(ICMP)",
        &[
            f("args[0]", "dst_ip (BE u32 IPv4)"),
            f("args[1]", "sequence (u16)"),
            f("args[2]", "poll_limit (0 = service default)"),
        ],
        "Cqe::simple(result=echoed_seq)",
        &["ERR_PERM", "ERR_TIMEOUT", "ERR_INVAL"],
        "ping 10.0.2.2 3",
    ),
    op(
        net_op::DNS_RESOLVE,
        "dns_resolve",
        "Resolve UTF-8 hostname to IPv4 A record over UDP/53",
        "NetPolicy(DNS)",
        &[
            f("slab[0]", "UTF-8 hostname (len bytes)"),
            f("args[0]", "optional DNS server BE u32 IPv4 (0 = default)"),
        ],
        "Cqe::simple(result=ipv4_be_u32)",
        &["ERR_PERM", "ERR_TIMEOUT", "ERR_INVAL"],
        "dns example.com",
    ),
    op(
        net_op::HTTP_GET,
        "http_get",
        "Perform an HTTP/1.0 or TLS 1.3 HTTPS GET request with chunked body caching",
        "NetPolicy(TCP_OUT)",
        &[
            f("slab[0]", "UTF-8 URL (len bytes)"),
            f("args[0]", "optional pre-resolved IPv4 BE u32 (0 = DNS)"),
            f("args[1]", "flags: HTTP_FLAG_TLS (1<<0) | HTTP_FLAG_INSECURE (1<<1)"),
            f("args[2]", "max first-chunk receive capacity"),
        ],
        "Cqe::slab(result=written, extra=total_bytes) -> response prefix (stream rest via HTTP_READ_CHUNK)",
        &["ERR_PERM", "ERR_TIMEOUT", "ERR_INVAL"],
        "https https://example.com/",
    ),
    op(
        net_op::TCP_LISTEN,
        "tcp_listen",
        "Bind a passive IPv4 TCP listener on local port",
        "NetPolicy(TCP_LISTEN, port)",
        &[f("args[0]", "local_port: u16")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_BUSY", "ERR_INVAL"],
        "httpd --port 8080",
    ),
    op(
        net_op::TCP_ACCEPT,
        "tcp_accept",
        "Accept an established incoming IPv4 TCP connection",
        "NetPolicy(TCP_LISTEN, port)",
        &[
            f("args[0]", "local_port: u16"),
            f("args[1]", "max_polls (0 = non-blocking)"),
        ],
        "result = conn_id, aux32 = peer_port, aux64 = peer_ip_be (or ERR_AGAIN)",
        &["ERR_AGAIN", "ERR_PERM", "ERR_INVAL"],
        "net_client.tcp_accept(&mut sys, 8080, 0)",
    ),
    op(
        net_op::TCP_SEND,
        "tcp_send",
        "Send bytes from BufferSlab over an established TCP connection",
        "Connection owner",
        &[
            f("args[0]", "conn_id: u32"),
            f("slab[slot_idx]", "Payload bytes (len)"),
        ],
        "Cqe::slab(result=sent_bytes)",
        &["ERR_INVAL", "ERR_AGAIN", "ERR_REVOKED"],
        "net_client.tcp_send(&mut sys, conn_id, bytes)",
    ),
    op(
        net_op::TCP_RECV,
        "tcp_recv",
        "Receive bytes from a TCP connection into BufferSlab",
        "Connection owner",
        &[
            f("args[0]", "conn_id: u32"),
            f("args[1]", "max_polls (0 = non-blocking)"),
            f("slab[slot_idx]", "Destination buffer (len = max_bytes)"),
        ],
        "Cqe::slab(result=recv_bytes) (0 = peer EOF, ERR_AGAIN = none ready)",
        &["ERR_AGAIN", "ERR_TIMEOUT", "ERR_INVAL"],
        "net_client.tcp_recv(&mut sys, conn_id, &mut buf, 0)",
    ),
    op(
        net_op::TCP_CLOSE,
        "tcp_close",
        "Initiate clean TCP FIN|ACK close on conn_id",
        "Connection owner",
        &[f("args[0]", "conn_id: u32")],
        "Cqe::simple(result=OK)",
        &["ERR_INVAL"],
        "net_client.tcp_close(&mut sys, conn_id)",
    ),
    op(
        net_op::UDP_SEND,
        "udp_send",
        "Send an IPv4 UDP datagram from BufferSlab",
        "NetPolicy(UDP)",
        &[
            f("args[0]", "dst_ip (BE u32)"),
            f("args[1]", "(src_port << 16) | dst_port"),
            f("slab[slot_idx]", "Datagram payload (len bytes)"),
        ],
        "Cqe::slab(result=sent_bytes)",
        &["ERR_PERM", "ERR_INVAL"],
        "net_client.udp_send(&mut sys, dst_ip, src_port, dst_port, data)",
    ),
    op(
        net_op::UDP_RECV,
        "udp_recv",
        "Receive an IPv4 UDP datagram on local_port (8B UdpRecvHeader + payload)",
        "NetPolicy(UDP)",
        &[
            f("args[0]", "local_port: u16"),
            f("args[1]", "max_polls (0 = non-blocking)"),
            f("slab[slot_idx]", "Destination buffer (len = max_bytes)"),
        ],
        "Cqe::slab(result=total_bytes) -> [UdpRecvHeader(8B)][payload]",
        &["ERR_AGAIN", "ERR_PERM", "ERR_INVAL"],
        "net_client.udp_recv(&mut sys, port, &mut buf, 0)",
    ),
    op(
        net_op::TCP_CONNECT,
        "tcp_connect",
        "Open an outbound IPv4 TCP connection",
        "NetPolicy(TCP_OUT)",
        &[
            f("args[0]", "dst_ip (BE u32)"),
            f("args[1]", "dst_port: u16"),
            f("args[2]", "poll_limit (0 = default)"),
        ],
        "Cqe::simple(result=conn_id)",
        &["ERR_PERM", "ERR_TIMEOUT", "ERR_INVAL"],
        "nc 10.0.2.2 80",
    ),
    op(
        net_op::SHUTDOWN,
        "shutdown",
        "Quiesce VirtIO-Net, unmap IOMMU DMA, emit shutdown marker, and park",
        "TrustTier::System (Supervisor)",
        &[],
        "Cqe::simple(result=OK)",
        &["ERR_PERM"],
        "net_client.shutdown(&mut sys)",
    ),
    op(
        net_op::HTTP_READ_CHUNK,
        "http_read_chunk",
        "Stream subsequent chunks of a cached HTTP_GET response body",
        "NetEndpoint(ANY)",
        &[
            f("args[0]", "transfer_id (original HTTP_GET user_data, or 0 for latest)"),
            f("args[1]", "byte_offset into cached body"),
            f("slab[slot_idx]", "Destination buffer (len <= slot_size)"),
        ],
        "Cqe::slab(result=written, extra=total_bytes)",
        &["ERR_INVAL"],
        "HTTP_READ_CHUNK args=[xfer_id, offset]",
    ),
    op(
        net_op::ATTACH_CLIENT,
        "attach_client",
        "Attach a direct multi-client SPSC ring on an escrowed CapEndpoint",
        "TrustTier::System (Supervisor)",
        &[
            f("cap_or_grant", "escrow grant_id (non-zero)"),
            f("args[0]", "slot_size (0 = default)"),
            f("args[1]", "escrow_seq_token: u64"),
        ],
        "Cqe::simple(result=client_slot)",
        &["ERR_PERM", "ERR_BUSY", "ERR_BADCAP"],
        "ATTACH_CLIENT cap=grant_id args=[4096, seq_token]",
    ),
    op(
        net_op::DETACH_CLIENT,
        "detach_client",
        "Detach direct client slot, unmapping its ring and closing owned sockets",
        "TrustTier::System (Supervisor)",
        &[f("args[0]", "client_slot (0..MAX_NET_CLIENTS)")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "DETACH_CLIENT args=[slot]",
    ),
    op(
        net_op::SET_CLIENT_POLICY,
        "set_client_policy",
        "Set or monotonically attenuate a client's 58-byte NetPolicy ACL",
        "Supervisor (any slot) or Client (self, attenuate-only)",
        &[
            f("slab[0]", "58-byte encoded NetPolicy"),
            f("args[0]", "client_slot or NET_POLICY_SELF"),
            f("args[1]", "flags (NET_POLICY_FLAG_ATTENUATE)"),
        ],
        "Cqe::slab(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "SET_CLIENT_POLICY (self, narrowed_policy)",
    ),
    op(
        net_op::GET_CLIENT_POLICY,
        "get_client_policy",
        "Query active 58-byte NetPolicy ACL for a client slot",
        "Supervisor (any slot) or Client (self)",
        &[f("args[0]", "client_slot or NET_POLICY_SELF")],
        "Cqe::slab(result=58) -> NetPolicy",
        &["ERR_PERM", "ERR_INVAL"],
        "GET_CLIENT_POLICY args=[NET_POLICY_SELF]",
    ),
    op(
        net_op::IPV6_INFO,
        "ipv6_info",
        "Query local IPv6 EUI-64 link-local, global/ULA address, and default router",
        "NetEndpoint(ANY)",
        &[f("slab[0]", "Destination for 56-byte NetIpv6Info")],
        "Cqe::slab(result=56) -> NetIpv6Info",
        &["ERR_INVAL"],
        "net_client.ipv6_info(&mut sys)",
    ),
    op(
        net_op::DNS_RESOLVE_AAAA,
        "dns_resolve_aaaa",
        "Resolve UTF-8 hostname to 16-byte IPv6 AAAA record over UDP/53",
        "NetPolicy(DNS)",
        &[
            f("slab[0]", "UTF-8 hostname (len bytes)"),
            f("args[0]", "optional IPv4 DNS server BE u32 (0 = default)"),
        ],
        "Cqe::slab(result=16) -> [ipv6: 16 bytes]",
        &["ERR_PERM", "ERR_TIMEOUT", "ERR_INVAL"],
        "dig example.com AAAA",
    ),
    op(
        net_op::TCP_CONNECT_V6,
        "tcp_connect_v6",
        "Open an outbound IPv6 TCP connection",
        "NetPolicy(TCP_OUT)",
        &[
            f("args[0]", "dst_ipv6[0..8] (BE u64)"),
            f("args[1]", "dst_ipv6[8..16] (BE u64)"),
            f("args[2]", "dst_port: u16"),
            f("args[3]", "poll_limit (0 = default)"),
        ],
        "Cqe::simple(result=conn_id)",
        &["ERR_PERM", "ERR_TIMEOUT", "ERR_INVAL"],
        "TCP_CONNECT_V6 args=[hi64, lo64, 443, 0]",
    ),
    op(
        net_op::TCP_LISTEN_V6,
        "tcp_listen_v6",
        "Bind an IPv6 or dual-stack TCP listener",
        "NetPolicy(TCP_LISTEN, port)",
        &[
            f("args[0]", "local_port: u16"),
            f("args[1]", "v6_only (0 = dual-stack, 1 = IPV6_V6ONLY)"),
        ],
        "Cqe::simple(result=port)",
        &["ERR_PERM", "ERR_BUSY", "ERR_INVAL"],
        "TCP_LISTEN_V6 args=[8080, 0]",
    ),
    op(
        net_op::UDP_SEND_V6,
        "udp_send_v6",
        "Send an IPv6 UDP datagram from BufferSlab",
        "NetPolicy(UDP)",
        &[
            f("args[0]", "dst_ipv6[0..8] (BE u64)"),
            f("args[1]", "dst_ipv6[8..16] (BE u64)"),
            f("args[2]", "(src_port << 16) | dst_port"),
            f("slab[slot_idx]", "Datagram payload (len bytes)"),
        ],
        "Cqe::slab(result=sent_bytes)",
        &["ERR_PERM", "ERR_INVAL"],
        "UDP_SEND_V6 args=[hi64, lo64, ports]",
    ),
    op(
        net_op::UDP_RECV_V6,
        "udp_recv_v6",
        "Receive an IPv6 UDP datagram (20B UdpRecvHeaderV6 + payload)",
        "NetPolicy(UDP)",
        &[
            f("args[0]", "local_port: u16"),
            f("args[1]", "max_polls (0 = non-blocking)"),
            f("slab[slot_idx]", "Destination buffer (len = max_bytes)"),
        ],
        "Cqe::slab(result=total_bytes) -> [UdpRecvHeaderV6(20B)][payload]",
        &["ERR_AGAIN", "ERR_PERM", "ERR_INVAL"],
        "UDP_RECV_V6 args=[port, 0]",
    ),
    op(
        net_op::PING6,
        "ping6",
        "Send an ICMPv6 Echo Request and return RTT in microseconds",
        "NetPolicy(ICMP)",
        &[
            f("args[0]", "dst_ipv6[0..8] (BE u64)"),
            f("args[1]", "dst_ipv6[8..16] (BE u64)"),
            f("args[2]", "sequence (u16)"),
            f("args[3]", "poll_limit (0 = default)"),
        ],
        "result = rtt_us, aux32 = echoed_seq, aux64 = rtt_us",
        &["ERR_PERM", "ERR_TIMEOUT", "ERR_INVAL"],
        "PING6 args=[hi64, lo64, 1, 0]",
    ),
    op(
        net_op::TCP_ACCEPT_V6,
        "tcp_accept_v6",
        "Accept an established IPv6 or dual-stack TCP connection",
        "NetPolicy(TCP_LISTEN, port)",
        &[
            f("args[0]", "local_port: u16"),
            f("args[1]", "max_polls (0 = non-blocking)"),
            f("slab[slot_idx]", "Destination for 20-byte IPv6 peer descriptor"),
        ],
        "Cqe::slab(result=conn_id, extra=peer_port) -> [peer_ip:16, port:u16, is_v6:u8, pad:u8]",
        &["ERR_AGAIN", "ERR_PERM", "ERR_INVAL"],
        "TCP_ACCEPT_V6 args=[8080, 0]",
    ),
    op(
        net_op::LOAD_NET_CONF,
        "load_net_conf",
        "Parse and apply declarative net.conf (DHCPv4 + static fallback + MTU/DNS)",
        "TrustTier::System (Supervisor)",
        &[f("slab[0]", "UTF-8 net.conf text (len bytes)")],
        "Cqe::slab(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "LOAD_NET_CONF (net.conf)",
    ),
    universal_describe_op("net", "describe net"),
];

// ============================================================================
// 6. Framebuffer & Capability Compositor (`cairn.fb.v1`)
// ============================================================================

const FB_OPS: &[OpSpec] = &[
    op(
        fb_op::INFO,
        "info",
        "Query display scanout width, height, stride, and BGRX8888 pixel format",
        "FbEndpoint(ANY)",
        &[f("slab[0]", "Destination for 16-byte FbInfo")],
        "Cqe::slab(result=16, slot_idx=0) -> FbInfo",
        &["ERR_INVAL"],
        "fb.info(&mut sys)",
    ),
    op(
        fb_op::FLUSH,
        "flush",
        "Flush accumulated dirty regions to VirtIO-GPU scanout",
        "FbEndpoint(WRITE)",
        &[],
        "Cqe::simple(result=OK)",
        &["ERR_INVAL"],
        "fb.flush(&mut sys)",
    ),
    op(
        fb_op::SHUTDOWN,
        "shutdown",
        "Detach display backend, unmap IOMMU DMA, emit shutdown marker, and park",
        "TrustTier::System (Supervisor)",
        &[],
        "Cqe::simple(result=OK)",
        &["ERR_PERM"],
        "fb.shutdown(&mut sys)",
    ),
    op(
        fb_op::SURFACE_CREATE,
        "surface_create",
        "Create a tiled compositor window surface with unspoofable TrustTier chrome",
        "FbEndpoint(WRITE) (tier clamped to client max_trust_tier)",
        &[f("slab[0]", "FbSurfaceCreateReq (width:u32, height:u32, tier:u8, title:str16)")],
        "Cqe::slab(result=surface_id)",
        &["ERR_PERM", "ERR_INVAL", "ERR_BUSY"],
        "GuiWindow::open(GuiWindowConfig::new(\"Cairn Clock\", 560, 480))",
    ),
    op(
        fb_op::SURFACE_ATTACH_MEM,
        "surface_attach_mem",
        "Attach a zero-copy RO (READ|MAP) MemoryObject pixel surface via OP_CAP_SEND",
        "FbEndpoint(WRITE) + MemoryObject(READ|MAP)",
        &[
            f("cap_or_grant", "escrow grant_id from OP_CAP_SEND"),
            f("args[0]", "surface_id: u32"),
            f("args[1]", "(width << 32) | height"),
            f("args[2]", "escrow_seq_token: u64"),
        ],
        "Cqe::simple(result=OK)",
        &["ERR_BADCAP", "ERR_PERM", "ERR_INVAL"],
        "fb.surface_attach_mem(&mut sys, sid, w, h, mem_cap, token)",
    ),
    op(
        fb_op::SURFACE_PRESENT,
        "surface_present",
        "Composite a dirty rectangle from the attached RO surface and flush to display",
        "Surface owner",
        &[
            f("args[0]", "surface_id: u32"),
            f("args[1]", "(dirty_x << 32) | dirty_y"),
            f("args[2]", "(dirty_w << 32) | dirty_h"),
        ],
        "Cqe::simple(result=OK)",
        &["ERR_INVAL", "ERR_PERM"],
        "win.present()",
    ),
    op(
        fb_op::SURFACE_DESTROY,
        "surface_destroy",
        "Unmap surface MemoryObject, close cap, destroy window, and re-tile",
        "Surface owner",
        &[f("args[0]", "surface_id: u32")],
        "Cqe::simple(result=OK)",
        &["ERR_INVAL"],
        "win.close()",
    ),
    op(
        fb_op::POLL_INPUT,
        "poll_input",
        "Poll packed 16-byte FbInputEvent records gated strictly to the focused surface",
        "Surface owner (input gated by focus & SAK)",
        &[
            f("args[0]", "surface_id: u32"),
            f("slab[1]", "Destination slot for packed FbInputEvent[]"),
        ],
        "Cqe::slab(result=bytes_written, slot_idx=1) (0 if unfocused; Err if closed)",
        &["ERR_REVOKED (closed)", "ERR_INVAL"],
        "win.poll_event()",
    ),
    op(
        fb_op::SET_FOCUS,
        "set_focus",
        "Switch compositor keyboard/clipboard focus to surface_id",
        "TrustTier::System or surface owner",
        &[f("args[0]", "surface_id: u32")],
        "Cqe::simple(result=OK)",
        &["ERR_INVAL", "ERR_PERM"],
        "fb.set_focus(&mut sys, sid)",
    ),
    op(
        fb_op::CLIPBOARD_SET,
        "clipboard_set",
        "Write up to 4 KiB into the compositor-owned capability clipboard (focused only)",
        "Focused surface owner",
        &[
            f("args[0]", "surface_id: u32 (must hold active focus)"),
            f("slab[0]", "Clipboard payload (len <= 4096)"),
        ],
        "Cqe::slab(result=OK)",
        &["ERR_PERM (unfocused)", "ERR_INVAL"],
        "fb.clipboard_set(&mut sys, sid, bytes)",
    ),
    op(
        fb_op::CLIPBOARD_GET,
        "clipboard_get",
        "Read compositor-owned capability clipboard (strictly focused surface only)",
        "Focused surface owner",
        &[
            f("args[0]", "surface_id: u32 (must hold active focus)"),
            f("slab[0]", "Destination buffer (len = capacity)"),
        ],
        "Cqe::slab(result=bytes_written)",
        &["ERR_PERM (unfocused)", "ERR_INVAL"],
        "fb.clipboard_get(&mut sys, sid, &mut buf)",
    ),
    op(
        fb_op::SURFACE_RESIZE_INFO,
        "surface_resize_info",
        "Query compositor-assigned tile content geometry (content_w, content_h)",
        "Surface owner",
        &[f("args[0]", "surface_id: u32")],
        "result = OK, aux64 = (content_w << 32) | content_h",
        &["ERR_INVAL"],
        "fb.surface_resize_info(&mut sys, sid)",
    ),
    op(
        fb_op::TOGGLE_DASHBOARD,
        "toggle_dashboard",
        "Toggle, show, or hide the right-hand live system dashboard drawer",
        "FbEndpoint(WRITE)",
        &[f("args[0]", "0 = toggle, 1 = show, 2 = hide")],
        "Cqe::simple(result=is_open (0|1))",
        &["ERR_INVAL"],
        "fb.toggle_dashboard(&mut sys, 0)",
    ),
    op(
        fb_op::ATTACH_CLIENT,
        "attach_client",
        "Attach an independent GUI client SPSC ring into slot 0..8 with max_trust_tier",
        "TrustTier::System (Supervisor)",
        &[
            f("cap_or_grant", "escrow grant_id transferring client CapEndpoint"),
            f("args[0]", "client_slot (0..8)"),
            f("args[1]", "max_trust_tier (TrustTier as u8)"),
            f("args[2]", "escrow_seq_token: u64"),
        ],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_BUSY", "ERR_INVAL"],
        "ATTACH_CLIENT cap=grant args=[slot, User, seq]",
    ),
    op(
        fb_op::DETACH_CLIENT,
        "detach_client",
        "Detach GUI client slot, destroy its surfaces, and re-tile remaining windows",
        "TrustTier::System (Supervisor)",
        &[f("args[0]", "client_slot (0..8)")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "DETACH_CLIENT args=[slot]",
    ),
    op(
        fb_op::POLL_SPAWN_REQ,
        "poll_spawn_req",
        "Pop pending GUI launcher spawn request and closed-client bitmask",
        "TrustTier::System (Supervisor)",
        &[],
        "result = app_kind, aux32 = closed_client_mask, aux64 = active_client_mask",
        &["ERR_PERM"],
        "POLL_SPAWN_REQ",
    ),
    op(
        fb_op::SPAWN_APP,
        "spawn_app",
        "Request supervisor to launch a new isolated native GUI application domain",
        "FbEndpoint(WRITE) (blocked during Ctrl+] SAK)",
        &[
            f("args[0]", "app_kind (fb_spawn_app::TERM / MONITOR / CLOCK / BY_NAME)"),
            f("slab[0]", "Optional UTF-8 binary name when app_kind == BY_NAME"),
        ],
        "Cqe::simple(result=OK)",
        &["ERR_PERM (SAK active)", "ERR_INVAL"],
        "fb.spawn_app(&mut sys, fb_spawn_app::CLOCK)",
    ),
    op(
        fb_op::PUBLISH_DOMAINS,
        "publish_domains",
        "Publish packed 64B FbDomainRecord telemetry snapshots for System-tier GUI monitors",
        "TrustTier::System (Supervisor)",
        &[f("slab[0]", "Packed FbDomainRecord[] (len bytes)")],
        "Cqe::slab(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "PUBLISH_DOMAINS (records)",
    ),
    op(
        fb_op::QUERY_DOMAINS,
        "query_domains",
        "Read supervisor-published FbDomainRecord telemetry records (System-tier only)",
        "TrustTier::System (max_trust_tier <= System)",
        &[f("slab[0]", "Destination buffer for FbDomainRecord[]")],
        "Cqe::slab(result=bytes_written)",
        &["ERR_PERM", "ERR_INVAL"],
        "gtop",
    ),
    op(
        fb_op::INJECT_INPUT,
        "inject_input",
        "Inject a batch of packed 16B FbInputEvent records from isolated hid-svc",
        "TrustTier::System (hid-svc / Supervisor)",
        &[
            f("args[0]", "event_count: u32"),
            f("slab[0]", "Packed FbInputEvent[] (count * 16 bytes)"),
        ],
        "Cqe::slab(result=accepted_count)",
        &["ERR_PERM", "ERR_INVAL"],
        "INJECT_INPUT args=[count]",
    ),
    op(
        fb_op::PUBLISH_LAUNCHER,
        "publish_launcher",
        "Publish dynamic Start Menu catalog discovered from cairn-store ui=gui tags",
        "TrustTier::System (Supervisor)",
        &[f("slab[0]", "[count: u16][FbLauncherEntry...]")],
        "Cqe::slab(result=count)",
        &["ERR_PERM", "ERR_INVAL"],
        "PUBLISH_LAUNCHER (entries)",
    ),
    op(
        fb_op::SHOW_TOPPLE,
        "show_topple",
        "Paint full-screen graphical CAIRN TOPPLED diagnostic screen and freeze display",
        "TrustTier::System (Supervisor)",
        &[f("slab[0]", "UTF-8 diagnostic lines")],
        "Cqe::slab(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "SHOW_TOPPLE (msg)",
    ),
    op(
        fb_op::SURFACE_SET_TITLE,
        "surface_set_title",
        "Update title bar text of an owned compositor surface",
        "Any GUI client (surface owner)",
        &[f("args[0]", "surface_id"), f("slab[0]", "UTF-8 title (<= 64 B)")],
        "Cqe::slab(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "SURFACE_SET_TITLE args=[sid]",
    ),
    universal_describe_op("fb", "describe fb"),
];

// ============================================================================
// 7. Audio Service (`cairn.audio.v1`)
// ============================================================================

const AUDIO_OPS: &[OpSpec] = &[
    op(
        audio_op::INFO,
        "info",
        "Query Intel HDA / mixer hardware status, IOMMU, volume, and LPIB counters",
        "AUDIO(ANY)",
        &[f("slab[1]", "Destination for 56-byte AudioInfo")],
        "Cqe::slab(result=56, slot_idx=1) -> AudioInfo",
        &["ERR_INVAL"],
        "audio info",
    ),
    op(
        audio_op::STREAM_OPEN,
        "stream_open",
        "Open a PCM playback or microphone capture stream with capability rights check",
        "AUDIO(PLAY) for playback | AUDIO(CAPTURE) for mic",
        &[
            f("args[0]", "dir | (sample_fmt<<8) | (channels<<16) | (volume<<24)"),
            f("args[1]", "sample_rate_hz (e.g. 48000)"),
            f("args[2]", "optional attenuating rights override (0 = channel rights)"),
            f("slab[0]", "Optional UTF-8 stream label"),
        ],
        "Cqe::simple(result=stream_id)",
        &["ERR_PERM (missing PLAY/CAPTURE)", "ERR_BUSY", "ERR_INVAL"],
        "audio_client.open_stream(&mut sys, Playback, PcmFormat::NATIVE, 90, \"app\", PLAY)",
    ),
    op(
        audio_op::STREAM_WRITE,
        "stream_write",
        "Write PCM frames from BufferSlab slot 0 to a playback stream",
        "AUDIO(PLAY) + stream owner",
        &[
            f("args[0]", "stream_id: u32"),
            f("slab[0]", "Raw PCM audio frames (len bytes)"),
        ],
        "Cqe::simple(result=bytes_consumed)",
        &["ERR_PERM", "ERR_BADCAP", "ERR_INVAL"],
        "audio play cairn-boot-jingle",
    ),
    op(
        audio_op::STREAM_READ,
        "stream_read",
        "Read captured microphone PCM frames into BufferSlab slot 1",
        "AUDIO(CAPTURE) + stream owner",
        &[
            f("args[0]", "stream_id: u32"),
            f("args[1]", "max_bytes to read"),
        ],
        "Cqe::slab(result=bytes_read, slot_idx=1) -> captured PCM bytes",
        &["ERR_PERM (missing CAPTURE)", "ERR_BADCAP", "ERR_INVAL"],
        "audio record 500 rec.wav",
    ),
    op(
        audio_op::STREAM_CTRL,
        "stream_ctrl",
        "Adjust per-stream volume, mute, or pause state",
        "Stream owner or AUDIO(MIXER_CTRL)",
        &[
            f("args[0]", "stream_id: u32"),
            f("args[1]", "flags: bit0=set_vol, bit1=set_mute, bit2=set_pause"),
            f("args[2]", "vol | (muted<<8) | (paused<<16)"),
        ],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "STREAM_CTRL args=[sid, 1, 80]",
    ),
    op(
        audio_op::STREAM_CLOSE,
        "stream_close",
        "Close an open playback or capture stream and free mixer slot",
        "Stream owner or AUDIO(MIXER_CTRL)",
        &[f("args[0]", "stream_id: u32")],
        "Cqe::simple(result=OK)",
        &["ERR_INVAL", "ERR_PERM"],
        "audio_client.close_stream(&mut sys, sid)",
    ),
    op(
        audio_op::MIXER_GET,
        "mixer_get",
        "Read master mixer volume (0..=100) and mute state",
        "AUDIO(ANY)",
        &[],
        "result = master_volume (0..100), aux32 = muted (0|1)",
        &[],
        "audio info",
    ),
    op(
        audio_op::MIXER_SET,
        "mixer_set",
        "Set master mixer volume (0..=100) and mute state",
        "AUDIO(MIXER_CTRL)",
        &[
            f("args[0]", "volume (0..=100)"),
            f("args[1]", "muted (0 | 1)"),
        ],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "audio vol 85",
    ),
    op(
        audio_op::PLAY_TONE,
        "play_tone",
        "Synthesize and play a built-in sine tone, chord, chime, or arpeggio melody",
        "AUDIO(PLAY)",
        &[
            f("args[0]", "freq_hz"),
            f("args[1]", "duration_ms"),
            f("args[2]", "volume (0..=100)"),
            f("args[3]", "tone_kind: 0=SINE, 1=CHORD, 2=CHIME, 3=MELODY"),
        ],
        "Cqe::simple(result=frames_queued)",
        &["ERR_PERM", "ERR_INVAL"],
        "audio tone 440 400",
    ),
    op(
        audio_op::LIST_STREAMS,
        "list_streams",
        "List open playback and capture streams with labels and levels",
        "AUDIO(MIXER_CTRL) or own streams",
        &[f("slab[1]", "Destination buffer for [count:u16][StreamInfo...]")],
        "Cqe::slab(result=byte_len, slot_idx=1)",
        &["ERR_INVAL"],
        "audio streams",
    ),
    op(
        audio_op::SHUTDOWN,
        "shutdown",
        "Quiesce Intel HDA streams, unmap DMA, emit shutdown marker, and park",
        "TrustTier::System (Supervisor)",
        &[],
        "Cqe::simple(result=OK)",
        &["ERR_PERM"],
        "audio_client.shutdown(&mut sys)",
    ),
    op(
        audio_op::ATTACH_CLIENT,
        "attach_client",
        "Attach a direct client SPSC audio channel with attenuated audio_rights",
        "TrustTier::System (Supervisor)",
        &[
            f("cap_or_grant", "escrow grant_id transferring client CapEndpoint"),
            f("args[0]", "client_slot (0..8)"),
            f("args[1]", "attenuated audio_rights mask (PLAY | CAPTURE | MIXER_CTRL)"),
            f("args[2]", "escrow_seq_token: u64"),
        ],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_BUSY", "ERR_INVAL"],
        "ATTACH_CLIENT cap=grant args=[slot, PLAY, seq]",
    ),
    op(
        audio_op::DETACH_CLIENT,
        "detach_client",
        "Detach direct audio client slot and close all streams it owns",
        "TrustTier::System (Supervisor)",
        &[f("args[0]", "client_slot (0..8)")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "DETACH_CLIENT args=[slot]",
    ),
    universal_describe_op("audio", "describe audio"),
];

// ============================================================================
// 8. USB Host Controller Service (`cairn.usb.v1`)
// ============================================================================

const USB_OPS: &[OpSpec] = &[
    op(
        usb_op::ENUM_INTERFACES,
        "enum_interfaces",
        "Enumerate discovered USB device interfaces filtered by class ACL",
        "UsbEndpoint(allowed_class_mask)",
        &[
            f("args[0]", "class_filter (0xFF = all classes permitted by ACL)"),
            f("slab[0]", "Destination for packed 24-byte UsbInterfaceInfo[]"),
        ],
        "Cqe::slab(result=bytes_written, slot_idx=0)",
        &["ERR_INVAL"],
        "dev list",
    ),
    op(
        usb_op::CLAIM_INTERFACE,
        "claim_interface",
        "Claim exclusive scoped access to a USB interface permitted by class ACL",
        "UsbEndpoint(class bit set in allowed_class_mask)",
        &[
            f("args[0]", "slot_id: u8"),
            f("args[1]", "iface_num: u8"),
        ],
        "result = OK, aux64 = opaque non-zero claim_token",
        &["ERR_PERM", "ERR_BUSY", "ERR_INVAL"],
        "usb.claim_interface(&mut sys, slot_id, iface_num)",
    ),
    op(
        usb_op::RELEASE_INTERFACE,
        "release_interface",
        "Release a previously claimed USB interface token",
        "Claim token owner",
        &[f("args[0]", "claim_token: u64")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_BADCAP"],
        "usb.release_interface(&mut sys, claim_token)",
    ),
    op(
        usb_op::CONTROL_XFER,
        "control_xfer",
        "Execute a capability-validated EP0 Control transfer confined to claimed interface",
        "Claim token owner (blocks SET_ADDRESS / SET_CONFIG / cross-interface)",
        &[
            f("args[0]", "claim_token: u64"),
            f("args[1]", "pack_setup_lo(bm_request_type, b_request, w_value)"),
            f("args[2]", "pack_setup_hi(w_index, w_length)"),
            f("args[3]", "flags (bit 0: 1=IN into slab, 0=OUT from slab)"),
            f("slab[0]", "Optional data stage payload (len == w_length)"),
        ],
        "Cqe::slab(result=transferred_bytes, slot_idx=0)",
        &["ERR_PERM", "ERR_BADCAP", "ERR_INVAL", "ERR_REVOKED"],
        "CONTROL_XFER args=[token, setup_lo, setup_hi, 1]",
    ),
    op(
        usb_op::INTR_RECV,
        "intr_recv",
        "Non-blocking receive of the next Interrupt IN report (e.g. HID keyboard/mouse)",
        "Claim token owner",
        &[
            f("args[0]", "claim_token: u64"),
            f("args[1]", "ep_addr: u8"),
            f("slab[1]", "Destination report buffer (len = max_bytes)"),
        ],
        "Cqe::slab(result=report_bytes, slot_idx=1) (0 = none ready, ERR_REVOKED = unplugged)",
        &["ERR_REVOKED", "ERR_BADCAP", "ERR_PERM"],
        "usb.intr_recv(&mut sys, token, ep_in, &mut buf)",
    ),
    op(
        usb_op::BULK_XFER,
        "bulk_xfer",
        "Execute a synchronous Bulk IN/OUT transfer on a claimed endpoint",
        "Claim token owner",
        &[
            f("args[0]", "claim_token: u64"),
            f("args[1]", "ep_addr (bit 7: 1=IN, 0=OUT)"),
            f("args[2]", "timeout_ms"),
            f("slab[0]", "Transfer payload / receive buffer"),
        ],
        "Cqe::slab(result=transferred_bytes, slot_idx=0)",
        &["ERR_BADCAP", "ERR_PERM", "ERR_TIMEOUT", "ERR_REVOKED"],
        "BULK_XFER args=[token, ep_addr, 1000]",
    ),
    op(
        usb_op::RESET_PORT,
        "reset_port",
        "Owner-gated root hub port reset and recovery for a claimed interface",
        "Claim token owner",
        &[f("args[0]", "claim_token: u64")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_BADCAP"],
        "RESET_PORT args=[claim_token]",
    ),
    op(
        usb_op::SHUTDOWN,
        "shutdown",
        "Halt xHCI controller, unmap IOMMU DMA pool, close IRQ cap, and park",
        "TrustTier::System (Supervisor)",
        &[],
        "Cqe::simple(result=OK)",
        &["ERR_PERM"],
        "usb.shutdown(&mut sys)",
    ),
    op(
        usb_op::ATTACH_CLIENT,
        "attach_client",
        "Attach an isolated USB class driver SPSC channel with strict allowed_class_mask",
        "TrustTier::System (Supervisor)",
        &[
            f("cap_or_grant", "escrow grant_id transferring client CapEndpoint"),
            f("args[0]", "allowed_class_mask (e.g. USB_CLASS_MASK_HID = 1<<3)"),
            f("args[1]", "slab slot_size (0 = 4096)"),
            f("args[2]", "escrow_seq_token: u64"),
        ],
        "Cqe::simple(result=client_slot)",
        &["ERR_PERM", "ERR_BUSY", "ERR_BADCAP"],
        "ATTACH_CLIENT cap=grant args=[USB_CLASS_MASK_HID, 4096, seq]",
    ),
    op(
        usb_op::DETACH_CLIENT,
        "detach_client",
        "Detach direct USB client slot and release all its interface claims",
        "TrustTier::System (Supervisor)",
        &[f("args[0]", "client_slot (0..8)")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "DETACH_CLIENT args=[slot]",
    ),
    universal_describe_op("usb", "describe usb"),
];

// ============================================================================
// 9. Secret Vault & Signing Oracle (`cairn.vault.v1`)
// ============================================================================

const VAULT_OPS: &[OpSpec] = &[
    op(
        vault_op::STATUS,
        "status",
        "Query vault initialization/lock flags, key count, and telemetry (24B VaultStatus)",
        "VaultEndpoint(ANY)",
        &[f("slab[1]", "Destination for 24-byte VaultStatus")],
        "Cqe::slab(result=24, slot_idx=1) -> VaultStatus",
        &["ERR_INVAL"],
        "vault.status(&mut sys)",
    ),
    op(
        vault_op::INIT_PASSPHRASE,
        "init_passphrase",
        "Initialize vault master envelope from Argon2id passphrase + Ring-0 CSPRNG DEK",
        "VaultEndpoint(ADMIN)",
        &[f("slab[0]", "[m_cost_kib:u32][t_cost:u32][lanes:u32][passphrase:bytes16]")],
        "Cqe::simple(result=OK)",
        &["ERR_INVAL", "ERR_BUSY"],
        "vault.init_passphrase(&mut sys, params, pass)",
    ),
    op(
        vault_op::UNLOCK_PASSPHRASE,
        "unlock_passphrase",
        "Derive Argon2id KEK and unwrap vault DEK strictly inside vault-svc RAM",
        "VaultEndpoint(ANY)",
        &[f("slab[0]", "[passphrase: bytes16]")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM (wrong passphrase)", "ERR_INVAL"],
        "vault.unlock_passphrase(&mut sys, pass)",
    ),
    op(
        vault_op::LOCK,
        "lock",
        "Immediately volatile-zeroize in-RAM DEK and all unlocked private key buffers",
        "VaultEndpoint(ANY)",
        &[],
        "Cqe::simple(result=OK)",
        &[],
        "vault.lock(&mut sys)",
    ),
    op(
        vault_op::GENERATE_KEY,
        "generate_key",
        "Generate an Ed25519/X25519/Aes256 key inside vault-svc (private key never exported)",
        "VaultEndpoint(UNLOCKED)",
        &[
            f("slab[0]", "[kind: u8 (1=Ed25519, 2=X25519, 3=Aes256)][name: str16]"),
            f("args[0]", "max_resp_bytes"),
        ],
        "Cqe::slab(slot_idx=1) -> [key_id: u64][kind: u8][pubkey: bytes16]",
        &["ERR_PERM (locked)", "ERR_INVAL", "ERR_NOMEM"],
        "vault.generate_key(&mut sys, Ed25519, \"stone-signing\")",
    ),
    op(
        vault_op::PUBLIC_KEY,
        "public_key",
        "Fetch public key bytes and metadata by key_id or name",
        "VaultEndpoint(ANY)",
        &[
            f("slab[0]", "[key_id: u64][name: str16]"),
            f("args[0]", "max_resp_bytes"),
        ],
        "Cqe::slab(slot_idx=1) -> [key_id:u64][kind:u8][gen:u64][name:str16][pubkey:bytes16]",
        &["ERR_INVAL"],
        "vault.public_key(&mut sys, 0, \"stone-signing\")",
    ),
    op(
        vault_op::SIGN_ED25519,
        "sign_ed25519",
        "Ed25519 signing oracle: signs message inside vault-svc without exposing private key",
        "VaultEndpoint(UNLOCKED)",
        &[f("slab[0]", "[key_id: u64][name: str16][message: bytes16]")],
        "Cqe::slab(result=64, slot_idx=1) -> 64-byte Ed25519 signature",
        &["ERR_PERM (locked)", "ERR_INVAL"],
        "vault.sign_ed25519(&mut sys, 0, \"sshd-host\", msg)",
    ),
    op(
        vault_op::ECDH_X25519,
        "ecdh_x25519",
        "X25519 key-agreement oracle computing shared secret inside vault-svc",
        "VaultEndpoint(UNLOCKED)",
        &[f("slab[0]", "[key_id: u64][name: str16][peer_pub: 32 bytes]")],
        "Cqe::slab(result=32, slot_idx=1) -> 32-byte X25519 shared secret",
        &["ERR_PERM (locked)", "ERR_INVAL"],
        "vault.ecdh_x25519(&mut sys, 0, \"wg-static\", &peer_pub)",
    ),
    op(
        vault_op::SEAL_SECRET,
        "seal_secret",
        "Encrypt and authenticate an opaque secret under vault DEK bound to AAD label",
        "VaultEndpoint(UNLOCKED)",
        &[
            f("slab[0]", "[aad: bytes16][plaintext: bytes16]"),
            f("args[0]", "max_resp_bytes"),
        ],
        "Cqe::slab(slot_idx=1) -> [nonce: 12][tag: 16][ciphertext]",
        &["ERR_PERM (locked)", "ERR_INVAL"],
        "vault.seal_secret(&mut sys, b\"tls-key\", secret)",
    ),
    op(
        vault_op::UNSEAL_SECRET,
        "unseal_secret",
        "Authenticate and decrypt a secret sealed under vault DEK and matching AAD label",
        "VaultEndpoint(UNLOCKED)",
        &[
            f("slab[0]", "[aad: bytes16][sealed_blob: bytes16]"),
            f("args[0]", "max_resp_bytes"),
        ],
        "Cqe::slab(slot_idx=1) -> raw plaintext bytes",
        &["ERR_PERM (locked/auth fail)", "ERR_INVAL"],
        "vault.unseal_secret(&mut sys, b\"tls-key\", blob)",
    ),
    op(
        vault_op::LIST_KEYS,
        "list_keys",
        "List metadata and public keys for all managed vault keys",
        "VaultEndpoint(ANY)",
        &[f("slab[1]", "len = max_resp_bytes")],
        "Cqe::slab(slot_idx=1) -> [count: u16][key_record...]",
        &["ERR_INVAL"],
        "vault.list_keys(&mut sys)",
    ),
    op(
        vault_op::REVOKE_KEY,
        "revoke_key",
        "Volatile-zeroize and permanently delete a managed key",
        "VaultEndpoint(UNLOCKED)",
        &[f("slab[0]", "[key_id: u64][name: str16]")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM (locked)", "ERR_INVAL"],
        "vault.revoke_key(&mut sys, 0, \"old-key\")",
    ),
    op(
        vault_op::EXPORT_ENVELOPE,
        "export_envelope",
        "Export encrypted CVDB vault envelope + encrypted key table for cairn-store persistence",
        "VaultEndpoint(ANY)",
        &[f("slab[1]", "len = max_resp_bytes")],
        "Cqe::slab(slot_idx=1) -> serialized encrypted CVDB blob",
        &["ERR_INVAL"],
        "vault.export_envelope(&mut sys)",
    ),
    op(
        vault_op::IMPORT_ENVELOPE,
        "import_envelope",
        "Import an encrypted CVDB vault blob (always enters LOCKED state)",
        "VaultEndpoint(ADMIN)",
        &[f("slab[0]", "raw CVDB bytes (len)")],
        "Cqe::simple(result=OK)",
        &["ERR_INVAL"],
        "vault.import_envelope(&mut sys, &cvdb)",
    ),
    op(
        vault_op::SHUTDOWN,
        "shutdown",
        "Volatile-zeroize all secrets, emit VAULT_SVC_SHUTDOWN_MARKER, and park",
        "TrustTier::System (Supervisor)",
        &[],
        "Cqe::simple(result=OK)",
        &["ERR_PERM"],
        "vault.shutdown(&mut sys)",
    ),
    universal_describe_op("vault", "describe vault"),
];

// ============================================================================
// 10. Time Synchronization Service (`cairn.time.v1`)
// ============================================================================

const TIME_OPS: &[OpSpec] = &[
    op(
        time_op::NOW,
        "now",
        "Read disciplined wall-clock and monotonic time snapshot (74B TimeSnapshot)",
        "TimeEndpoint(ANY)",
        &[f("slab[1]", "Destination for 74-byte TimeSnapshot")],
        "Cqe::slab(result=74, slot_idx=1) -> TimeSnapshot",
        &["ERR_INVAL"],
        "date",
    ),
    op(
        time_op::SET_OFFSET,
        "set_offset",
        "Step or set absolute wall_unix_ns - mono_ns clock offset",
        "TrustTier::System (Admin)",
        &[
            f("args[0]", "offset_ns (i64 as u64)"),
            f("args[1]", "flags: 0=ABSOLUTE, 1=RELATIVE"),
        ],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "SET_OFFSET args=[offset_ns, 0]",
    ),
    op(
        time_op::SLEW_ADJUST,
        "slew_adjust",
        "Apply smooth frequency clock discipline in parts-per-billion (ppb)",
        "TrustTier::System (Admin)",
        &[
            f("args[0]", "slew_ppb (i64 as u64)"),
            f("args[1]", "target_delta_ns"),
        ],
        "result = OK, aux32 = applied_slew_ppb",
        &["ERR_PERM", "ERR_INVAL"],
        "SLEW_ADJUST args=[500, 0]",
    ),
    op(
        time_op::SYNC_SAMPLE,
        "sync_sample",
        "Ingest an RFC 5905 4-timestamp (t1, t2, t3, t4) SNTP/NTP sample with outlier filter",
        "TimeEndpoint(WRITE)",
        &[f("slab[0]", "33-byte SyncSample")],
        "Cqe::slab(result=23, slot_idx=1) -> SyncSampleOutcome",
        &["ERR_INVAL"],
        "date --sync",
    ),
    op(
        time_op::GET_TZ,
        "get_tz",
        "Query active timezone name and signed UTC offset in seconds",
        "TimeEndpoint(ANY)",
        &[f("slab[1]", "Destination for 36-byte TimeZoneInfo")],
        "Cqe::slab(result=36, slot_idx=1) -> TimeZoneInfo",
        &["ERR_INVAL"],
        "time status",
    ),
    op(
        time_op::SET_TZ,
        "set_tz",
        "Configure active system timezone name and UTC offset (-50400..=50400s)",
        "TrustTier::System (Admin)",
        &[f("slab[0]", "[utc_offset_secs: i32][tz_name: str16]")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "time tz PST -28800",
    ),
    op(
        time_op::GET_STATUS,
        "get_status",
        "Query clock synchronization status, stratum, offset, slew, and TZ (78B TimeStatus)",
        "TimeEndpoint(ANY)",
        &[f("slab[1]", "Destination for 78-byte TimeStatus")],
        "Cqe::slab(result=78, slot_idx=1) -> TimeStatus",
        &["ERR_INVAL"],
        "time status",
    ),
    op(
        time_op::SHUTDOWN,
        "shutdown",
        "Cleanly shut down and park time-svc",
        "TrustTier::System (Supervisor)",
        &[],
        "Cqe::simple(result=OK)",
        &["ERR_PERM"],
        "time_client.shutdown(&mut sys)",
    ),
    op(
        time_op::SET_SNTP_HOST,
        "set_sntp_host",
        "Configure default upstream SNTP server hostname",
        "TrustTier::System (Admin)",
        &[f("slab[0]", "UTF-8 hostname (1..=253 bytes)")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "SET_SNTP_HOST \"pool.ntp.org\"",
    ),
    op(
        time_op::GET_SNTP_HOST,
        "get_sntp_host",
        "Query configured default upstream SNTP server hostname",
        "TimeEndpoint(ANY)",
        &[f("slab[1]", "Destination buffer for UTF-8 hostname")],
        "Cqe::slab(result=len, slot_idx=1) -> UTF-8 hostname",
        &["ERR_INVAL"],
        "GET_SNTP_HOST",
    ),
    universal_describe_op("time", "describe time"),
];

// ============================================================================
// 11. Structured Log & Audit Service (`cairn.log.v1`)
// ============================================================================

const LOG_OPS: &[OpSpec] = &[
    op(
        log_op::APPEND,
        "append",
        "Append a structured log record stamped with monotonic sequence and timestamp",
        "LogEndpoint(WRITE)",
        &[f("slab[0]", "[level:u8][domain_id:u32][wall_ns:u64][kind:u8][svc:str16][msg:str16]")],
        "Cqe::simple(result=seq)",
        &["ERR_INVAL"],
        "logs init 20",
    ),
    op(
        log_op::APPEND_AUDIT,
        "append_audit",
        "Append a tamper-evident SHA-256 hash-chained security audit entry",
        "LogEndpoint(AUDIT)",
        &[f("slab[0]", "[domain_id:u32][wall_ns:u64][kind:u8][svc:str16][msg:str16]")],
        "Cqe::slab(result=40, slot_idx=1) -> AuditAppendReceipt (seq + SHA-256 head)",
        &["ERR_INVAL", "ERR_PERM"],
        "audit tail 20",
    ),
    op(
        log_op::QUERY,
        "query",
        "Query structured log or audit records by level, sequence, and service filter",
        "LogEndpoint(READ)",
        &[
            f("slab[0]", "[min_level:u8][audit_only:u8][since_seq:u64][max:u16][svc:opt_str16]"),
            f("args[0]", "max_resp_bytes"),
        ],
        "Cqe::slab(slot_idx=1) -> [count: u16][total_matched: u32][LogEntry...]",
        &["ERR_INVAL"],
        "audit tail 20",
    ),
    op(
        log_op::VERIFY_AUDIT_CHAIN,
        "verify_audit_chain",
        "Re-verify the entire retained SHA-256 security audit hash chain from anchor",
        "LogEndpoint(READ)",
        &[f("slab[1]", "Destination for 41-byte AuditChainVerify")],
        "Cqe::slab(result=41, slot_idx=1) -> AuditChainVerify (ok, entries, head_hash)",
        &["ERR_INVAL"],
        "audit verify",
    ),
    op(
        log_op::ROTATE_SEGMENT,
        "rotate_segment",
        "Freeze current log or audit segment for sealed cairn-store archival",
        "TrustTier::System (Admin)",
        &[
            f("args[0]", "flags: 0=LOG, 1=AUDIT (rotate_flags::AUDIT)"),
            f("args[1]", "max_resp_bytes"),
        ],
        "Cqe::slab(slot_idx=1) -> [epoch:u64][sealed:u8][kind:str16][name:str16][bytes:bytes16]",
        &["ERR_PERM", "ERR_INVAL"],
        "audit rotate",
    ),
    op(
        log_op::STATS,
        "stats",
        "Query log/audit ring counters, epochs, and SHA-256 chain head (96B LogStats)",
        "LogEndpoint(READ)",
        &[f("slab[1]", "Destination for 96-byte LogStats")],
        "Cqe::slab(result=96, slot_idx=1) -> LogStats",
        &["ERR_INVAL"],
        "audit verify",
    ),
    op(
        log_op::SHUTDOWN,
        "shutdown",
        "Cleanly shut down and park log-svc",
        "TrustTier::System (Supervisor)",
        &[],
        "Cqe::simple(result=OK)",
        &["ERR_PERM"],
        "log_client.shutdown(&mut sys)",
    ),
    universal_describe_op("log", "describe log"),
];

// ============================================================================
// 12. Caching / DoT / mDNS Resolver (`cairn.dns.v1`)
// ============================================================================

const DNS_OPS: &[OpSpec] = &[
    op(
        dns_op::RESOLVE_A,
        "resolve_a",
        "Resolve hostname to IPv4 A record via hosts -> cache -> mDNS -> DoT/UDP",
        "DnsEndpoint(READ)",
        &[f("slab[0]", "[hostname: str16]")],
        "Cqe::slab(result=9, slot_idx=1) -> [ip:4][ttl_secs:u32][source:u8]",
        &["ERR_INVAL", "ERR_TIMEOUT"],
        "dns example.com",
    ),
    op(
        dns_op::RESOLVE_AAAA,
        "resolve_aaaa",
        "Resolve hostname to IPv6 AAAA record",
        "DnsEndpoint(READ)",
        &[f("slab[0]", "[hostname: str16]")],
        "Cqe::slab(result=21, slot_idx=1) -> [ip:16][ttl_secs:u32][source:u8]",
        &["ERR_INVAL", "ERR_TIMEOUT"],
        "dig example.com AAAA",
    ),
    op(
        dns_op::RESOLVE_DUAL,
        "resolve_dual",
        "Resolve hostname for both IPv4 A and IPv6 AAAA records",
        "DnsEndpoint(READ)",
        &[
            f("slab[0]", "[hostname: str16]"),
            f("args[0]", "max_resp_bytes"),
        ],
        "Cqe::slab(slot_idx=1) -> [count:u16]([family:u8][ip:4|16][ttl:u32][src:u8])*",
        &["ERR_INVAL"],
        "dns example.com",
    ),
    op(
        dns_op::CACHE_INSERT,
        "cache_insert",
        "Manually insert a positive or negative NXDOMAIN cache record",
        "TrustTier::System (Admin)",
        &[f("slab[0]", "[host:str16][qtype:u16][neg:bool][ttl:u32][src:u8][ips...]")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "CACHE_INSERT (host, ttl, ips)",
    ),
    op(
        dns_op::CACHE_FLUSH,
        "cache_flush",
        "Flush all entries from dns-svc's bounded LRU TTL cache",
        "TrustTier::System (Admin)",
        &[],
        "Cqe::simple(result=flushed_count)",
        &["ERR_PERM"],
        "dns flush",
    ),
    op(
        dns_op::CACHE_STATS,
        "cache_stats",
        "Query resolver hit/miss/eviction counters and table occupancy (44B DnsCacheStats)",
        "DnsEndpoint(READ)",
        &[f("slab[1]", "len = max_resp_bytes")],
        "Cqe::slab(result=44, slot_idx=1) -> DnsCacheStats",
        &["ERR_INVAL"],
        "dns stats",
    ),
    op(
        dns_op::ADD_HOST,
        "add_host",
        "Insert a local static hosts override (highest lookup precedence)",
        "TrustTier::System (Admin)",
        &[f("slab[0]", "[hostname: str16][family: u8 (4|6)][ip: 4|16]")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "dns add-host db.local 10.0.2.50",
    ),
    op(
        dns_op::REMOVE_HOST,
        "remove_host",
        "Remove static hosts override(s) for hostname",
        "TrustTier::System (Admin)",
        &[f("slab[0]", "[hostname: str16][family: u8 (0=all, 4, 6)]")],
        "Cqe::simple(result=removed_count)",
        &["ERR_PERM", "ERR_INVAL"],
        "REMOVE_HOST (\"db.local\", 0)",
    ),
    op(
        dns_op::LIST_HOSTS,
        "list_hosts",
        "List all local static hosts overrides",
        "DnsEndpoint(READ)",
        &[f("slab[1]", "len = max_resp_bytes")],
        "Cqe::slab(slot_idx=1) -> [count: u16]([hostname:str16][family:u8][ip:4|16])*",
        &["ERR_INVAL"],
        "dns hosts",
    ),
    op(
        dns_op::SET_UPSTREAM,
        "set_upstream",
        "Configure upstream DNS server IP, port, and DNS-over-TLS (DoT, port 853) settings",
        "TrustTier::System (Admin)",
        &[f("slab[0]", "[family:u8][ip:4|16][port:u16][use_tls:bool][tls_host:str16]")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "SET_UPSTREAM (1.1.1.1:853, use_tls=true)",
    ),
    op(
        dns_op::REGISTER_MDNS,
        "register_mdns",
        "Register a local .local mDNS host advertisement",
        "DnsEndpoint(WRITE)",
        &[f("slab[0]", "[hostname: str16][family: u8][ip: 4|16][ttl_secs: u32]")],
        "Cqe::simple(result=OK)",
        &["ERR_INVAL", "ERR_NOMEM"],
        "REGISTER_MDNS (\"cairn.local\", 10.0.2.15, 120)",
    ),
    op(
        dns_op::SHUTDOWN,
        "shutdown",
        "Cleanly shut down and park dns-svc",
        "TrustTier::System (Admin)",
        &[],
        "Cqe::simple(result=OK)",
        &["ERR_PERM"],
        "dns_client.shutdown(&mut sys)",
    ),
    universal_describe_op("dns", "describe dns"),
];

// ============================================================================
// 13. Multi-Principal Capability Session Service (`cairn.session.v1`)
// ============================================================================

const SESSION_OPS: &[OpSpec] = &[
    op(
        session_op::REGISTER_PRINCIPAL,
        "register_principal",
        "Register a new capability principal with max TrustTier, space, caps, and Ed25519 pubkey",
        "TrustTier::System (Admin)",
        &[f("slab[0]", "[name:str16][max_tier:u8][space:str16][caps:u32][pubkey:32]")],
        "result = OK, aux32 = principal_id",
        &["ERR_PERM", "ERR_INVAL", "ERR_BUSY"],
        "REGISTER_PRINCIPAL (\"alice\", User, \"user\", ALL_USER, pubkey)",
    ),
    op(
        session_op::REVOKE_PRINCIPAL,
        "revoke_principal",
        "Revoke a principal and immediately terminate all its active sessions",
        "TrustTier::System (Admin)",
        &[f("args[0]", "principal_id: u32")],
        "result = OK, aux32 = revoked_sessions_count",
        &["ERR_PERM", "ERR_INVAL"],
        "REVOKE_PRINCIPAL args=[principal_id]",
    ),
    op(
        session_op::LIST_PRINCIPALS,
        "list_principals",
        "List all registered capability principals",
        "TrustTier::System (Admin)",
        &[f("slab[1]", "len = max_resp_bytes")],
        "Cqe::slab(slot_idx=1) -> [count: u16][PrincipalRecord...]",
        &["ERR_PERM", "ERR_INVAL"],
        "LIST_PRINCIPALS",
    ),
    op(
        session_op::OPEN_SESSION,
        "open_session",
        "Open a monotonically attenuated capability session for an active principal",
        "TrustTier::System (Login / SSH / Console)",
        &[f("slab[0]", "[pid:u32][name:str16][transport:u8][req_caps:u32][idle_ns:u64][space:str16]")],
        "Cqe::slab(slot_idx=1) -> [session_token: u64][SessionRecord]",
        &["ERR_PERM", "ERR_INVAL", "ERR_REVOKED"],
        "OPEN_SESSION (principal, Console, ALL_USER)",
    ),
    op(
        session_op::VERIFY_SESSION,
        "verify_session",
        "Validate (session_id, session_token), enforce idle timeout, and return SessionRecord",
        "Bearer (session_id, session_token)",
        &[
            f("args[0]", "session_id: u64"),
            f("args[1]", "session_token: u64"),
            f("slab[1]", "len = max_resp_bytes"),
        ],
        "Cqe::slab(slot_idx=1) -> SessionRecord",
        &["ERR_PERM (locked/revoked)", "ERR_INVAL"],
        "session who",
    ),
    op(
        session_op::TOUCH_ACTIVITY,
        "touch_activity",
        "Reset the idle auto-lock timer for an unlocked session",
        "Bearer (session_id, session_token)",
        &[
            f("args[0]", "session_id: u64"),
            f("args[1]", "session_token: u64"),
        ],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "TOUCH_ACTIVITY args=[sid, token]",
    ),
    op(
        session_op::LOCK_SESSION,
        "lock_session",
        "Explicitly lock an active capability session",
        "Bearer token or Admin",
        &[
            f("args[0]", "session_id: u64"),
            f("args[1]", "session_token: u64"),
        ],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "session lock",
    ),
    op(
        session_op::UNLOCK_SESSION,
        "unlock_session",
        "Unlock a locked session via Admin/SAK privilege or Ed25519 challenge signature",
        "Admin/SAK or principal Ed25519 signature",
        &[f("slab[0]", "[sid:u64][token:u64][auth_kind:u8]([challenge:bytes16][sig:64])?")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_REVOKED", "ERR_INVAL"],
        "UNLOCK_SESSION (sid, token, Ed25519 sig)",
    ),
    op(
        session_op::SET_ACTIVE_SPACE,
        "set_active_space",
        "Switch an unlocked session's active cairn-store space:<val> namespace",
        "Bearer token (unlocked session)",
        &[f("slab[0]", "[session_id: u64][session_token: u64][space: str16]")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "session space work",
    ),
    op(
        session_op::ATTENUATE_SESSION,
        "attenuate_session",
        "Monotonically narrow granted_caps on an unlocked session (never widens)",
        "Bearer token (unlocked session)",
        &[
            f("args[0]", "session_id: u64"),
            f("args[1]", "session_token: u64"),
            f("args[2]", "cap_mask (granted_caps &= mask)"),
        ],
        "result = OK, aux32 = new_granted_caps",
        &["ERR_PERM", "ERR_INVAL"],
        "ATTENUATE_SESSION args=[sid, token, FS_READ|STORE_READ]",
    ),
    op(
        session_op::CLOSE_SESSION,
        "close_session",
        "Close and remove a capability session",
        "Bearer token or Admin",
        &[
            f("args[0]", "session_id: u64"),
            f("args[1]", "session_token: u64"),
        ],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "CLOSE_SESSION args=[sid, token]",
    ),
    op(
        session_op::LIST_SESSIONS,
        "list_sessions",
        "List active sessions (all for Admin, or caller's own session)",
        "Bearer token or Admin",
        &[
            f("args[0]", "session_id (0 = all for Admin)"),
            f("args[1]", "session_token"),
            f("slab[1]", "len = max_resp_bytes"),
        ],
        "Cqe::slab(slot_idx=1) -> [count: u16][SessionRecord...]",
        &["ERR_PERM", "ERR_INVAL"],
        "session list",
    ),
    op(
        session_op::SHUTDOWN,
        "shutdown",
        "Gracefully shut down and park session-svc",
        "TrustTier::System (Supervisor)",
        &[],
        "Cqe::simple(result=OK)",
        &["ERR_PERM"],
        "session_client.shutdown(&mut sys)",
    ),
    universal_describe_op("session", "describe session"),
];

// ============================================================================
// 14. Device Hotplug & Power Topology (`cairn.dev.v1`)
// ============================================================================

const DEV_OPS: &[OpSpec] = &[
    op(
        dev_op::REGISTER_DEVICE,
        "register_device",
        "Register a discovered PCI/USB/Platform/VirtIO device and run driver matching",
        "TrustTier::System (Bus driver / Supervisor)",
        &[f("slab[0]", "[bus:u8][vendor_id:u16][device_id:u16][class_code:u32][addr:u32]")],
        "Cqe::slab(slot_idx=1) -> [dev_id:u32][has_match:bool]([driver_elf:str16][quota:u64])?",
        &["ERR_PERM", "ERR_INVAL", "ERR_NOMEM"],
        "REGISTER_DEVICE (PCI, 0x1AF4, 0x1042, ...)",
    ),
    op(
        dev_op::DETACH_DEVICE,
        "detach_device",
        "Mark device Detached and emit HotplugEvent::Detached for cap revocation",
        "TrustTier::System (Bus driver / Supervisor)",
        &[f("args[0]", "dev_id: u32")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "DETACH_DEVICE args=[dev_id]",
    ),
    op(
        dev_op::BIND_DRIVER,
        "bind_driver",
        "Bind an isolated driver domain to dev_id (rejects double-bind with ERR_BUSY)",
        "TrustTier::System (Supervisor)",
        &[f("slab[0]", "[dev_id: u32][domain_id: u32][driver_name: str16]")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_BUSY", "ERR_REVOKED", "ERR_INVAL"],
        "BIND_DRIVER (dev_id, dom_id, \"blk-svc\")",
    ),
    op(
        dev_op::UNBIND_DRIVER,
        "unbind_driver",
        "Unbind active driver from dev_id (optionally flagging DriverFaulted)",
        "TrustTier::System (Supervisor)",
        &[
            f("args[0]", "dev_id: u32"),
            f("args[1]", "faulted_flag (0 = clean unbind, 1 = Faulted)"),
        ],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "UNBIND_DRIVER args=[dev_id, 0]",
    ),
    op(
        dev_op::ADD_DRIVER_RULE,
        "add_driver_rule",
        "Register a declarative PCI/USB vendor/device/class -> driver ELF matching rule",
        "TrustTier::System (Admin)",
        &[f("slab[0]", "[bus:u8][vid:u16][did:u16][cls_mask:u32][cls_match:u32][quota:u64][elf:str16]")],
        "Cqe::simple(result=total_rules)",
        &["ERR_PERM", "ERR_INVAL"],
        "ADD_DRIVER_RULE (PCI, VirtIO-Blk -> blk-svc)",
    ),
    op(
        dev_op::MATCH_DEVICE,
        "match_device",
        "Match an existing device against registered driver rules",
        "DevEndpoint(READ)",
        &[
            f("args[0]", "dev_id: u32"),
            f("slab[1]", "len = max_resp_bytes"),
        ],
        "Cqe::slab(slot_idx=1) -> [has_match:bool]([driver_elf:str16][quota:u64])?",
        &["ERR_INVAL"],
        "MATCH_DEVICE args=[dev_id]",
    ),
    op(
        dev_op::LIST_DEVICES,
        "list_devices",
        "List tracked PCI/USB/Platform/VirtIO devices and driver bindings",
        "DevEndpoint(READ)",
        &[
            f("args[0]", "bus_filter (0=all, 1=PCI, 2=USB, 3=Platform, 4=VirtIO)"),
            f("slab[1]", "len = max_resp_bytes"),
        ],
        "Cqe::slab(slot_idx=1) -> [count: u16][DeviceRecord...]",
        &["ERR_INVAL"],
        "dev list",
    ),
    op(
        dev_op::POLL_EVENTS,
        "poll_events",
        "Poll monotonic hotplug, power, and thermal events newer than since_seq",
        "DevEndpoint(READ)",
        &[
            f("args[0]", "since_seq: u64"),
            f("slab[1]", "len = max_resp_bytes"),
        ],
        "Cqe::slab(slot_idx=1) -> [count: u16][HotplugEvent...]",
        &["ERR_INVAL"],
        "dev events",
    ),
    op(
        dev_op::GET_POWER_STATE,
        "get_power_state",
        "Query AC, battery percentage, thermal milli-C, and power profile (7B PowerState)",
        "DevEndpoint(READ)",
        &[f("slab[1]", "len = max_resp_bytes")],
        "Cqe::slab(result=7, slot_idx=1) -> PowerState",
        &["ERR_INVAL"],
        "dev power",
    ),
    op(
        dev_op::UPDATE_POWER_STATE,
        "update_power_state",
        "Update system AC/battery/thermal state (emits ThermalWarn above 85 C)",
        "TrustTier::System (Admin)",
        &[f("slab[0]", "7-byte encoded PowerState")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "UPDATE_POWER_STATE (PowerState)",
    ),
    op(
        dev_op::SHUTDOWN,
        "shutdown",
        "Cleanly shut down and park dev-svc",
        "TrustTier::System (Admin)",
        &[],
        "Cqe::simple(result=OK)",
        &["ERR_PERM"],
        "dev_client.shutdown(&mut sys)",
    ),
    universal_describe_op("dev", "describe dev"),
];

// ============================================================================
// 15. Post-Mortem Crash Capture Service (`cairn.crash.v1`)
// ============================================================================

const CRASH_OPS: &[OpSpec] = &[
    op(
        crash_op::RECORD_CRASH,
        "record_crash",
        "Ingest a CrashReport with PIE relative-PC backtrace & flight recorder tail",
        "TrustTier::System (Supervisor)",
        &[f("slab[0]", "Encoded CrashReport")],
        "result = OK, aux32 = retained_count, aux64 = crash_id",
        &["ERR_PERM", "ERR_INVAL"],
        "RECORD_CRASH (CrashReport)",
    ),
    op(
        crash_op::LIST_CRASHES,
        "list_crashes",
        "List summaries of retained crash dumps (bounded 32-entry ring)",
        "CrashEndpoint(READ)",
        &[f("slab[1]", "len = max_resp_bytes")],
        "Cqe::slab(slot_idx=1) -> [count: u16][CrashSummary...]",
        &["ERR_INVAL"],
        "crash list",
    ),
    op(
        crash_op::GET_CRASH,
        "get_crash",
        "Fetch full binary CrashReport by crash_id",
        "CrashEndpoint(READ)",
        &[
            f("args[0]", "crash_id: u64"),
            f("slab[1]", "len = max_resp_bytes"),
        ],
        "Cqe::slab(slot_idx=1) -> encoded CrashReport",
        &["ERR_INVAL"],
        "crash show 1",
    ),
    op(
        crash_op::GET_CRASH_TEXT,
        "get_crash_text",
        "Fetch formatted human-readable post-mortem dump text by crash_id",
        "CrashEndpoint(READ)",
        &[
            f("args[0]", "crash_id: u64"),
            f("slab[1]", "len = max_resp_bytes"),
        ],
        "Cqe::slab(slot_idx=1) -> UTF-8 post-mortem text",
        &["ERR_INVAL"],
        "crash show 1",
    ),
    op(
        crash_op::CLEAR_CRASHES,
        "clear_crashes",
        "Clear all retained crash reports from the in-RAM ring",
        "TrustTier::System (Admin)",
        &[],
        "result = OK, aux32 = cleared_count",
        &["ERR_PERM"],
        "crash clear",
    ),
    op(
        crash_op::STATS,
        "stats",
        "Query total recorded/evicted crash counters and ring occupancy (40B CrashStats)",
        "CrashEndpoint(READ)",
        &[f("slab[1]", "len = max_resp_bytes")],
        "Cqe::slab(result=40, slot_idx=1) -> CrashStats",
        &["ERR_INVAL"],
        "crash list",
    ),
    op(
        crash_op::SHUTDOWN,
        "shutdown",
        "Gracefully shut down and park crash-svc",
        "TrustTier::System (Supervisor)",
        &[],
        "Cqe::simple(result=OK)",
        &["ERR_PERM"],
        "crash_client.shutdown(&mut sys)",
    ),
    universal_describe_op("crash", "describe crash"),
];

// ============================================================================
// 16. WireGuard Tunnel Service (`cairn.wg.v1`)
// ============================================================================

const WG_OPS: &[OpSpec] = &[
    op(
        wg_op::GEN_KEY,
        "gen_key",
        "Generate a clamped Curve25519 keypair (install in wg-svc or standalone export)",
        "Admin (install) | ANY (WG_GEN_KEY_FLAG_EXPORT_SECRET)",
        &[
            f("args[0]", "flags (0 = install privkey internally, 1 = export secret)"),
            f("slab[1]", "len = max_resp_bytes"),
        ],
        "Cqe::slab(slot_idx=1) -> [has_secret:bool][pubkey:32]([privkey:32])?",
        &["ERR_PERM", "ERR_INVAL"],
        "wg genkey",
    ),
    op(
        wg_op::SET_INTERFACE,
        "set_interface",
        "Configure local WireGuard private key, UDP listen port, and tunnel IPv4/IPv6 CIDRs",
        "TrustTier::System (Admin)",
        &[f("slab[0]", "[has_priv][priv?][port:u16][has_v4][v4/pfx?][has_v6][v6/pfx?]")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "wg set wg0 listen-port 51820",
    ),
    op(
        wg_op::ADD_PEER,
        "add_peer",
        "Add or replace a WireGuard peer (pubkey, optional PSK, endpoint, allowed-ips)",
        "TrustTier::System (Admin)",
        &[f("slab[0]", "[pubkey:32][psk?][ep?][keepalive:u16][allowed_cidrs...]")],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL", "ERR_NOMEM"],
        "wg set wg0 peer <pubkey> allowed-ips 10.7.0.2/32",
    ),
    op(
        wg_op::REMOVE_PEER,
        "remove_peer",
        "Remove a WireGuard peer by its 32-byte static public key",
        "TrustTier::System (Admin)",
        &[f("slab[0]", "[pubkey: 32 bytes]")],
        "Cqe::simple(result=removed (0|1))",
        &["ERR_PERM", "ERR_INVAL"],
        "wg set wg0 peer <pubkey> remove",
    ),
    op(
        wg_op::GET_STATUS,
        "get_status",
        "Query interface public key, listen port, tunnel IPs, and per-peer rx/tx/handshake stats",
        "WgEndpoint(READ)",
        &[f("slab[1]", "len = max_resp_bytes")],
        "Cqe::slab(slot_idx=1) -> encoded WgInterfaceStatus",
        &["ERR_INVAL"],
        "wg show",
    ),
    op(
        wg_op::INITIATE_HANDSHAKE,
        "initiate_handshake",
        "Build a 148-byte Noise_IKpsk2 Type 1 HandshakeInitiation datagram for peer",
        "WgEndpoint(WRITE)",
        &[
            f("slab[0]", "[peer_pubkey: 32 bytes]"),
            f("args[0]", "max_resp_bytes"),
        ],
        "Cqe::slab(slot_idx=1) -> [has_ep:bool][ep?][datagram:bytes16]",
        &["ERR_INVAL", "ERR_PERM"],
        "INITIATE_HANDSHAKE (peer_pubkey)",
    ),
    op(
        wg_op::ENCAPSULATE,
        "encapsulate",
        "Route and encrypt a plaintext IPv4/IPv6 packet into a Type 4 WireGuard datagram",
        "WgEndpoint(WRITE)",
        &[
            f("slab[0]", "[ip_packet: bytes16]"),
            f("args[0]", "max_resp_bytes"),
        ],
        "Cqe::slab(slot_idx=1) -> [peer_pubkey:32][ep?][needs_rekey:bool][datagram:bytes16]",
        &["ERR_INVAL", "ERR_AGAIN"],
        "ENCAPSULATE (ip_packet)",
    ),
    op(
        wg_op::RECEIVE_DATAGRAM,
        "receive_datagram",
        "Process an inbound WireGuard UDP datagram (Type 1/2/3 handshake or Type 4 data)",
        "WgEndpoint(WRITE)",
        &[
            f("slab[0]", "[has_src_ep:bool][src_ep?][datagram:bytes16]"),
            f("args[0]", "max_resp_bytes"),
        ],
        "Cqe::slab(slot_idx=1) -> encoded WgReceiveResult",
        &["ERR_INVAL", "ERR_PERM"],
        "RECEIVE_DATAGRAM (src_ep, udp_payload)",
    ),
    op(
        wg_op::POLL_TIMERS,
        "poll_timers",
        "Evaluate periodic persistent-keepalive, rekey, and session expiry timers",
        "WgEndpoint(WRITE)",
        &[
            f("slab[1]", "len = max_resp_bytes"),
            f("args[0]", "optional override_now_ns (0 = clock)"),
        ],
        "Cqe::slab(slot_idx=1) -> [count:u16][WgTimerEvent...]",
        &["ERR_INVAL"],
        "POLL_TIMERS args=[0]",
    ),
    op(
        wg_op::SHUTDOWN,
        "shutdown",
        "Volatile-scrub all WireGuard keys/sessions and park wg-svc",
        "TrustTier::System (Admin)",
        &[],
        "Cqe::simple(result=OK)",
        &["ERR_PERM"],
        "wg_client.shutdown(&mut sys)",
    ),
    universal_describe_op("wg", "describe wg"),
];

// ============================================================================
// 17. Lifecycle Event Mailbox (`cairn.lifecycle.v1`)
// ============================================================================

const LIFECYCLE_OPS: &[OpSpec] = &[
    op(
        lifecycle_flag::INTERRUPT as u16,
        "interrupt",
        "Interactive Ctrl+C / cancellation request delivered via LifecycleMailbox + Doorbell",
        "Supervisor (proc_op::LIFECYCLE_POST)",
        &[
            f("pending_mask", "lifecycle_flag::INTERRUPT (bit 0 = 0x0001)"),
            f("doorbell", "Supervisor rings child Doorbell to wake OP_WAIT_ANY"),
        ],
        "Child calls ev.ack(LifecycleState::Draining) and exits cleanly (or revoked on 2nd Ctrl+C)",
        &["EXIT_INTERRUPTED (130)"],
        "cairn::lifecycle::cancelled().await",
    ),
    op(
        lifecycle_flag::STOP as u16,
        "stop",
        "Graceful stop request with bounded drain grace_ms window",
        "TrustTier::System (Admin Console `stop`)",
        &[
            f("pending_mask", "lifecycle_flag::STOP (bit 1 = 0x0002)"),
            f("grace_ms", "u32 drain grace period before CDT force-revocation"),
        ],
        "Child acks LifecycleState::Draining / ReadyToExit in LifecycleMailbox",
        &["ERR_PERM", "ERR_TIMEOUT"],
        "stop %1 2000",
    ),
    op(
        lifecycle_flag::RELOAD as u16,
        "reload",
        "Live configuration, certificate, or store snapshot reload without restarting",
        "TrustTier::System (Admin Console `reload`)",
        &[
            f("pending_mask", "lifecycle_flag::RELOAD (bit 2 = 0x0004)"),
            f("arg", "generation: u64 monotonic reload generation"),
        ],
        "Child acks LifecycleState::Reloading then Running",
        &["ERR_PERM"],
        "reload httpd 2",
    ),
    op(
        lifecycle_flag::UPGRADE as u16,
        "upgrade",
        "Binary-defined live upgrade / migration notification (SIGHUP equivalent)",
        "TrustTier::System (Admin Console `upgrade`)",
        &[
            f("pending_mask", "lifecycle_flag::UPGRADE (bit 3 = 0x0008)"),
            f("arg", "generation: u64"),
            f("grace_ms", "optional advisory drain window in ms"),
        ],
        "Child handles migration/drain and acks new LifecycleState",
        &["ERR_PERM"],
        "upgrade httpd 3 5000",
    ),
    op(
        lifecycle_flag::MEMORY_PRESSURE as u16,
        "memory_pressure",
        "System memory pressure advisory requesting non-essential cache shedding",
        "TrustTier::System (Supervisor)",
        &[
            f("pending_mask", "lifecycle_flag::MEMORY_PRESSURE (bit 4 = 0x0010)"),
            f("arg", "level: u32 (higher = more urgent)"),
        ],
        "Child trims caches and acks LifecycleState::Running",
        &[],
        "LifecycleEvent::MemoryPressure { level }",
    ),
    op(
        lifecycle_flag::SHUTDOWN as u16,
        "shutdown",
        "Host reboot or power-off deadline notice prior to system teardown",
        "TrustTier::System (Supervisor)",
        &[
            f("pending_mask", "lifecycle_flag::SHUTDOWN (bit 5 = 0x0020)"),
            f("grace_ms", "deadline_ms remaining before host teardown"),
        ],
        "Child flushes state, acks LifecycleState::Draining, and exits",
        &[],
        "LifecycleEvent::Shutdown { deadline_ms }",
    ),
];

// ============================================================================
// 18. Standalone Program & Supervisor Protocol (`cairn.proc.v1`)
// ============================================================================

const PROC_OPS: &[OpSpec] = &[
    op(proc_op::WRITE_STDOUT, "write_stdout", "Write UTF-8/binary bytes from slab slot 0 to stdout", "ProcEndpoint", &[f("slab[0]", "Output bytes (len)")], "Cqe::slab(result=written_bytes)", &["ERR_INVAL"], "println!(\"hello\")"),
    op(proc_op::READ_STDIN, "read_stdin", "Non-blocking read from supervisor stdin into slab slot 0", "ProcEndpoint", &[f("slab[0]", "Destination buffer (len = max_bytes)")], "Cqe::slab(result=read_bytes) (0 if empty)", &["ERR_INVAL"], "io::read_stdin(&mut buf)"),
    op(proc_op::STORE_GET, "store_get", "Read named cairn-store object payload into slab slot 1", "Session(STORE_READ)", &[f("slab[0]", "name UTF-8"), f("args[0..2]", "dst_slot=1, dst_max_len")], "Cqe::slab(result=byte_len, slot_idx=1)", &["ERR_PERM", "ERR_INVAL"], "store::get(\"net.conf\")"),
    op(proc_op::STORE_PUT, "store_put", "Write or create a named cairn-store object", "Session(STORE_WRITE)", &[f("slab[0]", "name UTF-8"), f("slab[1]", "payload (args[1]=len)")], "Cqe::simple(result=OK)", &["ERR_PERM", "ERR_INVAL"], "store::put(\"note\", b\"hi\")"),
    op(proc_op::FS_READ, "fs_read", "Read a /ext4 or /boot file into slab slot 1", "Session(FS_READ)", &[f("slab[0]", "path UTF-8"), f("args[0..2]", "dst_slot=1, dst_max_len")], "Cqe::slab(result=byte_len, slot_idx=1)", &["ERR_PERM", "ERR_INVAL"], "fs::read(\"/boot/README.TXT\")"),
    op(proc_op::FS_WRITE, "fs_write", "Write a /ext4 file from slab slot 1", "Session(FS_WRITE)", &[f("slab[0]", "path UTF-8"), f("slab[1]", "payload (args[1]=len)")], "Cqe::simple(result=OK)", &["ERR_PERM", "ERR_INVAL"], "fs::write(\"/ext4/a.txt\", b\"ok\")"),
    op(proc_op::EXIT, "exit", "Signal clean program exit with status code", "ProcEndpoint", &[f("args[0]", "exit_code: i64 as u64")], "Cqe::simple(result=OK)", &[], "return Ok(())"),
    op(proc_op::LIST_DOMAINS, "list_domains", "Query active supervisor-tracked domains (System tier)", "TrustTier::System", &[f("args[0..2]", "dst_slot=1, dst_max_len")], "Cqe::slab(result=byte_len, slot_idx=1) -> ProcDomainRecord[]", &["ERR_PERM"], "sys::domains()"),
    op(proc_op::REVOKE_DOMAIN, "revoke_domain", "Revoke a supervised domain capability (System tier)", "TrustTier::System", &[f("args[0]", "target_cap_id: u32")], "Cqe::simple(result=torn_down_nodes)", &["ERR_PERM", "ERR_BADCAP"], "sys::revoke_domain(cap)"),
    op(proc_op::NET_DNS_RESOLVE, "net_dns_resolve", "Resolve hostname to IPv4 via supervisor net bridge", "Session(NET)", &[f("slab[0]", "UTF-8 hostname")], "result = OK, aux32 = ipv4_be", &["ERR_PERM", "ERR_TIMEOUT"], "net::resolve(\"example.com\")"),
    op(proc_op::NET_TCP_CONNECT, "net_tcp_connect", "Open outbound IPv4 TCP connection", "Session(NET)", &[f("args[0]", "ipv4_be"), f("args[1]", "port")], "Cqe::simple(result=conn_id)", &["ERR_PERM", "ERR_TIMEOUT"], "TcpStream::connect(addr)"),
    op(proc_op::NET_TCP_LISTEN, "net_tcp_listen", "Bind passive IPv4 TCP listener on port", "Session(NET)", &[f("args[0]", "local_port")], "Cqe::simple(result=OK)", &["ERR_PERM", "ERR_BUSY"], "TcpListener::bind(8080)"),
    op(proc_op::NET_TCP_ACCEPT, "net_tcp_accept", "Accept incoming TCP connection", "Session(NET)", &[f("args[0]", "local_port"), f("args[1]", "max_polls")], "result = conn_id, aux32 = peer_ip_be, aux64 = peer_port", &["ERR_AGAIN", "ERR_PERM"], "listener.accept()"),
    op(proc_op::NET_TCP_SEND, "net_tcp_send", "Send bytes on TCP conn_id from slab slot 0", "Session(NET)", &[f("args[0]", "conn_id"), f("slab[0]", "payload (len)")], "Cqe::simple(result=sent_bytes)", &["ERR_INVAL", "ERR_AGAIN"], "stream.write(buf)"),
    op(proc_op::NET_TCP_RECV, "net_tcp_recv", "Receive bytes from TCP conn_id into slab slot 1", "Session(NET)", &[f("args[0..3]", "dst_slot=1, max_len, conn_id")], "Cqe::slab(result=read_bytes, slot_idx=1)", &["ERR_AGAIN", "ERR_INVAL"], "stream.read(&mut buf)"),
    op(proc_op::NET_TCP_CLOSE, "net_tcp_close", "Close TCP connection conn_id", "Session(NET)", &[f("args[0]", "conn_id")], "Cqe::simple(result=OK)", &["ERR_INVAL"], "drop(stream)"),
    op(proc_op::NET_UDP_SEND, "net_udp_send", "Send UDP datagram from slab slot 0", "Session(NET)", &[f("args[0..3]", "dst_ip_be, dst_port, src_port"), f("slab[0]", "payload")], "Cqe::simple(result=sent_bytes)", &["ERR_PERM", "ERR_INVAL"], "udp.send_to(buf, addr)"),
    op(proc_op::NET_UDP_RECV, "net_udp_recv", "Receive UDP datagram on local_port into slab slot 1", "Session(NET)", &[f("args[0..3]", "dst_slot=1, max_len, local_port")], "Cqe::slab(result=len, extra=src_ip_be), aux64=src_port", &["ERR_AGAIN", "ERR_PERM"], "udp.recv_from(&mut buf)"),
    op(proc_op::STORE_QUERY, "store_query", "Query cairn-store objects matching optional key=value filter", "Session(STORE_READ)", &[f("slab[0]", "filter: str16"), f("args[0..2]", "dst_slot=1, dst_max_len")], "Cqe::slab(result=byte_len, slot_idx=1) -> StoreObjSummary[]", &["ERR_PERM"], "store::query(Some(\"kind=bin\"))"),
    op(proc_op::STORE_TAG, "store_tag", "Set or remove a tag on a cairn-store object", "Session(STORE_WRITE)", &[f("slab[0]", "(name:str16, key:str16, value:opt_str16)")], "Cqe::simple(result=OK)", &["ERR_PERM", "ERR_INVAL"], "store::set_tag(name, k, v)"),
    op(proc_op::STORE_SEAL, "store_seal", "Seal a cairn-store object immutable", "Session(STORE_WRITE)", &[f("slab[0]", "name: str16")], "Cqe::simple(result=OK)", &["ERR_PERM", "ERR_INVAL"], "store::seal(name)"),
    op(proc_op::STORE_DELETE, "store_delete", "Delete an unsealed cairn-store object", "Session(STORE_WRITE)", &[f("slab[0]", "name: str16")], "Cqe::simple(result=OK)", &["ERR_PERM", "ERR_INVAL"], "store::delete(name)"),
    op(proc_op::STORE_SNAP_CREATE, "store_snap_create", "Create a named CoW cairn-store snapshot", "Session(STORE_WRITE)", &[f("slab[0]", "label: str16")], "Cqe::simple(result=snap_id)", &["ERR_PERM", "ERR_INVAL"], "store::snapshot(label)"),
    op(proc_op::STORE_SNAP_LIST, "store_snap_list", "List all cairn-store CoW snapshots", "Session(STORE_READ)", &[f("args[0..2]", "dst_slot=1, dst_max_len")], "Cqe::slab(result=byte_len, slot_idx=1) -> StoreSnapSummary[]", &["ERR_PERM"], "store::snapshots()"),
    op(proc_op::STORE_ROLLBACK, "store_rollback", "Roll back cairn-store to named snapshot", "Session(STORE_WRITE)", &[f("slab[0]", "label: str16")], "Cqe::simple(result=OK)", &["ERR_PERM", "ERR_INVAL"], "store::rollback(label)"),
    op(proc_op::FS_LIST_DIR, "fs_list_dir", "List directory entries at filesystem path", "Session(FS_READ)", &[f("slab[0]", "path: str16"), f("args[0..2]", "dst_slot=1, dst_max_len")], "Cqe::slab(result=byte_len, slot_idx=1) -> FsDirEntry[]", &["ERR_PERM", "ERR_INVAL"], "fs::read_dir(\"/ext4\")"),
    op(proc_op::FS_MKDIR, "fs_mkdir", "Create a directory at filesystem path", "Session(FS_WRITE)", &[f("slab[0]", "path: str16")], "Cqe::simple(result=OK)", &["ERR_PERM", "ERR_INVAL"], "fs::create_dir(\"/ext4/d\")"),
    op(proc_op::FS_REMOVE, "fs_remove", "Remove a file or empty directory at path", "Session(FS_WRITE)", &[f("slab[0]", "path: str16")], "Cqe::simple(result=OK)", &["ERR_PERM", "ERR_INVAL"], "fs::remove(\"/ext4/a\")"),
    op(proc_op::FS_STAT, "fs_stat", "Query file/directory existence, kind, and byte size", "Session(FS_READ)", &[f("slab[0]", "path: str16"), f("args[0..2]", "dst_slot=1, dst_max_len")], "Cqe::slab(slot_idx=1) -> (exists:bool, is_dir:bool, size:u64)", &["ERR_PERM", "ERR_INVAL"], "fs::metadata(\"/ext4/a\")"),
    op(proc_op::PROC_SPAWN, "proc_spawn", "Spawn an isolated child program with explicit args & scoped env", "Session(PROC_SPAWN)", &[f("slab[0]", "(name, args[], env[])"), f("args[0..2]", "dst_slot=1, dst_max_len")], "Cqe::slab(result=stdout_len, extra=exit_code)", &["ERR_PERM", "ERR_INVAL"], "Command::new(\"ls\").output()"),
    op(proc_op::NET_OPEN_CHANNEL, "net_open_channel", "Open a dedicated lock-free direct net-svc SPSC ring for a worker VCore", "Session(NET)", &[f("args[0]", "target_va for direct ring mapping")], "result = child_db_cap, aux32 = slab_slot|gen, aux64 = slot_size|ring_len", &["ERR_PERM", "ERR_BUSY"], "net::open_direct_channel(va)"),
    op(proc_op::LIFECYCLE_POST, "lifecycle_post", "Post a typed LifecycleEvent into a supervised domain's LifecycleMailbox", "TrustTier::System", &[f("args[0]", "target_cap_id"), f("args[1]", "event_bit"), f("args[2]", "grace_ms"), f("args[3]", "arg")], "Cqe::simple(result=seq)", &["ERR_PERM", "ERR_BADCAP", "ERR_NOSYS"], "stop %1 2000"),
    op(proc_op::PROC_SPAWN_IPC, "proc_spawn_ipc", "Spawn a concurrent isolated child domain paired with a direct zero-copy SPSC IPC ring", "Session(PROC_SPAWN)", &[f("slab[0]", "(name, args[], env[])"), f("args[0..2]", "parent_ring_va, dst_slot=1")], "Cqe::slab(result=24, slot_idx=1) -> ProcSpawnIpcReply", &["ERR_PERM", "ERR_INVAL", "ERR_BUSY"], "cairn_ipc_spawn(\"ipc-pong\", ...)"),
    op(proc_op::PROC_WAIT_IPC, "proc_wait_ipc", "Wait for or terminate a concurrent IPC child domain", "Session(PROC_SPAWN)", &[f("args[0]", "child_handle"), f("args[1]", "flags (KILL|NONBLOCK)")], "Cqe::simple(result=exit_code, aux32=faulted)", &["ERR_INVAL", "ERR_AGAIN"], "cairn_ipc_wait(&ch, &code)"),
];

// ============================================================================
// 19. Capability Service Broker (`cairn.broker.v1`)
// ============================================================================

const BROKER_OPS: &[OpSpec] = &[
    op(
        broker_op::REGISTER,
        "register",
        "Register or update a 96-byte BrokerRecord in the service directory",
        "TrustTier::System (Service owner)",
        &[
            f("slab[0]", "96-byte BrokerRecord"),
            f("args[0]", "owner_domain_id (non-zero)"),
            f("args[1]", "max_client_tier (0=Kernel..3=Untrusted)"),
        ],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "broker.register(&mut sys, &rec, dom_id, TrustTier::User)",
    ),
    op(
        broker_op::LOOKUP,
        "lookup",
        "Look up a registered service's 96-byte BrokerRecord by name",
        "BrokerEndpoint(READ)",
        &[f("slab[0]", "UTF-8 service name (len bytes)")],
        "Cqe::slab(result=96, slot_idx=0) -> BrokerRecord",
        &["ERR_INVAL"],
        "broker.lookup(&mut sys, \"audio-svc\")",
    ),
    op(
        broker_op::LIST,
        "list",
        "List all registered services as packed 96-byte BrokerRecord entries",
        "BrokerEndpoint(READ)",
        &[f("slab[0]", "Destination buffer (len = capacity)")],
        "Cqe::slab(result=count, extra=byte_len) -> BrokerRecord[]",
        &["ERR_INVAL"],
        "broker.list(&mut sys, &mut buf)",
    ),
    op(
        broker_op::UNREGISTER,
        "unregister",
        "Unregister a service record owned by caller_domain_id",
        "Service owner",
        &[
            f("slab[0]", "UTF-8 service name"),
            f("args[0]", "caller_domain_id (must match owner)"),
        ],
        "Cqe::simple(result=OK)",
        &["ERR_PERM", "ERR_INVAL"],
        "broker.unregister(&mut sys, \"my-svc\", dom_id)",
    ),
    op(
        broker_op::SHUTDOWN,
        "shutdown",
        "Emit BROKER_SHUTDOWN_MARKER and park broker-svc cleanly",
        "TrustTier::System (Supervisor)",
        &[],
        "Cqe::simple(result=OK)",
        &["ERR_PERM"],
        "broker.shutdown(&mut sys)",
    ),
    op(
        broker_op::GRANT_CONNECT,
        "grant_connect",
        "Enforce TrustTier ACL and mint a connection escrow token for a service",
        "caller_tier <= service.max_client_tier",
        &[
            f("slab[0]", "UTF-8 service name"),
            f("args[0]", "caller TrustTier (0..3)"),
        ],
        "result = service_domain_id, aux32 = endpoint_id, aux64 = endpoint_token",
        &["ERR_PERM", "ERR_INVAL"],
        "broker.grant_connect(&mut sys, \"store-svc\", TrustTier::User)",
    ),
    op(
        broker_op::LIST_COUNT,
        "list_count",
        "Return the number of currently registered services without touching slab",
        "BrokerEndpoint(READ)",
        &[],
        "result = count, flags/aux = max_capacity",
        &[],
        "broker.list_count(&mut sys)",
    ),
    universal_describe_op("broker", "describe broker"),
];

// ============================================================================
// 20. Serial Console / TTY Driver (`cairn.tty.v1`)
// ============================================================================

const TTY_OPS: &[OpSpec] = &[
    op(
        tty_op::ATTACH_IRQ,
        "attach_irq",
        "Claim platform console UART IRQ and arm multishot OP_WATCH_ADD",
        "TrustTier::System (Supervisor)",
        &[],
        "Cqe::simple(result=hw_irq)",
        &["ERR_PERM", "ERR_BUSY"],
        "tty.attach_irq(&mut sys)",
    ),
    op(
        tty_op::WRITE,
        "write",
        "Transmit bytes from shared BufferSlab to the platform UART console",
        "TtyEndpoint(WRITE)",
        &[f("slab[0]", "Output bytes (len <= slot_size)")],
        "Cqe::slab(result=written_bytes, slot_idx=0)",
        &["ERR_INVAL"],
        "tty.write(&mut sys, b\"hello\\r\\n\")",
    ),
    op(
        tty_op::READ,
        "read",
        "Non-blocking drain of received UART input bytes into BufferSlab",
        "TtyEndpoint(READ)",
        &[f("slab[0]", "Destination buffer (len = max_bytes)")],
        "Cqe::slab(result=read_bytes, slot_idx=0)",
        &["ERR_INVAL"],
        "tty.read(&mut sys, &mut buf)",
    ),
    op(
        tty_op::SHUTDOWN,
        "shutdown",
        "Unwatch and close console IRQ cap, emit shutdown marker, and park",
        "TrustTier::System (Supervisor)",
        &[],
        "Cqe::simple(result=OK)",
        &["ERR_PERM"],
        "tty.shutdown(&mut sys)",
    ),
    universal_describe_op("tty", "describe tty"),
];

// ============================================================================
// 21. Capability-Scoped PTY Service (`cairn.pty.v1`)
// ============================================================================

const PTY_OPS: &[OpSpec] = &[
    op(pty_op::OPEN, "open", "Allocate a new PTY pair returning opaque master & slave capability tokens", "PtyEndpoint(WRITE)", &[f("args[0..3]", "cols, rows, optional mode_flags")], "Cqe::slab(result=pty_id, extra=20) -> PtyOpenResult(id, master_tok, slave_tok)", &["ERR_NOMEM", "ERR_INVAL"], "pty.open(&mut sys, 80, 25)"),
    op(pty_op::MASTER_WRITE, "master_write", "Master writes terminal input bytes (applies cooked/ISIG/ECHO rules)", "master_token", &[f("args[0..2]", "pty_id, master_token"), f("slab[0]", "input bytes")], "Cqe::slab(result=written_bytes)", &["ERR_PERM", "ERR_INVAL"], "pty.master_write(&mut sys, id, mtok, b\"ls\\r\")"),
    op(pty_op::MASTER_READ, "master_read", "Master reads slave output bytes (applies ONLCR when enabled)", "master_token", &[f("args[0..2]", "pty_id, master_token"), f("slab[0]", "dst buffer")], "Cqe::slab(result=read_bytes)", &["ERR_PERM", "ERR_INVAL"], "pty.master_read(&mut sys, id, mtok, &mut buf)"),
    op(pty_op::SLAVE_WRITE, "slave_write", "Slave writes stdout bytes to master", "slave_token", &[f("args[0..2]", "pty_id, slave_token"), f("slab[0]", "output bytes")], "Cqe::slab(result=written_bytes)", &["ERR_PERM", "ERR_INVAL"], "pty.slave_write(&mut sys, id, stok, out)"),
    op(pty_op::SLAVE_READ, "slave_read", "Slave reads stdin bytes from master", "slave_token", &[f("args[0..2]", "pty_id, slave_token"), f("slab[0]", "dst buffer")], "Cqe::slab(result=read_bytes)", &["ERR_PERM", "ERR_INVAL"], "pty.slave_read(&mut sys, id, stok, &mut buf)"),
    op(pty_op::RESIZE, "resize", "Master updates terminal (cols, rows) and bumps resize_epoch", "master_token", &[f("args[0..4]", "pty_id, master_token, cols, rows")], "Cqe::simple(result=new_resize_epoch)", &["ERR_PERM", "ERR_INVAL"], "pty.resize(&mut sys, id, mtok, 120, 40)"),
    op(pty_op::GET_STATE, "get_state", "Query current 26-byte PtyState (dims, mode, epochs, EOF flags)", "master_token or slave_token", &[f("args[0..2]", "pty_id, token"), f("slab[0]", "dst buffer (>= 26B)")], "Cqe::slab(result=26) -> PtyState", &["ERR_PERM", "ERR_INVAL"], "pty.get_state(&mut sys, id, tok)"),
    op(pty_op::SET_MODE, "set_mode", "Update PTY_MODE_{RAW,ECHO,ONLCR,ISIG} flags", "master_token or slave_token", &[f("args[0..3]", "pty_id, token, mode_flags")], "Cqe::simple(result=new_mode_flags)", &["ERR_PERM", "ERR_INVAL"], "pty.set_mode(&mut sys, id, tok, PTY_MODE_RAW)"),
    op(pty_op::POST_INTERRUPT, "post_interrupt", "Master triggers out-of-band interrupt_epoch bump (bridges to LifecycleEvent::Interrupt)", "master_token", &[f("args[0..2]", "pty_id, master_token")], "Cqe::simple(result=new_interrupt_epoch)", &["ERR_PERM", "ERR_INVAL"], "pty.post_interrupt(&mut sys, id, mtok)"),
    op(pty_op::CLOSE, "close", "Close master or slave end, propagate EOF, and reclaim when both closed", "master_token or slave_token", &[f("args[0..2]", "pty_id, token")], "Cqe::simple(result=OK)", &["ERR_PERM", "ERR_INVAL"], "pty.close(&mut sys, id, tok)"),
    op(pty_op::SHUTDOWN, "shutdown", "Emit PTY_SVC_SHUTDOWN_MARKER and park pty-svc", "TrustTier::System (Supervisor)", &[], "Cqe::simple(result=OK)", &["ERR_PERM"], "pty.shutdown(&mut sys)"),
    op(pty_op::ATTACH_CLIENT, "attach_client", "Supervisor-only: attach a direct SPSC PTY client CapEndpoint via OP_CAP_SEND escrow grant", "TrustTier::System (Supervisor)", &[f("cap_or_grant", "escrow grant_id"), f("args[0]", "client_slot (0..MAX_PTY_CLIENTS)"), f("args[1]", "escrow_seq_token")], "Cqe::simple(result=OK)", &["ERR_PERM", "ERR_INVAL", "ERR_BUSY", "ERR_GRANT_EXPIRED"], "pty.attach_client(&mut sys, 0, client_ep)"),
    op(pty_op::DETACH_CLIENT, "detach_client", "Supervisor-only: detach a direct SPSC PTY client slot and unmap its ring", "TrustTier::System (Supervisor)", &[f("args[0]", "client_slot (0..MAX_PTY_CLIENTS)")], "Cqe::simple(result=OK)", &["ERR_PERM", "ERR_INVAL"], "pty.detach_client(&mut sys, 0)"),
    universal_describe_op("pty", "describe pty"),
];

// ============================================================================
// 22. Least-Privilege User Shell RPC (`cairn.sh.v1`)
// ============================================================================

const SH_OPS: &[OpSpec] = &[
    op(sh_op::CONSOLE_WRITE, "console_write", "Write UTF-8 console output bytes from slab slot 0", "TrustTier::User", &[f("slab[0]", "UTF-8 bytes")], "Cqe::slab(result=written_bytes)", &[], "echo hello"),
    op(sh_op::CONSOLE_READ, "console_read", "Non-blocking read of console input bytes into slab slot 1", "TrustTier::User", &[f("slab[1]", "len = max_bytes")], "Cqe::slab(result=read_bytes, slot_idx=1)", &[], "CONSOLE_READ"),
    op(sh_op::CONSOLE_WAIT, "console_wait", "Park up to timeout_ms waiting for console input (Ctrl+] SAK intercepted by init)", "TrustTier::User", &[f("args[0]", "timeout_ms"), f("slab[1]", "len = max_bytes")], "Cqe::slab(result=read_bytes, slot_idx=1)", &[], "CONSOLE_WAIT args=[50]"),
    op(sh_op::MONOTONIC_NS, "monotonic_ns", "Query monotonic uptime in nanoseconds", "TrustTier::User", &[], "result = OK, aux64 = monotonic_ns", &[], "uptime"),
    op(sh_op::SYS_INFO, "sys_info", "Query non-privileged 32-byte ShSysInfo summary", "TrustTier::User", &[f("slab[1]", "len >= 32")], "Cqe::slab(result=32, slot_idx=1) -> ShSysInfo", &[], "sysinfo"),
    op(sh_op::WALL_CLOCK, "wall_clock", "Query UTC wall-clock Unix timestamp in seconds", "TrustTier::User", &[], "result = present (0|1), aux64 = unix_secs", &[], "date"),
    op(sh_op::RANDOM_BYTES, "random_bytes", "Read cryptographic entropy bytes into slab slot 1", "TrustTier::User", &[f("slab[1]", "len = byte_count")], "Cqe::slab(result=written, slot_idx=1)", &[], "rand 16"),
    op(sh_op::LIST_INITRD, "list_initrd", "List filenames and sizes bundled in initrd.tar", "TrustTier::User", &[f("slab[1]", "len = max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &[], "initrd"),
    op(sh_op::FS_LS, "fs_ls", "List directory entries at filesystem path", "TrustTier::User", &[f("slab[0]", "path: str16"), f("args[0]", "max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &["ERR_INVAL"], "ls /ext4"),
    op(sh_op::FS_CAT, "fs_cat", "Read /boot or /ext4 file bytes into slab slot 1", "TrustTier::User", &[f("slab[0]", "path: str16"), f("args[0]", "max_bytes")], "Cqe::slab(result=byte_len, slot_idx=1)", &["ERR_INVAL"], "cat /boot/README.TXT"),
    op(sh_op::EXT4_MKDIR, "ext4_mkdir", "Create a directory under /ext4", "TrustTier::User", &[f("slab[0]", "path: str16")], "Cqe::simple(result=OK)", &["ERR_INVAL"], "mkdir /ext4/tmp"),
    op(sh_op::EXT4_WRITE, "ext4_write", "Write or overwrite a file under /ext4", "TrustTier::User", &[f("slab[0]", "(path: str16, data: bytes16)")], "Cqe::simple(result=OK)", &["ERR_INVAL"], "write /ext4/a.txt hi"),
    op(sh_op::EXT4_RM, "ext4_rm", "Remove a file or empty directory under /ext4", "TrustTier::User", &[f("slab[0]", "path: str16")], "Cqe::simple(result=OK)", &["ERR_INVAL"], "rm /ext4/a.txt"),
    op(sh_op::STORE_QUERY, "store_query", "Query cairn-store objects matching tag filters", "TrustTier::User", &[f("slab[0]", "filters: kv_list"), f("args[0]", "max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &[], "ls"),
    op(sh_op::STORE_PUT, "store_put", "Create or overwrite a named cairn-store object", "TrustTier::User", &[f("slab[0]", "(name, tags, data)")], "Cqe::simple(result=obj_id)", &["ERR_PERM"], "put note hello"),
    op(sh_op::STORE_APPEND, "store_append", "Append bytes to an unsealed cairn-store object", "TrustTier::User", &[f("slab[0]", "(name, data)")], "Cqe::simple(result=OK)", &["ERR_PERM"], "append note world"),
    op(sh_op::STORE_GET, "store_get", "Read payload of a named cairn-store object", "TrustTier::User", &[f("slab[0]", "name: str16"), f("args[0]", "max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &["ERR_INVAL"], "cat note"),
    op(sh_op::STORE_TAG_EDIT, "store_tag_edit", "Add or remove tags on an unsealed cairn-store object", "TrustTier::User", &[f("slab[0]", "(name, add_kv, remove_kv)"), f("args[0]", "max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &["ERR_PERM"], "tag note +k=v"),
    op(sh_op::STORE_SEAL, "store_seal", "Seal a cairn-store object immutable", "TrustTier::User", &[f("slab[0]", "name: str16")], "Cqe::simple(result=OK)", &["ERR_INVAL"], "seal note"),
    op(sh_op::STORE_DELETE, "store_delete", "Delete an unsealed cairn-store object", "TrustTier::User", &[f("slab[0]", "name: str16")], "Cqe::simple(result=OK)", &["ERR_PERM"], "rm note"),
    op(sh_op::STORE_SNAP_CREATE, "store_snap_create", "Create an O(1) CoW cairn-store snapshot", "TrustTier::User", &[f("slab[0]", "name: str16")], "Cqe::simple(result=txg)", &["ERR_INVAL"], "snap v1"),
    op(sh_op::STORE_SNAP_LIST, "store_snap_list", "List all cairn-store snapshots", "TrustTier::User", &[f("slab[1]", "len = max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &[], "snap ls"),
    op(sh_op::STORE_ROLLBACK, "store_rollback", "Roll back cairn-store to a named snapshot", "TrustTier::User", &[f("slab[0]", "name: str16")], "Cqe::simple(result=OK)", &["ERR_INVAL"], "rollback v1"),
    op(sh_op::NET_INFO, "net_info", "Query 24-byte ShNetInfo interface summary", "TrustTier::User", &[f("slab[1]", "len >= 24")], "Cqe::slab(result=24, slot_idx=1) -> ShNetInfo", &[], "net"),
    op(sh_op::NET_DNS_RESOLVE, "net_dns_resolve", "Resolve hostname to IPv4 via dns/net-svc", "TrustTier::User", &[f("slab[0]", "hostname: str16")], "result = OK, aux32 = ipv4_be", &["ERR_TIMEOUT"], "dns example.com"),
    op(sh_op::NET_PING, "net_ping", "Send ICMP Echo Request and return RTT in us", "TrustTier::User", &[f("args[0..2]", "dst_ip_be, seq")], "Cqe::simple(result=rtt_us)", &["ERR_TIMEOUT"], "ping 10.0.2.2"),
    op(sh_op::NET_HTTP_GET, "net_http_get", "Execute HTTP/1.0 or TLS 1.3 HTTPS GET request", "TrustTier::User", &[f("args[0..4]", "ip_be, port, flags, max_resp"), f("slab[0]", "(host, path)")], "Cqe::slab(result=byte_len, slot_idx=1)", &["ERR_TIMEOUT"], "http 10.0.2.2 /"),
    op(sh_op::EXEC_USER_PROGRAM, "exec_user_program", "Execute a standalone TrustTier::User ELF with explicit scoped env", "TrustTier::User", &[f("slab[0]", "(name, args[], env[])"), f("args[0..2]", "flags, max_resp")], "Cqe::slab(slot_idx=1) -> (found, exit_code, captured_stdout)", &["ERR_INVAL"], "hexdump /boot/README.TXT"),
    op(sh_op::NET_SNTP_SYNC, "net_sntp_sync", "Synchronize wall-clock via SNTP (UDP/123)", "TrustTier::User", &[f("args[0]", "server_ip_be")], "result = OK, aux64 = unix_secs", &["ERR_TIMEOUT"], "date --sync"),
    op(sh_op::READ_SERVICE_LOGS, "read_service_logs", "Read recent bounded rotated logs for a service", "TrustTier::User", &[f("slab[0]", "service: str16"), f("args[0..2]", "max_lines, max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &[], "logs init 20"),
    op(sh_op::BOOT_TREE_SOURCE, "boot_tree_source", "Fetch active boot.tree supervisor manifest source", "TrustTier::User", &[f("slab[1]", "len = max_resp")], "Cqe::slab(result=byte_len, extra=present)", &[], "sv manifest"),
    op(sh_op::STORE_GET_BY_ID, "store_get_by_id", "Read cairn-store object bytes by unambiguous ObjId", "TrustTier::User", &[f("args[0..3]", "obj_id, max_resp, offset")], "Cqe::slab(result=copied, extra=total_len)", &["ERR_INVAL"], "cat #1"),
    op(sh_op::FS_LIST_MOUNTS, "fs_list_mounts", "List active fs-svc mounts as formatted text", "TrustTier::User", &[f("slab[1]", "len = max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &[], "mounts"),
    op(sh_op::AUDIT_VERIFY, "audit_verify", "Verify log-svc SHA-256 hash-chained audit trail", "TrustTier::User", &[f("slab[1]", "len = max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &[], "audit verify"),
    op(sh_op::AUDIT_TAIL, "audit_tail", "Tail recent log-svc audit records", "TrustTier::User", &[f("args[0]", "max_lines"), f("slab[1]", "len = max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &[], "audit tail 20"),
    op(sh_op::TIME_STATUS, "time_status", "Query time-svc offset, slew rate, and timezone", "TrustTier::User", &[f("slab[1]", "len = max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &[], "time status"),
    op(sh_op::SESSION_LIST, "session_list", "List active session-svc capability sessions", "TrustTier::User", &[f("slab[1]", "len = max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &[], "session list"),
    op(sh_op::SESSION_WHO, "session_who", "Show current principal and active capability session", "TrustTier::User", &[f("slab[1]", "len = max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &[], "session who"),
    op(sh_op::SESSION_LOCK, "session_lock", "Lock the active capability session", "TrustTier::User", &[f("slab[1]", "len = max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &[], "session lock"),
    op(sh_op::SESSION_SET_SPACE, "session_set_space", "Switch active session space scope", "TrustTier::User", &[f("slab[0]", "space: str16"), f("args[0]", "max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &["ERR_INVAL"], "session space work"),
    op(sh_op::DNS_STATS, "dns_stats", "Query dns-svc LRU cache statistics", "TrustTier::User", &[f("slab[1]", "len = max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &[], "dns stats"),
    op(sh_op::DNS_HOSTS, "dns_hosts", "List dns-svc static host overrides", "TrustTier::User", &[f("slab[1]", "len = max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &[], "dns hosts"),
    op(sh_op::DEV_LIST, "dev_list", "List dev-svc PCI/USB/VirtIO hardware topology", "TrustTier::User", &[f("slab[1]", "len = max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &[], "dev list"),
    op(sh_op::DEV_EVENTS, "dev_events", "Show recent dev-svc hotplug events", "TrustTier::User", &[f("slab[1]", "len = max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &[], "dev events"),
    op(sh_op::DEV_POWER, "dev_power", "Show dev-svc AC/battery/thermal power state", "TrustTier::User", &[f("slab[1]", "len = max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &[], "dev power"),
    op(sh_op::CRASH_LIST, "crash_list", "List retained post-mortem crash dumps", "TrustTier::User", &[f("slab[1]", "len = max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &[], "crash list"),
    op(sh_op::CRASH_SHOW, "crash_show", "Show detailed relative-PC crash dump for crash_id", "TrustTier::User", &[f("args[0]", "crash_id"), f("slab[1]", "len = max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &["ERR_INVAL"], "crash show 1"),
    op(sh_op::FS_MOUNT, "fs_mount", "Admin-gated mount (always ERR_PERM on User sh)", "TrustTier::System (Admin Console)", &[f("slab[0]", "mount args")], "ERR_PERM on User tier", &["ERR_PERM"], "mount /tmp tmpfs tmpfs rw"),
    op(sh_op::FS_UMOUNT, "fs_umount", "Admin-gated unmount (always ERR_PERM on User sh)", "TrustTier::System (Admin Console)", &[f("slab[0]", "mount_point")], "ERR_PERM on User tier", &["ERR_PERM"], "umount /tmp"),
    op(sh_op::AUDIT_ROTATE, "audit_rotate", "Admin-gated audit segment rotation (ERR_PERM on User sh)", "TrustTier::System (Admin Console)", &[], "ERR_PERM on User tier", &["ERR_PERM"], "audit rotate"),
    op(sh_op::TIME_SET_TZ, "time_set_tz", "Admin-gated timezone update (ERR_PERM on User sh)", "TrustTier::System (Admin Console)", &[f("slab[0]", "tz_name, offset")], "ERR_PERM on User tier", &["ERR_PERM"], "time tz UTC 0"),
    op(sh_op::DNS_ADD_HOST, "dns_add_host", "Admin-gated static DNS host addition (ERR_PERM on User sh)", "TrustTier::System (Admin Console)", &[f("slab[0]", "host, ip")], "ERR_PERM on User tier", &["ERR_PERM"], "dns add-host db.local 10.0.2.50"),
    op(sh_op::DNS_FLUSH, "dns_flush", "Admin-gated DNS cache flush (ERR_PERM on User sh)", "TrustTier::System (Admin Console)", &[], "ERR_PERM on User tier", &["ERR_PERM"], "dns flush"),
    op(sh_op::CRASH_CLEAR, "crash_clear", "Admin-gated crash dump clear (ERR_PERM on User sh)", "TrustTier::System (Admin Console)", &[], "ERR_PERM on User tier", &["ERR_PERM"], "crash clear"),
    op(sh_op::AUDIO_CMD, "audio_cmd", "Execute an audio subcommand against audio-svc", "TrustTier::User", &[f("slab[0]", "args: str16"), f("args[0]", "max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &["ERR_PERM", "ERR_INVAL"], "audio melody"),
    op(sh_op::DEBUG_TOPPLE, "debug_topple", "Admin-gated CAIRN TOPPLED fatal screen trigger", "TrustTier::System (Admin Console)", &[f("args[0]", "mode (0=kernel, 1=init)")], "ERR_PERM on User tier", &["ERR_PERM"], "topple"),
    op(sh_op::LIST_DOMAINS, "list_domains", "Admin-gated active supervisor domain list", "TrustTier::System (Admin Console)", &[f("slab[1]", "len = max_resp")], "Cqe::slab(result=byte_len, slot_idx=1)", &["ERR_PERM"], "ps / sv"),
    op(sh_op::SYSTEM_SHUTDOWN, "system_shutdown", "Admin-gated graceful system poweroff or reboot", "TrustTier::System (Admin Console)", &[f("args[0]", "exit_code"), f("args[1]", "reboot (0=poweroff, 1=reboot)")], "ERR_PERM on User tier", &["ERR_PERM"], "shutdown"),
];

// ============================================================================
// Master Protocol Registry
// ============================================================================

const ALL_PROTOCOLS: &[ProtocolSpec] = &[
    ProtocolSpec {
        protocol_id: "cairn.kernel.v1",
        short_name: "kernel",
        aliases: &["sys", "ring0", "syscall", "syscalls", "abi"],
        summary: "Microkernel System Ring (asynchronous io_uring-style SQ/CQ ABI)",
        trust_tier: "Tier 0 (Microkernel Ring 0)",
        description: "All kernel operations execute asynchronously over each domain's asymmetric SPSC System Ring via single-trap ring_enter(SUBMIT|WAIT|PARK_WAIT|YIELD). Capability rights, CDT revocation, W^X memory protection, and hardware IOMMU isolation are enforced at Ring 0.",
        ops: KERNEL_OPS,
    },
    ProtocolSpec {
        protocol_id: STORE_SVC_PROTOCOL,
        short_name: "store",
        aliases: &["store-svc", "cairn-store"],
        summary: "Pathless transactional object store with KV tags, CoW snapshots & zero-copy RO sealing",
        trust_tier: "Tier 1 (System Service)",
        description: "CRC32C-verified transactional object store addressed by (owner, space, kind, name) or ObjId. Sealed objects can be zero-copy mapped read-only (READ|MAP) into clients via MAP_SEALED + OP_CAP_SEND escrow.",
        ops: STORE_OPS,
    },
    ProtocolSpec {
        protocol_id: FS_SVC_PROTOCOL,
        short_name: "fs",
        aliases: &["fs-svc", "vfs", "ext4", "mounts"],
        summary: "Capability-attenuated VFS service (ext4/FAT32/9P/tmpfs) with confined DirCaps",
        trust_tier: "Tier 1 (System Service)",
        description: "Every path operation requires a DirCap handle confined to its canonical root (rejecting '..' escapes). Mount rights are intersected with DirCap rights; REVOKE_DIR_CAP cascades across derived subtrees.",
        ops: FS_OPS,
    },
    ProtocolSpec {
        protocol_id: "cairn.blk.v1",
        short_name: "blk",
        aliases: &["blk-svc", "virtio-blk", "nvme", "disk"],
        summary: "Isolated out-of-process VirtIO-PCI / NVMe block driver behind hardware IOMMU",
        trust_tier: "Tier 1 (Hardware Driver)",
        description: "Runs in its own VSpace and hardware IommuDomain (SMMUv3 / VT-d / RISC-V IOMMU). Serves 512-byte sector reads, writes, and flushes over a zero-copy SPSC ring and shared BufferSlab.",
        ops: BLK_OPS,
    },
    ProtocolSpec {
        protocol_id: "cairn.net.v1",
        short_name: "net",
        aliases: &["net-svc", "virtio-net", "tcp", "udp", "http", "https"],
        summary: "Isolated VirtIO-Net TCP/UDP/ICMP/IPv6/DNS/TLS 1.3 stack with per-client NetPolicy ACLs",
        trust_tier: "Tier 1 (Hardware Driver)",
        description: "Owns the VirtIO-Net NIC behind a hardware IOMMU and multiplexes direct multi-client SPSC rings with monotonically attenuable NetPolicy ACLs (allowed ports, protocols, IPv4/IPv6).",
        ops: NET_OPS,
    },
    ProtocolSpec {
        protocol_id: FB_SVC_PROTOCOL,
        short_name: "fb",
        aliases: &["fb-svc", "gpu", "compositor", "display", "gui"],
        summary: "Capability compositor & VirtIO-GPU 2D display service with unspoofable TrustTier chrome",
        trust_tier: "Tier 1 (Hardware Driver)",
        description: "Composites zero-copy read-only (READ|MAP) client MemoryObject pixel surfaces inside unspoofable TrustTier borders, routes keyboard/clipboard strictly to the focused window, and honors Ctrl+] SAK.",
        ops: FB_OPS,
    },
    ProtocolSpec {
        protocol_id: AUDIO_SVC_PROTOCOL,
        short_name: "audio",
        aliases: &["audio-svc", "hda", "mixer", "sound"],
        summary: "Intel HDA + 48 kHz software mixer with separate PLAY, CAPTURE & MIXER_CTRL rights",
        trust_tier: "Tier 1 (Hardware Driver)",
        description: "Isolated Intel HDA driver and multi-stream PCM mixer. Playback (PLAY), microphone capture (CAPTURE), and master mixer control (MIXER_CTRL) are independently attenuable capability bits.",
        ops: AUDIO_OPS,
    },
    ProtocolSpec {
        protocol_id: USB_SVC_PROTOCOL,
        short_name: "usb",
        aliases: &["usb-svc", "xhci", "hid", "hid-svc"],
        summary: "Capability-scoped xHCI USB host controller service with per-class interface ACLs",
        trust_tier: "Tier 1 (Hardware Driver)",
        description: "Isolates USB class drivers (e.g. hid-svc restricted to class 0x03) behind per-client class masks, opaque interface claim tokens, and EP0 control transfer filtering.",
        ops: USB_OPS,
    },
    ProtocolSpec {
        protocol_id: VAULT_SVC_PROTOCOL,
        short_name: "vault",
        aliases: &["vault-svc", "keys", "crypto", "secrets"],
        summary: "Isolated secret vault & Ed25519/X25519 signing oracle (private keys never leave)",
        trust_tier: "Tier 1 (System Service)",
        description: "Protects Argon2id-wrapped DEKs and Ed25519/X25519/AES-256 keys inside an isolated domain. Fail-closed while locked, volatile-zeroized on lock/revoke/shutdown, and exposes oracle-only signing/ECDH.",
        ops: VAULT_OPS,
    },
    ProtocolSpec {
        protocol_id: TIME_SVC_PROTOCOL,
        short_name: "time",
        aliases: &["time-svc", "sntp", "ntp", "clock-svc"],
        summary: "RFC 5905 SNTP clock discipline, ppb slew control, and timezone service",
        trust_tier: "Tier 1 (System Service)",
        description: "Maintains outlier-filtered SNTP wall-clock offset, smooth ppb frequency slewing, and timezone configuration persisted in cairn-store.",
        ops: TIME_OPS,
    },
    ProtocolSpec {
        protocol_id: LOG_SVC_PROTOCOL,
        short_name: "log",
        aliases: &["log-svc", "audit", "logs"],
        summary: "Structured log aggregator & SHA-256 hash-chained tamper-evident security audit trail",
        trust_tier: "Tier 1 (System Service)",
        description: "Maintains bounded rotated structured logs and a SHA-256 hash-chained audit trail verifiable end-to-end via VERIFY_AUDIT_CHAIN and sealable into cairn-store on rotation.",
        ops: LOG_OPS,
    },
    ProtocolSpec {
        protocol_id: DNS_SVC_PROTOCOL,
        short_name: "dns",
        aliases: &["dns-svc", "resolver", "mdns", "dot"],
        summary: "Caching IPv4/IPv6 resolver with static hosts, .local mDNS, and DNS-over-TLS (DoT)",
        trust_tier: "Tier 1 (System Service)",
        description: "Resolves hostnames in precedence order: local static hosts -> bounded LRU TTL cache -> .local mDNS -> upstream DoT (port 853) or UDP/53.",
        ops: DNS_OPS,
    },
    ProtocolSpec {
        protocol_id: SESSION_SVC_PROTOCOL,
        short_name: "session",
        aliases: &["session-svc", "auth", "principal"],
        summary: "Multi-principal capability session authority with idle auto-lock & monotonic narrowing",
        trust_tier: "Tier 1 (System Service)",
        description: "Manages Ed25519-authenticated principals, bearer-token capability sessions, active store space scopes, idle locking, and one-way session capability attenuation.",
        ops: SESSION_OPS,
    },
    ProtocolSpec {
        protocol_id: DEV_SVC_PROTOCOL,
        short_name: "dev",
        aliases: &["dev-svc", "hotplug", "power", "devices"],
        summary: "Dynamic PCI/USB/VirtIO device topology, driver matching, hotplug events & power state",
        trust_tier: "Tier 1 (System Service)",
        description: "Tracks hardware topology across PCI, USB, Platform, and VirtIO buses, matches driver rules, emits monotonic attach/detach/thermal events, and coordinates driver binding.",
        ops: DEV_OPS,
    },
    ProtocolSpec {
        protocol_id: CRASH_SVC_PROTOCOL,
        short_name: "crash",
        aliases: &["crash-svc", "coredump", "postmortem"],
        summary: "Post-mortem crash dump capture with PIE relative-PC backtraces & flight-recorder tails",
        trust_tier: "Tier 1 (System Service)",
        description: "Captures structured domain crash reports (load-bias-normalized relative PCs, registers, backtrace, flight-recorder tail) into a 32-entry ring and persists them to cairn-store.",
        ops: CRASH_OPS,
    },
    ProtocolSpec {
        protocol_id: WG_SVC_PROTOCOL,
        short_name: "wg",
        aliases: &["wg-svc", "wireguard", "vpn"],
        summary: "Isolated WireGuard (Noise_IKpsk2 + ChaCha20-Poly1305) VPN tunnel service",
        trust_tier: "Tier 1 (System Service)",
        description: "Encapsulates and decapsulates IPv4/IPv6 packets using RFC 7748 X25519, BLAKE2s, and ChaCha20-Poly1305 with automatic keepalive/rekey timers and private-key isolation.",
        ops: WG_OPS,
    },
    ProtocolSpec {
        protocol_id: "cairn.lifecycle.v1",
        short_name: "lifecycle",
        aliases: &["life", "mailbox", "signals"],
        summary: "Zero-syscall supervisor-to-child lifecycle event mailbox (Stop/Reload/Upgrade/Interrupt)",
        trust_tier: "Tier 1..3 (Supervisor -> Child Mailbox)",
        description: "Cache-line-aligned 64-byte LifecycleMailbox carved from BufferSlab slot 15 and woken via Doorbell + OP_WAIT_ANY. Replaces ambient POSIX signals with typed, acknowledged lifecycle events.",
        ops: LIFECYCLE_OPS,
    },
    ProtocolSpec {
        protocol_id: "cairn.proc.v1",
        short_name: "proc",
        aliases: &["init", "supervisor", "app"],
        summary: "Standalone program launch, I/O, store/fs/net bridge & supervisor control protocol",
        trust_tier: "Tier 1 (Root Supervisor)",
        description: "Primary ring connecting standalone Cairn applications (`cairn::std::*`) to the Root Supervisor (`init`) for stdout/stdin, store/fs/net RPCs, child spawning, and System-tier lifecycle/domain control.",
        ops: PROC_OPS,
    },
    ProtocolSpec {
        protocol_id: "cairn.broker.v1",
        short_name: "broker",
        aliases: &["broker-svc", "registry"],
        summary: "Out-of-process service directory and TrustTier ACL capability connection broker",
        trust_tier: "Tier 1 (System Service)",
        description: "Maintains the live registry of 96-byte BrokerRecord service descriptors and mints escrow connection tokens enforcing caller_tier <= service.max_client_tier.",
        ops: BROKER_OPS,
    },
    ProtocolSpec {
        protocol_id: "cairn.tty.v1",
        short_name: "tty",
        aliases: &["tty-svc", "uart", "console"],
        summary: "Isolated platform UART serial console service (PL011 / 16550A / COM1)",
        trust_tier: "Tier 1 (Hardware Driver)",
        description: "Claims the platform console UART IRQ and MMIO registers outside Ring 0, serving buffered zero-copy SPSC console reads and writes.",
        ops: TTY_OPS,
    },
    ProtocolSpec {
        protocol_id: PTY_SVC_PROTOCOL,
        short_name: "pty",
        aliases: &["pty-svc", "pseudotty"],
        summary: "Capability-scoped pseudo-terminal multiplexer with separate master/slave tokens",
        trust_tier: "Tier 1 (System Service)",
        description: "Allocates PTY pairs authenticated by distinct 64-bit master and slave tokens, supporting raw/cooked modes, ONLCR, ISIG interrupt bridging, and resize epochs.",
        ops: PTY_OPS,
    },
    ProtocolSpec {
        protocol_id: SH_RPC_PROTOCOL,
        short_name: "sh",
        aliases: &["sh-rpc", "shell", "cairn-sh"],
        summary: "Least-privilege TrustTier::User interactive shell RPC protocol",
        trust_tier: "Tier 2 (User Shell RPC)",
        description: "Connects the unprivileged interactive shell (`sh`) to `init`. Admin-only operations (mount, audit rotate, DNS flush, crash clear) are rejected with ERR_PERM unless entered via Ctrl+] Trusted Admin Console.",
        ops: SH_OPS,
    },
];

// ============================================================================
// Capability Model Specification (`describe caps [topic]`)
// ============================================================================

const TRUST_TIER_RIGHTS: &[RightBitSpec] = &[
    RightBitSpec { bit: 0, mask: 0, name: "Kernel (Tier 0)", desc: "Microkernel Ring 0: CDT, VSpace, IOMMU, scheduler, and System Ring dispatch." },
    RightBitSpec { bit: 1, mask: 1, name: "System (Tier 1)", desc: "Root Supervisor (`init`) & isolated drivers/services; bounded by domain_priv bitmask." },
    RightBitSpec { bit: 2, mask: 2, name: "User (Tier 2)", desc: "Standard applications, interactive shell (`sh`), GUI apps; domain_priv is always 0." },
    RightBitSpec { bit: 3, mask: 3, name: "Untrusted (Tier 3)", desc: "Sandboxed / foreign-ABI / untrusted workloads; minimal attenuated caps only." },
];

const KERNEL_CAP_RIGHTS: &[RightBitSpec] = &[
    RightBitSpec { bit: 0, mask: cap_rights::READ, name: "READ", desc: "Read memory, receive from endpoint, or read slab/resource." },
    RightBitSpec { bit: 1, mask: cap_rights::WRITE, name: "WRITE", desc: "Write memory, send on endpoint, or mutate domain/object state." },
    RightBitSpec { bit: 2, mask: cap_rights::EXEC, name: "EXEC", desc: "Map MemoryObject executable (W^X: mutually exclusive with WRITE)." },
    RightBitSpec { bit: 3, mask: cap_rights::MAP, name: "MAP", desc: "Map MemoryObject or BufferSlab into a Domain VSpace." },
    RightBitSpec { bit: 4, mask: cap_rights::GRANT, name: "GRANT", desc: "Derive child capabilities via OP_CAP_MINT or transfer via OP_CAP_SEND." },
    RightBitSpec { bit: 5, mask: cap_rights::REVOKE, name: "REVOKE", desc: "Cascade-revoke capability and its entire CDT subtree via OP_CAP_REVOKE." },
    RightBitSpec { bit: 6, mask: cap_rights::SIGNAL, name: "SIGNAL", desc: "Ring a Doorbell, wake a VCore, or acknowledge a claimed IRQ." },
    RightBitSpec { bit: 7, mask: cap_rights::WAIT, name: "WAIT", desc: "Park/watch on a Doorbell, IRQ, or Domain via OP_WAIT_ANY / OP_WATCH_ADD." },
    RightBitSpec { bit: 8, mask: cap_rights::DMA, name: "DMA", desc: "Map MemoryObject into a hardware IommuDomain for device DMA." },
    RightBitSpec { bit: 9, mask: cap_rights::INSPECT, name: "INSPECT", desc: "Read telemetry, flight recorder, CSpace metadata, or domain state." },
    RightBitSpec { bit: 10, mask: cap_rights::TAP, name: "TAP", desc: "Attach/detach live observability OP_RING_TAP on a CapEndpoint." },
    RightBitSpec { bit: 11, mask: cap_rights::SQPOLL, name: "SQPOLL", desc: "Enable kernel SQPOLL polling thread on a System Ring." },
];

const DOMAIN_PRIV_RIGHTS: &[RightBitSpec] = &[
    RightBitSpec { bit: 0, mask: domain_priv::PCI_IOMMU as u32, name: "PCI_IOMMU", desc: "PCIe enumeration, BAR MMIO mapping, IOMMU domains, and platform MMIO." },
    RightBitSpec { bit: 1, mask: domain_priv::IRQ as u32, name: "IRQ", desc: "Claim exclusive hardware interrupt capabilities (OP_IRQ_CLAIM)." },
    RightBitSpec { bit: 2, mask: domain_priv::RING_CREATE as u32, name: "RING_CREATE", desc: "Create inter-domain SPSC rings and attach live ring taps." },
    RightBitSpec { bit: 3, mask: domain_priv::SYSTEM_POWER as u32, name: "SYSTEM_POWER", desc: "System poweroff, reboot (OP_SYSTEM_SHUTDOWN), and OP_DEBUG_TOPPLE." },
    RightBitSpec { bit: 4, mask: domain_priv::BOOT_MODULES as u32, name: "BOOT_MODULES", desc: "Inspect and map raw bootloader initrd modules." },
];

const AUDIO_CAP_RIGHTS: &[RightBitSpec] = &[
    RightBitSpec { bit: 0, mask: audio_rights::PLAY, name: "PLAY", desc: "Open/write playback streams and trigger built-in synth tones." },
    RightBitSpec { bit: 1, mask: audio_rights::CAPTURE, name: "CAPTURE", desc: "Open/read microphone capture streams (strictly separate from PLAY)." },
    RightBitSpec { bit: 2, mask: audio_rights::MIXER_CTRL, name: "MIXER_CTRL", desc: "Adjust master mixer volume/mute and inspect all active streams." },
];

const FS_CAP_RIGHTS: &[RightBitSpec] = &[
    RightBitSpec { bit: 0, mask: 1 << 0, name: "READ", desc: "Read file contents and stat entries inside DirCap root." },
    RightBitSpec { bit: 1, mask: 1 << 1, name: "WRITE", desc: "Write, rename, and sync files inside DirCap root." },
    RightBitSpec { bit: 2, mask: 1 << 2, name: "CREATE", desc: "Create new files and subdirectories inside DirCap root." },
    RightBitSpec { bit: 3, mask: 1 << 3, name: "DELETE", desc: "Remove files and empty directories inside DirCap root." },
    RightBitSpec { bit: 4, mask: 1 << 4, name: "LIST", desc: "Enumerate directory entries inside DirCap root." },
    RightBitSpec { bit: 5, mask: 1 << 5, name: "EXEC", desc: "Permit reading executable binaries from this DirCap." },
];

const SESSION_CAP_RIGHTS: &[RightBitSpec] = &[
    RightBitSpec { bit: 0, mask: proc_cap::NET, name: "NET", desc: "DNS, TCP, and UDP network operations." },
    RightBitSpec { bit: 1, mask: proc_cap::FS_READ, name: "FS_READ", desc: "Filesystem read, stat, and directory listing." },
    RightBitSpec { bit: 2, mask: proc_cap::FS_WRITE, name: "FS_WRITE", desc: "Filesystem write, mkdir, and remove." },
    RightBitSpec { bit: 3, mask: proc_cap::STORE_READ, name: "STORE_READ", desc: "cairn-store get, query, and snapshot listing." },
    RightBitSpec { bit: 4, mask: proc_cap::STORE_WRITE, name: "STORE_WRITE", desc: "cairn-store put, tag, seal, delete, snapshot, and rollback." },
    RightBitSpec { bit: 5, mask: proc_cap::PROC_SPAWN, name: "PROC_SPAWN", desc: "Spawn isolated child domains via PROC_SPAWN." },
    RightBitSpec { bit: 6, mask: proc_cap::SYS_INSPECT, name: "SYS_INSPECT", desc: "Supervisor domain telemetry and lifecycle control (System tier)." },
];

const USB_CAP_RIGHTS: &[RightBitSpec] = &[
    RightBitSpec { bit: 3, mask: USB_CLASS_MASK_HID, name: "CLASS_HID (0x03)", desc: "Enumerate and claim USB Human Interface Devices (keyboards/mice)." },
    RightBitSpec { bit: 8, mask: USB_CLASS_MASK_MSC, name: "CLASS_MSC (0x08)", desc: "Enumerate and claim USB Mass Storage interfaces." },
    RightBitSpec { bit: 31, mask: USB_CLASS_MASK_ALL, name: "CLASS_ALL", desc: "Wildcard class mask allowing all standard USB classes (0..31)." },
];

const ALL_CAPS: &[CapRightSpec] = &[
    CapRightSpec {
        cap_type: "trust_tier",
        aliases: &["tier", "tiers", "dag", "park_wait"],
        summary: "Immutable Domain TrustTier hierarchy and O(1) DAG anti-inversion rules",
        attenuation_rule: "Spawn rule: child_tier >= parent_tier (one-way narrowing; lower numeric value = higher trust). Wait rule (can_park_wait_on): caller_tier >= target_tier — a higher-trust domain may NEVER block waiting on a lower-trust domain (equal-tier waits are checked by the off-path cycle watchdog).",
        rights: TRUST_TIER_RIGHTS,
    },
    CapRightSpec {
        cap_type: "kernel",
        aliases: &["cap_rights", "cspace", "cdt", "memory", "mem", "ring"],
        summary: "Kernel CSpace capability rights bitmask (cairn_abi::cap_rights)",
        attenuation_rule: "Every OP_CAP_MINT and OP_CAP_SEND strictly computes child_rights = parent_rights & requested_rights. Rights can NEVER be amplified. OP_CAP_REVOKE atomically tears down the entire CDT derivation subtree.",
        rights: KERNEL_CAP_RIGHTS,
    },
    CapRightSpec {
        cap_type: "domain_priv",
        aliases: &["priv", "system", "init", "root"],
        summary: "Fine-grained System-tier kernel privilege mask (cairn_abi::domain_priv)",
        attenuation_rule: "init (domain 1) boots with ALL_SYSTEM (0x1F). OP_DOMAIN_CREATE derives child = caller & requested: User/Untrusted ALWAYS get 0; System children with args[3]==0 inherit DEFAULT_CHILD_SYSTEM (0x07, stripping SYSTEM_POWER & BOOT_MODULES); set EXPLICIT_MASK (bit 63) for an explicit subset (including 0).",
        rights: DOMAIN_PRIV_RIGHTS,
    },
    CapRightSpec {
        cap_type: "audio",
        aliases: &["audio-svc", "hda", "cairn.audio.v1"],
        summary: "Per-channel audio-svc capability rights (cairn_svc::audio_rights)",
        attenuation_rule: "Assigned per direct SPSC channel via ATTACH_CLIENT and further attenuable per STREAM_OPEN. Holding PLAY never grants microphone CAPTURE or master MIXER_CTRL.",
        rights: AUDIO_CAP_RIGHTS,
    },
    CapRightSpec {
        cap_type: "fs",
        aliases: &["fs-svc", "dircap", "dir", "cairn.fs.v1"],
        summary: "Confined directory capability rights (cairn_fs::DirRights)",
        attenuation_rule: "ATTENUATE_DIR_CAP strictly narrows (child_path inside parent_path, no '..' escape, child_rights subset of parent_rights) and intersects with mount rights (ro/rw/rx/rwx). REVOKE_DIR_CAP cascades across descendants.",
        rights: FS_CAP_RIGHTS,
    },
    CapRightSpec {
        cap_type: "session",
        aliases: &["session-svc", "principal", "cairn.session.v1"],
        summary: "Multi-principal session capability mask (cairn_svc::session::proc_cap)",
        attenuation_rule: "OPEN_SESSION clamps requested_caps to principal.allowed_proc_caps (and strips SYS_INSPECT for User tier). ATTENUATE_SESSION computes granted_caps &= mask; locked or revoked sessions fail closed with ERR_PERM.",
        rights: SESSION_CAP_RIGHTS,
    },
    CapRightSpec {
        cap_type: "usb",
        aliases: &["usb-svc", "xhci", "hid", "cairn.usb.v1"],
        summary: "USB interface class ACL mask (cairn_svc::usb::USB_CLASS_MASK_*)",
        attenuation_rule: "Enforced per direct SPSC channel in usb-svc. Class drivers can only enumerate/claim authorized classes; EP0 control transfers are restricted to the claimed interface and block device-wide mutations.",
        rights: USB_CAP_RIGHTS,
    },
];

// ============================================================================
// Lookup & Query Helpers
// ============================================================================

/// Returns all known Cairn kernel and userspace service protocol specifications.
#[inline]
pub fn all_protocols() -> &'static [ProtocolSpec] {
    ALL_PROTOCOLS
}

/// Returns all Cairn capability model sections.
#[inline]
pub fn all_caps() -> &'static [CapRightSpec] {
    ALL_CAPS
}

/// Looks up a [`ProtocolSpec`] by exact protocol ID (e.g. `"cairn.audio.v1"`),
/// short name (`"audio"`), or alias (`"audio-svc"`, `"hda"`), case-insensitive.
pub fn find_protocol(query: &str) -> Option<&'static ProtocolSpec> {
    let q = query.trim().trim_end_matches(".elf");
    if q.is_empty() {
        return None;
    }
    for proto in ALL_PROTOCOLS {
        if proto.protocol_id.eq_ignore_ascii_case(q)
            || proto.short_name.eq_ignore_ascii_case(q)
            || proto.aliases.iter().any(|a| a.eq_ignore_ascii_case(q))
        {
            return Some(proto);
        }
    }
    // Convenience fallback: strip trailing "-svc" if a service alias wasn't listed explicitly.
    if let Some(stem) = q.strip_suffix("-svc") {
        for proto in ALL_PROTOCOLS {
            if proto.short_name.eq_ignore_ascii_case(stem)
                || proto.aliases.iter().any(|a| a.eq_ignore_ascii_case(stem))
            {
                return Some(proto);
            }
        }
    }
    None
}

/// Parses an opcode query as hex (`0x....` / `0X....`) or unsigned decimal `u16`.
pub fn parse_opcode_num(query: &str) -> Option<u16> {
    let s = query.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u16::from_str_radix(hex, 16).ok()
    } else if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
        s.parse::<u16>().ok()
    } else {
        None
    }
}

/// Case-insensitive comparison treating `-` and `_` as equivalent.
fn eq_op_name(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes().zip(b.bytes()).all(|(x, y)| {
        let nx = if x == b'-' { b'_' } else { x.to_ascii_lowercase() };
        let ny = if y == b'-' { b'_' } else { y.to_ascii_lowercase() };
        nx == ny
    })
}

/// Looks up an [`OpSpec`] inside `proto` by name (case-insensitive, tolerating `OP_` prefix
/// and `-` vs `_`) OR by numeric opcode (`0x0010` / `16`).
pub fn find_op(proto: &'static ProtocolSpec, query: &str) -> Option<&'static OpSpec> {
    let q = query.trim();
    if q.is_empty() {
        return None;
    }
    if let Some(num) = parse_opcode_num(q) {
        return proto.ops.iter().find(|op| op.opcode == num);
    }
    let stripped = q
        .strip_prefix("OP_")
        .or_else(|| q.strip_prefix("op_"))
        .or_else(|| q.strip_prefix("OP-"))
        .or_else(|| q.strip_prefix("op-"))
        .unwrap_or(q);
    proto
        .ops
        .iter()
        .find(|op| eq_op_name(op.name, q) || eq_op_name(op.name, stripped))
}

/// Looks up a [`CapRightSpec`] section by `cap_type` or alias (case-insensitive).
pub fn find_cap(query: &str) -> Option<&'static CapRightSpec> {
    let q = query.trim();
    if q.is_empty() {
        return None;
    }
    ALL_CAPS.iter().find(|c| {
        eq_op_name(c.cap_type, q) || c.aliases.iter().any(|a| eq_op_name(a, q))
    })
}

// ============================================================================
// Plain-Text `man`-Style Formatters
// ============================================================================

/// Writes an aligned summary table of all known Cairn protocols into `out`.
pub fn fmt_protocol_list(out: &mut impl Write) -> fmt::Result {
    writeln!(out, "CAIRN PROTOCOLS ({} registered)", ALL_PROTOCOLS.len())?;
    writeln!(
        out,
        "  {:<20} {:<10} {:>4}  {:<28} SUMMARY",
        "PROTOCOL", "SHORT", "OPS", "TRUST TIER"
    )?;
    for p in ALL_PROTOCOLS {
        writeln!(
            out,
            "  {:<20} {:<10} {:>4}  {:<28} {}",
            p.protocol_id,
            p.short_name,
            p.ops.len(),
            p.trust_tier,
            p.summary
        )?;
    }
    writeln!(out)?;
    writeln!(
        out,
        "Hint: `describe <svc>` for opcodes, `describe <svc> <op>` for man-page, `describe caps [topic]` for capabilities."
    )
}

/// Formats an aligned summary table of all known Cairn protocols.
pub fn format_protocol_list() -> String {
    let mut s = String::new();
    let _ = fmt_protocol_list(&mut s);
    s
}

/// Writes a protocol overview and compact opcode table into `out`.
pub fn fmt_protocol_summary(proto: &ProtocolSpec, out: &mut impl Write) -> fmt::Result {
    writeln!(out, "PROTOCOL")?;
    writeln!(out, "  {} ({}) — {}", proto.protocol_id, proto.short_name, proto.summary)?;
    writeln!(out)?;
    writeln!(out, "TRUST TIER")?;
    writeln!(out, "  {}", proto.trust_tier)?;
    if !proto.aliases.is_empty() {
        write!(out, "  Aliases: ")?;
        for (i, alias) in proto.aliases.iter().enumerate() {
            if i > 0 {
                write!(out, ", ")?;
            }
            write!(out, "{alias}")?;
        }
        writeln!(out)?;
    }
    writeln!(out)?;
    writeln!(out, "DESCRIPTION")?;
    writeln!(out, "  {}", proto.description)?;
    writeln!(out)?;
    writeln!(out, "OPCODES ({})", proto.ops.len())?;
    writeln!(
        out,
        "  {:<8} {:<22} {:<26} SUMMARY",
        "OPCODE", "NAME", "REQUIRED CAP"
    )?;
    for op in proto.ops {
        let cap = if op.required_cap.len() > 25 {
            &op.required_cap[..25]
        } else {
            op.required_cap
        };
        writeln!(
            out,
            "  0x{:04X}   {:<22} {:<26} {}",
            op.opcode, op.name, cap, op.summary
        )?;
    }
    writeln!(out)?;
    writeln!(
        out,
        "Hint: `describe {} <op|0xNNNN>` for full SQE/CQE reference.",
        proto.short_name
    )
}

/// Formats a protocol overview and compact opcode table as a `String`.
pub fn format_protocol_summary(proto: &ProtocolSpec) -> String {
    let mut s = String::new();
    let _ = fmt_protocol_summary(proto, &mut s);
    s
}

/// Writes a crisp `man`-style reference page for a single opcode into `out`.
pub fn fmt_op_manpage(proto: &ProtocolSpec, op: &OpSpec, out: &mut impl Write) -> fmt::Result {
    writeln!(out, "NAME")?;
    writeln!(out, "  {}.{} — {}", proto.short_name, op.name, op.summary)?;
    writeln!(out)?;
    writeln!(out, "PROTOCOL & OPCODE")?;
    writeln!(
        out,
        "  {} ({}) | opcode 0x{:04X} ({}) | {}",
        proto.protocol_id, proto.short_name, op.opcode, op.opcode, proto.trust_tier
    )?;
    writeln!(out)?;
    writeln!(out, "REQUIRED CAPABILITY")?;
    writeln!(out, "  {}", op.required_cap)?;
    writeln!(out)?;
    writeln!(out, "REQUEST (SQE / Slab)")?;
    if op.sqe_args.is_empty() {
        writeln!(out, "  (no arguments or slab payload)")?;
    } else {
        for field in op.sqe_args {
            writeln!(out, "  {:<16} {}", field.field, field.desc)?;
        }
    }
    writeln!(out)?;
    writeln!(out, "RESPONSE (CQE / Slab)")?;
    writeln!(out, "  {}", op.cqe_result)?;
    writeln!(out)?;
    writeln!(out, "ERRORS")?;
    if op.errors.is_empty() {
        writeln!(out, "  (infallible under valid ring capability)")?;
    } else {
        write!(out, "  ")?;
        for (i, err) in op.errors.iter().enumerate() {
            if i > 0 {
                write!(out, ", ")?;
            }
            write!(out, "{err}")?;
        }
        writeln!(out)?;
    }
    writeln!(out)?;
    writeln!(out, "EXAMPLE")?;
    writeln!(out, "  {}", op.example)
}

/// Formats a crisp `man`-style reference page for a single opcode as a `String`.
pub fn format_op_manpage(proto: &ProtocolSpec, op: &OpSpec) -> String {
    let mut s = String::new();
    let _ = fmt_op_manpage(proto, op, &mut s);
    s
}

/// Writes one capability section into `out`.
pub fn fmt_cap_section(cap: &CapRightSpec, out: &mut impl Write) -> fmt::Result {
    writeln!(out, "CAPABILITY: {} — {}", cap.cap_type, cap.summary)?;
    writeln!(out, "  Rule: {}", cap.attenuation_rule)?;
    for r in cap.rights {
        if cap.cap_type == "trust_tier" {
            writeln!(out, "  [tier {}]  {:<18} {}", r.bit, r.name, r.desc)?;
        } else {
            writeln!(
                out,
                "  bit {:>2} (0x{:08X})  {:<18} {}",
                r.bit, r.mask, r.name, r.desc
            )?;
        }
    }
    Ok(())
}

/// Formats Cairn's capability model guide (all sections if `topic == None`, or one matching
/// section if `topic == Some(name)`). Returns `None` if a specific unknown topic was requested.
pub fn format_caps_guide(topic: Option<&str>) -> Option<String> {
    let mut out = String::new();
    match topic {
        None => {
            let _ = writeln!(out, "CAIRN OS CAPABILITY & TRUST-TIER MODEL");
            let _ = writeln!(
                out,
                "  Zero ambient authority: every memory, device, IPC, and service operation requires an explicit, monotonically attenuable capability."
            );
            let _ = writeln!(out);
            for (i, cap) in ALL_CAPS.iter().enumerate() {
                if i > 0 {
                    let _ = writeln!(out);
                }
                let _ = fmt_cap_section(cap, &mut out);
            }
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "Hint: `describe caps <topic>` for one section (topics: trust_tier, kernel, domain_priv, audio, fs, session, usb)."
            );
            Some(out)
        }
        Some(q) => {
            let cap = find_cap(q)?;
            let _ = fmt_cap_section(cap, &mut out);
            Some(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeSet;

    #[test]
    fn no_duplicate_opcodes_or_names_per_protocol() {
        assert!(all_protocols().len() >= 20);
        let mut proto_ids = BTreeSet::new();
        let mut short_names = BTreeSet::new();
        for p in all_protocols() {
            assert!(
                proto_ids.insert(p.protocol_id),
                "duplicate protocol_id {}",
                p.protocol_id
            );
            assert!(
                short_names.insert(p.short_name),
                "duplicate short_name {}",
                p.short_name
            );
            assert!(!p.ops.is_empty(), "protocol {} has no ops", p.protocol_id);

            let mut opcodes = BTreeSet::new();
            let mut opnames = BTreeSet::new();
            for op in p.ops {
                assert!(
                    opcodes.insert(op.opcode),
                    "duplicate opcode 0x{:04X} in {}",
                    op.opcode,
                    p.protocol_id
                );
                assert!(
                    opnames.insert(op.name),
                    "duplicate op name '{}' in {}",
                    op.name,
                    p.protocol_id
                );
                assert!(!op.summary.is_empty());
                assert!(!op.required_cap.is_empty());
                assert!(!op.cqe_result.is_empty());
            }
        }
    }

    #[test]
    fn protocol_and_opcode_lookups_match_aliases_and_hex() {
        // Exact ID, short name, alias, case-insensitivity, .elf suffix.
        let audio = find_protocol("cairn.audio.v1").expect("audio by id");
        assert_eq!(find_protocol("AUDIO"), Some(audio));
        assert_eq!(find_protocol("audio-svc"), Some(audio));
        assert_eq!(find_protocol("hda"), Some(audio));
        assert_eq!(find_protocol("audio-svc.elf"), Some(audio));

        let kernel = find_protocol("kernel").expect("kernel");
        assert_eq!(find_protocol("cairn.kernel.v1"), Some(kernel));
        assert_eq!(find_protocol("ring0"), Some(kernel));

        // Op lookup by name, uppercase OP_ prefix, dash-separated, hex, and decimal.
        let mem_alloc = find_op(kernel, "mem_alloc").expect("mem_alloc");
        assert_eq!(mem_alloc.opcode, opcode::OP_MEM_ALLOC);
        assert_eq!(find_op(kernel, "OP_MEM_ALLOC"), Some(mem_alloc));
        assert_eq!(find_op(kernel, "mem-alloc"), Some(mem_alloc));
        assert_eq!(find_op(kernel, "0x0010"), Some(mem_alloc));
        assert_eq!(find_op(kernel, "16"), Some(mem_alloc));

        let stream_open = find_op(audio, "stream_open").expect("stream_open");
        assert_eq!(stream_open.opcode, audio_op::STREAM_OPEN);
        assert_eq!(find_op(audio, "0x0002"), Some(stream_open));
        assert_eq!(find_op(audio, "0xFFFF").map(|o| o.name), Some("describe"));

        assert_eq!(find_protocol("no-such-proto"), None);
        assert_eq!(find_op(audio, "no_such_op"), None);
    }

    #[test]
    fn caps_lookup_and_manpage_formatting() {
        assert!(find_cap("audio").is_some());
        assert!(find_cap("memory").is_some());
        assert!(find_cap("trust_tier").is_some());
        assert!(find_cap("dag").is_some());
        assert!(find_cap("domain_priv").is_some());
        assert!(find_cap("unknown_cap").is_none());

        let audio = find_protocol("audio").unwrap();
        let summary = format_protocol_summary(audio);
        assert!(summary.contains("cairn.audio.v1"));
        assert!(summary.contains("0x0002"));
        assert!(summary.contains("stream_open"));

        let op = find_op(audio, "stream_open").unwrap();
        let page = format_op_manpage(audio, op);
        for heading in [
            "NAME",
            "PROTOCOL & OPCODE",
            "REQUIRED CAPABILITY",
            "REQUEST (SQE / Slab)",
            "RESPONSE (CQE / Slab)",
            "ERRORS",
            "EXAMPLE",
        ] {
            assert!(page.contains(heading), "missing section {heading}");
        }
        assert!(page.contains("AUDIO(PLAY)"));

        let list = format_protocol_list();
        assert!(list.contains("cairn.store.v1"));
        assert!(list.contains("cairn.lifecycle.v1"));
        assert!(list.contains("cairn.proc.v1"));

        let full_caps = format_caps_guide(None).unwrap();
        assert!(full_caps.contains("CAPABILITY: trust_tier"));
        assert!(full_caps.contains("CAPABILITY: kernel"));
        assert!(full_caps.contains("CAPABILITY: domain_priv"));
        assert!(full_caps.contains("CAPABILITY: audio"));

        let audio_caps = format_caps_guide(Some("audio")).unwrap();
        assert!(audio_caps.contains("CAPTURE"));
        assert!(!audio_caps.contains("CAPABILITY: usb"));
        assert!(format_caps_guide(Some("nonexistent")).is_none());
    }
}
