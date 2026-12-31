//! Standalone program execution host (`cairn.proc.v1`), `ProcIo` adapters,
//! capability escrow staging, and shared BufferSlab request dispatch.

mod async_ipc;
mod capture_io;
mod dispatch;
mod dispatch_net;
mod dispatch_store_fs;
mod io_trait;
mod runner;
mod shell_io;
mod sub_io;

pub(crate) use capture_io::CaptureProcIo;
pub(crate) use dispatch::dispatch_proc_sqe;
#[allow(unused_imports)]
pub(crate) use io_trait::{
    DomainFaultSnapshot, EscrowGrantReq, ProcCaps, ProcFsEntry, ProcFsStat, ProcIo, ProcRunResult,
    ProcStoreObj, ProcStoreSnap,
};
pub(crate) use runner::{
    INSPECT_QUERY_ENTRY_VA, INSPECT_QUERY_FAULT_FAR, INSPECT_QUERY_FAULT_LR,
    INSPECT_QUERY_FAULT_PC, INSPECT_QUERY_RING_ENTERS, MAX_PROC_SQE_BATCH,
    capture_domain_fault_snapshot, compute_load_bias, effective_child_quota,
    format_crash_summary, inspect_domain_field, push_proc_cqe, resolve_crash_symbols,
    run_proc_program, run_proc_program_with_props, set_domain_debug_name,
};
pub(crate) use shell_io::{PendingStorePut, ShellProcIo};
