//! Standalone program execution host (`cairn.proc.v1`), `ProcIo` adapters,
//! capability escrow staging, and shared BufferSlab request dispatch.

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
    EscrowGrantReq, ProcCaps, ProcFsEntry, ProcFsStat, ProcIo, ProcRunResult, ProcStoreObj,
    ProcStoreSnap,
};
pub(crate) use runner::{
    INSPECT_QUERY_ENTRY_VA, INSPECT_QUERY_FAULT_FAR, INSPECT_QUERY_FAULT_PC, MAX_PROC_SQE_BATCH,
    compute_load_bias, effective_child_quota, format_crash_summary, inspect_domain_field,
    push_proc_cqe, run_proc_program, run_proc_program_with_props,
};
pub(crate) use shell_io::{PendingStorePut, ShellProcIo};
