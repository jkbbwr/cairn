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
#[allow(unused_imports)]
pub(crate) use io_trait::{
    EscrowGrantReq, ProcFsEntry, ProcFsStat, ProcIo, ProcRunResult, ProcStoreObj, ProcStoreSnap,
};
pub(crate) use runner::{push_proc_cqe, run_proc_program, run_proc_program_with_props};
pub(crate) use shell_io::ShellProcIo;
