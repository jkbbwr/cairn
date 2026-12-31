#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![cfg_attr(test, allow(dead_code, unused_imports))]

//! Cairn OS Layer-2 Foreign Linux Binary Compatibility Supervisor (`linux-emu`).
//!
//! Executes unmodified static and dynamically-linked (`PT_INTERP` / `ld-linux.so` /
//! `glibc` & `musl`) Linux ELF64 binaries — including multi-threaded `clone(CLONE_THREAD)`
//! + `futex` guests — inside a strictly isolated `TrustTier::Untrusted` child domain using
//! the microkernel's minimal, Linux-free `OP_SYSCALL_TRAP_REGISTER` / `OP_SYSCALL_REPLY`,
//! `OP_VCORE_CREATE` / `OP_VCORE_STOP`, and `OP_FUTEX` primitives. All Linux syscall
//! translation, memory mirroring (`GuestMem`), ELF loading, and System V stack construction
//! live 100% in userspace.

extern crate alloc;

mod guest_mem;
mod linux_elf;
mod net;
mod syscall_table;

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering, fence};

use cairn::prelude::*;
use cairn::println;
use cairn::std::sync::Mutex;
use cairn::std::{env, fs, io, store};
use cairn_abi::{
    CapId, Cqe, Sqe, SyscallTrapFrame, TrustTier, cqe_flags, errno as cairn_errno, fault_reply,
    opcode, syscall_reply,
};
use cairn_rt::{sqe_futex_wait, sqe_futex_wake, sqe_syscall_reply, sqe_syscall_trap_register};

use crate::guest_mem::{EFAULT, GUEST_STACK_MIN, GuestMem, submit_sys_sqe};
use crate::linux_elf::load_linux_elf_with_interp;
use crate::syscall_table::{
    CLONE_CHILD_CLEARTID, CLONE_CHILD_SETTID, CLONE_PARENT_SETTID, EAGAIN, ECHILD, EINTR, ENOENT,
    ETIMEDOUT, LinuxEmuState, StdinPollResult, SyscallAction, WNOHANG,
};

/// Self-describing Cairn ABI compatibility tag (`compat-l2`) inspected by `programs`.
#[cfg(all(not(test), target_os = "none"))]
#[unsafe(link_section = ".rodata.cairn.abi")]
#[used]
static CAIRN_ABI_TAG: [u8; 12] = *b"CAIRN_ABI\0L2";

const USAGE: &str = "usage: linux-emu <guest_path_or_store_name> [guest_args...]";

/// Maximum single kernel `OP_FUTEX(WAIT)` slice while supervising a multi-threaded guest (2 ms)
/// so pure userspace atomic updates by sibling VCores are observed promptly.
const FUTEX_MULTI_THREAD_SLICE_NS: u64 = 2_000_000;

#[cfg(not(test))]
#[cairn::main]
fn main() -> Result<ExitCode> {
    let args = collect_args();
    let Some(guest_target) = args.first() else {
        println!("{USAGE}");
        return Ok(ExitCode(1));
    };

    let elf_bytes = match load_guest_binary(guest_target) {
        Ok(b) => b,
        Err(msg) => {
            println!("linux-emu: failed to load '{guest_target}': {msg}");
            return Ok(ExitCode(127));
        }
    };

    let mut guest_argv: Vec<&str> = Vec::with_capacity(args.len());
    for arg in &args {
        guest_argv.push(arg.as_str());
    }
    let guest_envp: [&str; 4] = [
        "PATH=/bin:/usr/bin",
        "TERM=vt100",
        "HOME=/",
        "LANG=C.UTF-8",
    ];

    match run_guest(Arc::new(elf_bytes), &guest_argv, &guest_envp) {
        Ok(code) => Ok(ExitCode(code as i64)),
        Err(msg) => {
            println!("linux-emu: {msg}");
            Ok(ExitCode(1))
        }
    }
}

fn collect_args() -> Vec<String> {
    let mut args = env::args();
    if matches!(
        args.first().map(String::as_str),
        Some("linux-emu" | "linux-emu.elf")
    ) {
        args.remove(0);
    }
    args
}

fn load_guest_binary(target: &str) -> core::result::Result<Vec<u8>, &'static str> {
    if let Some(store_name) = target
        .strip_prefix("store:")
        .or_else(|| target.strip_prefix("/store/"))
    {
        return store::get(store_name).map_err(|_| "not found in cairn-store");
    }
    if target.starts_with('/') {
        return fs::read(target).map_err(|_| "file not found");
    }
    if let Ok(bytes) = store::get(target) {
        return Ok(bytes);
    }
    let ext4_path = format!("/ext4/{target}");
    if let Ok(bytes) = fs::read(&ext4_path) {
        return Ok(bytes);
    }
    let boot_path = format!("/boot/{target}");
    if let Ok(bytes) = fs::read(&boot_path) {
        return Ok(bytes);
    }
    Err("not found in cairn-store, /ext4, or /boot")
}

/// Ordered lookup candidates `(is_store, key_or_path)` for resolving a `PT_INTERP` dynamic linker.
///
/// Search order:
/// 1. `/ext4<interp>` (e.g. `/ext4/lib/ld-linux-aarch64.so.1`, `/ext4/lib64/ld-linux-x86-64.so.2`)
/// 2. `<interp>` directly via Cairn VFS
/// 3. `/boot<interp>` and `/boot/<basename>`
/// 4. `cairn-store` immutable sysroot keys: `linux.lib.<basename>`, `<basename>`, trimmed path
pub fn interpreter_lookup_candidates(interp_path: &str) -> Vec<(bool, String)> {
    let trimmed = interp_path.trim_start_matches('/');
    let basename = trimmed.rsplit('/').next().unwrap_or(trimmed);
    let mut out = Vec::with_capacity(7);

    if interp_path.starts_with('/') {
        out.push((false, format!("/ext4{interp_path}")));
        out.push((false, String::from(interp_path)));
        out.push((false, format!("/boot{interp_path}")));
    } else {
        out.push((false, format!("/ext4/{interp_path}")));
        out.push((false, format!("/{interp_path}")));
        out.push((false, format!("/boot/{interp_path}")));
    }
    if !basename.is_empty() {
        out.push((false, format!("/boot/{basename}")));
        out.push((true, format!("linux.lib.{basename}")));
        out.push((true, String::from(basename)));
        out.push((false, format!("/{basename}")));
    }
    if !trimmed.is_empty() && trimmed != basename {
        out.push((true, String::from(trimmed)));
    }
    out
}

fn resolve_interpreter(interp_path: &str) -> core::result::Result<Vec<u8>, &'static str> {
    for (is_store, candidate) in interpreter_lookup_candidates(interp_path) {
        let res = if is_store {
            store::get(&candidate)
        } else {
            fs::read(&candidate)
        };
        if let Ok(bytes) = res {
            return Ok(bytes);
        }
    }
    Err("dynamic linker (PT_INTERP) not found in /ext4, /boot, or cairn-store")
}

/// Build an `OP_SYSCALL_REPLY` SQE targeting an exact child `vcore_id` (`args[3] = vcore_id + 1`).
#[inline]
fn sqe_syscall_reply_for_vcore(
    child_cap: CapId,
    action: u64,
    ret_val: i64,
    new_tls_base: u64,
    vcore_id: u32,
) -> Sqe {
    let mut sqe = sqe_syscall_reply(child_cap, action, ret_val, new_tls_base, 0);
    sqe.args[3] = (vcore_id as u64) + 1;
    sqe
}

/// Per-process supervisor scheduling state.
enum ProcState {
    Running,
    BlockedWait4 {
        target_pid: i32,
        wstatus_va: u64,
        rusage_va: u64,
        vcore_id: u32,
    },
    BlockedVfork {
        child_pid: u32,
        vcore_id: u32,
    },
    BlockedPipeRead {
        fd: i32,
        buf_va: u64,
        count: usize,
        vcore_id: u32,
    },
    BlockedPipeWrite {
        fd: i32,
        buf_va: u64,
        count: usize,
        vcore_id: u32,
    },
    BlockedStdinRead {
        fd: i32,
        buf_va: u64,
        count: usize,
        vcore_id: u32,
    },
    Zombie {
        exit_code: i32,
        term_sig: u32,
    },
}

/// One sandboxed Linux guest process supervised by `linux-emu`.
struct GuestProcess {
    pid: u32,
    ppid: u32,
    child_cap: CapId,
    child_dom_id: u32,
    trap_frame_va: u64,
    mem: GuestMem,
    emu: LinuxEmuState,
    exe_bytes: Arc<Vec<u8>>,
    state: ProcState,
}

impl GuestProcess {
    fn is_zombie(&self) -> bool {
        matches!(self.state, ProcState::Zombie { .. })
    }
}

fn spawn_untrusted_domain(
    pending: &mut VecDeque<Cqe>,
) -> core::result::Result<(CapId, u32, u64), &'static str> {
    let create_cqe = submit_sys_sqe(
        Sqe {
            opcode: opcode::OP_DOMAIN_CREATE,
            cap_or_grant: 0,
            args: [
                CapId::SELF_QUOTA.raw() as u64,
                TrustTier::Untrusted as u64,
                0, // standalone
                0,
            ],
            ..Sqe::default()
        },
        pending,
    )
    .map_err(|_| "OP_DOMAIN_CREATE failed")?;
    if create_cqe.result < 0 {
        return Err("OP_DOMAIN_CREATE rejected (check quota/tier)");
    }
    let child_cap = CapId(create_cqe.result as u32);
    let child_dom_id = create_cqe.aux32;

    let reg_cqe = submit_sys_sqe(sqe_syscall_trap_register(child_cap, 0, 0), pending);
    let trap_frame_va = match reg_cqe {
        Ok(cqe) if cqe.result >= 0 && cqe.aux64 != 0 => cqe.aux64,
        _ => {
            let _ = submit_sys_sqe(
                Sqe {
                    opcode: opcode::OP_CAP_REVOKE,
                    cap_or_grant: child_cap.raw(),
                    ..Sqe::default()
                },
                pending,
            );
            return Err("OP_SYSCALL_TRAP_REGISTER failed");
        }
    };

    let pager_cqe = submit_sys_sqe(
        Sqe {
            opcode: opcode::OP_PAGER_REGISTER,
            cap_or_grant: child_cap.raw(),
            args: [0, 0, 0, 0],
            ..Sqe::default()
        },
        pending,
    );
    if !matches!(pager_cqe, Ok(cqe) if cqe.result >= 0) {
        let _ = submit_sys_sqe(
            Sqe {
                opcode: opcode::OP_CAP_REVOKE,
                cap_or_grant: child_cap.raw(),
                ..Sqe::default()
            },
            pending,
        );
        return Err("OP_PAGER_REGISTER failed");
    }

    Ok((child_cap, child_dom_id, trap_frame_va))
}

fn load_exec_binary(
    path: &str,
    current_exe_path: &str,
    current_exe_bytes: &Arc<Vec<u8>>,
) -> Option<Arc<Vec<u8>>> {
    if path == "/proc/self/exe" || path == current_exe_path {
        return Some(Arc::clone(current_exe_bytes));
    }
    if let Ok(bytes) = load_guest_binary(path) {
        return Some(Arc::new(bytes));
    }
    if path.starts_with('/') {
        let ext4_path = format!("/ext4{path}");
        if let Ok(bytes) = fs::read(&ext4_path) {
            return Some(Arc::new(bytes));
        }
        if path.starts_with("/bin/")
            || path.starts_with("/usr/bin/")
            || path.starts_with("/sbin/")
            || path.starts_with("/usr/sbin/")
        {
            if let Some(base) = path.rsplit('/').next().filter(|s| !s.is_empty()) {
                if let Ok(bytes) = store::get(base) {
                    return Some(Arc::new(bytes));
                }
            }
        }
    }
    None
}

enum Wait4Poll {
    Reaped(u32),
    NoChildren,
    Pending,
}

fn try_reap_child(
    procs: &mut Vec<GuestProcess>,
    parent_idx: usize,
    target_pid: i32,
    wstatus_va: u64,
    rusage_va: u64,
) -> Wait4Poll {
    let parent_pid = procs[parent_idx].pid;
    let matches_target = |p: &GuestProcess| -> bool {
        if p.ppid != parent_pid {
            return false;
        }
        if target_pid == -1 || target_pid == 0 {
            true
        } else if target_pid > 0 {
            p.pid == target_pid as u32
        } else {
            p.emu.pgid == (-target_pid) as u32
        }
    };

    let zombie_pos = procs
        .iter()
        .position(|p| matches_target(p) && p.is_zombie());
    if let Some(zidx) = zombie_pos {
        let (zpid, exit_code, term_sig) = match procs[zidx].state {
            ProcState::Zombie {
                exit_code,
                term_sig,
            } => (procs[zidx].pid, exit_code, term_sig),
            _ => unreachable!(),
        };
        let wstatus: u32 = if term_sig != 0 {
            term_sig & 0x7f
        } else {
            ((exit_code & 0xff) as u32) << 8
        };
        if wstatus_va != 0 {
            let _ = procs[parent_idx].mem.write_guest_u32(wstatus_va, wstatus);
        }
        if rusage_va != 0 {
            let zeros = [0u8; 144];
            let _ = procs[parent_idx].mem.write_guest(rusage_va, &zeros);
        }
        procs.remove(zidx);
        return Wait4Poll::Reaped(zpid);
    }

    if procs.iter().any(matches_target) {
        Wait4Poll::Pending
    } else {
        Wait4Poll::NoChildren
    }
}

fn wake_vfork_parent(procs: &mut [GuestProcess], child_pid: u32, pending: &mut VecDeque<Cqe>) {
    for p in procs.iter_mut() {
        if let ProcState::BlockedVfork {
            child_pid: cpid,
            vcore_id,
        } = p.state
        {
            if cpid == child_pid {
                p.state = ProcState::Running;
                let _ = submit_sys_sqe(
                    sqe_syscall_reply_for_vcore(
                        p.child_cap,
                        syscall_reply::RESUME,
                        child_pid as i64,
                        0,
                        vcore_id,
                    ),
                    pending,
                );
            }
        }
    }
}

fn wake_blocked_processes(
    procs: &mut Vec<GuestProcess>,
    root_pid: u32,
    pending: &mut VecDeque<Cqe>,
) -> Option<i32> {
    loop {
        let mut progressed = false;

        // 1. Retry blocked pipe reads/writes and interactive stdin reads.
        for i in 0..procs.len() {
            match procs[i].state {
                ProcState::BlockedPipeRead {
                    fd,
                    buf_va,
                    count,
                    vcore_id,
                } => {
                    let p = &mut procs[i];
                    if let Some(rc) = p.emu.try_pipe_read(&mut p.mem, fd, buf_va, count) {
                        p.state = ProcState::Running;
                        let _ = submit_sys_sqe(
                            sqe_syscall_reply_for_vcore(
                                p.child_cap,
                                syscall_reply::RESUME,
                                rc,
                                0,
                                vcore_id,
                            ),
                            pending,
                        );
                        progressed = true;
                    }
                }
                ProcState::BlockedPipeWrite {
                    fd,
                    buf_va,
                    count,
                    vcore_id,
                } => {
                    let p = &mut procs[i];
                    if let Some(rc) = p.emu.try_pipe_write(&mut p.mem, fd, buf_va, count) {
                        p.state = ProcState::Running;
                        let _ = submit_sys_sqe(
                            sqe_syscall_reply_for_vcore(
                                p.child_cap,
                                syscall_reply::RESUME,
                                rc,
                                0,
                                vcore_id,
                            ),
                            pending,
                        );
                        progressed = true;
                    }
                }
                ProcState::BlockedStdinRead {
                    fd,
                    buf_va,
                    count,
                    vcore_id,
                } => {
                    let poll = {
                        let p = &mut procs[i];
                        p.emu.try_stdin_read(&mut p.mem, fd, buf_va, count)
                    };
                    match poll {
                        StdinPollResult::Ready(rc) => {
                            let p = &mut procs[i];
                            p.state = ProcState::Running;
                            let _ = submit_sys_sqe(
                                sqe_syscall_reply_for_vcore(
                                    p.child_cap,
                                    syscall_reply::RESUME,
                                    rc,
                                    0,
                                    vcore_id,
                                ),
                                pending,
                            );
                            progressed = true;
                        }
                        StdinPollResult::Interrupt => {
                            if let Some(root_rc) = finish_child_process(
                                procs,
                                i,
                                root_pid,
                                130,
                                2,
                                Some(vcore_id),
                                pending,
                            ) {
                                return Some(root_rc);
                            }
                            progressed = true;
                            break;
                        }
                        StdinPollResult::WouldBlock => {}
                    }
                }
                _ => {}
            }
        }

        // 2. Retry blocked `wait4` parents.
        let mut idx = 0;
        while idx < procs.len() {
            if let ProcState::BlockedWait4 {
                target_pid,
                wstatus_va,
                rusage_va,
                vcore_id,
            } = procs[idx].state
            {
                let parent_pid = procs[idx].pid;
                match try_reap_child(procs, idx, target_pid, wstatus_va, rusage_va) {
                    Wait4Poll::Reaped(zpid) => {
                        if let Some(p) = procs.iter_mut().find(|p| p.pid == parent_pid) {
                            p.state = ProcState::Running;
                            let _ = submit_sys_sqe(
                                sqe_syscall_reply_for_vcore(
                                    p.child_cap,
                                    syscall_reply::RESUME,
                                    zpid as i64,
                                    0,
                                    vcore_id,
                                ),
                                pending,
                            );
                        }
                        progressed = true;
                        break;
                    }
                    Wait4Poll::NoChildren => {
                        let p = &mut procs[idx];
                        p.state = ProcState::Running;
                        let _ = submit_sys_sqe(
                            sqe_syscall_reply_for_vcore(
                                p.child_cap,
                                syscall_reply::RESUME,
                                ECHILD,
                                0,
                                vcore_id,
                            ),
                            pending,
                        );
                        progressed = true;
                    }
                    Wait4Poll::Pending => {}
                }
            }
            idx += 1;
        }

        if !progressed {
            // Avoid deadlocking if all live processes are blocked on pipes with no runnable peer.
            let any_running_or_stdin = procs.iter().any(|p| {
                matches!(
                    p.state,
                    ProcState::Running | ProcState::BlockedStdinRead { .. }
                )
            });
            if !any_running_or_stdin {
                let mut broke_deadlock = false;
                for p in procs.iter_mut() {
                    match p.state {
                        ProcState::BlockedPipeRead { vcore_id, .. }
                        | ProcState::BlockedPipeWrite { vcore_id, .. } => {
                            p.state = ProcState::Running;
                            let _ = submit_sys_sqe(
                                sqe_syscall_reply_for_vcore(
                                    p.child_cap,
                                    syscall_reply::RESUME,
                                    EAGAIN,
                                    0,
                                    vcore_id,
                                ),
                                pending,
                            );
                            broke_deadlock = true;
                        }
                        _ => {}
                    }
                }
                if broke_deadlock {
                    continue;
                }
            }
            break;
        }
    }
    None
}

fn cleanup_all_procs(procs: &mut Vec<GuestProcess>, pending: &mut VecDeque<Cqe>) {
    for p in procs.iter_mut() {
        if !p.is_zombie() {
            p.emu.close_all_fds();
            p.emu.stop_secondary_vcores(pending);
            cleanup_child(p.child_cap, &mut p.mem, pending);
        }
    }
    procs.clear();
}

fn finish_child_process(
    procs: &mut Vec<GuestProcess>,
    proc_idx: usize,
    root_pid: u32,
    exit_code: i32,
    term_sig: u32,
    terminate_vcore: Option<u32>,
    pending: &mut VecDeque<Cqe>,
) -> Option<i32> {
    let pid = procs[proc_idx].pid;
    if let Some(vcore_id) = terminate_vcore {
        let cap = procs[proc_idx].child_cap;
        let _ = submit_sys_sqe(
            sqe_syscall_reply_for_vcore(
                cap,
                syscall_reply::TERMINATE,
                exit_code as i64,
                0,
                vcore_id,
            ),
            pending,
        );
    }
    procs[proc_idx].emu.close_all_fds();
    procs[proc_idx].emu.stop_secondary_vcores(pending);
    let cap = procs[proc_idx].child_cap;
    cleanup_child(cap, &mut procs[proc_idx].mem, pending);
    procs[proc_idx].child_cap = CapId::INVALID;
    procs[proc_idx].child_dom_id = 0;
    procs[proc_idx].state = ProcState::Zombie {
        exit_code,
        term_sig,
    };

    if pid == root_pid {
        io::flush();
        cleanup_all_procs(procs, pending);
        return Some(if term_sig != 0 {
            128 + term_sig as i32
        } else {
            exit_code
        });
    }

    // Reparent any orphaned children to the root guest process.
    for other in procs.iter_mut() {
        if other.ppid == pid {
            other.ppid = root_pid;
            other.emu.ppid = root_pid;
        }
    }

    wake_vfork_parent(procs, pid, pending);
    wake_blocked_processes(procs, root_pid, pending)
}

/// Async `SYSCALL_TRAP` / `FAULT` CQEs captured by the `SystemRing` hook while
/// `linux-emu` performs unrelated IPC waits (e.g. `store::get` / `fs::read`).
static STASHED_TRAP_CQES: Mutex<VecDeque<Cqe>> = Mutex::new(VecDeque::new());

fn stash_trap_cqe_hook(cqe: Cqe) {
    STASHED_TRAP_CQES.lock().push_back(cqe);
}

fn drain_stashed_traps(pending: &mut VecDeque<Cqe>) {
    let mut q = STASHED_TRAP_CQES.lock();
    while let Some(cqe) = q.pop_front() {
        pending.push_back(cqe);
    }
}

struct TrapHookGuard;

impl TrapHookGuard {
    fn install() -> Self {
        let _ = cairn::__rt::with_runtime(|rt| {
            rt.sys.set_trap_cqe_hook(Some(stash_trap_cqe_hook));
        });
        Self
    }
}

impl Drop for TrapHookGuard {
    fn drop(&mut self) {
        let _ = cairn::__rt::with_runtime(|rt| {
            rt.sys.set_trap_cqe_hook(None);
        });
        STASHED_TRAP_CQES.lock().clear();
    }
}

fn run_guest(
    elf_bytes: Arc<Vec<u8>>,
    guest_argv: &[&str],
    guest_envp: &[&str],
) -> core::result::Result<i32, &'static str> {
    let _trap_hook = TrapHookGuard::install();
    let mut pending: VecDeque<Cqe> = VecDeque::new();

    // 1. Spawn strictly sandboxed standalone `TrustTier::Untrusted` root child domain.
    let (child_cap, child_dom_id, trap_frame_va) = spawn_untrusted_domain(&mut pending)?;
    let mut guest_mem = GuestMem::new(child_cap, CapId::SELF_QUOTA);

    // 2. Load static or dynamic (`PT_INTERP`) Linux ELF64 & construct System V initial stack.
    let loaded = match load_linux_elf_with_interp(
        &mut guest_mem,
        &elf_bytes,
        guest_argv,
        guest_envp,
        &mut pending,
        resolve_interpreter,
    ) {
        Ok(info) => info,
        Err(msg) => {
            cleanup_child(child_cap, &mut guest_mem, &mut pending);
            return Err(msg);
        }
    };

    // 3. Initialize root process table entry BEFORE starting VCore 0.
    let root_pid = child_dom_id.max(2);
    let mut next_pid = root_pid.saturating_add(1);
    let exe_path = guest_argv.first().copied().unwrap_or("/guest");
    let emu = LinuxEmuState::new(root_pid, exe_path);

    let mut procs: Vec<GuestProcess> = Vec::with_capacity(8);
    procs.push(GuestProcess {
        pid: root_pid,
        ppid: 1,
        child_cap,
        child_dom_id,
        trap_frame_va,
        mem: guest_mem,
        emu,
        exe_bytes: elf_bytes,
        state: ProcState::Running,
    });

    // 4. Launch root child primary VCore at `loaded.entry_va`.
    let start_cqe = submit_sys_sqe(
        Sqe {
            opcode: opcode::OP_VCORE_START,
            cap_or_grant: child_cap.raw(),
            args: [loaded.entry_va, loaded.initial_sp, 0, 0],
            ..Sqe::default()
        },
        &mut pending,
    );
    if !matches!(start_cqe, Ok(cqe) if cqe.result >= 0) {
        cleanup_all_procs(&mut procs, &mut pending);
        return Err("OP_VCORE_START failed");
    }

    // 5. Multi-process trap-and-emulate supervisor event loop.
    let exit_code = loop {
        let has_stdin_waiter = procs
            .iter()
            .any(|p| matches!(p.state, ProcState::BlockedStdinRead { .. }));
        let cqe = match next_child_event(&mut pending, has_stdin_waiter) {
            NextEvent::Cqe(ev) => ev,
            NextEvent::PollStdin => {
                if let Some(root_rc) = wake_blocked_processes(&mut procs, root_pid, &mut pending) {
                    break root_rc;
                }
                continue;
            }
            NextEvent::Error => {
                cleanup_all_procs(&mut procs, &mut pending);
                return Err("failed waiting for child trap event");
            }
        };

        if (cqe.flags & cqe_flags::SYSCALL_TRAP) != 0 {
            fence(Ordering::Acquire);
            let dom_id = cqe.aux32;
            let Some(proc_idx) = procs
                .iter()
                .position(|p| !p.is_zombie() && p.child_dom_id == dom_id)
            else {
                continue;
            };
            let p_cap = procs[proc_idx].child_cap;
            let p_trap_va = procs[proc_idx].trap_frame_va;

            let slot_idx = (cqe.user_data as usize) % cairn_abi::SYSCALL_TRAP_FRAME_SLOTS;
            let slot_va =
                p_trap_va + (slot_idx * cairn_abi::SYSCALL_TRAP_FRAME_STRIDE) as u64;
            let frame = unsafe { core::ptr::read_volatile(slot_va as *const SyscallTrapFrame) };

            let cqe_nr = cqe.result as u64;
            let cqe_pc = cqe.aux64;
            if frame.nr != cqe_nr || frame.pc != cqe_pc {
                let candidates = procs[proc_idx].emu.overwritten_trap_candidates(
                    frame.arch_id,
                    cqe_nr,
                    frame.child_vcore_id,
                );
                for (cand_vcore_id, fallback_ret) in candidates {
                    if matches!(
                        submit_sys_sqe(
                            sqe_syscall_reply_for_vcore(
                                p_cap,
                                syscall_reply::RESUME,
                                fallback_ret,
                                0,
                                cand_vcore_id,
                            ),
                            &mut pending,
                        ),
                        Ok(reply_cqe) if reply_cqe.result >= 0
                    ) {
                        break;
                    }
                }
                continue;
            }

            let action = {
                let p = &mut procs[proc_idx];
                p.emu.dispatch(&mut p.mem, &frame, &mut pending)
            };

            match action {
                SyscallAction::Resume(ret) => {
                    let _ = submit_sys_sqe(
                        sqe_syscall_reply_for_vcore(
                            p_cap,
                            syscall_reply::RESUME,
                            ret,
                            0,
                            frame.child_vcore_id,
                        ),
                        &mut pending,
                    );
                    if let Some(root_rc) =
                        wake_blocked_processes(&mut procs, root_pid, &mut pending)
                    {
                        break root_rc;
                    }
                }
                SyscallAction::ResumeSetTls { ret, tls_base } => {
                    let _ = submit_sys_sqe(
                        sqe_syscall_reply_for_vcore(
                            p_cap,
                            syscall_reply::RESUME_SET_TLS,
                            ret,
                            tls_base,
                            frame.child_vcore_id,
                        ),
                        &mut pending,
                    );
                }
                SyscallAction::Fork {
                    is_vfork,
                    child_sp,
                    ptid,
                    ctid,
                    flags,
                    vcore_id,
                } => {
                    let (new_cap, new_dom_id, new_trap_va) = match spawn_untrusted_domain(&mut pending) {
                        Ok(t) => t,
                        Err(_) => {
                            let _ = submit_sys_sqe(
                                sqe_syscall_reply_for_vcore(
                                    p_cap,
                                    syscall_reply::RESUME,
                                    EAGAIN,
                                    0,
                                    vcore_id,
                                ),
                                &mut pending,
                            );
                            continue;
                        }
                    };
                    let mut child_mem = match procs[proc_idx].mem.clone_for_fork(new_cap, &mut pending) {
                        Ok(m) => m,
                        Err(e) => {
                            let _ = submit_sys_sqe(
                                Sqe {
                                    opcode: opcode::OP_CAP_REVOKE,
                                    cap_or_grant: new_cap.raw(),
                                    ..Sqe::default()
                                },
                                &mut pending,
                            );
                            let _ = submit_sys_sqe(
                                sqe_syscall_reply_for_vcore(
                                    p_cap,
                                    syscall_reply::RESUME,
                                    e,
                                    0,
                                    vcore_id,
                                ),
                                &mut pending,
                            );
                            continue;
                        }
                    };

                    let child_pid = next_pid;
                    next_pid = next_pid.saturating_add(1);
                    if (flags & CLONE_PARENT_SETTID) != 0 && ptid != 0 {
                        let _ = procs[proc_idx].mem.write_guest_u32(ptid, child_pid);
                    }
                    if (flags & CLONE_CHILD_SETTID) != 0 && ctid != 0 {
                        let _ = child_mem.write_guest_u32(ctid, child_pid);
                    }
                    let mut child_emu = procs[proc_idx].emu.fork_for_child(child_pid);
                    if (flags & CLONE_CHILD_CLEARTID) != 0 {
                        child_emu.set_child_clear_tid(ctid);
                    }

                    // Clone full parent VCore register context into child VCore 0 with return = 0.
                    let clone_cqe = submit_sys_sqe(
                        sqe_syscall_reply_for_vcore(
                            p_cap,
                            syscall_reply::CLONE_CONTEXT,
                            new_cap.raw() as i64,
                            child_sp,
                            vcore_id,
                        ),
                        &mut pending,
                    );
                    if !matches!(clone_cqe, Ok(cqe) if cqe.result >= 0) {
                        cleanup_child(new_cap, &mut child_mem, &mut pending);
                        let _ = submit_sys_sqe(
                            sqe_syscall_reply_for_vcore(
                                p_cap,
                                syscall_reply::RESUME,
                                EAGAIN,
                                0,
                                vcore_id,
                            ),
                            &mut pending,
                        );
                        continue;
                    }

                    let parent_pid = procs[proc_idx].pid;
                    let exe_bytes_clone = Arc::clone(&procs[proc_idx].exe_bytes);
                    procs.push(GuestProcess {
                        pid: child_pid,
                        ppid: parent_pid,
                        child_cap: new_cap,
                        child_dom_id: new_dom_id,
                        trap_frame_va: new_trap_va,
                        mem: child_mem,
                        emu: child_emu,
                        exe_bytes: exe_bytes_clone,
                        state: ProcState::Running,
                    });

                    if is_vfork {
                        procs[proc_idx].state = ProcState::BlockedVfork {
                            child_pid,
                            vcore_id,
                        };
                    } else {
                        let _ = submit_sys_sqe(
                            sqe_syscall_reply_for_vcore(
                                p_cap,
                                syscall_reply::RESUME,
                                child_pid as i64,
                                0,
                                vcore_id,
                            ),
                            &mut pending,
                        );
                    }
                }
                SyscallAction::Execve {
                    path,
                    argv,
                    envp,
                    vcore_id,
                } => {
                    let Some(new_elf) = load_exec_binary(
                        &path,
                        procs[proc_idx].emu.exe_path(),
                        &procs[proc_idx].exe_bytes,
                    ) else {
                        let _ = submit_sys_sqe(
                            sqe_syscall_reply_for_vcore(
                                p_cap,
                                syscall_reply::RESUME,
                                ENOENT,
                                0,
                                vcore_id,
                            ),
                            &mut pending,
                        );
                        continue;
                    };

                    let (new_cap, new_dom_id, new_trap_va) = match spawn_untrusted_domain(&mut pending) {
                        Ok(t) => t,
                        Err(_) => {
                            let _ = submit_sys_sqe(
                                sqe_syscall_reply_for_vcore(
                                    p_cap,
                                    syscall_reply::RESUME,
                                    EAGAIN,
                                    0,
                                    vcore_id,
                                ),
                                &mut pending,
                            );
                            continue;
                        }
                    };
                    let mut new_mem = GuestMem::new(new_cap, CapId::SELF_QUOTA);
                    let argv_refs: Vec<&str> = if argv.is_empty() {
                        alloc::vec![path.as_str()]
                    } else {
                        argv.iter().map(String::as_str).collect()
                    };
                    let envp_refs: Vec<&str> = envp.iter().map(String::as_str).collect();

                    let loaded = match load_linux_elf_with_interp(
                        &mut new_mem,
                        &new_elf,
                        &argv_refs,
                        &envp_refs,
                        &mut pending,
                        resolve_interpreter,
                    ) {
                        Ok(info) => info,
                        Err(_) => {
                            cleanup_child(new_cap, &mut new_mem, &mut pending);
                            let _ = submit_sys_sqe(
                                sqe_syscall_reply_for_vcore(
                                    p_cap,
                                    syscall_reply::RESUME,
                                    ENOENT,
                                    0,
                                    vcore_id,
                                ),
                                &mut pending,
                            );
                            continue;
                        }
                    };

                    let start_cqe = submit_sys_sqe(
                        Sqe {
                            opcode: opcode::OP_VCORE_START,
                            cap_or_grant: new_cap.raw(),
                            args: [loaded.entry_va, loaded.initial_sp, 0, 0],
                            ..Sqe::default()
                        },
                        &mut pending,
                    );
                    if !matches!(start_cqe, Ok(cqe) if cqe.result >= 0) {
                        cleanup_child(new_cap, &mut new_mem, &mut pending);
                        let _ = submit_sys_sqe(
                            sqe_syscall_reply_for_vcore(
                                p_cap,
                                syscall_reply::RESUME,
                                EAGAIN,
                                0,
                                vcore_id,
                            ),
                            &mut pending,
                        );
                        continue;
                    }

                    // Tear down the old domain cleanly and swap in the new image under the same PID.
                    let _ = submit_sys_sqe(
                        sqe_syscall_reply_for_vcore(
                            p_cap,
                            syscall_reply::TERMINATE,
                            0,
                            0,
                            vcore_id,
                        ),
                        &mut pending,
                    );
                    procs[proc_idx].emu.stop_secondary_vcores(&mut pending);
                    let mut old_mem = core::mem::replace(&mut procs[proc_idx].mem, new_mem);
                    cleanup_child(p_cap, &mut old_mem, &mut pending);

                    let new_exe_path = if path == "/proc/self/exe" {
                        String::from(procs[proc_idx].emu.exe_path())
                    } else {
                        path
                    };
                    procs[proc_idx].child_cap = new_cap;
                    procs[proc_idx].child_dom_id = new_dom_id;
                    procs[proc_idx].trap_frame_va = new_trap_va;
                    procs[proc_idx].exe_bytes = new_elf;
                    procs[proc_idx].emu.reset_for_exec(&new_exe_path);
                    procs[proc_idx].state = ProcState::Running;

                    let exec_pid = procs[proc_idx].pid;
                    wake_vfork_parent(&mut procs, exec_pid, &mut pending);
                    if let Some(root_rc) =
                        wake_blocked_processes(&mut procs, root_pid, &mut pending)
                    {
                        break root_rc;
                    }
                }
                SyscallAction::Wait4 {
                    target_pid,
                    wstatus_va,
                    options,
                    rusage_va,
                    vcore_id,
                } => match try_reap_child(&mut procs, proc_idx, target_pid, wstatus_va, rusage_va) {
                    Wait4Poll::Reaped(zpid) => {
                        let _ = submit_sys_sqe(
                            sqe_syscall_reply_for_vcore(
                                p_cap,
                                syscall_reply::RESUME,
                                zpid as i64,
                                0,
                                vcore_id,
                            ),
                            &mut pending,
                        );
                    }
                    Wait4Poll::NoChildren => {
                        let _ = submit_sys_sqe(
                            sqe_syscall_reply_for_vcore(
                                p_cap,
                                syscall_reply::RESUME,
                                ECHILD,
                                0,
                                vcore_id,
                            ),
                            &mut pending,
                        );
                    }
                    Wait4Poll::Pending => {
                        if (options & WNOHANG) != 0 {
                            let _ = submit_sys_sqe(
                                sqe_syscall_reply_for_vcore(
                                    p_cap,
                                    syscall_reply::RESUME,
                                    0,
                                    0,
                                    vcore_id,
                                ),
                                &mut pending,
                            );
                        } else {
                            procs[proc_idx].state = ProcState::BlockedWait4 {
                                target_pid,
                                wstatus_va,
                                rusage_va,
                                vcore_id,
                            };
                        }
                    }
                },
                SyscallAction::BlockPipeRead {
                    fd,
                    buf_va,
                    count,
                    vcore_id,
                } => {
                    procs[proc_idx].state = ProcState::BlockedPipeRead {
                        fd,
                        buf_va,
                        count,
                        vcore_id,
                    };
                    if let Some(root_rc) =
                        wake_blocked_processes(&mut procs, root_pid, &mut pending)
                    {
                        break root_rc;
                    }
                }
                SyscallAction::BlockPipeWrite {
                    fd,
                    buf_va,
                    count,
                    vcore_id,
                } => {
                    procs[proc_idx].state = ProcState::BlockedPipeWrite {
                        fd,
                        buf_va,
                        count,
                        vcore_id,
                    };
                    if let Some(root_rc) =
                        wake_blocked_processes(&mut procs, root_pid, &mut pending)
                    {
                        break root_rc;
                    }
                }
                SyscallAction::BlockStdinRead {
                    fd,
                    buf_va,
                    count,
                    vcore_id,
                } => {
                    procs[proc_idx].state = ProcState::BlockedStdinRead {
                        fd,
                        buf_va,
                        count,
                        vcore_id,
                    };
                }
                SyscallAction::Interrupt { vcore_id } => {
                    if let Some(root_rc) = finish_child_process(
                        &mut procs,
                        proc_idx,
                        root_pid,
                        130,
                        2,
                        Some(vcore_id),
                        &mut pending,
                    ) {
                        break root_rc;
                    }
                }
                SyscallAction::FutexWait {
                    uaddr,
                    host_va,
                    expected,
                    timeout_ns,
                    vcore_id,
                    alive_threads,
                } => {
                    match wait_guest_futex(
                        host_va,
                        expected,
                        timeout_ns,
                        vcore_id,
                        alive_threads,
                        &mut pending,
                    ) {
                        FutexWaitResult::Reply(ret) => {
                            let _ = submit_sys_sqe(
                                sqe_syscall_reply_for_vcore(
                                    p_cap,
                                    syscall_reply::RESUME,
                                    ret,
                                    0,
                                    vcore_id,
                                ),
                                &mut pending,
                            );
                        }
                        FutexWaitResult::SiblingTrapped => {
                            let check_waiter_ret =
                                |proc: &mut GuestProcess, pending: &mut VecDeque<Cqe>| -> i64 {
                                    let ret = match proc.mem.guest_atomic_u32(uaddr) {
                                        Some(atom) => {
                                            if atom.load(Ordering::Acquire) != expected {
                                                0
                                            } else {
                                                EINTR
                                            }
                                        }
                                        None => EFAULT,
                                    };
                                    proc.mem.drain_deferred_cqes(pending);
                                    ret
                                };

                            if let Some(sib_cqe) = pop_pending_syscall_trap_for_dom(&mut pending, dom_id) {
                                fence(Ordering::Acquire);
                                let sib_slot_idx = (sib_cqe.user_data as usize)
                                    % cairn_abi::SYSCALL_TRAP_FRAME_SLOTS;
                                let sib_slot_va = p_trap_va
                                    + (sib_slot_idx * cairn_abi::SYSCALL_TRAP_FRAME_STRIDE) as u64;
                                let sib_frame = unsafe {
                                    core::ptr::read_volatile(
                                        sib_slot_va as *const SyscallTrapFrame,
                                    )
                                };
                                let cqe_nr = sib_cqe.result as u64;
                                let cqe_pc = sib_cqe.aux64;
                                if sib_frame.nr != cqe_nr || sib_frame.pc != cqe_pc {
                                    let candidates = procs[proc_idx].emu.overwritten_trap_candidates(
                                        sib_frame.arch_id,
                                        cqe_nr,
                                        sib_frame.child_vcore_id,
                                    );
                                    for (cand_vcore_id, fallback_ret) in candidates {
                                        if matches!(
                                            submit_sys_sqe(
                                                sqe_syscall_reply_for_vcore(
                                                    p_cap,
                                                    syscall_reply::RESUME,
                                                    fallback_ret,
                                                    0,
                                                    cand_vcore_id,
                                                ),
                                                &mut pending,
                                            ),
                                            Ok(reply_cqe) if reply_cqe.result >= 0
                                        ) {
                                            break;
                                        }
                                    }
                                    let v0_ret = check_waiter_ret(&mut procs[proc_idx], &mut pending);
                                    let _ = submit_sys_sqe(
                                        sqe_syscall_reply_for_vcore(
                                            p_cap,
                                            syscall_reply::RESUME,
                                            v0_ret,
                                            0,
                                            vcore_id,
                                        ),
                                        &mut pending,
                                    );
                                    continue;
                                }
                                let sib_vcore_id = sib_frame.child_vcore_id;
                                let sib_action = {
                                    let p = &mut procs[proc_idx];
                                    p.emu.dispatch(&mut p.mem, &sib_frame, &mut pending)
                                };
                                match sib_action {
                                    SyscallAction::ExitThread {
                                        vcore_cap,
                                        wake_futex_host_va,
                                    } => {
                                        if let Some(w_va) = wake_futex_host_va {
                                            let _ = submit_sys_sqe(
                                                sqe_futex_wake(w_va, 1, 0),
                                                &mut pending,
                                            );
                                        }
                                        let _ = submit_sys_sqe(
                                            Sqe {
                                                opcode: opcode::OP_VCORE_STOP,
                                                cap_or_grant: vcore_cap.raw(),
                                                ..Sqe::default()
                                            },
                                            &mut pending,
                                        );
                                        let _ = submit_sys_sqe(
                                            Sqe {
                                                opcode: opcode::OP_CAP_REVOKE,
                                                cap_or_grant: vcore_cap.raw(),
                                                ..Sqe::default()
                                            },
                                            &mut pending,
                                        );
                                        let v0_ret = check_waiter_ret(&mut procs[proc_idx], &mut pending);
                                        let _ = submit_sys_sqe(
                                            sqe_syscall_reply_for_vcore(
                                                p_cap,
                                                syscall_reply::RESUME,
                                                v0_ret,
                                                0,
                                                vcore_id,
                                            ),
                                            &mut pending,
                                        );
                                    }
                                    SyscallAction::Resume(sib_ret) => {
                                        let v0_ret = check_waiter_ret(&mut procs[proc_idx], &mut pending);
                                        submit_batched_replies(
                                            sqe_syscall_reply_for_vcore(
                                                p_cap,
                                                syscall_reply::RESUME,
                                                v0_ret,
                                                0,
                                                vcore_id,
                                            ),
                                            sqe_syscall_reply_for_vcore(
                                                p_cap,
                                                syscall_reply::RESUME,
                                                sib_ret,
                                                0,
                                                sib_vcore_id,
                                            ),
                                            &mut pending,
                                        );
                                    }
                                    SyscallAction::ResumeSetTls {
                                        ret: sib_ret,
                                        tls_base,
                                    } => {
                                        let v0_ret = check_waiter_ret(&mut procs[proc_idx], &mut pending);
                                        submit_batched_replies(
                                            sqe_syscall_reply_for_vcore(
                                                p_cap,
                                                syscall_reply::RESUME,
                                                v0_ret,
                                                0,
                                                vcore_id,
                                            ),
                                            sqe_syscall_reply_for_vcore(
                                                p_cap,
                                                syscall_reply::RESUME_SET_TLS,
                                                sib_ret,
                                                tls_base,
                                                sib_vcore_id,
                                            ),
                                            &mut pending,
                                        );
                                    }
                                    SyscallAction::Terminate(status) => {
                                        if let Some(root_rc) = finish_child_process(
                                            &mut procs,
                                            proc_idx,
                                            root_pid,
                                            status,
                                            0,
                                            Some(sib_vcore_id),
                                            &mut pending,
                                        ) {
                                            break root_rc;
                                        }
                                    }
                                    _ => {
                                        let v0_ret = check_waiter_ret(&mut procs[proc_idx], &mut pending);
                                        submit_batched_replies(
                                            sqe_syscall_reply_for_vcore(
                                                p_cap,
                                                syscall_reply::RESUME,
                                                v0_ret,
                                                0,
                                                vcore_id,
                                            ),
                                            sqe_syscall_reply_for_vcore(
                                                p_cap,
                                                syscall_reply::RESUME,
                                                EINTR,
                                                0,
                                                sib_vcore_id,
                                            ),
                                            &mut pending,
                                        );
                                    }
                                }
                            } else {
                                let v0_ret = check_waiter_ret(&mut procs[proc_idx], &mut pending);
                                let _ = submit_sys_sqe(
                                    sqe_syscall_reply_for_vcore(
                                        p_cap,
                                        syscall_reply::RESUME,
                                        v0_ret,
                                        0,
                                        vcore_id,
                                    ),
                                    &mut pending,
                                );
                            }
                        }
                    }
                }
                SyscallAction::ExitThread {
                    vcore_cap,
                    wake_futex_host_va,
                } => {
                    if let Some(host_va) = wake_futex_host_va {
                        let _ = submit_sys_sqe(sqe_futex_wake(host_va, 1, 0), &mut pending);
                    }
                    let _ = submit_sys_sqe(
                        Sqe {
                            opcode: opcode::OP_VCORE_STOP,
                            cap_or_grant: vcore_cap.raw(),
                            ..Sqe::default()
                        },
                        &mut pending,
                    );
                    let _ = submit_sys_sqe(
                        Sqe {
                            opcode: opcode::OP_CAP_REVOKE,
                            cap_or_grant: vcore_cap.raw(),
                            ..Sqe::default()
                        },
                        &mut pending,
                    );
                }
                SyscallAction::Terminate(status) => {
                    if let Some(root_rc) = finish_child_process(
                        &mut procs,
                        proc_idx,
                        root_pid,
                        status,
                        0,
                        Some(frame.child_vcore_id),
                        &mut pending,
                    ) {
                        break root_rc;
                    }
                }
            }
        } else if (cqe.flags & cqe_flags::FAULT) != 0 {
            let dom_id = (cqe.aux32 & 0xFFFF) as u32;
            let Some(proc_idx) = procs
                .iter()
                .position(|p| !p.is_zombie() && p.child_dom_id == dom_id)
            else {
                continue;
            };
            let p_cap = procs[proc_idx].child_cap;
            let far = cqe.result as u64;
            let pc = cqe.aux64;
            let is_exec = (cqe.flags & cqe_flags::FAULT_EXEC) != 0;

            let handled = {
                let p = &mut procs[proc_idx];
                if !is_exec && far >= GUEST_STACK_MIN && far < p.mem.stack_bottom {
                    p.mem.grow_stack_to(far, &mut pending).is_ok()
                } else if !is_exec {
                    matches!(p.mem.fault_lazy_rw(far, &mut pending), Ok(true))
                } else {
                    false
                }
            };

            if handled {
                let _ = submit_sys_sqe(
                    Sqe {
                        opcode: opcode::OP_FAULT_REPLY,
                        cap_or_grant: p_cap.raw(),
                        args: [fault_reply::RESUME, 0, 0, 0],
                        ..Sqe::default()
                    },
                    &mut pending,
                );
            } else {
                io::flush();
                println!(
                    "linux-emu: guest fault (SIGSEGV) pid={} at PC={:#018x} FAR={:#018x}",
                    procs[proc_idx].pid, pc, far
                );
                let _ = submit_sys_sqe(
                    Sqe {
                        opcode: opcode::OP_FAULT_REPLY,
                        cap_or_grant: p_cap.raw(),
                        args: [fault_reply::TERMINATE, 0, 0, 0],
                        ..Sqe::default()
                    },
                    &mut pending,
                );
                if let Some(root_rc) = finish_child_process(
                    &mut procs,
                    proc_idx,
                    root_pid,
                    139,
                    11,
                    None,
                    &mut pending,
                ) {
                    break root_rc;
                }
            }
        }
    };

    io::flush();
    Ok(exit_code)
}

enum FutexWaitResult {
    Reply(i64),
    SiblingTrapped,
}

fn pop_pending_syscall_trap_for_dom(pending: &mut VecDeque<Cqe>, dom_id: u32) -> Option<Cqe> {
    let idx = pending
        .iter()
        .position(|c| (c.flags & cqe_flags::SYSCALL_TRAP) != 0 && c.aux32 == dom_id)?;
    pending.remove(idx)
}

/// Atomically submit two `OP_SYSCALL_REPLY` SQEs in a single `ring_enter(SUBMIT | WAIT)`
/// so Ring-0 drains both under one kernel lock acquisition (preventing VCore 0 from
/// re-trapping before VCore 1 receives its reply).
fn submit_batched_replies(mut sqe1: Sqe, mut sqe2: Sqe, pending: &mut VecDeque<Cqe>) {
    let _ = cairn::__rt::with_runtime(|rt| {
        let ud1 = rt.alloc_ud();
        let ud2 = rt.alloc_ud();
        sqe1.user_data = ud1;
        sqe2.user_data = ud2;
        if rt.sys.push_sqe(sqe1).is_err() || rt.sys.push_sqe(sqe2).is_err() {
            return;
        }
        if rt.sys.submit_and_wait(2, 0) < 0 {
            return;
        }
        let mut got1 = false;
        let mut got2 = false;
        while !got1 || !got2 {
            let mut popped = false;
            while let Some(cqe) = rt.sys.pop_cqe() {
                popped = true;
                if (cqe.flags & (cqe_flags::SYSCALL_TRAP | cqe_flags::FAULT)) != 0 {
                    pending.push_back(cqe);
                } else if (cqe.flags & cqe_flags::WATCH) == 0 {
                    if cqe.user_data == ud1 {
                        got1 = true;
                    } else if cqe.user_data == ud2 {
                        got2 = true;
                    }
                }
            }
            if popped {
                rt.sys.commit_cq();
            }
            if !got1 || !got2 {
                if rt.sys.wait(1, 0) < 0 {
                    break;
                }
            }
        }
    });
}

/// Park a guest `futex(FUTEX_WAIT)` via Cairn's real kernel `OP_FUTEX(WAIT)` on the
/// dual-mapped RW mirror word (`host_va` -> exact same physical frame as guest `uaddr`),
/// while waking immediately if any sibling guest VCore delivers a `SYSCALL_TRAP` CQE.
fn wait_guest_futex(
    host_va: u64,
    expected: u32,
    timeout_ns: Option<u64>,
    vcore_id: u32,
    alive_threads: usize,
    pending: &mut VecDeque<Cqe>,
) -> FutexWaitResult {
    // SAFETY: `host_va` was validated as 4-byte-aligned and mapped inside `GuestMem`.
    let atom = unsafe { &*(host_va as *const AtomicU32) };
    if atom.load(Ordering::Acquire) != expected {
        return FutexWaitResult::Reply(EAGAIN);
    }

    // Single-threaded guest without timeout cannot be woken by another thread; avoid self-deadlock.
    if alive_threads <= 1 && timeout_ns.is_none() {
        cairn::std::thread::yield_now();
        return FutexWaitResult::Reply(EAGAIN);
    }

    // Secondary VCores must not remain parked in `SyscallTrapped` while VCore 0 may trap
    // concurrently; return `EINTR` (or `ETIMEDOUT` for zero timeout) so libc re-checks atomics.
    if vcore_id > 0 && alive_threads > 1 {
        if timeout_ns == Some(0) {
            return FutexWaitResult::Reply(ETIMEDOUT);
        }
        cairn::std::thread::yield_now();
        return FutexWaitResult::Reply(if atom.load(Ordering::Acquire) != expected {
            0
        } else {
            EINTR
        });
    }

    let start_ns = cairn::std::time::now_ns();
    let deadline_ns = timeout_ns.map(|d| start_ns.saturating_add(d));
    let mut waited_once = false;

    loop {
        if atom.load(Ordering::Acquire) != expected {
            return FutexWaitResult::Reply(if waited_once { 0 } else { EAGAIN });
        }
        if pending
            .iter()
            .any(|c| (c.flags & cqe_flags::SYSCALL_TRAP) != 0)
        {
            return FutexWaitResult::SiblingTrapped;
        }

        let slice_ns = match deadline_ns {
            Some(dl) => {
                let now = cairn::std::time::now_ns();
                if now >= dl {
                    return FutexWaitResult::Reply(ETIMEDOUT);
                }
                let rem = dl - now;
                if alive_threads > 1 {
                    rem.min(FUTEX_MULTI_THREAD_SLICE_NS).max(1)
                } else {
                    rem.max(1)
                }
            }
            None => FUTEX_MULTI_THREAD_SLICE_NS,
        };

        enum KernelFutexOutcome {
            Woken,
            Mismatch,
            TimedOut,
            SiblingTrap,
            Error,
        }

        let outcome = cairn::__rt::with_runtime(|rt| {
            let ud = rt.alloc_ud();
            if rt
                .sys
                .push_sqe(sqe_futex_wait(host_va, expected, slice_ns, ud))
                .is_err()
            {
                return KernelFutexOutcome::Error;
            }
            if rt.sys.submit_and_wait(1, 0) < 0 {
                return KernelFutexOutcome::Error;
            }
            loop {
                let mut matched: Option<Cqe> = None;
                let mut saw_sibling_event = false;
                let mut popped = false;
                while let Some(cqe) = rt.sys.pop_cqe() {
                    popped = true;
                    if (cqe.flags & (cqe_flags::SYSCALL_TRAP | cqe_flags::FAULT)) != 0 {
                        pending.push_back(cqe);
                        saw_sibling_event = true;
                    } else if (cqe.flags & cqe_flags::WATCH) == 0 && cqe.user_data == ud {
                        matched = Some(cqe);
                        break;
                    }
                }
                if popped {
                    rt.sys.commit_cq();
                }
                if let Some(cqe) = matched {
                    return match cqe.result {
                        r if r >= 0 => KernelFutexOutcome::Woken,
                        cairn_errno::ERR_AGAIN => KernelFutexOutcome::Mismatch,
                        cairn_errno::ERR_TIMEOUT => KernelFutexOutcome::TimedOut,
                        _ => KernelFutexOutcome::Error,
                    };
                }
                if saw_sibling_event {
                    return KernelFutexOutcome::SiblingTrap;
                }
                if rt.sys.wait(1, 0) < 0 {
                    return KernelFutexOutcome::Error;
                }
            }
        })
        .unwrap_or(KernelFutexOutcome::Error);

        match outcome {
            KernelFutexOutcome::Woken => return FutexWaitResult::Reply(0),
            KernelFutexOutcome::Mismatch => {
                return FutexWaitResult::Reply(if waited_once { 0 } else { EAGAIN });
            }
            KernelFutexOutcome::TimedOut => {
                waited_once = true;
                if let Some(dl) = deadline_ns {
                    if cairn::std::time::now_ns() >= dl {
                        return FutexWaitResult::Reply(ETIMEDOUT);
                    }
                }
            }
            KernelFutexOutcome::SiblingTrap => {
                // Cancel our parked kernel waiter entry and let the supervisor dispatch
                // the sibling's syscall atomically with VCore 0's wakeup.
                let _ = submit_sys_sqe(sqe_futex_wake(host_va, 1, 0), pending);
                return FutexWaitResult::SiblingTrapped;
            }
            KernelFutexOutcome::Error => {
                cairn::std::thread::yield_now();
                return FutexWaitResult::Reply(EINTR);
            }
        }
    }
}

enum NextEvent {
    Cqe(Cqe),
    PollStdin,
    Error,
}

fn next_child_event(pending: &mut VecDeque<Cqe>, has_stdin_waiter: bool) -> NextEvent {
    drain_stashed_traps(pending);
    if let Some(ev) = pending.pop_front() {
        return NextEvent::Cqe(ev);
    }
    let res = cairn::__rt::with_runtime(|rt| loop {
        drain_stashed_traps(pending);
        if let Some(ev) = pending.pop_front() {
            return NextEvent::Cqe(ev);
        }
        let mut found = None;
        let mut popped = false;
        while let Some(cqe) = rt.sys.pop_cqe() {
            popped = true;
            if (cqe.flags & (cqe_flags::SYSCALL_TRAP | cqe_flags::FAULT)) != 0 {
                if found.is_none() {
                    found = Some(cqe);
                } else {
                    pending.push_back(cqe);
                }
            }
        }
        if popped {
            rt.sys.commit_cq();
        }
        if let Some(ev) = found {
            return NextEvent::Cqe(ev);
        }
        let deadline = if has_stdin_waiter {
            rt.monotonic_ns().saturating_add(15_000_000)
        } else {
            0
        };
        let rc = rt.sys.wait(1, deadline);
        if has_stdin_waiter && (rc == cairn_errno::ERR_TIMEOUT || rc == 0) {
            return NextEvent::PollStdin;
        }
        if rc < 0 && rc != cairn_errno::ERR_TIMEOUT {
            return NextEvent::Error;
        }
    });
    res.unwrap_or(NextEvent::Error)
}

fn cleanup_child(child_cap: CapId, guest_mem: &mut GuestMem, pending: &mut VecDeque<Cqe>) {
    let _ = submit_sys_sqe(
        Sqe {
            opcode: opcode::OP_CAP_REVOKE,
            cap_or_grant: child_cap.raw(),
            ..Sqe::default()
        },
        pending,
    );
    guest_mem.cleanup(pending);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interpreter_resolution_prefers_ext4_then_vfs_then_store() {
        let cands = interpreter_lookup_candidates("/lib/ld-linux-aarch64.so.1");
        assert_eq!(
            cands[0],
            (false, String::from("/ext4/lib/ld-linux-aarch64.so.1"))
        );
        assert_eq!(cands[1], (false, String::from("/lib/ld-linux-aarch64.so.1")));
        assert!(cands.contains(&(true, String::from("linux.lib.ld-linux-aarch64.so.1"))));
        assert!(cands.contains(&(true, String::from("ld-linux-aarch64.so.1"))));

        let x86 = interpreter_lookup_candidates("/lib64/ld-linux-x86-64.so.2");
        assert_eq!(
            x86[0],
            (false, String::from("/ext4/lib64/ld-linux-x86-64.so.2"))
        );
        assert!(x86.contains(&(true, String::from("linux.lib.ld-linux-x86-64.so.2"))));
        assert!(x86.contains(&(true, String::from("ld-linux-x86-64.so.2"))));
    }
}
