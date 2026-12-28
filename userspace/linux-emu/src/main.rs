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
mod syscall_table;

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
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
use crate::syscall_table::{EAGAIN, EINTR, ETIMEDOUT, LinuxEmuState, SyscallAction};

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

    match run_guest(&elf_bytes, &guest_argv, &guest_envp) {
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

/// Thread-safe per-guest state protected by `cairn::std::sync::Mutex`.
/// Released before blocking in Ring-0 `OP_FUTEX(WAIT)`.
struct SharedGuestState {
    mem: GuestMem,
    emu: LinuxEmuState,
}

fn run_guest(
    elf_bytes: &[u8],
    guest_argv: &[&str],
    guest_envp: &[&str],
) -> core::result::Result<i32, &'static str> {
    let mut pending: VecDeque<Cqe> = VecDeque::new();

    // 1. Spawn strictly sandboxed standalone `TrustTier::Untrusted` child domain.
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
        &mut pending,
    )
    .map_err(|_| "OP_DOMAIN_CREATE failed")?;
    if create_cqe.result < 0 {
        return Err("OP_DOMAIN_CREATE rejected (check quota/tier)");
    }
    let child_cap = CapId(create_cqe.result as u32);
    let child_dom_id = create_cqe.aux32;

    let mut guest_mem = GuestMem::new(child_cap, CapId::SELF_QUOTA);

    // 2. Register as foreign-syscall supervisor (auto-VMA maps shared SyscallTrapFrame RW).
    let reg_cqe = submit_sys_sqe(sqe_syscall_trap_register(child_cap, 0, 0), &mut pending);
    let trap_frame_va = match reg_cqe {
        Ok(cqe) if cqe.result >= 0 && cqe.aux64 != 0 => cqe.aux64,
        _ => {
            cleanup_child(child_cap, &mut guest_mem, &mut pending);
            return Err("OP_SYSCALL_TRAP_REGISTER failed");
        }
    };

    // 3. Register as pager so stack growth faults and guest crashes are handled cleanly.
    let pager_cqe = submit_sys_sqe(
        Sqe {
            opcode: opcode::OP_PAGER_REGISTER,
            cap_or_grant: child_cap.raw(),
            args: [0, 0, 0, 0],
            ..Sqe::default()
        },
        &mut pending,
    );
    if !matches!(pager_cqe, Ok(cqe) if cqe.result >= 0) {
        cleanup_child(child_cap, &mut guest_mem, &mut pending);
        return Err("OP_PAGER_REGISTER failed");
    }

    // 4. Load static or dynamic (`PT_INTERP`) Linux ELF64 & construct System V initial stack.
    let loaded = match load_linux_elf_with_interp(
        &mut guest_mem,
        elf_bytes,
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

    // 5. Initialize thread-safe emulator state BEFORE starting the child VCore so any early
    //    `SYSCALL_TRAP` CQE can never race with runtime initialization.
    let exe_path = guest_argv.first().copied().unwrap_or("/guest");
    let emu = LinuxEmuState::new(child_dom_id.max(2), exe_path);
    let shared = Mutex::new(SharedGuestState {
        mem: guest_mem,
        emu,
    });

    // 6. Launch child primary VCore at `loaded.entry_va` (`interp_entry` if dynamic, else `main_entry`).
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
        let mut g = shared.lock();
        g.emu.stop_secondary_vcores(&mut pending);
        cleanup_child(child_cap, &mut g.mem, &mut pending);
        return Err("OP_VCORE_START failed");
    }

    // 7. Trap-and-emulate supervisor event loop.
    let exit_code = loop {
        let cqe = match next_child_event(&mut pending) {
            Some(ev) => ev,
            None => {
                let mut g = shared.lock();
                g.emu.stop_secondary_vcores(&mut pending);
                cleanup_child(child_cap, &mut g.mem, &mut pending);
                return Err("failed waiting for child trap event");
            }
        };

        if (cqe.flags & cqe_flags::SYSCALL_TRAP) != 0 {
            fence(Ordering::Acquire);
            let frame =
                unsafe { core::ptr::read_volatile(trap_frame_va as *const SyscallTrapFrame) };

            // Detect when a concurrent sibling VCore overwrote the shared single-slot
            // `SyscallTrapFrame` before we popped this earlier CQE: reply specifically to
            // the overwritten VCore (`args[3] = cand_vcore_id + 1`) without resuming the
            // overwriting VCore (`frame.child_vcore_id`) whose frame is still intact.
            let cqe_nr = cqe.result as u64;
            let cqe_pc = cqe.aux64;
            if frame.nr != cqe_nr || frame.pc != cqe_pc {
                let candidates = {
                    let g = shared.lock();
                    g.emu.overwritten_trap_candidates(
                        frame.arch_id,
                        cqe_nr,
                        frame.child_vcore_id,
                    )
                };
                for (cand_vcore_id, fallback_ret) in candidates {
                    if matches!(
                        submit_sys_sqe(
                            sqe_syscall_reply_for_vcore(
                                child_cap,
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
                let mut g = shared.lock();
                let SharedGuestState { mem, emu } = &mut *g;
                emu.dispatch(mem, &frame, &mut pending)
            };

            match action {
                SyscallAction::Resume(ret) => {
                    let _ = submit_sys_sqe(
                        sqe_syscall_reply_for_vcore(
                            child_cap,
                            syscall_reply::RESUME,
                            ret,
                            0,
                            frame.child_vcore_id,
                        ),
                        &mut pending,
                    );
                }
                SyscallAction::ResumeSetTls { ret, tls_base } => {
                    let _ = submit_sys_sqe(
                        sqe_syscall_reply_for_vcore(
                            child_cap,
                            syscall_reply::RESUME_SET_TLS,
                            ret,
                            tls_base,
                            frame.child_vcore_id,
                        ),
                        &mut pending,
                    );
                }
                SyscallAction::FutexWait {
                    uaddr,
                    host_va,
                    expected,
                    timeout_ns,
                    vcore_id,
                    alive_threads,
                } => {
                    // Execute kernel `OP_FUTEX(WAIT)` WITHOUT holding `shared` mutex.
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
                                    child_cap,
                                    syscall_reply::RESUME,
                                    ret,
                                    0,
                                    vcore_id,
                                ),
                                &mut pending,
                            );
                        }
                        FutexWaitResult::SiblingTrapped => {
                            // Re-validate `uaddr` under `shared.lock()` after dispatching any
                            // sibling syscall (which may have `munmap`/`mremap`'d `host_va`).
                            let check_waiter_ret = |pending: &mut VecDeque<Cqe>| -> i64 {
                                let mut g = shared.lock();
                                let ret = match g.mem.guest_atomic_u32(uaddr) {
                                    Some(atom) => {
                                        if atom.load(Ordering::Acquire) != expected {
                                            0
                                        } else {
                                            EINTR
                                        }
                                    }
                                    None => EFAULT,
                                };
                                g.mem.drain_deferred_cqes(pending);
                                ret
                            };

                            // A sibling VCore (`vcore_id > 0`) trapped while VCore 0 was parked
                            // in `futex(WAIT)`. Consume its CQE, dispatch it now, and target
                            // each VCore explicitly via `args[3] = vcore_id + 1`.
                            if let Some(sib_cqe) = pop_pending_syscall_trap(&mut pending) {
                                let _ = sib_cqe;
                                fence(Ordering::Acquire);
                                let sib_frame = unsafe {
                                    core::ptr::read_volatile(
                                        trap_frame_va as *const SyscallTrapFrame,
                                    )
                                };
                                let sib_vcore_id = sib_frame.child_vcore_id;
                                let sib_action = {
                                    let mut g = shared.lock();
                                    let SharedGuestState { mem, emu } = &mut *g;
                                    emu.dispatch(mem, &sib_frame, &mut pending)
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
                                        let v0_ret = check_waiter_ret(&mut pending);
                                        let _ = submit_sys_sqe(
                                            sqe_syscall_reply_for_vcore(
                                                child_cap,
                                                syscall_reply::RESUME,
                                                v0_ret,
                                                0,
                                                vcore_id,
                                            ),
                                            &mut pending,
                                        );
                                    }
                                    SyscallAction::Resume(sib_ret) => {
                                        let v0_ret = check_waiter_ret(&mut pending);
                                        submit_batched_replies(
                                            sqe_syscall_reply_for_vcore(
                                                child_cap,
                                                syscall_reply::RESUME,
                                                v0_ret,
                                                0,
                                                vcore_id,
                                            ),
                                            sqe_syscall_reply_for_vcore(
                                                child_cap,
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
                                        let v0_ret = check_waiter_ret(&mut pending);
                                        submit_batched_replies(
                                            sqe_syscall_reply_for_vcore(
                                                child_cap,
                                                syscall_reply::RESUME,
                                                v0_ret,
                                                0,
                                                vcore_id,
                                            ),
                                            sqe_syscall_reply_for_vcore(
                                                child_cap,
                                                syscall_reply::RESUME_SET_TLS,
                                                sib_ret,
                                                tls_base,
                                                sib_vcore_id,
                                            ),
                                            &mut pending,
                                        );
                                    }
                                    SyscallAction::FutexWait { .. } => {
                                        let v0_ret = check_waiter_ret(&mut pending);
                                        submit_batched_replies(
                                            sqe_syscall_reply_for_vcore(
                                                child_cap,
                                                syscall_reply::RESUME,
                                                v0_ret,
                                                0,
                                                vcore_id,
                                            ),
                                            sqe_syscall_reply_for_vcore(
                                                child_cap,
                                                syscall_reply::RESUME,
                                                EINTR,
                                                0,
                                                sib_vcore_id,
                                            ),
                                            &mut pending,
                                        );
                                    }
                                    SyscallAction::Terminate(status) => {
                                        let _ = submit_sys_sqe(
                                            sqe_syscall_reply_for_vcore(
                                                child_cap,
                                                syscall_reply::TERMINATE,
                                                status as i64,
                                                0,
                                                sib_vcore_id,
                                            ),
                                            &mut pending,
                                        );
                                        break status;
                                    }
                                }
                            } else {
                                let v0_ret = check_waiter_ret(&mut pending);
                                let _ = submit_sys_sqe(
                                    sqe_syscall_reply_for_vcore(
                                        child_cap,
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
                    let _ = submit_sys_sqe(
                        sqe_syscall_reply_for_vcore(
                            child_cap,
                            syscall_reply::TERMINATE,
                            status as i64,
                            0,
                            frame.child_vcore_id,
                        ),
                        &mut pending,
                    );
                    break status;
                }
            }
        } else if (cqe.flags & cqe_flags::FAULT) != 0 {
            let far = cqe.result as u64;
            let pc = cqe.aux64;
            let is_exec = (cqe.flags & cqe_flags::FAULT_EXEC) != 0;

            let handled = {
                let mut g = shared.lock();
                if !is_exec && far >= GUEST_STACK_MIN && far < g.mem.stack_bottom {
                    g.mem.grow_stack_to(far, &mut pending).is_ok()
                } else if !is_exec {
                    matches!(g.mem.fault_lazy_rw(far, &mut pending), Ok(true))
                } else {
                    false
                }
            };

            if handled {
                let _ = submit_sys_sqe(
                    Sqe {
                        opcode: opcode::OP_FAULT_REPLY,
                        cap_or_grant: child_cap.raw(),
                        args: [fault_reply::RESUME, 0, 0, 0],
                        ..Sqe::default()
                    },
                    &mut pending,
                );
            } else {
                io::flush();
                println!(
                    "linux-emu: guest fault (SIGSEGV) at PC={:#018x} FAR={:#018x}",
                    pc, far
                );
                let _ = submit_sys_sqe(
                    Sqe {
                        opcode: opcode::OP_FAULT_REPLY,
                        cap_or_grant: child_cap.raw(),
                        args: [fault_reply::TERMINATE, 0, 0, 0],
                        ..Sqe::default()
                    },
                    &mut pending,
                );
                break 139;
            }
        }
    };

    io::flush();
    {
        let mut g = shared.lock();
        g.emu.stop_secondary_vcores(&mut pending);
        cleanup_child(child_cap, &mut g.mem, &mut pending);
    }
    Ok(exit_code)
}

enum FutexWaitResult {
    Reply(i64),
    SiblingTrapped,
}

fn pop_pending_syscall_trap(pending: &mut VecDeque<Cqe>) -> Option<Cqe> {
    let idx = pending
        .iter()
        .position(|c| (c.flags & cqe_flags::SYSCALL_TRAP) != 0)?;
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
                // Cancel our parked kernel waiter entry cleanly and let the supervisor dispatch
                // the sibling's syscall atomically with VCore 0's wakeup!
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

fn next_child_event(pending: &mut VecDeque<Cqe>) -> Option<Cqe> {
    if let Some(ev) = pending.pop_front() {
        return Some(ev);
    }
    cairn::__rt::with_runtime(|rt| loop {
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
            return Some(ev);
        }
        if rt.sys.wait(1, 0) < 0 {
            return None;
        }
    })
    .flatten()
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
