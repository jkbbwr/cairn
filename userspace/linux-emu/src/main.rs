#![no_std]
#![no_main]

//! Cairn OS Layer-2 Foreign Linux Binary Compatibility Supervisor (`linux-emu`).
//!
//! Executes unmodified static Linux `musl` ELF64 binaries inside a strictly isolated
//! `TrustTier::Untrusted` child domain using the microkernel's minimal, Linux-free
//! `OP_SYSCALL_TRAP_REGISTER` / `OP_SYSCALL_REPLY` hook. All Linux syscall translation,
//! memory mirroring (`GuestMem`), ELF loading, and System V stack construction live
//! 100% in userspace.

extern crate alloc;

mod guest_mem;
mod linux_elf;
mod syscall_table;

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};

use cairn::prelude::*;
use cairn::std::{env, fs, io, store};
use cairn_abi::{
    CapId, Cqe, Sqe, SyscallTrapFrame, TrustTier, cqe_flags, fault_reply, opcode, syscall_reply,
};
use cairn_rt::{sqe_syscall_reply, sqe_syscall_trap_register};

use crate::guest_mem::{GUEST_STACK_MIN, GuestMem, submit_sys_sqe};
use crate::linux_elf::load_linux_elf;
use crate::syscall_table::{LinuxEmuState, SyscallAction};

/// Self-describing Cairn ABI compatibility tag (`compat-l2`) inspected by `programs`.
#[unsafe(link_section = ".rodata.cairn.abi")]
#[used]
static CAIRN_ABI_TAG: [u8; 12] = *b"CAIRN_ABI\0L2";

const USAGE: &str = "usage: linux-emu <guest_path_or_store_name> [guest_args...]";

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
    let reg_cqe = submit_sys_sqe(
        sqe_syscall_trap_register(child_cap, 0, 0),
        &mut pending,
    );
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

    // 4. Load static Linux ELF64 segments & construct System V initial stack.
    let loaded = match load_linux_elf(&mut guest_mem, elf_bytes, guest_argv, guest_envp, &mut pending) {
        Ok(info) => info,
        Err(msg) => {
            cleanup_child(child_cap, &mut guest_mem, &mut pending);
            return Err(msg);
        }
    };

    // 5. Initialize emulator state BEFORE starting the child VCore so its `now_ns()`
    //    seed query (`submit_sync`) can never race with and discard an early `SYSCALL_TRAP` CQE.
    let exe_path = guest_argv.first().copied().unwrap_or("/guest");
    let mut emu = LinuxEmuState::new(child_dom_id.max(2), exe_path);

    // 6. Launch child primary VCore at ELF `e_entry` with Linux `initial_sp`.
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
        cleanup_child(child_cap, &mut guest_mem, &mut pending);
        return Err("OP_VCORE_START failed");
    }

    // 7. Trap-and-emulate supervisor event loop.
    let exit_code = loop {
        let cqe = match next_child_event(&mut pending) {
            Some(ev) => ev,
            None => {
                cleanup_child(child_cap, &mut guest_mem, &mut pending);
                return Err("failed waiting for child trap event");
            }
        };

        if (cqe.flags & cqe_flags::SYSCALL_TRAP) != 0 {
            fence(Ordering::Acquire);
            let frame = unsafe { core::ptr::read_volatile(trap_frame_va as *const SyscallTrapFrame) };

            match emu.dispatch(&mut guest_mem, &frame, &mut pending) {
                SyscallAction::Resume(ret) => {
                    let _ = submit_sys_sqe(
                        sqe_syscall_reply(child_cap, syscall_reply::RESUME, ret, 0, 0),
                        &mut pending,
                    );
                }
                SyscallAction::ResumeSetTls { ret, tls_base } => {
                    let _ = submit_sys_sqe(
                        sqe_syscall_reply(
                            child_cap,
                            syscall_reply::RESUME_SET_TLS,
                            ret,
                            tls_base,
                            0,
                        ),
                        &mut pending,
                    );
                }
                SyscallAction::Terminate(status) => {
                    let _ = submit_sys_sqe(
                        sqe_syscall_reply(
                            child_cap,
                            syscall_reply::TERMINATE,
                            status as i64,
                            0,
                            0,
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

            if !is_exec
                && far >= GUEST_STACK_MIN
                && far < guest_mem.stack_bottom
                && guest_mem.grow_stack_to(far, &mut pending).is_ok()
            {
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
    cleanup_child(child_cap, &mut guest_mem, &mut pending);
    Ok(exit_code)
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

fn cleanup_child(
    child_cap: CapId,
    guest_mem: &mut GuestMem,
    pending: &mut VecDeque<Cqe>,
) {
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
