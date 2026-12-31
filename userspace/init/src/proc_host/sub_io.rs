//! Single-level nested `PROC_SPAWN` child channel and capturing `SubCaptureProcIo` adapter.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use cairn_std::TarArchive;
use cairn_svc::LaunchProp;
use cairn_svc::proc::LaunchPropValue;
use cairn_test::{CapId, SystemRing, TrustTier, boot_module_id, errno, sqe_boot_module_info};

use super::io_trait::{ProcCaps, ProcFsEntry, ProcFsStat, ProcIo, ProcStoreObj, ProcStoreSnap};
use super::runner::run_proc_program_on_channel;
use crate::sh_host::{eval_program_policy, lookup_archive_policy_tags};
use crate::{INITRD_VA, MAX_BOOT_MODULES, bump_ud};

/// Dedicated secondary ring VA for single-level nested `PROC_SPAWN`
/// invocations so child commands never collide with `EXEC_RING_VA`.
const SUB_EXEC_RING_VA: u64 = 0x0000_0000_0E80_0000;

static SUB_EXEC_IN_USE: AtomicBool = AtomicBool::new(false);
static INITRD_LEN_CACHE: AtomicUsize = AtomicUsize::new(0);

struct SubExecGuard;

impl Drop for SubExecGuard {
    fn drop(&mut self) {
        SUB_EXEC_IN_USE.store(false, Ordering::Release);
    }
}

pub(super) fn cached_initrd_archive(
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Option<TarArchive<'static>> {
    let mut len = INITRD_LEN_CACHE.load(Ordering::Acquire);
    if len == 0 {
        for idx in 0..MAX_BOOT_MODULES {
            match sys.submit_sync(sqe_boot_module_info(idx, bump_ud(next_ud))) {
                Ok(cqe) if cqe.result > 0 => {
                    if cqe.aux32 == boot_module_id::INITRD {
                        len = cqe.result as usize;
                        INITRD_LEN_CACHE.store(len, Ordering::Release);
                        break;
                    }
                }
                _ => break,
            }
        }
    }
    if len == 0 {
        return None;
    }
    // SAFETY: `init` mapped `initrd.tar` read-only at `INITRD_VA` for `len` bytes during boot.
    let slice = unsafe { core::slice::from_raw_parts(INITRD_VA as *const u8, len) };
    Some(TarArchive::new(slice))
}

pub(super) fn find_initrd_elf(archive: TarArchive<'static>, name: &str) -> Option<&'static [u8]> {
    if let Some(bytes) = archive.find(name) {
        return Some(bytes);
    }
    let stem = name.strip_suffix(".elf").unwrap_or(name);
    if let Some(bytes) = archive.find(stem) {
        return Some(bytes);
    }
    let with_ext = format!("{stem}.elf");
    archive.find(&with_ext)
}

struct SubCaptureProcIo<'a, IO: ProcIo> {
    inner: &'a mut IO,
    prog_name: &'a str,
    captured: &'a mut Vec<u8>,
}

impl<IO: ProcIo> ProcIo for SubCaptureProcIo<'_, IO> {
    fn write_stdout(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        bytes: &[u8],
    ) -> Result<usize, i64> {
        self.captured.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn read_stdin(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _out: &mut [u8],
    ) -> Result<usize, i64> {
        Ok(0)
    }

    fn poll_ctrl_c(&mut self, sys: &mut SystemRing, next_ud: &mut u64) -> bool {
        self.inner.poll_ctrl_c(sys, next_ud)
    }

    fn write_interrupt_notice(&mut self, sys: &mut SystemRing, next_ud: &mut u64) {
        self.inner.write_interrupt_notice(sys, next_ud);
    }

    fn store_get(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
    ) -> Result<Vec<u8>, i64> {
        self.inner.store_get(sys, next_ud, name)
    }

    fn store_put(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
        data: &[u8],
    ) -> Result<(), i64> {
        self.inner.store_put(sys, next_ud, name, data)
    }

    fn store_query(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        filter: Option<&str>,
    ) -> Result<Vec<ProcStoreObj>, i64> {
        self.inner.store_query(sys, next_ud, filter)
    }

    fn store_tag(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
        key: &str,
        value: Option<&str>,
    ) -> Result<(), i64> {
        self.inner.store_tag(sys, next_ud, name, key, value)
    }

    fn store_seal(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
    ) -> Result<(), i64> {
        self.inner.store_seal(sys, next_ud, name)
    }

    fn store_delete(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
    ) -> Result<(), i64> {
        self.inner.store_delete(sys, next_ud, name)
    }

    fn store_snap_create(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        label: &str,
    ) -> Result<u64, i64> {
        self.inner.store_snap_create(sys, next_ud, label)
    }

    fn store_snap_list(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
    ) -> Result<Vec<ProcStoreSnap>, i64> {
        self.inner.store_snap_list(sys, next_ud)
    }

    fn store_rollback(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _label: &str,
    ) -> Result<(), i64> {
        Err(errno::ERR_PERM)
    }

    fn fs_read(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
        max_len: usize,
    ) -> Result<Vec<u8>, i64> {
        self.inner.fs_read(sys, next_ud, path, max_len)
    }

    fn fs_write(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
        data: &[u8],
    ) -> Result<(), i64> {
        self.inner.fs_write(sys, next_ud, path, data)
    }

    fn fs_list_dir(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
    ) -> Result<Vec<ProcFsEntry>, i64> {
        self.inner.fs_list_dir(sys, next_ud, path)
    }

    fn fs_mkdir(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
    ) -> Result<(), i64> {
        self.inner.fs_mkdir(sys, next_ud, path)
    }

    fn fs_remove(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
    ) -> Result<(), i64> {
        self.inner.fs_remove(sys, next_ud, path)
    }

    fn fs_stat(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
    ) -> Result<ProcFsStat, i64> {
        self.inner.fs_stat(sys, next_ud, path)
    }

    fn list_domains(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
    ) -> Result<Vec<cairn_svc::proc::ProcDomainRecord>, i64> {
        Err(errno::ERR_PERM)
    }

    fn revoke_domain(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _cap_id: CapId,
    ) -> Result<u64, i64> {
        Err(errno::ERR_PERM)
    }

    fn post_lifecycle_event(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _cap_id: CapId,
        _event: cairn_svc::LifecycleEvent,
    ) -> Result<u32, i64> {
        Err(errno::ERR_PERM)
    }

    fn proc_spawn(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _name: &str,
        _args: &[String],
        _env: &[(String, String)],
        _parent_caps: ProcCaps,
    ) -> Result<(i32, Vec<u8>), i64> {
        Err(errno::ERR_BUSY)
    }

    fn net_dns_resolve(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        hostname: &str,
    ) -> Result<[u8; 4], i64> {
        self.inner.net_dns_resolve(sys, next_ud, hostname)
    }

    fn net_tcp_connect(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        ip: [u8; 4],
        port: u16,
    ) -> Result<u32, i64> {
        self.inner.net_tcp_connect(sys, next_ud, ip, port)
    }

    fn net_tcp_listen(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        port: u16,
    ) -> Result<(), i64> {
        self.inner.net_tcp_listen(sys, next_ud, port)
    }

    fn net_tcp_accept(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        port: u16,
        max_polls: u32,
    ) -> Result<(u32, [u8; 4], u16), i64> {
        self.inner.net_tcp_accept(sys, next_ud, port, max_polls)
    }

    fn net_tcp_send(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        conn_id: u32,
        data: &[u8],
    ) -> Result<usize, i64> {
        self.inner.net_tcp_send(sys, next_ud, conn_id, data)
    }

    fn net_tcp_recv(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        conn_id: u32,
        max_polls: u32,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.inner
            .net_tcp_recv(sys, next_ud, conn_id, max_polls, out)
    }

    fn net_tcp_close(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        conn_id: u32,
    ) -> Result<(), i64> {
        self.inner.net_tcp_close(sys, next_ud, conn_id)
    }

    fn net_udp_send(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        dst_ip: [u8; 4],
        dst_port: u16,
        src_port: u16,
        data: &[u8],
    ) -> Result<usize, i64> {
        self.inner
            .net_udp_send(sys, next_ud, dst_ip, dst_port, src_port, data)
    }

    fn net_udp_recv(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        local_port: u16,
        out: &mut [u8],
    ) -> Result<(usize, [u8; 4], u16), i64> {
        self.inner.net_udp_recv(sys, next_ud, local_port, out)
    }

    fn on_cap_denied(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        opcode: u16,
        required: ProcCaps,
    ) {
        self.inner.on_cap_denied(sys, next_ud, opcode, required);
    }

    fn prog_name(&self) -> Option<&str> {
        Some(self.prog_name)
    }

    fn on_domain_fault(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        dom_cap: CapId,
        dom_id: u32,
        fault: &super::io_trait::DomainFaultSnapshot,
        load_bias: u64,
        symbols: &cairn_svc::crash::CrashSymbols,
        flight_tail: &[u8],
    ) {
        self.inner.on_domain_fault(
            sys,
            next_ud,
            dom_cap,
            dom_id,
            fault,
            load_bias,
            symbols,
            flight_tail,
        );
    }
}

pub(super) fn spawn_nested_child<IO: ProcIo>(
    io: &mut IO,
    sys: &mut SystemRing,
    next_ud: &mut u64,
    name: &str,
    args: &[String],
    env: &[(String, String)],
    parent_caps: ProcCaps,
) -> Result<(i32, Vec<u8>), i64> {
    if name.is_empty() {
        return Err(errno::ERR_INVAL);
    }
    if SUB_EXEC_IN_USE
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return Err(errno::ERR_BUSY);
    }
    let _guard = SubExecGuard;

    let stem = name.strip_suffix(".elf").unwrap_or(name);
    let owned_elf: Vec<u8>;
    let (elf_slice, meta_tags, trusted_sys, trusted_pkg): (&[u8], Vec<(String, String)>, bool, bool) =
        if let Some(arch) = cached_initrd_archive(sys, next_ud)
            && let Some(bytes) = find_initrd_elf(arch, name)
        {
            let tags = lookup_archive_policy_tags(arch, stem);
            (bytes, tags, true, false)
        } else {
            if stem.is_empty() {
                return Err(errno::ERR_INVAL);
            }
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
                return Err(errno::ERR_INVAL);
            };
            let Some(b) = io
                .store_get(sys, next_ud, &obj_name)
                .ok()
                .filter(|b| b.starts_with(b"\x7fELF"))
            else {
                return Err(errno::ERR_INVAL);
            };
            owned_elf = b;
            (&owned_elf, tags, t_sys, t_pkg)
        };

    // Detect static non-PIE foreign Linux ELFs (ET_EXEC) before attempting
    // native Cairn PIE execution so the user gets a Layer-2 hint instead
    // of a raw page fault on Linux's stack-based `argc`/`argv` entry convention.
    if elf_slice.len() >= 18 && u16::from_le_bytes([elf_slice[16], elf_slice[17]]) == 2 {
        let msg = format!(
            "\x1b[1;33m[abi]\x1b[0m '{name}' is a static Linux (ET_EXEC) ELF, not a Cairn PIE binary.\n  hint: run it under Layer-2 compatibility with: \x1b[1mlinux-emu {name}\x1b[0m\n"
        );
        return Ok((126, msg.into_bytes()));
    }

    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let prop_refs: Vec<LaunchProp<'_>> = env
        .iter()
        .map(|(k, v)| LaunchProp {
            key: k.as_str(),
            value: LaunchPropValue::Str(v.as_str()),
        })
        .collect();

    // Attenuate nested child capabilities monotonically: never exceed parent capabilities,
    // never grant `SYS_INSPECT`, and never allow recursive `PROC_SPAWN`.
    let child_caps = eval_program_policy(&meta_tags, trusted_sys, trusted_pkg, &arg_refs)
        .caps
        .intersection(parent_caps)
        .without(ProcCaps::PROC_SPAWN | ProcCaps::SYS_INSPECT);

    let mut captured = Vec::new();
    io.push_nested_child_scope();
    let res = {
        let mut sub_io = SubCaptureProcIo {
            inner: io,
            prog_name: name,
            captured: &mut captured,
        };
        run_proc_program_on_channel(
            sys,
            next_ud,
            elf_slice,
            &arg_refs,
            &prop_refs,
            &[],
            CapId::INVALID,
            TrustTier::User,
            false,
            child_caps,
            SUB_EXEC_RING_VA,
            &mut sub_io,
        )
    };
    io.pop_nested_child_scope();
    let res = res?;
    if res.faulted {
        let summary = super::format_crash_summary(name, elf_slice, &res);
        if !captured.is_empty() && !captured.ends_with(b"\n") {
            captured.push(b'\n');
        }
        captured.extend_from_slice(
            format!("\x1b[1;31m[fault]\x1b[0m {summary}\n").as_bytes(),
        );
    } else if res.timed_out {
        if !captured.is_empty() && !captured.ends_with(b"\n") {
            captured.push(b'\n');
        }
        captured.extend_from_slice(
            format!(
                "\x1b[1;33m[timeout]\x1b[0m '{name}' (dom {}) exceeded execution time limit\n",
                res.domain_id
            )
            .as_bytes(),
        );
    }
    Ok((res.exit_code as i32, captured))
}
