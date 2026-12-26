//! Standalone program execution host (`cairn.proc.v1`), `ProcIo` adapters,
//! capability escrow staging, and shared BufferSlab request dispatch.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use cairn_ext4::Ext4Volume;
use cairn_fs::{FatVolume, VirtioBlkDriver};
use cairn_net::{Ipv4Addr, NetStack, VirtioNetDriver};
use cairn_rt::{InflightSlotSet, RingConsumer};
use cairn_std::{DEFAULT_LOADER_SCRATCH_VA, SpawnConfig, TarArchive, spawn_elf_from_bytes};
use cairn_store::CairnStore;
use cairn_svc::proc::{
    FS_STAT_WIRE_LEN, FsStatSummary, LaunchPropValue, decode_fs_path_req, decode_proc_spawn_arg,
    decode_proc_spawn_env_count, decode_proc_spawn_env_pair, decode_proc_spawn_header,
    encode_fs_dir_entry, encode_fs_stat_resp,
};
use cairn_svc::store_svc::{
    StoreServiceClient, decode_kv_pair, decode_obj_record_header, decode_snap_record,
};
use cairn_svc::{
    LAUNCH_FLAG_INTERACTIVE, LAUNCH_MAX_ARGS, LAUNCH_SLAB_SLOT_IDX, LaunchGrant, LaunchProp,
    NetServiceClient, TtyServiceClient, WireReader, WireWriter, decode_store_name_req,
    decode_store_query_req, decode_store_tag_req, encode_launch_block_with_props,
    encode_store_obj_summary, encode_store_snap_summary, proc_op,
};
use cairn_test::{
    CapId, Console, Cqe, DomainTelemetry, PAGE_SIZE, SlabView, Sqe, SystemRing, TrustTier,
    boot_module_id, cqe_flags, domain_state, enter_flags, errno, opcode, ring_enter, spawn_role,
    sqe_boot_module_info, sqe_cap_revoke, sqe_console_read_inline, sqe_flags, sqe_inspect_domain,
    sqe_quota_split, sqe_sys_info, sqe_telemetry_map, sys_info_query,
};

use crate::supervisor::{
    TrackedDomain, attach_consumer_ring, ensure_blk_opt, ensure_ext4_opt, ensure_net_opt,
    ensure_store_opt, strip_ext4_prefix, unmap_peer_ring,
};
use crate::{
    CAP_EXEC_ENDPOINT, CHILD_DOMAIN_QUOTA_BYTES, EXEC_IPC_GROUP, EXEC_RING_VA, FAIL_MARKER_MASK,
    FAIL_MARKER_PREFIX, INITRD_VA, MAX_BOOT_MODULES, MAX_IPC_POLL_ITERS,
    SHELL_TELEMETRY_SCRATCH_VA, SUCCESS_MARKER_MASK, SUCCESS_MARKER_PREFIX, bump_ud,
    proportional_child_quota, submit_checked,
};

/// Dedicated secondary IPC group, ring VA, endpoint, and quota slot for single-level
/// nested `PROC_SPAWN` invocations so child commands never collide with `EXEC_IPC_GROUP`.
const SUB_EXEC_IPC_GROUP: u32 = 17;
const SUB_EXEC_RING_VA: u64 = 0x0000_0000_0E80_0000;
const CAP_SUB_EXEC_ENDPOINT: CapId = CapId(133);
const CAP_SUB_EXEC_QUOTA: CapId = CapId(134);
const MAX_SPAWN_ENV: usize = 32;

static SUB_EXEC_IN_USE: AtomicBool = AtomicBool::new(false);
static INITRD_LEN_CACHE: AtomicUsize = AtomicUsize::new(0);
static CHILD_QUOTA_CACHE: AtomicU64 = AtomicU64::new(0);

fn effective_child_quota(sys: &mut SystemRing, next_ud: &mut u64) -> u64 {
    let cached = CHILD_QUOTA_CACHE.load(Ordering::Acquire);
    if cached != 0 {
        return cached;
    }
    let bytes = match sys.submit_sync(sqe_sys_info(sys_info_query::CPUS_AND_FRAMES, bump_ud(next_ud))) {
        Ok(cqe) if cqe.result > 0 && cqe.aux64 > 0 => proportional_child_quota(cqe.aux64),
        _ => CHILD_DOMAIN_QUOTA_BYTES,
    };
    CHILD_QUOTA_CACHE.store(bytes, Ordering::Release);
    bytes
}

struct SubExecGuard;

impl Drop for SubExecGuard {
    fn drop(&mut self) {
        SUB_EXEC_IN_USE.store(false, Ordering::Release);
    }
}

fn cached_initrd_archive(sys: &mut SystemRing, next_ud: &mut u64) -> Option<TarArchive<'static>> {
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

fn find_initrd_elf(archive: TarArchive<'static>, name: &str) -> Option<&'static [u8]> {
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

pub(crate) struct ProcFsEntry {
    pub(crate) name: String,
    pub(crate) is_dir: bool,
    pub(crate) size: u64,
}

pub(crate) struct ProcFsStat {
    pub(crate) exists: bool,
    pub(crate) is_dir: bool,
    pub(crate) size: u64,
}

fn fs_list_dir_ext4(
    ext4: &mut Ext4Volume<VirtioBlkDriver>,
    sub: &str,
) -> Result<Vec<ProcFsEntry>, i64> {
    let raw = ext4.list_dir(sub)?;
    let mut entries = Vec::with_capacity(raw.len());
    for e in raw {
        if e.name == "." || e.name == ".." {
            continue;
        }
        let size = if e.is_dir {
            0
        } else {
            ext4.stat_ino(e.ino).map(|s| s.size).unwrap_or(0)
        };
        entries.push(ProcFsEntry {
            name: e.name,
            is_dir: e.is_dir,
            size,
        });
    }
    Ok(entries)
}

fn fs_list_dir_fat(
    drv: &mut VirtioBlkDriver,
    vol: &FatVolume,
    path: &str,
    include_ext4_mount: bool,
) -> Result<Vec<ProcFsEntry>, i64> {
    let mut entries = Vec::new();
    vol.list_dir(drv, path, |e| {
        entries.push(ProcFsEntry {
            name: String::from(e.name_str()),
            is_dir: e.is_dir,
            size: e.size as u64,
        });
    })?;
    if (path == "/" || path.is_empty())
        && include_ext4_mount
        && !entries.iter().any(|e| e.name == "ext4")
    {
        entries.push(ProcFsEntry {
            name: String::from("ext4"),
            is_dir: true,
            size: 0,
        });
    }
    Ok(entries)
}

fn fs_stat_ext4(ext4: &mut Ext4Volume<VirtioBlkDriver>, sub: &str) -> Result<ProcFsStat, i64> {
    match ext4.stat(sub) {
        Ok(st) => Ok(ProcFsStat {
            exists: true,
            is_dir: st.is_dir,
            size: st.size,
        }),
        Err(e) if e == errno::ERR_INVAL => Ok(ProcFsStat {
            exists: false,
            is_dir: false,
            size: 0,
        }),
        Err(e) => Err(e),
    }
}

fn fs_stat_fat(
    drv: &mut VirtioBlkDriver,
    vol: &FatVolume,
    path: &str,
) -> Result<ProcFsStat, i64> {
    match vol.stat(drv, path) {
        Ok(meta) => Ok(ProcFsStat {
            exists: true,
            is_dir: meta.is_dir,
            size: meta.size as u64,
        }),
        Err(e) if e == errno::ERR_INVAL => Ok(ProcFsStat {
            exists: false,
            is_dir: false,
            size: 0,
        }),
        Err(e) => Err(e),
    }
}

#[derive(Clone, Copy)]
pub(crate) struct EscrowGrantReq {
    pub(crate) tag: u32,
    pub(crate) src_cap: CapId,
    pub(crate) rights: u32,
    pub(crate) seq_token: u64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ProcRunResult {
    pub(crate) exit_code: i64,
    pub(crate) faulted: bool,
    pub(crate) timed_out: bool,
    pub(crate) used_proc_ipc: bool,
    pub(crate) domain_id: u32,
}

pub(crate) struct ProcStoreObj {
    pub(crate) id: u64,
    pub(crate) name: String,
    pub(crate) size: u64,
    pub(crate) sealed: bool,
    pub(crate) tags: Vec<(String, String)>,
}

pub(crate) struct ProcStoreSnap {
    pub(crate) id: u64,
    pub(crate) name: String,
    pub(crate) object_count: u64,
}

fn store_query_objects(
    store: &CairnStore<VirtioBlkDriver>,
    filter: Option<&str>,
) -> Vec<ProcStoreObj> {
    let mut kv_filters: Vec<(&str, &str)> = Vec::new();
    let mut bare_keys: Vec<&str> = Vec::new();
    if let Some(raw) = filter {
        for tok in raw.split_whitespace() {
            if let Some((k, v)) = tok.split_once('=') {
                if !k.is_empty() {
                    kv_filters.push((k, v));
                }
            } else if !tok.is_empty() {
                bare_keys.push(tok);
            }
        }
    }
    store
        .query(&kv_filters)
        .into_iter()
        .filter(|m| {
            bare_keys.iter().all(|bk| {
                m.name() == Some(*bk) || m.tags.iter().any(|t| t.key == *bk)
            })
        })
        .map(|m| {
            let name = m
                .name()
                .map(String::from)
                .unwrap_or_else(|| format!("#{}", m.id));
            let tags = m.tags.into_iter().map(|t| (t.key, t.val)).collect();
            ProcStoreObj {
                id: m.id,
                name,
                size: m.size,
                sealed: m.sealed,
                tags,
            }
        })
        .collect()
}

fn store_tag_object(
    store: &mut CairnStore<VirtioBlkDriver>,
    name: &str,
    key: &str,
    value: Option<&str>,
) -> Result<(), i64> {
    let id = store.find_by_name(name).ok_or(errno::ERR_INVAL)?.id;
    match value {
        Some(v) => store.add_tag(id, key, v),
        None => {
            let meta = store.meta(id)?;
            let vals: Vec<String> = meta
                .tags
                .iter()
                .filter(|t| t.key == key)
                .map(|t| t.val.clone())
                .collect();
            for v in vals {
                store.remove_tag(id, key, &v)?;
            }
            Ok(())
        }
    }
}

pub(crate) trait ProcIo {
    fn write_stdout(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        bytes: &[u8],
    ) -> Result<usize, i64>;
    fn read_stdin(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        out: &mut [u8],
    ) -> Result<usize, i64>;
    fn store_get(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
    ) -> Result<Vec<u8>, i64>;
    fn store_put(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
        data: &[u8],
    ) -> Result<(), i64>;
    fn store_query(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _filter: Option<&str>,
    ) -> Result<Vec<ProcStoreObj>, i64> {
        Err(errno::ERR_NOSYS)
    }
    fn store_tag(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _name: &str,
        _key: &str,
        _value: Option<&str>,
    ) -> Result<(), i64> {
        Err(errno::ERR_NOSYS)
    }
    fn store_seal(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _name: &str,
    ) -> Result<(), i64> {
        Err(errno::ERR_NOSYS)
    }
    fn store_delete(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _name: &str,
    ) -> Result<(), i64> {
        Err(errno::ERR_NOSYS)
    }
    fn store_snap_create(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _label: &str,
    ) -> Result<u64, i64> {
        Err(errno::ERR_NOSYS)
    }
    fn store_snap_list(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
    ) -> Result<Vec<ProcStoreSnap>, i64> {
        Err(errno::ERR_NOSYS)
    }
    fn store_rollback(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _label: &str,
    ) -> Result<(), i64> {
        Err(errno::ERR_NOSYS)
    }
    fn fs_read(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
        max_len: usize,
    ) -> Result<Vec<u8>, i64>;
    fn fs_write(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
        data: &[u8],
    ) -> Result<(), i64>;
    fn fs_list_dir(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _path: &str,
    ) -> Result<Vec<ProcFsEntry>, i64> {
        Err(errno::ERR_NOSYS)
    }
    fn fs_mkdir(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _path: &str,
    ) -> Result<(), i64> {
        Err(errno::ERR_NOSYS)
    }
    fn fs_remove(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _path: &str,
    ) -> Result<(), i64> {
        Err(errno::ERR_NOSYS)
    }
    fn fs_stat(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _path: &str,
    ) -> Result<ProcFsStat, i64> {
        Err(errno::ERR_NOSYS)
    }
    fn proc_spawn(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _name: &str,
        _args: &[String],
        _env: &[(String, String)],
    ) -> Result<(i32, Vec<u8>), i64> {
        Err(errno::ERR_NOSYS)
    }

    fn list_domains(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
    ) -> Result<Vec<cairn_svc::proc::ProcDomainRecord>, i64> {
        Err(errno::ERR_NOSYS)
    }

    fn revoke_domain(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _cap_id: CapId,
    ) -> Result<u64, i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_dns_resolve(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _hostname: &str,
    ) -> Result<[u8; 4], i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_tcp_connect(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _ip: [u8; 4],
        _port: u16,
    ) -> Result<u32, i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_tcp_listen(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _port: u16,
    ) -> Result<(), i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_tcp_accept(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _port: u16,
        _max_polls: u32,
    ) -> Result<(u32, [u8; 4], u16), i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_tcp_send(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _conn_id: u32,
        _data: &[u8],
    ) -> Result<usize, i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_tcp_recv(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _conn_id: u32,
        _out: &mut [u8],
    ) -> Result<usize, i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_tcp_close(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _conn_id: u32,
    ) -> Result<(), i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_udp_send(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _dst_ip: [u8; 4],
        _dst_port: u16,
        _src_port: u16,
        _data: &[u8],
    ) -> Result<usize, i64> {
        Err(errno::ERR_NOSYS)
    }

    fn net_udp_recv(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _local_port: u16,
        _out: &mut [u8],
    ) -> Result<(usize, [u8; 4], u16), i64> {
        Err(errno::ERR_NOSYS)
    }
}

pub(crate) struct CaptureProcIo<'a> {
    pub(crate) capture_stdout: Option<&'a mut Vec<u8>>,
    pub(crate) console_slab: SlabView,
    pub(crate) store: Option<&'a mut CairnStore<VirtioBlkDriver>>,
    pub(crate) ext4: Option<&'a mut Ext4Volume<VirtioBlkDriver>>,
    pub(crate) fat: Option<&'a mut (VirtioBlkDriver, FatVolume)>,
}

impl ProcIo for CaptureProcIo<'_> {
    fn write_stdout(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        bytes: &[u8],
    ) -> Result<usize, i64> {
        if let Some(buf) = self.capture_stdout.as_mut() {
            buf.extend_from_slice(bytes);
            return Ok(bytes.len());
        }
        if let Ok(s) = core::str::from_utf8(bytes) {
            let mut console = Console::new(sys, self.console_slab, next_ud);
            let _ = console.write_str(s);
            console.flush();
        }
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

    fn store_get(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        name: &str,
    ) -> Result<Vec<u8>, i64> {
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        let meta = store.find_by_name(name).ok_or(errno::ERR_INVAL)?;
        let id = meta.id;
        store.read_all(id)
    }

    fn store_put(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        name: &str,
        data: &[u8],
    ) -> Result<(), i64> {
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.put_named(name, &[], data).map(|_| ())
    }

    fn store_query(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        filter: Option<&str>,
    ) -> Result<Vec<ProcStoreObj>, i64> {
        let store = self.store.as_ref().ok_or(errno::ERR_INVAL)?;
        Ok(store_query_objects(store, filter))
    }

    fn store_tag(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        name: &str,
        key: &str,
        value: Option<&str>,
    ) -> Result<(), i64> {
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store_tag_object(store, name, key, value)
    }

    fn store_seal(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        name: &str,
    ) -> Result<(), i64> {
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        let id = store.find_by_name(name).ok_or(errno::ERR_INVAL)?.id;
        store.seal(id)
    }

    fn store_delete(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        name: &str,
    ) -> Result<(), i64> {
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        let id = store.find_by_name(name).ok_or(errno::ERR_INVAL)?.id;
        store.delete(id)
    }

    fn store_snap_create(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        label: &str,
    ) -> Result<u64, i64> {
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.snapshot(label)
    }

    fn store_snap_list(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
    ) -> Result<Vec<ProcStoreSnap>, i64> {
        let store = self.store.as_ref().ok_or(errno::ERR_INVAL)?;
        Ok(store
            .list_snapshots()
            .into_iter()
            .map(|s| ProcStoreSnap {
                id: s.txg,
                name: s.name,
                object_count: s.object_count as u64,
            })
            .collect())
    }

    fn store_rollback(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        label: &str,
    ) -> Result<(), i64> {
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.rollback(label)
    }

    fn fs_read(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        path: &str,
        max_len: usize,
    ) -> Result<Vec<u8>, i64> {
        if let Some(sub) = strip_ext4_prefix(path) {
            let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
            let mut data = ext4.read_file(sub)?;
            if data.len() > max_len {
                data.truncate(max_len);
            }
            return Ok(data);
        }
        let (drv, vol) = self.fat.as_mut().ok_or(errno::ERR_INVAL)?;
        let meta = vol.stat(drv, path)?;
        if meta.is_dir {
            return Err(errno::ERR_INVAL);
        }
        let read_len = (meta.size as usize).min(max_len);
        let mut buf = vec![0u8; read_len];
        let n = vol.read_file(drv, path, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn fs_write(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        path: &str,
        data: &[u8],
    ) -> Result<(), i64> {
        let sub = strip_ext4_prefix(path).ok_or(errno::ERR_PERM)?;
        let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
        ext4.write_file(sub, data)
    }

    fn fs_list_dir(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        path: &str,
    ) -> Result<Vec<ProcFsEntry>, i64> {
        if let Some(sub) = strip_ext4_prefix(path) {
            let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
            return fs_list_dir_ext4(ext4, sub);
        }
        let has_ext4 = self.ext4.is_some();
        let (drv, vol) = self.fat.as_mut().ok_or(errno::ERR_INVAL)?;
        fs_list_dir_fat(drv, vol, path, has_ext4)
    }

    fn fs_mkdir(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        path: &str,
    ) -> Result<(), i64> {
        let sub = strip_ext4_prefix(path).ok_or(errno::ERR_PERM)?;
        let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
        ext4.mkdir(sub).map(|_| ())
    }

    fn fs_remove(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        path: &str,
    ) -> Result<(), i64> {
        let sub = strip_ext4_prefix(path).ok_or(errno::ERR_PERM)?;
        let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
        ext4.unlink(sub)
    }

    fn fs_stat(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        path: &str,
    ) -> Result<ProcFsStat, i64> {
        if let Some(sub) = strip_ext4_prefix(path) {
            let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
            return fs_stat_ext4(ext4, sub);
        }
        let (drv, vol) = self.fat.as_mut().ok_or(errno::ERR_INVAL)?;
        fs_stat_fat(drv, vol, path)
    }

    fn proc_spawn(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
        args: &[String],
        env: &[(String, String)],
    ) -> Result<(i32, Vec<u8>), i64> {
        spawn_nested_child(self, sys, next_ud, name, args, env)
    }
}

struct SubCaptureProcIo<'a, IO: ProcIo> {
    inner: &'a mut IO,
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
        sys: &mut SystemRing,
        next_ud: &mut u64,
        label: &str,
    ) -> Result<(), i64> {
        self.inner.store_rollback(sys, next_ud, label)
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

    fn proc_spawn(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _name: &str,
        _args: &[String],
        _env: &[(String, String)],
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
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.inner.net_tcp_recv(sys, next_ud, conn_id, out)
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
}

fn spawn_nested_child<IO: ProcIo>(
    io: &mut IO,
    sys: &mut SystemRing,
    next_ud: &mut u64,
    name: &str,
    args: &[String],
    env: &[(String, String)],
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

    let owned_elf: Vec<u8>;
    let elf_slice: &[u8] = if let Some(bytes) =
        cached_initrd_archive(sys, next_ud).and_then(|arch| find_initrd_elf(arch, name))
    {
        bytes
    } else {
        let stem = name.strip_suffix(".elf").unwrap_or(name);
        let with_ext = format!("{stem}.elf");
        if let Ok(b) = io.store_get(sys, next_ud, name) {
            owned_elf = b;
        } else if let Ok(b) = io.store_get(sys, next_ud, stem) {
            owned_elf = b;
        } else if let Ok(b) = io.store_get(sys, next_ud, &with_ext) {
            owned_elf = b;
        } else {
            return Err(errno::ERR_INVAL);
        }
        &owned_elf
    };

    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let prop_refs: Vec<LaunchProp<'_>> = env
        .iter()
        .map(|(k, v)| LaunchProp {
            key: k.as_str(),
            value: LaunchPropValue::Str(v.as_str()),
        })
        .collect();

    let mut captured = Vec::new();
    let mut sub_io = SubCaptureProcIo {
        inner: io,
        captured: &mut captured,
    };
    let res = run_proc_program_on_channel(
        sys,
        next_ud,
        elf_slice,
        &arg_refs,
        &prop_refs,
        &[],
        CAP_SUB_EXEC_QUOTA,
        TrustTier::User,
        false,
        SUB_EXEC_IPC_GROUP,
        SUB_EXEC_RING_VA,
        CAP_SUB_EXEC_ENDPOINT,
        &mut sub_io,
    )?;
    Ok((res.exit_code as i32, captured))
}

pub(crate) fn push_proc_cqe(peer: &mut RingConsumer, sys: &mut SystemRing, cqe: Cqe) {
    while peer.push_cqe(cqe).is_err() {
        peer.flush_cq();
        let _ = sys.yield_now();
    }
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
        EXEC_IPC_GROUP,
        EXEC_RING_VA,
        CAP_EXEC_ENDPOINT,
        io,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_proc_program_on_channel<IO: ProcIo>(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    elf_bytes: &[u8],
    args: &[&str],
    props: &[LaunchProp<'_>],
    escrow_reqs: &[EscrowGrantReq],
    quota_cap: CapId,
    tier: TrustTier,
    interactive: bool,
    ipc_group: u32,
    ring_va: u64,
    endpoint_cap: CapId,
    io: &mut IO,
) -> Result<ProcRunResult, i64> {
    let (mut peer_cons, mut slab, db_cap) = attach_consumer_ring(
        sys,
        next_ud,
        ipc_group,
        ring_va,
        endpoint_cap,
    )?;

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
            let _ = sys.submit_sync(Sqe {
                opcode: opcode::OP_CAP_CLOSE,
                cap_or_grant: endpoint_cap.raw(),
                user_data: bump_ud(next_ud),
                ..Sqe::default()
            });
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

    // Encode LaunchBlock (args, flags, grants) into shared BufferSlab slot 15.
    let launch_flags = if interactive {
        LAUNCH_FLAG_INTERACTIVE
    } else {
        0
    };
    let encode_res = match slab.slot_slice_mut(LAUNCH_SLAB_SLOT_IDX, 0, slab.slot_size()) {
        Some(dst) => encode_launch_block_with_props(dst, launch_flags, args, &staged_grants, props),
        None => Err(errno::ERR_INVAL),
    };
    if let Err(e) = encode_res {
        cleanup_ring_and_ep(sys, next_ud, db_cap, &staged_grants);
        return Err(e);
    }

    // Split dedicated child quota (scaled proportionally to system RAM) and spawn the child as IPC_PRODUCER.
    let child_quota_bytes = effective_child_quota(sys, next_ud);
    if let Err(e) = submit_checked(
        sys,
        sqe_quota_split(
            CapId::SELF_QUOTA,
            child_quota_bytes,
            quota_cap,
            bump_ud(next_ud),
        ),
    ) {
        cleanup_ring_and_ep(sys, next_ud, db_cap, &staged_grants);
        return Err(e);
    }

    let cfg = SpawnConfig {
        quota_cap,
        trust_tier: tier,
        ipc_group,
        role: spawn_role::IPC_PRODUCER,
        loader_scratch_va: DEFAULT_LOADER_SCRATCH_VA,
    };
    let (dom_cap, dom_id) = match spawn_elf_from_bytes(sys, elf_bytes, cfg, next_ud) {
        Ok(v) => v,
        Err(e) => {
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
    let mut timed_out = false;
    let mut used_proc_ipc = false;
    let mut idle_iters: usize = 0;
    let expected_slab_slot = slab.slab_slot();
    let expected_slab_gen = slab.slab_gen();

    let mut drain_peer_sq = |peer_cons: &mut RingConsumer,
                             slab: &mut SlabView,
                             sys: &mut SystemRing,
                             next_ud: &mut u64,
                             io: &mut IO,
                             exit_code: &mut i64,
                             used_proc_ipc: &mut bool|
     -> (bool, bool) {
        peer_cons.clear_notify_on_empty();
        let mut handled = false;
        let mut exited = false;

        while let Some(sqe) = peer_cons.pop_sqe() {
            handled = true;
            *used_proc_ipc = true;
            let reply = match sqe.opcode {
                proc_op::WRITE_STDOUT => {
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || slab
                            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .is_none()
                    {
                        Cqe::slab(
                            sqe.user_data,
                            errno::ERR_INVAL,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    } else if !inflight.acquire(sqe.slot_idx) {
                        Cqe::slab(
                            sqe.user_data,
                            errno::ERR_DUP_SLOT,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    } else {
                        let res = if sqe.len == 0 {
                            0
                        } else {
                            match slab.slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len) {
                                Some(src) => match io.write_stdout(sys, next_ud, src) {
                                    Ok(n) => n as i64,
                                    Err(e) => e,
                                },
                                None => errno::ERR_INVAL,
                            }
                        };
                        let _ = inflight.release(sqe.slot_idx);
                        Cqe::slab(
                            sqe.user_data,
                            res,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    }
                }

                proc_op::READ_STDIN => {
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || slab
                            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .is_none()
                    {
                        Cqe::slab(
                            sqe.user_data,
                            errno::ERR_INVAL,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    } else if !inflight.acquire(sqe.slot_idx) {
                        Cqe::slab(
                            sqe.user_data,
                            errno::ERR_DUP_SLOT,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    } else {
                        let res = if !interactive || sqe.len == 0 {
                            0
                        } else {
                            match slab.slot_slice_mut(sqe.slot_idx, sqe.slab_offset, sqe.len) {
                                Some(dst) => match io.read_stdin(sys, next_ud, dst) {
                                    Ok(n) => n as i64,
                                    Err(e) => e,
                                },
                                None => errno::ERR_INVAL,
                            }
                        };
                        let _ = inflight.release(sqe.slot_idx);
                        Cqe::slab(
                            sqe.user_data,
                            res,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    }
                }

                proc_op::STORE_GET | proc_op::FS_READ => {
                    let dst_slot = sqe.args[0] as u32;
                    let dst_max = sqe.args[1] as u32;
                    let byte_offset = sqe.args[2] as usize;
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || sqe.len == 0
                        || slab
                            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .is_none()
                        || slab.validate_range(dst_slot, 0, dst_max).is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(sqe.slot_idx) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else if dst_slot != sqe.slot_idx && !inflight.acquire(dst_slot) {
                        let _ = inflight.release(sqe.slot_idx);
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let key_opt = slab
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .and_then(|b| core::str::from_utf8(b).ok())
                            .map(String::from);
                        let cqe = match key_opt {
                            Some(key) => {
                                let read_res = if sqe.opcode == proc_op::STORE_GET {
                                    io.store_get(sys, next_ud, &key)
                                } else {
                                    let need = byte_offset.saturating_add(dst_max as usize);
                                    io.fs_read(sys, next_ud, &key, need)
                                };
                                match read_res {
                                    Ok(data) => {
                                        let slice = if byte_offset >= data.len() {
                                            &[][..]
                                        } else {
                                            &data[byte_offset..]
                                        };
                                        let copy_len = slice.len().min(dst_max as usize);
                                        let ok = if copy_len == 0 {
                                            true
                                        } else {
                                            slab.write_from(dst_slot, 0, &slice[..copy_len])
                                        };
                                        if ok {
                                            Cqe::slab(
                                                sqe.user_data,
                                                copy_len as i64,
                                                0,
                                                sqe.slab_slot,
                                                sqe.slab_gen,
                                                dst_slot,
                                                0,
                                            )
                                        } else {
                                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                        }
                                    }
                                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                                }
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        };
                        if dst_slot != sqe.slot_idx {
                            let _ = inflight.release(dst_slot);
                        }
                        let _ = inflight.release(sqe.slot_idx);
                        cqe
                    }
                }

                proc_op::STORE_PUT | proc_op::FS_WRITE => {
                    let src_slot = sqe.args[0] as u32;
                    let payload_len = sqe.args[1] as u32;
                    let write_mode = sqe.args[2];
                    let append = (write_mode & 1) != 0;
                    let at_offset = (write_mode & 2) != 0;
                    let byte_offset = sqe.args[3] as usize;
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || sqe.len == 0
                        || slab
                            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .is_none()
                        || slab.validate_range(src_slot, 0, payload_len).is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(sqe.slot_idx) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else if src_slot != sqe.slot_idx && !inflight.acquire(src_slot) {
                        let _ = inflight.release(sqe.slot_idx);
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let key_opt = slab
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .and_then(|b| core::str::from_utf8(b).ok())
                            .map(String::from);
                        let payload_opt = if payload_len == 0 {
                            Some(Vec::new())
                        } else {
                            slab.slot_slice(src_slot, 0, payload_len).map(<[u8]>::to_vec)
                        };
                        let res = match (key_opt, payload_opt) {
                            (Some(key), Some(payload)) => {
                                let write_res = if sqe.opcode == proc_op::STORE_PUT {
                                    if append {
                                        let mut cur = io
                                            .store_get(sys, next_ud, &key)
                                            .unwrap_or_default();
                                        cur.extend_from_slice(&payload);
                                        io.store_put(sys, next_ud, &key, &cur)
                                    } else {
                                        io.store_put(sys, next_ud, &key, &payload)
                                    }
                                } else if at_offset {
                                    match byte_offset.checked_add(payload.len()) {
                                        None => Err(errno::ERR_OVERFLOW),
                                        Some(end) if end > 4 * 1024 * 1024 => {
                                            Err(errno::ERR_OVERFLOW)
                                        }
                                        Some(end) => {
                                            let mut cur = io
                                                .fs_read(sys, next_ud, &key, 4 * 1024 * 1024)
                                                .unwrap_or_default();
                                            if cur.len() < end {
                                                cur.resize(end, 0);
                                            }
                                            cur[byte_offset..end].copy_from_slice(&payload);
                                            io.fs_write(sys, next_ud, &key, &cur)
                                        }
                                    }
                                } else if append {
                                    let mut cur = io
                                        .fs_read(sys, next_ud, &key, 4 * 1024 * 1024)
                                        .unwrap_or_default();
                                    cur.extend_from_slice(&payload);
                                    io.fs_write(sys, next_ud, &key, &cur)
                                } else {
                                    io.fs_write(sys, next_ud, &key, &payload)
                                };
                                match write_res {
                                    Ok(()) => errno::OK,
                                    Err(e) => e,
                                }
                            }
                            _ => errno::ERR_INVAL,
                        };
                        if src_slot != sqe.slot_idx {
                            let _ = inflight.release(src_slot);
                        }
                        let _ = inflight.release(sqe.slot_idx);
                        Cqe::simple(sqe.user_data, res, 0)
                    }
                }

                proc_op::LIST_DOMAINS => {
                    let dst_slot = sqe.args[0] as u32;
                    let dst_max = (sqe.args[1] as usize).min(slab.slot_size() as usize);
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || slab.validate_range(dst_slot, 0, dst_max as u32).is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(dst_slot) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let reply = match io.list_domains(sys, next_ud) {
                            Ok(records) => {
                                let max_recs = dst_max / cairn_svc::proc::ProcDomainRecord::SIZE;
                                let count = records.len().min(max_recs);
                                let mut raw = [0u8; cairn_svc::proc::ProcDomainRecord::SIZE];
                                let mut ok = true;
                                for (i, rec) in records.iter().take(count).enumerate() {
                                    rec.write_bytes(&mut raw);
                                    let off = (i * cairn_svc::proc::ProcDomainRecord::SIZE) as u32;
                                    if !slab.write_from(dst_slot, off, &raw) {
                                        ok = false;
                                        break;
                                    }
                                }
                                if ok {
                                    let bytes = count * cairn_svc::proc::ProcDomainRecord::SIZE;
                                    Cqe::slab(
                                        sqe.user_data,
                                        bytes as i64,
                                        0,
                                        expected_slab_slot,
                                        expected_slab_gen,
                                        dst_slot,
                                        0,
                                    )
                                } else {
                                    Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                }
                            }
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        };
                        let _ = inflight.release(dst_slot);
                        reply
                    }
                }

                proc_op::REVOKE_DOMAIN => {
                    let target_cap = CapId(sqe.args[0] as u32);
                    match io.revoke_domain(sys, next_ud, target_cap) {
                        Ok(count) => Cqe::simple(sqe.user_data, count as i64, 0),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    }
                }

                proc_op::NET_DNS_RESOLVE => {
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || sqe.len == 0
                        || slab
                            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(sqe.slot_idx) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let host_opt = slab
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .and_then(|b| core::str::from_utf8(b).ok())
                            .map(String::from);
                        let reply = match host_opt {
                            Some(hostname) => match io.net_dns_resolve(sys, next_ud, &hostname) {
                                Ok(ip) => Cqe {
                                    user_data: sqe.user_data,
                                    result: errno::OK,
                                    flags: 0,
                                    aux32: u32::from_be_bytes(ip),
                                    aux64: 0,
                                },
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            },
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        };
                        let _ = inflight.release(sqe.slot_idx);
                        reply
                    }
                }

                proc_op::NET_TCP_CONNECT => {
                    let ip = (sqe.args[0] as u32).to_be_bytes();
                    let port = sqe.args[1] as u16;
                    match io.net_tcp_connect(sys, next_ud, ip, port) {
                        Ok(cid) => Cqe::simple(sqe.user_data, cid as i64, 0),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    }
                }

                proc_op::NET_TCP_LISTEN => {
                    let port = sqe.args[0] as u16;
                    match io.net_tcp_listen(sys, next_ud, port) {
                        Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    }
                }

                proc_op::NET_TCP_ACCEPT => {
                    let port = sqe.args[0] as u16;
                    let max_polls = sqe.args[1] as u32;
                    match io.net_tcp_accept(sys, next_ud, port, max_polls) {
                        Ok((cid, peer_ip, peer_port)) => Cqe {
                            user_data: sqe.user_data,
                            result: cid as i64,
                            flags: 0,
                            aux32: u32::from_be_bytes(peer_ip),
                            aux64: peer_port as u64,
                        },
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    }
                }

                proc_op::NET_TCP_SEND => {
                    let conn_id = sqe.args[0] as u32;
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || slab
                            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(sqe.slot_idx) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let data_opt = slab
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .map(<[u8]>::to_vec);
                        let reply = match data_opt {
                            Some(data) => match io.net_tcp_send(sys, next_ud, conn_id, &data) {
                                Ok(n) => Cqe::simple(sqe.user_data, n as i64, 0),
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            },
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        };
                        let _ = inflight.release(sqe.slot_idx);
                        reply
                    }
                }

                proc_op::NET_TCP_RECV => {
                    let dst_slot = sqe.args[0] as u32;
                    let dst_max = (sqe.args[1] as usize).min(slab.slot_size() as usize);
                    let conn_id = sqe.args[2] as u32;
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || slab.validate_range(dst_slot, 0, dst_max as u32).is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(dst_slot) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let mut tmp = vec![0u8; dst_max];
                        let reply = match io.net_tcp_recv(sys, next_ud, conn_id, &mut tmp) {
                            Ok(n) => {
                                let n = n.min(dst_max);
                                if n == 0 || slab.write_from(dst_slot, 0, &tmp[..n]) {
                                    Cqe::slab(
                                        sqe.user_data,
                                        n as i64,
                                        0,
                                        expected_slab_slot,
                                        expected_slab_gen,
                                        dst_slot,
                                        0,
                                    )
                                } else {
                                    Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                }
                            }
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        };
                        let _ = inflight.release(dst_slot);
                        reply
                    }
                }

                proc_op::NET_TCP_CLOSE => {
                    let conn_id = sqe.args[0] as u32;
                    match io.net_tcp_close(sys, next_ud, conn_id) {
                        Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                    }
                }

                proc_op::NET_UDP_SEND => {
                    let dst_ip = (sqe.args[0] as u32).to_be_bytes();
                    let dst_port = sqe.args[1] as u16;
                    let src_port = sqe.args[2] as u16;
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || slab
                            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(sqe.slot_idx) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let data_opt = slab
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .map(<[u8]>::to_vec);
                        let reply = match data_opt {
                            Some(data) => match io.net_udp_send(
                                sys, next_ud, dst_ip, dst_port, src_port, &data,
                            ) {
                                Ok(n) => Cqe::simple(sqe.user_data, n as i64, 0),
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            },
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        };
                        let _ = inflight.release(sqe.slot_idx);
                        reply
                    }
                }

                proc_op::NET_UDP_RECV => {
                    let dst_slot = sqe.args[0] as u32;
                    let dst_max = (sqe.args[1] as usize).min(slab.slot_size() as usize);
                    let local_port = sqe.args[2] as u16;
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || slab.validate_range(dst_slot, 0, dst_max as u32).is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(dst_slot) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let mut tmp = vec![0u8; dst_max];
                        let reply = match io.net_udp_recv(sys, next_ud, local_port, &mut tmp) {
                            Ok((n, src_ip, src_port)) => {
                                let n = n.min(dst_max);
                                if n == 0 || slab.write_from(dst_slot, 0, &tmp[..n]) {
                                    Cqe {
                                        user_data: sqe.user_data,
                                        result: n as i64,
                                        flags: cqe_flags::SLAB,
                                        aux32: u32::from_be_bytes(src_ip),
                                        aux64: src_port as u64,
                                    }
                                } else {
                                    Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                }
                            }
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        };
                        let _ = inflight.release(dst_slot);
                        reply
                    }
                }

                proc_op::STORE_QUERY => {
                    let dst_slot = sqe.args[0] as u32;
                    let dst_max = (sqe.args[1] as usize).min(slab.slot_size() as usize);
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || slab
                            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .is_none()
                        || slab.validate_range(dst_slot, 0, dst_max as u32).is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(sqe.slot_idx) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else if dst_slot != sqe.slot_idx && !inflight.acquire(dst_slot) {
                        let _ = inflight.release(sqe.slot_idx);
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let filter_opt = slab
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .and_then(decode_store_query_req)
                            .map(|opt| opt.map(String::from));
                        let reply = match filter_opt {
                            Some(filter) => match io.store_query(sys, next_ud, filter.as_deref()) {
                                Ok(objs) => {
                                    let mut out = vec![0u8; dst_max];
                                    let mut w = WireWriter::new(&mut out);
                                    if !w.write_u16(0) {
                                        Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0)
                                    } else {
                                        let mut written: u16 = 0;
                                        for obj in &objs {
                                            let tag_refs: Vec<(&str, &str)> = obj
                                                .tags
                                                .iter()
                                                .map(|(k, v)| (k.as_str(), v.as_str()))
                                                .collect();
                                            if !encode_store_obj_summary(
                                                &mut w,
                                                obj.id,
                                                &obj.name,
                                                obj.size,
                                                obj.sealed,
                                                &tag_refs,
                                            ) {
                                                break;
                                            }
                                            written = written.saturating_add(1);
                                        }
                                        let byte_len = w.finish();
                                        out[0..2].copy_from_slice(&written.to_le_bytes());
                                        if slab.write_from(dst_slot, 0, &out[..byte_len]) {
                                            Cqe::slab(
                                                sqe.user_data,
                                                byte_len as i64,
                                                0,
                                                expected_slab_slot,
                                                expected_slab_gen,
                                                dst_slot,
                                                0,
                                            )
                                        } else {
                                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                        }
                                    }
                                }
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            },
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        };
                        if dst_slot != sqe.slot_idx {
                            let _ = inflight.release(dst_slot);
                        }
                        let _ = inflight.release(sqe.slot_idx);
                        reply
                    }
                }

                proc_op::STORE_TAG => {
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || slab
                            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(sqe.slot_idx) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let parsed = slab
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .and_then(decode_store_tag_req)
                            .map(|(n, k, v)| {
                                (String::from(n), String::from(k), v.map(String::from))
                            });
                        let reply = match parsed {
                            Some((name, key, val)) => {
                                match io.store_tag(sys, next_ud, &name, &key, val.as_deref()) {
                                    Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                                }
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        };
                        let _ = inflight.release(sqe.slot_idx);
                        reply
                    }
                }

                proc_op::STORE_SEAL
                | proc_op::STORE_DELETE
                | proc_op::STORE_SNAP_CREATE
                | proc_op::STORE_ROLLBACK => {
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || slab
                            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(sqe.slot_idx) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let name_opt = slab
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .and_then(decode_store_name_req)
                            .map(String::from);
                        let reply = match name_opt {
                            Some(name) => match sqe.opcode {
                                proc_op::STORE_SEAL => match io.store_seal(sys, next_ud, &name) {
                                    Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                                },
                                proc_op::STORE_DELETE => {
                                    match io.store_delete(sys, next_ud, &name) {
                                        Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                                    }
                                }
                                proc_op::STORE_SNAP_CREATE => {
                                    match io.store_snap_create(sys, next_ud, &name) {
                                        Ok(snap_id) => Cqe::simple(sqe.user_data, snap_id as i64, 0),
                                        Err(e) => Cqe::simple(sqe.user_data, e, 0),
                                    }
                                }
                                _ => match io.store_rollback(sys, next_ud, &name) {
                                    Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                                },
                            },
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        };
                        let _ = inflight.release(sqe.slot_idx);
                        reply
                    }
                }

                proc_op::STORE_SNAP_LIST => {
                    let dst_slot = sqe.args[0] as u32;
                    let dst_max = (sqe.args[1] as usize).min(slab.slot_size() as usize);
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || slab.validate_range(dst_slot, 0, dst_max as u32).is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(dst_slot) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let reply = match io.store_snap_list(sys, next_ud) {
                            Ok(snaps) => {
                                let mut out = vec![0u8; dst_max];
                                let mut w = WireWriter::new(&mut out);
                                if !w.write_u16(0) {
                                    Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0)
                                } else {
                                    let mut written: u16 = 0;
                                    for s in &snaps {
                                        if !encode_store_snap_summary(
                                            &mut w,
                                            s.id,
                                            &s.name,
                                            s.object_count,
                                        ) {
                                            break;
                                        }
                                        written = written.saturating_add(1);
                                    }
                                    let byte_len = w.finish();
                                    out[0..2].copy_from_slice(&written.to_le_bytes());
                                    if slab.write_from(dst_slot, 0, &out[..byte_len]) {
                                        Cqe::slab(
                                            sqe.user_data,
                                            byte_len as i64,
                                            0,
                                            expected_slab_slot,
                                            expected_slab_gen,
                                            dst_slot,
                                            0,
                                        )
                                    } else {
                                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                    }
                                }
                            }
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        };
                        let _ = inflight.release(dst_slot);
                        reply
                    }
                }

                proc_op::FS_LIST_DIR => {
                    let dst_slot = sqe.args[0] as u32;
                    let dst_max = (sqe.args[1] as usize).min(slab.slot_size() as usize);
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || slab
                            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .is_none()
                        || slab.validate_range(dst_slot, 0, dst_max as u32).is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(sqe.slot_idx) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else if dst_slot != sqe.slot_idx && !inflight.acquire(dst_slot) {
                        let _ = inflight.release(sqe.slot_idx);
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let path_opt = slab
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .and_then(decode_fs_path_req)
                            .map(String::from);
                        let reply = match path_opt {
                            Some(path) => match io.fs_list_dir(sys, next_ud, &path) {
                                Ok(entries) => {
                                    let mut out = vec![0u8; dst_max];
                                    let mut w = WireWriter::new(&mut out);
                                    if !w.write_u16(0) {
                                        Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0)
                                    } else {
                                        let mut written: u16 = 0;
                                        for e in &entries {
                                            if !encode_fs_dir_entry(&mut w, &e.name, e.is_dir, e.size) {
                                                break;
                                            }
                                            written = written.saturating_add(1);
                                        }
                                        let byte_len = w.finish();
                                        out[0..2].copy_from_slice(&written.to_le_bytes());
                                        if slab.write_from(dst_slot, 0, &out[..byte_len]) {
                                            Cqe::slab(
                                                sqe.user_data,
                                                byte_len as i64,
                                                0,
                                                expected_slab_slot,
                                                expected_slab_gen,
                                                dst_slot,
                                                0,
                                            )
                                        } else {
                                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                        }
                                    }
                                }
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            },
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        };
                        if dst_slot != sqe.slot_idx {
                            let _ = inflight.release(dst_slot);
                        }
                        let _ = inflight.release(sqe.slot_idx);
                        reply
                    }
                }

                proc_op::FS_MKDIR | proc_op::FS_REMOVE => {
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || slab
                            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(sqe.slot_idx) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let path_opt = slab
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .and_then(decode_fs_path_req)
                            .map(String::from);
                        let reply = match path_opt {
                            Some(path) => {
                                let res = if sqe.opcode == proc_op::FS_MKDIR {
                                    io.fs_mkdir(sys, next_ud, &path)
                                } else {
                                    io.fs_remove(sys, next_ud, &path)
                                };
                                match res {
                                    Ok(()) => Cqe::simple(sqe.user_data, errno::OK, 0),
                                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                                }
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        };
                        let _ = inflight.release(sqe.slot_idx);
                        reply
                    }
                }

                proc_op::FS_STAT => {
                    let dst_slot = sqe.args[0] as u32;
                    let dst_max = (sqe.args[1] as usize).min(slab.slot_size() as usize);
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || dst_max < FS_STAT_WIRE_LEN
                        || slab
                            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .is_none()
                        || slab.validate_range(dst_slot, 0, dst_max as u32).is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(sqe.slot_idx) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else if dst_slot != sqe.slot_idx && !inflight.acquire(dst_slot) {
                        let _ = inflight.release(sqe.slot_idx);
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let path_opt = slab
                            .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .and_then(decode_fs_path_req)
                            .map(String::from);
                        let reply = match path_opt {
                            Some(path) => match io.fs_stat(sys, next_ud, &path) {
                                Ok(st) => {
                                    let mut raw = [0u8; FS_STAT_WIRE_LEN];
                                    let wire = FsStatSummary {
                                        exists: st.exists,
                                        is_dir: st.is_dir,
                                        size: st.size,
                                    };
                                    match encode_fs_stat_resp(&mut raw, wire) {
                                        Some(n) if slab.write_from(dst_slot, 0, &raw[..n]) => {
                                            Cqe::slab(
                                                sqe.user_data,
                                                n as i64,
                                                0,
                                                expected_slab_slot,
                                                expected_slab_gen,
                                                dst_slot,
                                                0,
                                            )
                                        }
                                        _ => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                                    }
                                }
                                Err(e) => Cqe::simple(sqe.user_data, e, 0),
                            },
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        };
                        if dst_slot != sqe.slot_idx {
                            let _ = inflight.release(dst_slot);
                        }
                        let _ = inflight.release(sqe.slot_idx);
                        reply
                    }
                }

                proc_op::PROC_SPAWN => {
                    let dst_slot = sqe.args[0] as u32;
                    let dst_max = (sqe.args[1] as usize).min(slab.slot_size() as usize);
                    if sqe.slab_slot != expected_slab_slot
                        || sqe.slab_gen != expected_slab_gen
                        || slab
                            .validate_range(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .is_none()
                        || slab.validate_range(dst_slot, 0, dst_max as u32).is_none()
                    {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    } else if !inflight.acquire(sqe.slot_idx) {
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else if dst_slot != sqe.slot_idx && !inflight.acquire(dst_slot) {
                        let _ = inflight.release(sqe.slot_idx);
                        Cqe::simple(sqe.user_data, errno::ERR_DUP_SLOT, 0)
                    } else {
                        let parsed = slab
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
                        let reply = match parsed {
                            Some((name, arg_list, env_list)) => {
                                match io.proc_spawn(sys, next_ud, &name, &arg_list, &env_list) {
                                    Ok((code, stdout)) => {
                                        let copy_len = stdout.len().min(dst_max);
                                        if copy_len == 0
                                            || slab.write_from(dst_slot, 0, &stdout[..copy_len])
                                        {
                                            Cqe::slab(
                                                sqe.user_data,
                                                copy_len as i64,
                                                0,
                                                expected_slab_slot,
                                                expected_slab_gen,
                                                dst_slot,
                                                code as u32,
                                            )
                                        } else {
                                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                                        }
                                    }
                                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                                }
                            }
                            None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                        };
                        if dst_slot != sqe.slot_idx {
                            let _ = inflight.release(dst_slot);
                        }
                        let _ = inflight.release(sqe.slot_idx);
                        reply
                    }
                }

                proc_op::EXIT => {
                    *exit_code = sqe.args[0] as i64;
                    exited = true;
                    Cqe::simple(sqe.user_data, errno::OK, 0)
                }

                _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
            };

            push_proc_cqe(peer_cons, sys, reply);
            if exited {
                break;
            }
        }

        if handled {
            peer_cons.commit_sq();
            peer_cons.flush_cq();
            if db_cap != CapId::INVALID {
                let db_ud = bump_ud(next_ud);
                if sys.push_doorbell_ring(db_cap, db_ud).is_ok() {
                    let _ = sys.submit();
                    let _ = sys.drain_cq(|_| {});
                }
            }
        }

        (handled, exited)
    };

    loop {
        let (handled, exited) = drain_peer_sq(
            &mut peer_cons,
            &mut slab,
            sys,
            next_ud,
            io,
            &mut exit_code,
            &mut used_proc_ipc,
        );
        if exited {
            break;
        }
        if handled {
            idle_iters = 0;
            continue;
        }

        idle_iters += 1;
        let _ = sys.drain_cq(|_| {});

        // Periodically inspect the child domain so interactive TUIs stay snappy while
        // still detecting faults, clean exits, and legacy marker ELFs (e.g. smp-probe).
        if (idle_iters & 15) == 0 {
            if let Ok(info) = submit_checked(sys, sqe_inspect_domain(dom_cap, bump_ud(next_ud))) {
                let mut done = false;
                if info.result == domain_state::FAULTED {
                    exit_code = -1;
                    faulted = true;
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
                    let _ = drain_peer_sq(
                        &mut peer_cons,
                        &mut slab,
                        sys,
                        next_ud,
                        io,
                        &mut exit_code,
                        &mut used_proc_ipc,
                    );
                    break;
                }
            }
        }

        if !interactive && idle_iters >= MAX_IPC_POLL_ITERS {
            exit_code = -2;
            timed_out = true;
            break;
        }

        let _ = sys.yield_now();
    }

    // Clean teardown: revoke child domain, doorbell, close endpoint, revoke quota, unmap ring.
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
    let _ = sys.submit_sync(Sqe {
        opcode: opcode::OP_CAP_CLOSE,
        cap_or_grant: endpoint_cap.raw(),
        user_data: bump_ud(next_ud),
        ..Sqe::default()
    });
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
    })
}

pub(crate) struct ShellProcIo<'a> {
    pub(crate) slab: SlabView,
    pub(crate) tty: &'a mut Option<(TtyServiceClient, CapId, CapId)>,
    pub(crate) rx_buf: &'a mut [u8; 64],
    pub(crate) rx_head: &'a mut usize,
    pub(crate) rx_len: &'a mut usize,
    pub(crate) blk: &'a mut Option<(VirtioBlkDriver, FatVolume)>,
    pub(crate) ext4: &'a mut Option<Ext4Volume<VirtioBlkDriver>>,
    pub(crate) store: &'a mut Option<CairnStore<VirtioBlkDriver>>,
    pub(crate) store_svc: &'a mut Option<(StoreServiceClient, CapId, CapId)>,
    pub(crate) net: &'a mut Option<NetStack<VirtioNetDriver>>,
    pub(crate) net_svc: &'a mut Option<(NetServiceClient, CapId, CapId)>,
    pub(crate) tracked: &'a mut Vec<TrackedDomain>,
    pub(crate) allow_sys_ops: bool,
    pub(crate) capture_stdout: Option<&'a mut String>,
}

impl ProcIo for ShellProcIo<'_> {
    fn write_stdout(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        bytes: &[u8],
    ) -> Result<usize, i64> {
        if bytes.is_empty() {
            return Ok(0);
        }
        if let Some(buf) = self.capture_stdout.as_mut() {
            buf.push_str(&String::from_utf8_lossy(bytes));
            return Ok(bytes.len());
        }
        if let Some((tty, _, _)) = self.tty.as_mut() {
            if let Ok(n) = tty.write(sys, bytes) {
                return Ok(n);
            }
        }
        if let Ok(s) = core::str::from_utf8(bytes) {
            let mut console = Console::new(sys, self.slab, next_ud);
            let _ = console.write_str(s);
            console.flush();
        }
        Ok(bytes.len())
    }

    fn read_stdin(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut copied = 0usize;
        while copied < out.len() && *self.rx_head < *self.rx_len {
            out[copied] = self.rx_buf[*self.rx_head];
            *self.rx_head += 1;
            copied += 1;
        }
        if copied >= out.len() {
            return Ok(copied);
        }

        if let Some((tty, _, _)) = self.tty.as_mut() {
            if let Ok(n) = tty.read(sys, &mut out[copied..]) {
                return Ok(copied + n);
            }
        }

        match submit_checked(sys, sqe_console_read_inline(bump_ud(next_ud))) {
            Ok(cqe) if cqe.result > 0 => {
                let count = (cqe.result as usize).min(8);
                let raw = cqe.aux64.to_le_bytes();
                let take = count.min(out.len() - copied);
                out[copied..copied + take].copy_from_slice(&raw[..take]);
                copied += take;
                let rem = count - take;
                if rem > 0 {
                    self.rx_buf[..rem].copy_from_slice(&raw[take..count]);
                    *self.rx_head = 0;
                    *self.rx_len = rem;
                }
            }
            _ => {}
        }
        Ok(copied)
    }

    fn store_get(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
    ) -> Result<Vec<u8>, i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let mut buf = vec![0u8; 4096];
            let n = svc.get(sys, name, &mut buf)?;
            buf.truncate(n);
            return Ok(buf);
        }
        ensure_store_opt(self.store, sys, next_ud)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        let meta = store.find_by_name(name).ok_or(errno::ERR_INVAL)?;
        let id = meta.id;
        store.read_all(id)
    }

    fn store_put(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
        data: &[u8],
    ) -> Result<(), i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            return svc.put(sys, name, &[], data).map(|_| ());
        }
        ensure_store_opt(self.store, sys, next_ud)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.put_named(name, &[], data).map(|_| ())
    }

    fn store_query(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        filter: Option<&str>,
    ) -> Result<Vec<ProcStoreObj>, i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let mut kv_filters: Vec<(&str, &str)> = Vec::new();
            let mut bare_keys: Vec<&str> = Vec::new();
            if let Some(raw) = filter {
                for tok in raw.split_whitespace() {
                    if let Some((k, v)) = tok.split_once('=') {
                        if !k.is_empty() {
                            kv_filters.push((k, v));
                        }
                    } else if !tok.is_empty() {
                        bare_keys.push(tok);
                    }
                }
            }
            let mut buf = vec![0u8; 4096];
            let len = svc.query_raw(sys, &kv_filters, &mut buf)?;
            let mut r = WireReader::new(&buf[..len]);
            let count = r.read_u16().ok_or(errno::ERR_INVAL)?;
            let mut out = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let hdr = decode_obj_record_header(&mut r).ok_or(errno::ERR_INVAL)?;
                let mut tags = Vec::with_capacity(hdr.tag_count as usize);
                for _ in 0..hdr.tag_count {
                    let (k, v) = decode_kv_pair(&mut r).ok_or(errno::ERR_INVAL)?;
                    tags.push((String::from(k), String::from(v)));
                }
                let matches_bare = bare_keys.iter().all(|bk| {
                    hdr.name == *bk || tags.iter().any(|(k, _)| k.as_str() == *bk)
                });
                if matches_bare {
                    out.push(ProcStoreObj {
                        id: hdr.id,
                        name: String::from(hdr.name),
                        size: hdr.size,
                        sealed: hdr.sealed,
                        tags,
                    });
                }
            }
            return Ok(out);
        }
        ensure_store_opt(self.store, sys, next_ud)?;
        let store = self.store.as_ref().ok_or(errno::ERR_INVAL)?;
        Ok(store_query_objects(store, filter))
    }

    fn store_tag(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
        key: &str,
        value: Option<&str>,
    ) -> Result<(), i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let mut resp = [0u8; 512];
            return match value {
                Some(v) => svc.tag_edit_raw(sys, name, &[(key, v)], &[], &mut resp).map(|_| ()),
                None => {
                    let mut qbuf = vec![0u8; 4096];
                    let qlen = svc.query_raw(sys, &[("name", name)], &mut qbuf)?;
                    let mut r = WireReader::new(&qbuf[..qlen]);
                    let count = r.read_u16().ok_or(errno::ERR_INVAL)?;
                    let mut to_remove: Vec<String> = Vec::new();
                    let mut found = false;
                    for _ in 0..count {
                        let hdr = decode_obj_record_header(&mut r).ok_or(errno::ERR_INVAL)?;
                        let is_match = hdr.name == name;
                        for _ in 0..hdr.tag_count {
                            let (k, v) = decode_kv_pair(&mut r).ok_or(errno::ERR_INVAL)?;
                            if is_match && k == key {
                                to_remove.push(String::from(v));
                            }
                        }
                        if is_match {
                            found = true;
                            break;
                        }
                    }
                    if !found {
                        return Err(errno::ERR_INVAL);
                    }
                    let rem_refs: Vec<(&str, &str)> = to_remove
                        .iter()
                        .map(|v| (key, v.as_str()))
                        .collect();
                    svc.tag_edit_raw(sys, name, &[], &rem_refs, &mut resp)
                        .map(|_| ())
                }
            };
        }
        ensure_store_opt(self.store, sys, next_ud)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store_tag_object(store, name, key, value)
    }

    fn store_seal(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
    ) -> Result<(), i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            return svc.seal(sys, name);
        }
        ensure_store_opt(self.store, sys, next_ud)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        let id = store.find_by_name(name).ok_or(errno::ERR_INVAL)?.id;
        store.seal(id)
    }

    fn store_delete(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
    ) -> Result<(), i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            return svc.delete(sys, name);
        }
        ensure_store_opt(self.store, sys, next_ud)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        let id = store.find_by_name(name).ok_or(errno::ERR_INVAL)?.id;
        store.delete(id)
    }

    fn store_snap_create(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        label: &str,
    ) -> Result<u64, i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            return svc.snap_create(sys, label);
        }
        ensure_store_opt(self.store, sys, next_ud)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.snapshot(label)
    }

    fn store_snap_list(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
    ) -> Result<Vec<ProcStoreSnap>, i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let mut buf = vec![0u8; 4096];
            let len = svc.snap_list_raw(sys, &mut buf)?;
            let mut r = WireReader::new(&buf[..len]);
            let count = r.read_u16().ok_or(errno::ERR_INVAL)?;
            let mut out = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let s = decode_snap_record(&mut r).ok_or(errno::ERR_INVAL)?;
                out.push(ProcStoreSnap {
                    id: s.txg,
                    name: String::from(s.name),
                    object_count: s.object_count as u64,
                });
            }
            return Ok(out);
        }
        ensure_store_opt(self.store, sys, next_ud)?;
        let store = self.store.as_ref().ok_or(errno::ERR_INVAL)?;
        Ok(store
            .list_snapshots()
            .into_iter()
            .map(|s| ProcStoreSnap {
                id: s.txg,
                name: s.name,
                object_count: s.object_count as u64,
            })
            .collect())
    }

    fn store_rollback(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        label: &str,
    ) -> Result<(), i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            return svc.rollback(sys, label);
        }
        ensure_store_opt(self.store, sys, next_ud)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.rollback(label)
    }

    fn fs_read(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
        max_len: usize,
    ) -> Result<Vec<u8>, i64> {
        if let Some(sub) = strip_ext4_prefix(path) {
            ensure_ext4_opt(self.ext4, sys, next_ud)?;
            let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
            let mut data = ext4.read_file(sub)?;
            if data.len() > max_len {
                data.truncate(max_len);
            }
            return Ok(data);
        }
        ensure_blk_opt(self.blk, sys, next_ud)?;
        let (drv, vol) = self.blk.as_mut().ok_or(errno::ERR_INVAL)?;
        let meta = vol.stat(drv, path)?;
        if meta.is_dir {
            return Err(errno::ERR_INVAL);
        }
        let read_len = (meta.size as usize).min(max_len);
        let mut buf = vec![0u8; read_len];
        let n = vol.read_file(drv, path, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn fs_write(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
        data: &[u8],
    ) -> Result<(), i64> {
        let sub = strip_ext4_prefix(path).ok_or(errno::ERR_PERM)?;
        ensure_ext4_opt(self.ext4, sys, next_ud)?;
        let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
        ext4.write_file(sub, data)
    }

    fn fs_list_dir(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
    ) -> Result<Vec<ProcFsEntry>, i64> {
        if let Some(sub) = strip_ext4_prefix(path) {
            ensure_ext4_opt(self.ext4, sys, next_ud)?;
            let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
            return fs_list_dir_ext4(ext4, sub);
        }
        ensure_blk_opt(self.blk, sys, next_ud)?;
        let has_ext4 = self.ext4.is_some();
        let (drv, vol) = self.blk.as_mut().ok_or(errno::ERR_INVAL)?;
        fs_list_dir_fat(drv, vol, path, has_ext4)
    }

    fn fs_mkdir(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
    ) -> Result<(), i64> {
        let sub = strip_ext4_prefix(path).ok_or(errno::ERR_PERM)?;
        ensure_ext4_opt(self.ext4, sys, next_ud)?;
        let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
        ext4.mkdir(sub).map(|_| ())
    }

    fn fs_remove(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
    ) -> Result<(), i64> {
        let sub = strip_ext4_prefix(path).ok_or(errno::ERR_PERM)?;
        ensure_ext4_opt(self.ext4, sys, next_ud)?;
        let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
        ext4.unlink(sub)
    }

    fn fs_stat(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        path: &str,
    ) -> Result<ProcFsStat, i64> {
        if let Some(sub) = strip_ext4_prefix(path) {
            ensure_ext4_opt(self.ext4, sys, next_ud)?;
            let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
            return fs_stat_ext4(ext4, sub);
        }
        ensure_blk_opt(self.blk, sys, next_ud)?;
        let (drv, vol) = self.blk.as_mut().ok_or(errno::ERR_INVAL)?;
        fs_stat_fat(drv, vol, path)
    }

    fn proc_spawn(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        name: &str,
        args: &[String],
        env: &[(String, String)],
    ) -> Result<(i32, Vec<u8>), i64> {
        spawn_nested_child(self, sys, next_ud, name, args, env)
    }

    fn list_domains(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
    ) -> Result<Vec<cairn_svc::proc::ProcDomainRecord>, i64> {
        if !self.allow_sys_ops {
            return Err(errno::ERR_PERM);
        }
        let mut out = Vec::with_capacity(self.tracked.len());
        for d in self.tracked.iter() {
            let state = match submit_checked(sys, sqe_inspect_domain(d.cap_id, bump_ud(next_ud))) {
                Ok(cqe) => cqe.result,
                Err(_) => domain_state::EXITED,
            };
            let mut ring_enters = 0u64;
            let mut sqes_processed = 0u64;
            let mut faults_inline = 0u64;
            let mut faults_pager = 0u64;
            let mut quota_used = 0u64;
            let mut quota_limit = 0u64;
            let mut tap_active = false;
            if submit_checked(
                sys,
                sqe_telemetry_map(d.cap_id, SHELL_TELEMETRY_SCRATCH_VA, bump_ud(next_ud)),
            )
            .is_ok()
            {
                let telem = unsafe { &*(SHELL_TELEMETRY_SCRATCH_VA as *const DomainTelemetry) };
                ring_enters = telem.ring_enters.load(Ordering::Acquire);
                sqes_processed = telem.sqes_processed.load(Ordering::Acquire);
                faults_inline = telem.page_faults_inline.load(Ordering::Acquire);
                faults_pager = telem.page_faults_pager.load(Ordering::Acquire);
                quota_used = telem.quota_used_bytes.load(Ordering::Acquire);
                quota_limit = telem.quota_limit_bytes.load(Ordering::Acquire);
                tap_active = telem.tap_active.load(Ordering::Acquire) != 0;
                let _ = submit_checked(
                    sys,
                    cairn_std::elf::sqe_mem_unmap(
                        CapId::SELF_DOMAIN,
                        SHELL_TELEMETRY_SCRATCH_VA,
                        PAGE_SIZE as u64,
                        bump_ud(next_ud),
                    ),
                );
            }
            let tier_u8 = d.trust_tier as u8;
            let mut rec = cairn_svc::proc::ProcDomainRecord {
                cap_id: d.cap_id.raw(),
                domain_id: d.domain_id,
                trust_tier: tier_u8,
                state: state.clamp(0, 255) as u8,
                tap_active: u8::from(tap_active),
                alias_len: 0,
                _pad: 0,
                ring_enters,
                sqes_processed,
                faults_inline,
                faults_pager,
                quota_used,
                quota_limit,
                alias: [0u8; 32],
            };
            rec.set_alias(&d.alias);
            out.push(rec);
        }
        Ok(out)
    }

    fn revoke_domain(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        cap_id: CapId,
    ) -> Result<u64, i64> {
        if !self.allow_sys_ops || cap_id == CapId::SELF_DOMAIN {
            return Err(errno::ERR_PERM);
        }
        let cqe = submit_checked(
            sys,
            sqe_cap_revoke(cap_id, sqe_flags::FORCE_CASCADE, bump_ud(next_ud)),
        )?;
        self.tracked.retain(|d| d.cap_id != cap_id);
        Ok(cqe.result.max(0) as u64)
    }

    fn net_dns_resolve(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        hostname: &str,
    ) -> Result<[u8; 4], i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            return svc.dns_resolve(sys, hostname, None);
        }
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        let ip = stack.dns_resolve(Ipv4Addr::QEMU_DNS, hostname, 200_000, || {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        })?;
        Ok(ip.octets())
    }

    fn net_tcp_connect(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        ip: [u8; 4],
        port: u16,
    ) -> Result<u32, i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            return svc.tcp_connect(sys, ip, port, 200_000);
        }
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        let cid = stack.tcp_connect(Ipv4Addr(ip), port, 200_000, || {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        })?;
        Ok(cid as u32)
    }

    fn net_tcp_listen(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        port: u16,
    ) -> Result<(), i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            return svc.tcp_listen(sys, port);
        }
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        stack.tcp_listen(port);
        Ok(())
    }

    fn net_tcp_accept(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        port: u16,
        max_polls: u32,
    ) -> Result<(u32, [u8; 4], u16), i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            let polls = max_polls.clamp(1, 200_000);
            return match svc.tcp_accept(sys, port, polls)? {
                Some(acc) => Ok((acc.conn_id, acc.peer_ip, acc.peer_port)),
                None => Err(errno::ERR_AGAIN),
            };
        }
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        let polls = (max_polls as usize).clamp(1, 200_000);
        for _ in 0..polls {
            let _ = stack.poll_once();
            if let Some(cid) = stack.tcp_accept(port) {
                let (peer_ip, peer_port) = stack
                    .tcp_peer_addr(cid)
                    .unwrap_or((Ipv4Addr::UNSPECIFIED, 0));
                return Ok((cid as u32, peer_ip.octets(), peer_port));
            }
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        }
        Err(errno::ERR_AGAIN)
    }

    fn net_tcp_send(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        conn_id: u32,
        data: &[u8],
    ) -> Result<usize, i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            return svc.tcp_send(sys, conn_id, data);
        }
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        stack.tcp_send(conn_id as usize, data)
    }

    fn net_tcp_recv(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        conn_id: u32,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            return svc.tcp_recv(sys, conn_id, 200_000, out);
        }
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        stack.tcp_recv_into(conn_id as usize, out, 200_000, || {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        })
    }

    fn net_tcp_close(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        conn_id: u32,
    ) -> Result<(), i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            return svc.tcp_close(sys, conn_id);
        }
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        stack.tcp_close(conn_id as usize)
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
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            return svc.udp_send(sys, dst_ip, dst_port, src_port, data);
        }
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        stack.udp_send(Ipv4Addr(dst_ip), src_port, dst_port, data, || {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        })?;
        Ok(data.len())
    }

    fn net_udp_recv(
        &mut self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
        local_port: u16,
        out: &mut [u8],
    ) -> Result<(usize, [u8; 4], u16), i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            return match svc.udp_recv(sys, local_port, 50_000, out)? {
                Some((src_ip, src_port, n)) => Ok((n, src_ip, src_port)),
                None => Err(errno::ERR_AGAIN),
            };
        }
        ensure_net_opt(self.net, sys, next_ud)?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        for _ in 0..50_000 {
            let _ = stack.poll_once();
            if let Some((src_ip, src_port, payload)) = stack.udp_recv(local_port) {
                let n = payload.len().min(out.len());
                out[..n].copy_from_slice(&payload[..n]);
                return Ok((n, src_ip.octets(), src_port));
            }
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        }
        Err(errno::ERR_AGAIN)
    }
}

