//! `ProcIo` trait, shared DTO types, and FAT/ext4/store helper routines.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use cairn_ext4::Ext4Volume;
use cairn_fs::{FatVolume, VirtioBlkDriver};
use cairn_store::CairnStore;
use cairn_test::{CapId, SystemRing, errno};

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

pub(super) fn fs_list_dir_ext4(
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

pub(super) fn fs_list_dir_fat(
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

pub(super) fn fs_stat_ext4(
    ext4: &mut Ext4Volume<VirtioBlkDriver>,
    sub: &str,
) -> Result<ProcFsStat, i64> {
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

pub(super) fn fs_stat_fat(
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
    pub(crate) fault_pc: u64,
    pub(crate) fault_far: u64,
    pub(crate) load_bias: u64,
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

pub(super) fn store_query_objects(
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
            bare_keys
                .iter()
                .all(|bk| m.name() == Some(*bk) || m.tags.iter().any(|t| t.key == *bk))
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

pub(super) fn store_tag_object(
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
    /// Poll console input for an asynchronous `Ctrl+C` (`0x03`) interrupt without discarding
    /// other buffered keystrokes. Returns `true` when `0x03` was observed and consumed.
    fn poll_ctrl_c(&mut self, _sys: &mut SystemRing, _next_ud: &mut u64) -> bool {
        false
    }
    /// Emit a visible `^C` interrupt notice directly to the active console (bypassing stdout capture).
    fn write_interrupt_notice(&mut self, _sys: &mut SystemRing, _next_ud: &mut u64) {}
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

    fn signal_domain(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
        _cap_id: CapId,
        _event: cairn_svc::LifecycleEvent,
    ) -> Result<u32, i64> {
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
        _max_polls: u32,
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

    /// Optional: attach a direct 32 KiB client ring on `net-svc` for a spawned child domain.
    /// Returns `Some((group_id, net_client_slot))` when `net-svc` is active and a slot is free.
    fn attach_direct_net_client(
        &mut self,
        _sys: &mut SystemRing,
        _next_ud: &mut u64,
    ) -> Option<(u32, u32)> {
        None
    }

    /// Detach a previously attached direct `net-svc` client slot after child teardown.
    fn detach_direct_net_client(&mut self, _sys: &mut SystemRing, _slot: u32) {}
}
