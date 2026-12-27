//! Block device, FAT/ext4 filesystem, and `cairn-store` operations for `InitShellHost`.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use cairn_fs::fat::SECTOR_SIZE;
use cairn_sh::{ShellFsEntry, ShellHost, ShellStoreObj, ShellStoreSnap};
use cairn_svc::WireReader;
use cairn_svc::store_svc::{decode_kv_pair, decode_obj_record_header, decode_snap_record};
use cairn_test::errno;

use super::InitShellHost;
use crate::supervisor::{ext4_subpath, fat_kind_name, strip_ext4_prefix};

/// Returns `true` when `path` targets one of the out-of-process `fs-svc` mount namespaces
/// (`/tmp`, `/ext4`, `/fat`, or `/host`).
pub(crate) fn is_fs_svc_mount_path(path: &str) -> bool {
    matches!(path, "/tmp" | "/ext4" | "/fat" | "/host")
        || path.starts_with("/tmp/")
        || path.starts_with("/ext4/")
        || path.starts_with("/fat/")
        || path.starts_with("/host/")
}

/// Converts a shell path into a relative path confined beneath `init`'s `"/"`-rooted `DirCap`.
fn fs_svc_rel_for_ext4_op(path: &str) -> String {
    if is_fs_svc_mount_path(path) {
        String::from(path.trim_start_matches('/'))
    } else {
        let trimmed = path.trim_start_matches('/');
        if trimmed.is_empty() {
            String::from("ext4")
        } else {
            format!("ext4/{trimmed}")
        }
    }
}

/// Scratch buffer capacity for `store-svc` metadata RPC responses (`query`, `tag_edit`, `snap_list`).
const STORE_SVC_META_BUF_CAP: usize = 2 * 1024 * 1024;
/// Maximum payload budget for `store-svc` object reads (dynamically sized to actual object length).
pub(crate) const STORE_SVC_GET_BUF_CAP: usize = 128 * 1024 * 1024;

fn store_svc_get_all(
    svc: &mut cairn_svc::store_svc::StoreServiceClient,
    sys: &mut cairn_test::SystemRing,
    name: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, i64> {
    svc.get_vec(sys, name, max_bytes)
}

pub(crate) fn store_svc_get_by_id_all(
    svc: &mut cairn_svc::store_svc::StoreServiceClient,
    sys: &mut cairn_test::SystemRing,
    id: u64,
    max_bytes: usize,
) -> Result<Vec<u8>, i64> {
    if max_bytes == 0 {
        return Ok(Vec::new());
    }
    let chunk_cap = 4096usize;
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < max_bytes {
        let want = (max_bytes - offset).min(chunk_cap);
        let prev = out.len();
        out.resize(prev + want, 0);
        let (copied, total_size) =
            svc.get_by_id_chunk(sys, id, offset as u64, &mut out[prev..prev + want])?;
        out.truncate(prev + copied);
        offset += copied;
        let target = total_size.min(max_bytes);
        if copied == 0 || offset >= target {
            break;
        }
    }
    Ok(out)
}

impl InitShellHost {
    pub(super) fn blk_info_impl(&mut self) -> Result<(u64, u32, String), i64> {
        self.ensure_blk_mounted()?;
        let (drv, vol) = self.blk.as_ref().ok_or(errno::ERR_INVAL)?;
        let label = vol.label();
        let summary = if label.is_empty() {
            format!(
                "{} (part LBA {})",
                fat_kind_name(vol.kind()),
                vol.partition_lba()
            )
        } else {
            format!(
                "{} (part LBA {}, label \"{}\")",
                fat_kind_name(vol.kind()),
                vol.partition_lba(),
                label
            )
        };
        Ok((drv.capacity_sectors(), drv.iommu_kind(), summary))
    }

    pub(super) fn blk_read_sector_impl(&mut self, lba: u64) -> Result<[u8; SECTOR_SIZE], i64> {
        self.ensure_blk_mounted()?;
        let (drv, _vol) = self.blk.as_mut().ok_or(errno::ERR_INVAL)?;
        let mut buf = [0u8; SECTOR_SIZE];
        drv.read_sector(lba, &mut buf)?;
        Ok(buf)
    }

    pub(super) fn fs_ls_impl(&mut self, path: &str) -> Result<Vec<ShellFsEntry>, i64> {
        if let Some((fs, _, _, root_cap)) = self.fs_svc.as_mut() {
            let root_id = *root_cap;
            if is_fs_svc_mount_path(path) {
                let rel = path.trim_start_matches('/');
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let raw = fs.list_dir(sys, root_id, rel)?;
                return Ok(raw
                    .into_iter()
                    .map(|e| ShellFsEntry {
                        name: e.name,
                        size: e.size.min(u32::MAX as u64) as u32,
                        is_dir: e.is_dir,
                    })
                    .collect());
            }
            if path == "/" || path.is_empty() {
                let mounts = {
                    let sys = self.sys.as_mut().expect("SystemRing missing");
                    fs.list_mounts(sys).unwrap_or_default()
                };
                let mut entries = Vec::new();
                if self.ensure_blk_mounted().is_ok()
                    && let Some((drv, vol)) = self.blk.as_mut()
                {
                    let _ = vol.list_dir(drv, path, |e| {
                        entries.push(ShellFsEntry {
                            name: String::from(e.name_str()),
                            size: e.size,
                            is_dir: e.is_dir,
                        });
                    });
                }
                for m in mounts {
                    let mp = m.mount_point.trim_start_matches('/');
                    if !mp.is_empty()
                        && !mp.contains('/')
                        && !entries.iter().any(|e| e.name == mp)
                    {
                        entries.push(ShellFsEntry {
                            name: String::from(mp),
                            size: 0,
                            is_dir: true,
                        });
                    }
                }
                return Ok(entries);
            }
        }

        if let Some(sub) = strip_ext4_prefix(path) {
            self.ensure_ext4()?;
            let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
            let raw = ext4.list_dir(sub)?;
            let mut entries = Vec::new();
            for e in raw {
                if e.name == "." || e.name == ".." {
                    continue;
                }
                let size = if e.is_dir {
                    0
                } else {
                    ext4.stat_ino(e.ino)
                        .map(|s| s.size.min(u32::MAX as u64) as u32)
                        .unwrap_or(0)
                };
                entries.push(ShellFsEntry {
                    name: e.name,
                    size,
                    is_dir: e.is_dir,
                });
            }
            return Ok(entries);
        }

        self.ensure_blk_mounted()?;
        let mut entries = Vec::new();
        {
            let (drv, vol) = self.blk.as_mut().ok_or(errno::ERR_INVAL)?;
            vol.list_dir(drv, path, |e| {
                entries.push(ShellFsEntry {
                    name: String::from(e.name_str()),
                    size: e.size,
                    is_dir: e.is_dir,
                });
            })?;
        }

        if (path == "/" || path.is_empty())
            && self.has_ext4_disk()
            && !entries.iter().any(|e| e.name == "ext4")
        {
            entries.push(ShellFsEntry {
                name: String::from("ext4"),
                size: 0,
                is_dir: true,
            });
        }
        Ok(entries)
    }

    pub(super) fn fs_cat_impl(&mut self, path: &str, max_bytes: usize) -> Result<Vec<u8>, i64> {
        if let Some((fs, _, _, root_cap)) = self.fs_svc.as_mut()
            && is_fs_svc_mount_path(path)
        {
            let root_id = *root_cap;
            let rel = path.trim_start_matches('/');
            let sys = self.sys.as_mut().expect("SystemRing missing");
            return fs.read_file(sys, root_id, rel, max_bytes);
        }

        if let Some(sub) = strip_ext4_prefix(path) {
            self.ensure_ext4()?;
            let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
            let mut bytes = ext4.read_file(sub)?;
            if bytes.len() > max_bytes {
                bytes.truncate(max_bytes);
            }
            return Ok(bytes);
        }

        self.ensure_blk_mounted()?;
        let (drv, vol) = self.blk.as_mut().ok_or(errno::ERR_INVAL)?;
        let meta = vol.stat(drv, path)?;
        if meta.is_dir {
            return Err(errno::ERR_INVAL);
        }
        let read_len = (meta.size as usize).min(max_bytes);
        let mut buf = vec![0u8; read_len];
        let n = vol.read_file(drv, path, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    pub(crate) fn store_query_impl(
        &mut self,
        filters: &[(&str, &str)],
    ) -> Result<Vec<ShellStoreObj>, i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let mut buf = vec![0u8; STORE_SVC_META_BUF_CAP];
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let len = svc.query_raw(sys, filters, &mut buf)?;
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
                out.push(ShellStoreObj {
                    id: hdr.id,
                    name: String::from(hdr.name),
                    size: hdr.size,
                    generation: hdr.generation,
                    sealed: hdr.sealed,
                    tags,
                });
            }
            return Ok(out);
        }
        self.ensure_store()?;
        let store = self.store.as_ref().ok_or(errno::ERR_INVAL)?;
        let out = store
            .query(filters)
            .into_iter()
            .map(|m| {
                let name = m
                    .name()
                    .map(String::from)
                    .unwrap_or_else(|| format!("#{}", m.id));
                let tags = m.tags.into_iter().map(|t| (t.key, t.val)).collect();
                ShellStoreObj {
                    id: m.id,
                    name,
                    size: m.size,
                    generation: m.generation,
                    sealed: m.sealed,
                    tags,
                }
            })
            .collect();
        Ok(out)
    }

    pub(super) fn store_put_impl(
        &mut self,
        name: &str,
        tags: &[(&str, &str)],
        data: &[u8],
    ) -> Result<u64, i64> {
        let has_created_at = tags.iter().any(|(k, _)| *k == "created_at");
        let ts_str = if has_created_at {
            String::new()
        } else {
            format!("{}", self.monotonic_ns() / 1_000_000)
        };
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            return if has_created_at {
                svc.put(sys, name, tags, data)
            } else {
                let mut merged: Vec<(&str, &str)> = Vec::with_capacity(tags.len() + 1);
                merged.extend_from_slice(tags);
                merged.push(("created_at", ts_str.as_str()));
                svc.put(sys, name, &merged, data)
            };
        }
        self.ensure_store()?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        if has_created_at {
            store.put_named(name, tags, data)
        } else {
            let mut merged: Vec<(&str, &str)> = Vec::with_capacity(tags.len() + 1);
            merged.extend_from_slice(tags);
            merged.push(("created_at", ts_str.as_str()));
            store.put_named(name, &merged, data)
        }
    }

    pub(super) fn store_append_impl(&mut self, name: &str, data: &[u8]) -> Result<(), i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            return svc.append(sys, name, data);
        }
        self.ensure_store()?;
        let id = self.resolve_store_obj_id(name)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.append(id, data)
    }

    pub(crate) fn store_get_impl(&mut self, name: &str) -> Result<Vec<u8>, i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            return store_svc_get_all(svc, sys, name, STORE_SVC_GET_BUF_CAP);
        }
        self.ensure_store()?;
        let id = self.resolve_store_obj_id(name)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.read_all(id)
    }

    pub(crate) fn store_get_by_id_impl(&mut self, id: u64) -> Result<Vec<u8>, i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            return store_svc_get_by_id_all(svc, sys, id, STORE_SVC_GET_BUF_CAP);
        }
        self.ensure_store()?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.read_all(id)
    }

    pub(super) fn store_tag_edit_impl(
        &mut self,
        name: &str,
        add: &[(&str, &str)],
        remove: &[(&str, &str)],
    ) -> Result<Vec<(String, String)>, i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let mut buf = vec![0u8; STORE_SVC_META_BUF_CAP];
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let len = svc.tag_edit_raw(sys, name, add, remove, &mut buf)?;
            let mut r = WireReader::new(&buf[..len]);
            let count = r.read_u16().ok_or(errno::ERR_INVAL)?;
            let mut out = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let (k, v) = decode_kv_pair(&mut r).ok_or(errno::ERR_INVAL)?;
                out.push((String::from(k), String::from(v)));
            }
            return Ok(out);
        }
        self.ensure_store()?;
        let id = self.resolve_store_obj_id(name)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        for &(k, v) in add {
            store.add_tag(id, k, v)?;
        }
        for &(k, v) in remove {
            store.remove_tag(id, k, v)?;
        }
        let meta = store.meta(id)?;
        Ok(meta
            .tags
            .iter()
            .map(|t| (t.key.clone(), t.val.clone()))
            .collect())
    }

    pub(super) fn store_seal_impl(&mut self, name: &str) -> Result<(), i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            return svc.seal(sys, name);
        }
        self.ensure_store()?;
        let id = self.resolve_store_obj_id(name)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.seal(id)
    }

    pub(super) fn store_unseal_impl(&mut self, name: &str) -> Result<(), i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            return svc.unseal(sys, name);
        }
        self.ensure_store()?;
        let id = self.resolve_store_obj_id(name)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.unseal(id)
    }

    pub(super) fn store_delete_impl(&mut self, name: &str) -> Result<(), i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            return svc.delete(sys, name);
        }
        self.ensure_store()?;
        let id = self.resolve_store_obj_id(name)?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.delete(id)
    }

    pub(super) fn store_snap_create_impl(&mut self, name: &str) -> Result<u64, i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            return svc.snap_create(sys, name);
        }
        self.ensure_store()?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.snapshot(name)
    }

    pub(super) fn store_snap_list_impl(&mut self) -> Result<Vec<ShellStoreSnap>, i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let mut buf = vec![0u8; STORE_SVC_META_BUF_CAP];
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let len = svc.snap_list_raw(sys, &mut buf)?;
            let mut r = WireReader::new(&buf[..len]);
            let count = r.read_u16().ok_or(errno::ERR_INVAL)?;
            let mut out = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let s = decode_snap_record(&mut r).ok_or(errno::ERR_INVAL)?;
                out.push(ShellStoreSnap {
                    name: String::from(s.name),
                    txg: s.txg,
                    object_count: s.object_count as usize,
                });
            }
            return Ok(out);
        }
        self.ensure_store()?;
        let store = self.store.as_ref().ok_or(errno::ERR_INVAL)?;
        Ok(store
            .list_snapshots()
            .into_iter()
            .map(|s| ShellStoreSnap {
                name: s.name,
                txg: s.txg,
                object_count: s.object_count,
            })
            .collect())
    }

    pub(super) fn store_rollback_impl(&mut self, name: &str) -> Result<(), i64> {
        if let Some((svc, _, _)) = self.store_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            return svc.rollback(sys, name);
        }
        self.ensure_store()?;
        let store = self.store.as_mut().ok_or(errno::ERR_INVAL)?;
        store.rollback(name)
    }

    pub(super) fn ext4_mkdir_impl(&mut self, path: &str) -> Result<(), i64> {
        if let Some((fs, _, _, root_cap)) = self.fs_svc.as_mut() {
            let root_id = *root_cap;
            let rel = fs_svc_rel_for_ext4_op(path);
            let sys = self.sys.as_mut().expect("SystemRing missing");
            return fs.mkdir(sys, root_id, &rel);
        }
        self.ensure_ext4()?;
        let sub = ext4_subpath(path);
        let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
        ext4.mkdir(sub).map(|_| ())
    }

    pub(super) fn ext4_write_impl(&mut self, path: &str, data: &[u8]) -> Result<(), i64> {
        if let Some((fs, _, _, root_cap)) = self.fs_svc.as_mut() {
            let root_id = *root_cap;
            let rel = fs_svc_rel_for_ext4_op(path);
            let sys = self.sys.as_mut().expect("SystemRing missing");
            return fs.write_file(sys, root_id, &rel, data);
        }
        self.ensure_ext4()?;
        let sub = ext4_subpath(path);
        let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
        ext4.write_file(sub, data)
    }

    pub(super) fn ext4_rm_impl(&mut self, path: &str) -> Result<(), i64> {
        if let Some((fs, _, _, root_cap)) = self.fs_svc.as_mut() {
            let root_id = *root_cap;
            let rel = fs_svc_rel_for_ext4_op(path);
            let sys = self.sys.as_mut().expect("SystemRing missing");
            return fs.remove(sys, root_id, &rel);
        }
        self.ensure_ext4()?;
        let sub = ext4_subpath(path);
        let ext4 = self.ext4.as_mut().ok_or(errno::ERR_INVAL)?;
        ext4.unlink(sub)
    }
}
