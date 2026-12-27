//! Non-interactive capturing `ProcIo` adapter used by self-tests.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use cairn_ext4::Ext4Volume;
use cairn_fs::{FatVolume, MountFs, TmpFs, VirtioBlkDriver};
use cairn_store::CairnStore;
use cairn_test::{Console, SlabView, SystemRing, errno};

use super::io_trait::{
    ProcCaps, ProcFsEntry, ProcFsStat, ProcIo, ProcStoreObj, ProcStoreSnap, fs_list_dir_ext4,
    fs_list_dir_fat, fs_stat_ext4, fs_stat_fat, store_query_objects, store_tag_object,
};
use super::sub_io::spawn_nested_child;
use crate::supervisor::strip_ext4_prefix;

fn strip_tmp_prefix(path: &str) -> Option<&str> {
    if path == "/tmp" || path == "/tmp/" {
        Some("/")
    } else {
        path.strip_prefix("/tmp/")
    }
}

pub(crate) struct CaptureProcIo<'a> {
    pub(crate) capture_stdout: Option<&'a mut Vec<u8>>,
    pub(crate) console_slab: SlabView,
    pub(crate) store: Option<&'a mut CairnStore<VirtioBlkDriver>>,
    pub(crate) ext4: Option<&'a mut Ext4Volume<VirtioBlkDriver>>,
    pub(crate) fat: Option<&'a mut (VirtioBlkDriver, FatVolume)>,
    pub(crate) tmpfs: Option<&'a mut TmpFs>,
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
        if let Some(sub) = strip_tmp_prefix(path)
            && let Some(tmp) = self.tmpfs.as_mut()
        {
            let mut data = tmp.read_file(sub)?;
            if data.len() > max_len {
                data.truncate(max_len);
            }
            return Ok(data);
        }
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
        if let Some(sub) = strip_tmp_prefix(path)
            && let Some(tmp) = self.tmpfs.as_mut()
        {
            return tmp.write_file(sub, data);
        }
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
        if let Some(sub) = strip_tmp_prefix(path)
            && let Some(tmp) = self.tmpfs.as_mut()
        {
            return Ok(tmp
                .list_dir(sub)?
                .into_iter()
                .map(|e| ProcFsEntry {
                    name: e.name,
                    is_dir: e.is_dir,
                    size: e.size,
                })
                .collect());
        }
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
        if let Some(sub) = strip_tmp_prefix(path)
            && let Some(tmp) = self.tmpfs.as_mut()
        {
            return tmp.mkdir(sub);
        }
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
        if let Some(sub) = strip_tmp_prefix(path)
            && let Some(tmp) = self.tmpfs.as_mut()
        {
            return tmp.remove(sub);
        }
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
        if let Some(sub) = strip_tmp_prefix(path)
            && let Some(tmp) = self.tmpfs.as_mut()
        {
            return match tmp.stat(sub) {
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
            };
        }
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
        parent_caps: ProcCaps,
    ) -> Result<(i32, Vec<u8>), i64> {
        spawn_nested_child(self, sys, next_ud, name, args, env, parent_caps)
    }
}
