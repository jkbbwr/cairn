//! `ProcClient` methods for `cairn-store` and capability-scoped filesystem operations.

use cairn_abi::errno;
use cairn_rt::SystemRing;

use super::client::ProcClient;
use super::codec::{
    FS_STAT_WIRE_LEN, FsStatSummary, decode_fs_stat_resp, encode_fs_path_req,
    encode_store_name_req, encode_store_query_req, encode_store_tag_req, proc_op,
};
use super::launch::{PROC_DATA_SLOT_IDX, PROC_REQ_SLOT_IDX};

impl ProcClient {
    /// Reads a named `cairn-store` object into `out` via slab slot 0 (name) and slot 1 (data).
    pub fn store_get(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.two_slot_read_at(sys, proc_op::STORE_GET, name, 0, out)
    }

    /// Reads a chunk of a named `cairn-store` object starting at byte `offset`.
    pub fn store_get_at(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.two_slot_read_at(sys, proc_op::STORE_GET, name, offset, out)
    }

    /// Writes or creates a named `cairn-store` object via slab slot 0 (name) and slot 1 (data).
    pub fn store_put(&mut self, sys: &mut SystemRing, name: &str, data: &[u8]) -> Result<(), i64> {
        self.two_slot_write_flags(sys, proc_op::STORE_PUT, name, data, false)
    }

    /// Writes (`append = false`) or appends (`append = true`) a chunk to a named `cairn-store` object.
    pub fn store_put_chunk(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        data: &[u8],
        append: bool,
    ) -> Result<(), i64> {
        self.two_slot_write_flags(sys, proc_op::STORE_PUT, name, data, append)
    }

    /// Queries `cairn-store` objects matching an optional `"key=value"` `filter` (or all when
    /// `None`), writing wire-encoded [`StoreObjSummary`] records into `out` and returning byte length.
    pub fn store_query(
        &mut self,
        sys: &mut SystemRing,
        filter: Option<&str>,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.store_query_page(sys, filter, 0, out).map(|(n, _)| n)
    }

    /// Queries one paginated slice of `cairn-store` objects starting at `start_idx`,
    /// returning `(bytes_written, next_cursor)` where `next_cursor == 0` signals EOF.
    pub fn store_query_page(
        &mut self,
        sys: &mut SystemRing,
        filter: Option<&str>,
        start_idx: usize,
        out: &mut [u8],
    ) -> Result<(usize, usize), i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let dst_max = out.len().min(slot_size) as u32;
        if dst_max == 0
            || self
                .rpc
                .slab()
                .validate_range(PROC_DATA_SLOT_IDX, 0, dst_max)
                .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let req_len = {
            let Some(dst) =
                self.rpc
                    .slab_mut()
                    .slot_slice_mut(PROC_REQ_SLOT_IDX, 0, slot_size as u32)
            else {
                return Err(errno::ERR_INVAL);
            };
            let Some(n) = encode_store_query_req(dst, filter) else {
                return Err(errno::ERR_INVAL);
            };
            n as u32
        };

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::STORE_QUERY,
            ud,
            PROC_REQ_SLOT_IDX,
            0,
            req_len,
            [PROC_DATA_SLOT_IDX as u64, dst_max as u64, start_idx as u64, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, PROC_DATA_SLOT_IDX)?;

        let count = (cqe.result as usize).min(dst_max as usize);
        if count > 0
            && !self
                .rpc
                .slab()
                .read_into(PROC_DATA_SLOT_IDX, 0, &mut out[..count])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok((count, (cqe.aux64 >> 32) as usize))
    }

    /// Sets (`Some(v)`) or removes (`None`) metadata tag `key` on named `cairn-store` object `name`.
    pub fn store_tag(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        key: &str,
        value: Option<&str>,
    ) -> Result<(), i64> {
        self.store_req_simple(sys, proc_op::STORE_TAG, |dst| {
            encode_store_tag_req(dst, name, key, value)
        })?;
        Ok(())
    }

    /// Permanently seals a named `cairn-store` object immutable.
    pub fn store_seal(&mut self, sys: &mut SystemRing, name: &str) -> Result<(), i64> {
        self.store_req_simple(sys, proc_op::STORE_SEAL, |dst| {
            encode_store_name_req(dst, name)
        })?;
        Ok(())
    }

    /// Deletes an unsealed named `cairn-store` object.
    pub fn store_delete(&mut self, sys: &mut SystemRing, name: &str) -> Result<(), i64> {
        self.store_req_simple(sys, proc_op::STORE_DELETE, |dst| {
            encode_store_name_req(dst, name)
        })?;
        Ok(())
    }

    /// Creates an O(1) CoW `cairn-store` snapshot with `label`, returning its snapshot ID.
    pub fn store_snap_create(&mut self, sys: &mut SystemRing, label: &str) -> Result<u64, i64> {
        let id = self.store_req_simple(sys, proc_op::STORE_SNAP_CREATE, |dst| {
            encode_store_name_req(dst, label)
        })?;
        Ok(id as u64)
    }

    /// Lists all `cairn-store` snapshots, writing wire-encoded [`StoreSnapSummary`] records
    /// into `out` and returning byte length.
    pub fn store_snap_list(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.store_snap_list_page(sys, 0, out).map(|(n, _)| n)
    }

    /// Queries one paginated slice of `cairn-store` snapshots starting at `start_idx`,
    /// returning `(bytes_written, next_cursor)` where `next_cursor == 0` signals EOF.
    pub fn store_snap_list_page(
        &mut self,
        sys: &mut SystemRing,
        start_idx: usize,
        out: &mut [u8],
    ) -> Result<(usize, usize), i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let dst_max = out.len().min(slot_size) as u32;
        if dst_max == 0
            || self
                .rpc
                .slab()
                .validate_range(PROC_DATA_SLOT_IDX, 0, dst_max)
                .is_none()
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::STORE_SNAP_LIST,
            ud,
            PROC_DATA_SLOT_IDX,
            0,
            0,
            [PROC_DATA_SLOT_IDX as u64, dst_max as u64, start_idx as u64, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, PROC_DATA_SLOT_IDX)?;

        let count = (cqe.result as usize).min(dst_max as usize);
        if count > 0
            && !self
                .rpc
                .slab()
                .read_into(PROC_DATA_SLOT_IDX, 0, &mut out[..count])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok((count, (cqe.aux64 >> 32) as usize))
    }

    /// Atomically rolls back `cairn-store` to the named snapshot `label`.
    pub fn store_rollback(&mut self, sys: &mut SystemRing, label: &str) -> Result<(), i64> {
        self.store_req_simple(sys, proc_op::STORE_ROLLBACK, |dst| {
            encode_store_name_req(dst, label)
        })?;
        Ok(())
    }

    /// Reads a `/ext4/...` or `/boot/...` file into `out` via slab slot 0 (path) and slot 1 (data).
    pub fn fs_read(
        &mut self,
        sys: &mut SystemRing,
        path: &str,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.two_slot_read_at(sys, proc_op::FS_READ, path, 0, out)
    }

    /// Reads a chunk of a `/ext4/...` or `/boot/...` file starting at byte `offset`.
    pub fn fs_read_at(
        &mut self,
        sys: &mut SystemRing,
        path: &str,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.two_slot_read_at(sys, proc_op::FS_READ, path, offset, out)
    }

    /// Writes a `/ext4/...` file via slab slot 0 (path) and slot 1 (data).
    pub fn fs_write(&mut self, sys: &mut SystemRing, path: &str, data: &[u8]) -> Result<(), i64> {
        self.two_slot_write_flags(sys, proc_op::FS_WRITE, path, data, false)
    }

    /// Writes (`append = false`) or appends (`append = true`) a chunk to a `/ext4/...` file.
    pub fn fs_write_chunk(
        &mut self,
        sys: &mut SystemRing,
        path: &str,
        data: &[u8],
        append: bool,
    ) -> Result<(), i64> {
        self.two_slot_write_flags(sys, proc_op::FS_WRITE, path, data, append)
    }

    /// Writes `data` into a `/ext4/...` file starting at byte `offset` without truncating bytes
    /// past `offset + data.len()`.
    pub fn fs_write_at(
        &mut self,
        sys: &mut SystemRing,
        path: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<(), i64> {
        self.two_slot_write_raw(sys, proc_op::FS_WRITE, path, data, 2, offset)
    }

    /// Lists directory entries at `path`, writing wire-encoded [`FsDirEntrySummary`] records
    /// prefixed with `count: u16` into `out` and returning byte length.
    pub fn fs_list_dir(
        &mut self,
        sys: &mut SystemRing,
        path: &str,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.fs_list_dir_page(sys, path, 0, out).map(|(n, _)| n)
    }

    /// Queries one paginated slice of directory entries starting at `start_idx`,
    /// returning `(bytes_written, next_cursor)` where `next_cursor == 0` signals EOF.
    pub fn fs_list_dir_page(
        &mut self,
        sys: &mut SystemRing,
        path: &str,
        start_idx: usize,
        out: &mut [u8],
    ) -> Result<(usize, usize), i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let dst_max = out.len().min(slot_size) as u32;
        if dst_max == 0
            || self
                .rpc
                .slab()
                .validate_range(PROC_DATA_SLOT_IDX, 0, dst_max)
                .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let req_len = {
            let Some(dst) =
                self.rpc
                    .slab_mut()
                    .slot_slice_mut(PROC_REQ_SLOT_IDX, 0, slot_size as u32)
            else {
                return Err(errno::ERR_INVAL);
            };
            let Some(n) = encode_fs_path_req(dst, path) else {
                return Err(errno::ERR_INVAL);
            };
            n as u32
        };

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::FS_LIST_DIR,
            ud,
            PROC_REQ_SLOT_IDX,
            0,
            req_len,
            [PROC_DATA_SLOT_IDX as u64, dst_max as u64, start_idx as u64, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, PROC_DATA_SLOT_IDX)?;

        let count = (cqe.result as usize).min(dst_max as usize);
        if count > 0
            && !self
                .rpc
                .slab()
                .read_into(PROC_DATA_SLOT_IDX, 0, &mut out[..count])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok((count, (cqe.aux64 >> 32) as usize))
    }

    /// Creates a directory at `path`.
    pub fn fs_mkdir(&mut self, sys: &mut SystemRing, path: &str) -> Result<(), i64> {
        self.store_req_simple(sys, proc_op::FS_MKDIR, |dst| encode_fs_path_req(dst, path))?;
        Ok(())
    }

    /// Removes a file or empty directory at `path`.
    pub fn fs_remove(&mut self, sys: &mut SystemRing, path: &str) -> Result<(), i64> {
        self.store_req_simple(sys, proc_op::FS_REMOVE, |dst| {
            encode_fs_path_req(dst, path)
        })?;
        Ok(())
    }

    /// Queries metadata `(exists, is_dir, size)` for `path`.
    pub fn fs_stat(&mut self, sys: &mut SystemRing, path: &str) -> Result<FsStatSummary, i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let dst_max = (FS_STAT_WIRE_LEN.min(slot_size)) as u32;
        if (dst_max as usize) < FS_STAT_WIRE_LEN
            || self
                .rpc
                .slab()
                .validate_range(PROC_DATA_SLOT_IDX, 0, dst_max)
                .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let req_len = {
            let Some(dst) =
                self.rpc
                    .slab_mut()
                    .slot_slice_mut(PROC_REQ_SLOT_IDX, 0, slot_size as u32)
            else {
                return Err(errno::ERR_INVAL);
            };
            let Some(n) = encode_fs_path_req(dst, path) else {
                return Err(errno::ERR_INVAL);
            };
            n as u32
        };

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::FS_STAT,
            ud,
            PROC_REQ_SLOT_IDX,
            0,
            req_len,
            [PROC_DATA_SLOT_IDX as u64, dst_max as u64, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, PROC_DATA_SLOT_IDX)?;

        let byte_len = (cqe.result as usize).min(FS_STAT_WIRE_LEN);
        let mut raw = [0u8; FS_STAT_WIRE_LEN];
        if byte_len < FS_STAT_WIRE_LEN
            || !self
                .rpc
                .slab()
                .read_into(PROC_DATA_SLOT_IDX, 0, &mut raw[..byte_len])
        {
            return Err(errno::ERR_INVAL);
        }
        decode_fs_stat_resp(&raw).ok_or(errno::ERR_INVAL)
    }

}
