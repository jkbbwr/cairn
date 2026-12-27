//! Filesystem directory & metadata Layer-0 C ABI bridge (`cairn.proc.v1`).

use core::ffi::{CStr, c_char};
use core::slice;

use cairn_abi::errno;
use cairn_svc::WireReader;
use cairn_svc::proc::decode_fs_dir_entry;

use crate::RUNTIME;

use super::{OutWriter, bytes_ptr_len_to_str};

/// Decodes wire-encoded `FS_LIST_DIR` records into newline-delimited UTF-8 lines:
/// `"<name>\t<dir|file>\t<size>\n"`.
pub(super) fn format_fs_list_dir_records(raw: &[u8], out: Option<&mut [u8]>) -> Result<usize, i64> {
    let mut r = WireReader::new(raw);
    let count = r.read_u16().ok_or(errno::ERR_INVAL)? as usize;
    let mut w = OutWriter::new(out);
    for _ in 0..count {
        let entry = decode_fs_dir_entry(&mut r).ok_or(errno::ERR_INVAL)?;
        w.push_str(entry.name);
        w.push_byte(b'\t');
        w.push_str(if entry.is_dir { "dir" } else { "file" });
        w.push_byte(b'\t');
        w.push_u64(entry.size);
        w.push_byte(b'\n');
    }
    if w.overflowed {
        Err(errno::ERR_OVERFLOW)
    } else {
        Ok(w.total)
    }
}

/// Creates a directory at `path` via `cairn.proc.v1` (`FS_MKDIR`).
///
/// Returns `0` (`CAIRN_OK`) on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_fs_mkdir(path_ptr: *const u8, path_len: usize) -> i64 {
    if path_len == 0 {
        return errno::ERR_INVAL;
    }
    let Ok(path) = (unsafe { bytes_ptr_len_to_str(path_ptr, path_len) }) else {
        return errno::ERR_INVAL;
    };
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.fs_mkdir(state.rt.sys(), path) {
            Ok(()) => errno::OK,
            Err(e) => e,
        }
    })
}

/// Removes a file or empty directory at `path` via `cairn.proc.v1` (`FS_REMOVE`).
///
/// Returns `0` (`CAIRN_OK`) on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_fs_remove(path_ptr: *const u8, path_len: usize) -> i64 {
    if path_len == 0 {
        return errno::ERR_INVAL;
    }
    let Ok(path) = (unsafe { bytes_ptr_len_to_str(path_ptr, path_len) }) else {
        return errno::ERR_INVAL;
    };
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.fs_remove(state.rt.sys(), path) {
            Ok(()) => errno::OK,
            Err(e) => e,
        }
    })
}

/// Queries file/directory metadata for `path` via `cairn.proc.v1` (`FS_STAT`).
///
/// Writes directory flag (`1` = directory, `0` = regular file) into `*out_is_dir`
/// and byte size into `*out_size` when those pointers are non-null.
/// Returns `0` (`CAIRN_OK`) if `path` exists, or a negative Cairn error code if absent
/// or on error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_fs_stat(
    path_ptr: *const u8,
    path_len: usize,
    out_is_dir: *mut u8,
    out_size: *mut u64,
) -> i64 {
    if path_len == 0 {
        return errno::ERR_INVAL;
    }
    let Ok(path) = (unsafe { bytes_ptr_len_to_str(path_ptr, path_len) }) else {
        return errno::ERR_INVAL;
    };
    let stat_res = RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return Err(errno::ERR_INVAL);
        };
        let Some(pc) = state.proc.as_mut() else {
            return Err(errno::ERR_NOSYS);
        };
        pc.fs_stat(state.rt.sys(), path)
    });

    match stat_res {
        Ok(st) if st.exists => {
            if !out_is_dir.is_null() {
                unsafe {
                    out_is_dir.write(u8::from(st.is_dir));
                }
            }
            if !out_size.is_null() {
                unsafe {
                    out_size.write(st.size);
                }
            }
            errno::OK
        }
        Ok(_) => {
            if !out_is_dir.is_null() {
                unsafe {
                    out_is_dir.write(0);
                }
            }
            if !out_size.is_null() {
                unsafe {
                    out_size.write(0);
                }
            }
            errno::ERR_INVAL
        }
        Err(e) => e,
    }
}

/// Lists directory entries at `path` via `cairn.proc.v1` (`FS_LIST_DIR`).
///
/// Formats newline-delimited UTF-8 records `"name\tdir|file\tsize\n"` into
/// `out_buf[0..out_cap]`.
///
/// - Passing `out_buf == NULL` and `out_cap == 0` returns the total formatted byte
///   length without copying.
/// - Returns bytes written (`>= 0`), `CAIRN_ERR_OVERFLOW` if truncated, `CAIRN_ERR_NOSYS`
///   if no supervisor channel is attached, or another negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_fs_list_dir(
    path_ptr: *const u8,
    path_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> i64 {
    if path_len == 0 {
        return errno::ERR_INVAL;
    }
    let Ok(path) = (unsafe { bytes_ptr_len_to_str(path_ptr, path_len) }) else {
        return errno::ERR_INVAL;
    };
    if out_cap > 0 && out_buf.is_null() {
        return errno::ERR_INVAL;
    }

    let mut wire_buf = [0u8; 4096];
    let wire_len = RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return Err(errno::ERR_INVAL);
        };
        let Some(pc) = state.proc.as_mut() else {
            return Err(errno::ERR_NOSYS);
        };
        let max_len = (pc.slab().slot_size() as usize).min(wire_buf.len());
        if max_len == 0 {
            return Err(errno::ERR_INVAL);
        }
        pc.fs_list_dir(state.rt.sys(), path, &mut wire_buf[..max_len])
    });

    let n = match wire_len {
        Ok(n) => n,
        Err(e) => return e,
    };

    let out_opt = if out_buf.is_null() {
        None
    } else if out_cap == 0 {
        Some(&mut [][..])
    } else {
        Some(unsafe { slice::from_raw_parts_mut(out_buf, out_cap) })
    };

    match format_fs_list_dir_records(&wire_buf[..n], out_opt) {
        Ok(written) => written as i64,
        Err(e) => e,
    }
}

/// Convenience C-string wrapper for [`cairn_fs_list_dir`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_fs_list(
    path: *const c_char,
    out_buf: *mut u8,
    out_cap: usize,
) -> i64 {
    if path.is_null() {
        return errno::ERR_INVAL;
    }
    let bytes = unsafe { CStr::from_ptr(path).to_bytes() };
    unsafe { cairn_fs_list_dir(bytes.as_ptr(), bytes.len(), out_buf, out_cap) }
}
