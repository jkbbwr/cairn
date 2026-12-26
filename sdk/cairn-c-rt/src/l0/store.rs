//! Full `cairn-store` Layer-0 C ABI bridge.

use core::ffi::c_char;
use core::slice;

use cairn_abi::errno;
use cairn_svc::{WireReader, decode_store_obj_summary, decode_store_tag_pair};

use crate::RUNTIME;

use super::{OutWriter, ptr_len_to_str};

/// Decodes wire-encoded `STORE_QUERY` records into newline-delimited UTF-8 lines:
/// `"<name>\t<size>\t<0|1>\t<k1=v1,k2=v2>\n"`.
pub(super) fn format_store_query_records(raw: &[u8], out: Option<&mut [u8]>) -> Result<usize, i64> {
    let mut r = WireReader::new(raw);
    let count = r.read_u16().ok_or(errno::ERR_INVAL)? as usize;
    let mut w = OutWriter::new(out);
    for _ in 0..count {
        let hdr = decode_store_obj_summary(&mut r).ok_or(errno::ERR_INVAL)?;
        w.push_str(hdr.name);
        w.push_byte(b'\t');
        w.push_u64(hdr.size);
        w.push_byte(b'\t');
        w.push_byte(if hdr.sealed { b'1' } else { b'0' });
        w.push_byte(b'\t');
        for t in 0..hdr.tag_count {
            let (k, v) = decode_store_tag_pair(&mut r).ok_or(errno::ERR_INVAL)?;
            if t > 0 {
                w.push_byte(b',');
            }
            w.push_str(k);
            w.push_byte(b'=');
            w.push_str(v);
        }
        w.push_byte(b'\n');
    }
    if w.overflowed {
        Err(errno::ERR_OVERFLOW)
    } else {
        Ok(w.total)
    }
}

/// Queries `cairn-store` objects matching an optional `"key=value"` filter (pass
/// `filter_len == 0` to query all objects).
///
/// Writes compact newline-delimited UTF-8 records `"name\tsize\tsealed\ttags\n"`
/// (where `sealed` is `1` or `0` and `tags` is comma-separated `k=v` pairs) into
/// `out_buf[0..out_cap]`.
///
/// - Passing `out_buf == NULL` and `out_cap == 0` returns the total formatted byte
///   length without copying.
/// - Returns bytes written (`>= 0`), `CAIRN_ERR_OVERFLOW` if truncated, `CAIRN_ERR_NOSYS`
///   if no supervisor channel is attached, or another negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_store_query(
    filter_ptr: *const c_char,
    filter_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
) -> i64 {
    let filter_str = match unsafe { ptr_len_to_str(filter_ptr, filter_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if out_cap > 0 && out_buf.is_null() {
        return errno::ERR_INVAL;
    }
    let filter = if filter_str.is_empty() {
        None
    } else {
        Some(filter_str)
    };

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
        pc.store_query(state.rt.sys(), filter, &mut wire_buf[..max_len])
    });

    let n = match wire_len {
        Ok(n) => n,
        Err(e) => return e,
    };

    let out_opt = if out_buf.is_null() {
        None
    } else {
        Some(unsafe { slice::from_raw_parts_mut(out_buf, out_cap) })
    };

    match format_store_query_records(&wire_buf[..n], out_opt) {
        Ok(written) => written as i64,
        Err(e) => e,
    }
}

/// Sets (`val_ptr != NULL`) or removes (`val_ptr == NULL`) metadata tag `key` on named
/// `cairn-store` object `name`.
///
/// Returns `0` (`CAIRN_OK`) on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_store_tag(
    name_ptr: *const c_char,
    name_len: usize,
    key_ptr: *const c_char,
    key_len: usize,
    val_ptr: *const c_char,
    val_len: usize,
) -> i64 {
    if name_len == 0 || key_len == 0 {
        return errno::ERR_INVAL;
    }
    let Ok(name) = (unsafe { ptr_len_to_str(name_ptr, name_len) }) else {
        return errno::ERR_INVAL;
    };
    let Ok(key) = (unsafe { ptr_len_to_str(key_ptr, key_len) }) else {
        return errno::ERR_INVAL;
    };
    let val = if val_ptr.is_null() {
        None
    } else {
        match unsafe { ptr_len_to_str(val_ptr, val_len) } {
            Ok(s) => Some(s),
            Err(e) => return e,
        }
    };

    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.store_tag(state.rt.sys(), name, key, val) {
            Ok(()) => errno::OK,
            Err(e) => e,
        }
    })
}

/// Permanently seals named `cairn-store` object `name` immutable.
///
/// Returns `0` (`CAIRN_OK`) on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_store_seal(name_ptr: *const c_char, name_len: usize) -> i64 {
    if name_len == 0 {
        return errno::ERR_INVAL;
    }
    let Ok(name) = (unsafe { ptr_len_to_str(name_ptr, name_len) }) else {
        return errno::ERR_INVAL;
    };
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.store_seal(state.rt.sys(), name) {
            Ok(()) => errno::OK,
            Err(e) => e,
        }
    })
}

/// Deletes an unsealed named `cairn-store` object `name`.
///
/// Returns `0` (`CAIRN_OK`) on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_store_delete(name_ptr: *const c_char, name_len: usize) -> i64 {
    if name_len == 0 {
        return errno::ERR_INVAL;
    }
    let Ok(name) = (unsafe { ptr_len_to_str(name_ptr, name_len) }) else {
        return errno::ERR_INVAL;
    };
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.store_delete(state.rt.sys(), name) {
            Ok(()) => errno::OK,
            Err(e) => e,
        }
    })
}

/// Creates an O(1) CoW `cairn-store` snapshot named `label`.
///
/// Returns the non-negative snapshot ID (`txg`) on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_store_snap_create(
    label_ptr: *const c_char,
    label_len: usize,
) -> i64 {
    if label_len == 0 {
        return errno::ERR_INVAL;
    }
    let Ok(label) = (unsafe { ptr_len_to_str(label_ptr, label_len) }) else {
        return errno::ERR_INVAL;
    };
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.store_snap_create(state.rt.sys(), label) {
            Ok(id) => id as i64,
            Err(e) => e,
        }
    })
}

/// Atomically rolls back `cairn-store` to the named snapshot `label`.
///
/// Returns `0` (`CAIRN_OK`) on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_store_rollback(label_ptr: *const c_char, label_len: usize) -> i64 {
    if label_len == 0 {
        return errno::ERR_INVAL;
    }
    let Ok(label) = (unsafe { ptr_len_to_str(label_ptr, label_len) }) else {
        return errno::ERR_INVAL;
    };
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.store_rollback(state.rt.sys(), label) {
            Ok(()) => errno::OK,
            Err(e) => e,
        }
    })
}
