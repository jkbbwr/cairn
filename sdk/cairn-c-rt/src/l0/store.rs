//! Full `cairn-store` Layer-0 C ABI bridge.

use core::ffi::{CStr, c_char};
use core::slice;

use cairn_abi::errno;
use cairn_svc::{WireReader, decode_store_obj_summary, decode_store_tag_pair};

use crate::RUNTIME;

use super::{OutWriter, ptr_len_to_str};

#[inline]
fn is_ascii_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

#[inline]
fn trim_ascii_str(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut start = 0usize;
    let mut end = bytes.len();
    while start < end && is_ascii_ws(bytes[start]) {
        start += 1;
    }
    while end > start && is_ascii_ws(bytes[end - 1]) {
        end -= 1;
    }
    // SAFETY: We only trimmed ASCII bytes (`< 0x80`), preserving UTF-8 boundaries.
    unsafe { core::str::from_utf8_unchecked(&bytes[start..end]) }
}

/// Translates a comma/whitespace-separated tag specification (e.g. `"space:work,kind:doc"` or
/// `"space=work,kind=doc"`) into the space-separated `"key=value"` filter expected by
/// `cairn.proc.v1` `STORE_QUERY`.
pub(super) fn translate_tags_csv_to_filter(tags_csv: &str, dst: &mut [u8]) -> Result<usize, i64> {
    let bytes = tags_csv.as_bytes();
    let mut i = 0usize;
    let mut pos = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b',' || is_ascii_ws(bytes[i])) {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && bytes[i] != b',' && !is_ascii_ws(bytes[i]) {
            i += 1;
        }
        let tok = &bytes[start..i];
        if tok.is_empty() {
            continue;
        }
        if pos > 0 {
            if pos >= dst.len() {
                return Err(errno::ERR_OVERFLOW);
            }
            dst[pos] = b' ';
            pos += 1;
        }
        if pos + tok.len() > dst.len() {
            return Err(errno::ERR_OVERFLOW);
        }
        let has_eq = tok.contains(&b'=');
        let mut replaced_colon = false;
        for &b in tok {
            if !has_eq && !replaced_colon && b == b':' {
                dst[pos] = b'=';
                replaced_colon = true;
            } else {
                dst[pos] = b;
            }
            pos += 1;
        }
    }
    Ok(pos)
}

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

/// Decodes wire-encoded `STORE_QUERY` records into newline-delimited UTF-8 lines with ID:
/// `"<id>\t<name>\t<size>\t<0|1>\t<k1=v1,k2=v2>\n"`.
pub(super) fn format_store_find_records(raw: &[u8], out: Option<&mut [u8]>) -> Result<usize, i64> {
    let mut r = WireReader::new(raw);
    let count = r.read_u16().ok_or(errno::ERR_INVAL)? as usize;
    let mut w = OutWriter::new(out);
    for _ in 0..count {
        let hdr = decode_store_obj_summary(&mut r).ok_or(errno::ERR_INVAL)?;
        w.push_u64(hdr.id);
        w.push_byte(b'\t');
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

/// Queries `cairn-store` objects matching optional comma-separated `key:val` / `key=val` tags
/// (`tags_csv` may be NULL or empty to list all objects).
///
/// Writes newline-delimited UTF-8 records `"<id>\t<name>\t<size>\t<0|1>\t<k1=v1,k2=v2>\n"`
/// into `out_buf[0..out_cap]`. Passing `out_buf == NULL` and `out_cap == 0` queries the
/// required byte length without copying.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_store_find(
    tags_csv: *const c_char,
    out_buf: *mut u8,
    out_cap: usize,
) -> i64 {
    if out_cap > 0 && out_buf.is_null() {
        return errno::ERR_INVAL;
    }

    let mut filter_buf = [0u8; 512];
    let filter_len = if tags_csv.is_null() {
        0
    } else {
        let Ok(csv) = (unsafe { CStr::from_ptr(tags_csv).to_str() }) else {
            return errno::ERR_INVAL;
        };
        match translate_tags_csv_to_filter(csv, &mut filter_buf) {
            Ok(n) => n,
            Err(e) => return e,
        }
    };
    let filter = if filter_len == 0 {
        None
    } else {
        match core::str::from_utf8(&filter_buf[..filter_len]) {
            Ok(s) => Some(s),
            Err(_) => return errno::ERR_INVAL,
        }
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

    match format_store_find_records(&wire_buf[..n], out_opt) {
        Ok(written) => written as i64,
        Err(e) => e,
    }
}

/// Writes or creates named `cairn-store` object `name` from `data[0..len]` and applies
/// optional comma-separated `key:val` or `key=val` metadata tags from `tags_csv`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_store_put_tagged(
    name: *const c_char,
    data: *const u8,
    len: usize,
    tags_csv: *const c_char,
) -> i64 {
    if name.is_null() || (len > 0 && data.is_null()) {
        return errno::ERR_INVAL;
    }
    let Ok(name_str) = (unsafe { CStr::from_ptr(name).to_str() }) else {
        return errno::ERR_INVAL;
    };
    if name_str.is_empty() {
        return errno::ERR_INVAL;
    }
    let tags_str = if tags_csv.is_null() {
        ""
    } else {
        match unsafe { CStr::from_ptr(tags_csv).to_str() } {
            Ok(s) => s,
            Err(_) => return errno::ERR_INVAL,
        }
    };
    let payload = if len == 0 {
        &[][..]
    } else {
        unsafe { slice::from_raw_parts(data, len) }
    };

    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        let slot_size = pc.slab().slot_size() as usize;
        if slot_size == 0 {
            return errno::ERR_INVAL;
        }
        if payload.is_empty() {
            if let Err(e) = pc.store_put_chunk(state.rt.sys(), name_str, &[], false) {
                return e;
            }
        } else {
            for (idx, chunk) in payload.chunks(slot_size).enumerate() {
                if let Err(e) = pc.store_put_chunk(state.rt.sys(), name_str, chunk, idx > 0) {
                    return e;
                }
            }
        }

        let tag_bytes = tags_str.as_bytes();
        let mut tpos = 0usize;
        while tpos < tag_bytes.len() {
            let start = tpos;
            while tpos < tag_bytes.len() && tag_bytes[tpos] != b',' {
                tpos += 1;
            }
            let seg = unsafe { core::str::from_utf8_unchecked(&tag_bytes[start..tpos]) };
            if tpos < tag_bytes.len() {
                tpos += 1;
            }
            let tok = trim_ascii_str(seg);
            if tok.is_empty() {
                continue;
            }
            let tb = tok.as_bytes();
            let sep = tb
                .iter()
                .position(|&b| b == b'=')
                .or_else(|| tb.iter().position(|&b| b == b':'));
            let Some(sep_idx) = sep else {
                return errno::ERR_INVAL;
            };
            let k = trim_ascii_str(unsafe { core::str::from_utf8_unchecked(&tb[..sep_idx]) });
            let v = trim_ascii_str(unsafe { core::str::from_utf8_unchecked(&tb[sep_idx + 1..]) });
            if k.is_empty() {
                return errno::ERR_INVAL;
            }
            if let Err(e) = pc.store_tag(state.rt.sys(), name_str, k, Some(v)) {
                return e;
            }
        }
        errno::OK
    })
}

/// Convenience C-string wrapper creating an O(1) CoW `cairn-store` snapshot named `name`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_store_snapshot(name: *const c_char) -> i64 {
    if name.is_null() {
        return errno::ERR_INVAL;
    }
    let len = unsafe { CStr::from_ptr(name).to_bytes().len() };
    unsafe { cairn_store_snap_create(name, len) }
}
