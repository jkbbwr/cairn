//! Cairn OS Layer-0 Native Platform C ABI Bridge (`cairn-store`, `net`, `env`, wall-clock time).
//!
//! Exposes full L0 platform parity for standalone C11, C++20, and Zig applications
//! over the unified `RUNTIME` (`SystemRing` + `ProcClient` `cairn.proc.v1`).

use core::cell::UnsafeCell;
use core::ffi::c_char;
use core::slice;
use core::sync::atomic::{AtomicBool, Ordering};

use cairn_abi::{Sqe, errno, opcode};
use cairn_svc::proc::decode_fs_dir_entry;
use cairn_svc::{
    LaunchPropValue, WireReader, decode_store_obj_summary, decode_store_tag_pair,
};

use crate::RUNTIME;

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

#[inline]
unsafe fn ptr_len_to_str<'a>(ptr: *const c_char, len: usize) -> Result<&'a str, i64> {
    if len == 0 {
        return Ok("");
    }
    if ptr.is_null() {
        return Err(errno::ERR_INVAL);
    }
    let bytes = unsafe { slice::from_raw_parts(ptr.cast::<u8>(), len) };
    core::str::from_utf8(bytes).map_err(|_| errno::ERR_INVAL)
}

#[inline]
unsafe fn bytes_ptr_len_to_str<'a>(ptr: *const u8, len: usize) -> Result<&'a str, i64> {
    if len == 0 {
        return Ok("");
    }
    if ptr.is_null() {
        return Err(errno::ERR_INVAL);
    }
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    core::str::from_utf8(bytes).map_err(|_| errno::ERR_INVAL)
}

#[inline]
fn parse_ipv4_literal(s: &str) -> Option<[u8; 4]> {
    let mut parts = s.split('.');
    let a = parts.next()?.parse::<u8>().ok()?;
    let b = parts.next()?.parse::<u8>().ok()?;
    let c = parts.next()?.parse::<u8>().ok()?;
    let d = parts.next()?.parse::<u8>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some([a, b, c, d])
}

/// Zero-allocation byte formatter writing into an optional bounded slice while
/// tracking total uncompressed byte count.
struct OutWriter<'a> {
    dst: Option<&'a mut [u8]>,
    total: usize,
    overflowed: bool,
}

impl<'a> OutWriter<'a> {
    fn new(dst: Option<&'a mut [u8]>) -> Self {
        Self {
            dst,
            total: 0,
            overflowed: false,
        }
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        if let Some(buf) = self.dst.as_deref_mut() {
            if self.total < buf.len() {
                let avail = buf.len() - self.total;
                let n = bytes.len().min(avail);
                buf[self.total..self.total + n].copy_from_slice(&bytes[..n]);
                if n < bytes.len() {
                    self.overflowed = true;
                }
            } else if !bytes.is_empty() {
                self.overflowed = true;
            }
        }
        self.total = self.total.saturating_add(bytes.len());
    }

    #[inline]
    fn push_str(&mut self, s: &str) {
        self.push_bytes(s.as_bytes());
    }

    #[inline]
    fn push_byte(&mut self, b: u8) {
        self.push_bytes(&[b]);
    }

    fn push_u64(&mut self, mut val: u64) {
        let mut tmp = [0u8; 20];
        let mut n = 0usize;
        if val == 0 {
            tmp[0] = b'0';
            n = 1;
        } else {
            while val > 0 && n < tmp.len() {
                tmp[n] = b'0' + (val % 10) as u8;
                val /= 10;
                n += 1;
            }
            tmp[..n].reverse();
        }
        self.push_bytes(&tmp[..n]);
    }
}

/// Decodes wire-encoded `STORE_QUERY` records into newline-delimited UTF-8 lines:
/// `"<name>\t<size>\t<0|1>\t<k1=v1,k2=v2>\n"`.
fn format_store_query_records(raw: &[u8], out: Option<&mut [u8]>) -> Result<usize, i64> {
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

/// Decodes wire-encoded `FS_LIST_DIR` records into newline-delimited UTF-8 lines:
/// `"<name>\t<dir|file>\t<size>\n"`.
fn format_fs_list_dir_records(raw: &[u8], out: Option<&mut [u8]>) -> Result<usize, i64> {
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

// ---------------------------------------------------------------------------
// Full `cairn-store` L0 C ABI
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Filesystem directory & metadata L0 C ABI (`cairn.proc.v1`)
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Full `cairn::std::net` L0 C ABI
// ---------------------------------------------------------------------------

/// Resolves `host` (or dotted-quad IPv4 literal) to a 4-byte IPv4 address written into `out_ip4`.
///
/// Returns `0` (`CAIRN_OK`) on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_net_resolve(
    host_ptr: *const c_char,
    host_len: usize,
    out_ip4: *mut u8,
) -> i64 {
    if host_len == 0 || out_ip4.is_null() {
        return errno::ERR_INVAL;
    }
    let Ok(host) = (unsafe { ptr_len_to_str(host_ptr, host_len) }) else {
        return errno::ERR_INVAL;
    };
    if let Some(ip) = parse_ipv4_literal(host) {
        unsafe {
            core::ptr::copy_nonoverlapping(ip.as_ptr(), out_ip4, 4);
        }
        return errno::OK;
    }
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.net_dns_resolve(state.rt.sys(), host) {
            Ok(ip) => {
                unsafe {
                    core::ptr::copy_nonoverlapping(ip.as_ptr(), out_ip4, 4);
                }
                errno::OK
            }
            Err(e) => e,
        }
    })
}

/// Opens an outbound TCP connection to `(ip4[0..4], port)`.
///
/// Returns the non-negative `conn_id` on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_tcp_connect(ip4: *const u8, port: u16) -> i64 {
    if ip4.is_null() {
        return errno::ERR_INVAL;
    }
    let mut ip = [0u8; 4];
    unsafe {
        core::ptr::copy_nonoverlapping(ip4, ip.as_mut_ptr(), 4);
    }
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.net_tcp_connect(state.rt.sys(), ip, port) {
            Ok(conn_id) => conn_id as i64,
            Err(e) => e,
        }
    })
}

/// Binds a TCP listener on local `port`.
///
/// Returns `0` (`CAIRN_OK`) on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub extern "C" fn cairn_tcp_listen(port: u16) -> i64 {
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.net_tcp_listen(state.rt.sys(), port) {
            Ok(()) => errno::OK,
            Err(e) => e,
        }
    })
}

/// Accepts one incoming TCP connection on `port` (polling up to `max_polls` ticks).
///
/// Writes peer IPv4 to `out_peer_ip4` (if non-null) and peer port to `out_peer_port`
/// (if non-null). Returns the non-negative `conn_id` on success, `CAIRN_ERR_AGAIN` if no
/// connection arrived, or another negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_tcp_accept(
    port: u16,
    max_polls: u32,
    out_peer_ip4: *mut u8,
    out_peer_port: *mut u16,
) -> i64 {
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.net_tcp_accept(state.rt.sys(), port, max_polls) {
            Ok((conn_id, peer_ip, peer_port)) => {
                if !out_peer_ip4.is_null() {
                    unsafe {
                        core::ptr::copy_nonoverlapping(peer_ip.as_ptr(), out_peer_ip4, 4);
                    }
                }
                if !out_peer_port.is_null() {
                    unsafe {
                        out_peer_port.write(peer_port);
                    }
                }
                conn_id as i64
            }
            Err(e) => e,
        }
    })
}

/// Receives up to `out_cap` bytes from TCP connection `conn_id` into `out_buf`.
///
/// Returns bytes read (`>= 0`, `0` on EOF) or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_tcp_read(conn_id: u32, out_buf: *mut u8, out_cap: usize) -> i64 {
    if out_cap == 0 {
        return 0;
    }
    if out_buf.is_null() {
        return errno::ERR_INVAL;
    }
    let out = unsafe { slice::from_raw_parts_mut(out_buf, out_cap) };
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.net_tcp_recv(state.rt.sys(), conn_id, out) {
            Ok(n) => n as i64,
            Err(e) => e,
        }
    })
}

/// Sends up to `data_len` bytes from `data_ptr` on TCP connection `conn_id`.
///
/// Returns bytes sent (`>= 0`) or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_tcp_write(
    conn_id: u32,
    data_ptr: *const u8,
    data_len: usize,
) -> i64 {
    if data_len == 0 {
        return 0;
    }
    if data_ptr.is_null() {
        return errno::ERR_INVAL;
    }
    let data = unsafe { slice::from_raw_parts(data_ptr, data_len) };
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.net_tcp_send(state.rt.sys(), conn_id, data) {
            Ok(n) => n as i64,
            Err(e) => e,
        }
    })
}

/// Closes TCP connection `conn_id`.
///
/// Returns `0` (`CAIRN_OK`) on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub extern "C" fn cairn_tcp_close(conn_id: u32) -> i64 {
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.net_tcp_close(state.rt.sys(), conn_id) {
            Ok(()) => errno::OK,
            Err(e) => e,
        }
    })
}

/// Sends a UDP datagram of `data_len` bytes to `(dst_ip4[0..4], dst_port)` from `src_port`.
///
/// Returns bytes sent (`>= 0`) or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_udp_send(
    dst_ip4: *const u8,
    dst_port: u16,
    src_port: u16,
    data_ptr: *const u8,
    data_len: usize,
) -> i64 {
    if dst_ip4.is_null() || (data_len > 0 && data_ptr.is_null()) {
        return errno::ERR_INVAL;
    }
    let mut dst_ip = [0u8; 4];
    unsafe {
        core::ptr::copy_nonoverlapping(dst_ip4, dst_ip.as_mut_ptr(), 4);
    }
    let data = if data_len == 0 {
        &[][..]
    } else {
        unsafe { slice::from_raw_parts(data_ptr, data_len) }
    };
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.net_udp_send(state.rt.sys(), dst_ip, dst_port, src_port, data) {
            Ok(n) => n as i64,
            Err(e) => e,
        }
    })
}

/// Receives a UDP datagram on `local_port` into `out_buf[0..out_cap]`.
///
/// Writes source IPv4 to `out_src_ip4` (if non-null) and source port to `out_src_port`
/// (if non-null). Returns payload bytes received (`>= 0`), `CAIRN_ERR_AGAIN` if no
/// packet is pending, or another negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_udp_recv(
    local_port: u16,
    out_buf: *mut u8,
    out_cap: usize,
    out_src_ip4: *mut u8,
    out_src_port: *mut u16,
) -> i64 {
    if out_cap == 0 || out_buf.is_null() {
        return errno::ERR_INVAL;
    }
    let out = unsafe { slice::from_raw_parts_mut(out_buf, out_cap) };
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.net_udp_recv(state.rt.sys(), local_port, out) {
            Ok((n, src_ip, src_port)) => {
                if !out_src_ip4.is_null() {
                    unsafe {
                        core::ptr::copy_nonoverlapping(src_ip.as_ptr(), out_src_ip4, 4);
                    }
                }
                if !out_src_port.is_null() {
                    unsafe {
                        out_src_port.write(src_port);
                    }
                }
                n as i64
            }
            Err(e) => e,
        }
    })
}

// ---------------------------------------------------------------------------
// Scoped Environment Overlay + LaunchBlock Properties (`cairn_env_*`)
// ---------------------------------------------------------------------------

const ENV_MAX_ENTRIES: usize = 32;
const ENV_MAX_KEY: usize = 64;
const ENV_MAX_VAL: usize = 256;

const ENV_SLOT_EMPTY: u8 = 0;
const ENV_SLOT_SET: u8 = 1;
const ENV_SLOT_REMOVED: u8 = 2;

#[derive(Clone, Copy)]
struct EnvSlot {
    state: u8,
    key_len: u8,
    val_len: u16,
    key: [u8; ENV_MAX_KEY],
    val: [u8; ENV_MAX_VAL],
}

impl EnvSlot {
    const fn empty() -> Self {
        Self {
            state: ENV_SLOT_EMPTY,
            key_len: 0,
            val_len: 0,
            key: [0; ENV_MAX_KEY],
            val: [0; ENV_MAX_VAL],
        }
    }

    #[inline]
    fn key_bytes(&self) -> &[u8] {
        &self.key[..self.key_len as usize]
    }

    #[inline]
    fn val_bytes(&self) -> &[u8] {
        &self.val[..self.val_len as usize]
    }
}

struct EnvOverlay {
    entries: [EnvSlot; ENV_MAX_ENTRIES],
}

impl EnvOverlay {
    const fn new() -> Self {
        Self {
            entries: [EnvSlot::empty(); ENV_MAX_ENTRIES],
        }
    }

    fn reset(&mut self) {
        for slot in &mut self.entries {
            slot.state = ENV_SLOT_EMPTY;
            slot.key_len = 0;
            slot.val_len = 0;
        }
    }

    fn find_index(&self, key: &[u8]) -> Option<usize> {
        for (i, slot) in self.entries.iter().enumerate() {
            if slot.state != ENV_SLOT_EMPTY && slot.key_bytes() == key {
                return Some(i);
            }
        }
        None
    }

    fn find_empty_index(&self) -> Option<usize> {
        self.entries.iter().position(|s| s.state == ENV_SLOT_EMPTY)
    }

    fn set(&mut self, key: &[u8], val: &[u8]) -> Result<(), i64> {
        if key.is_empty() || key.len() > ENV_MAX_KEY || val.len() > ENV_MAX_VAL {
            return Err(errno::ERR_INVAL);
        }
        let idx = match self.find_index(key) {
            Some(i) => i,
            None => self.find_empty_index().ok_or(errno::ERR_NOMEM)?,
        };
        let slot = &mut self.entries[idx];
        slot.state = ENV_SLOT_SET;
        slot.key_len = key.len() as u8;
        slot.val_len = val.len() as u16;
        slot.key[..key.len()].copy_from_slice(key);
        slot.val[..val.len()].copy_from_slice(val);
        Ok(())
    }
}

struct EnvCell {
    lock: AtomicBool,
    inner: UnsafeCell<EnvOverlay>,
}

// SAFETY: Access to `inner` is serialized by `self.lock`.
unsafe impl Sync for EnvCell {}

impl EnvCell {
    const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: UnsafeCell::new(EnvOverlay::new()),
        }
    }

    fn with_lock<R>(&self, f: impl FnOnce(&mut EnvOverlay) -> R) -> R {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        struct Guard<'a>(&'a AtomicBool);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _guard = Guard(&self.lock);
        let overlay = unsafe { &mut *self.inner.get() };
        f(overlay)
    }
}

static ENV_OVERLAY: EnvCell = EnvCell::new();

pub(crate) fn env_overlay_reset() {
    ENV_OVERLAY.with_lock(|ov| ov.reset());
}

fn copy_env_value(val: &[u8], out_buf: *mut c_char, out_cap: usize) -> i64 {
    if out_buf.is_null() {
        return if out_cap == 0 {
            val.len() as i64
        } else {
            errno::ERR_INVAL
        };
    }
    if val.len() > out_cap {
        if out_cap > 0 {
            let out = unsafe { slice::from_raw_parts_mut(out_buf.cast::<u8>(), out_cap) };
            let copy_len = out_cap - 1;
            out[..copy_len].copy_from_slice(&val[..copy_len]);
            out[copy_len] = 0;
        }
        return errno::ERR_OVERFLOW;
    }
    let out = unsafe { slice::from_raw_parts_mut(out_buf.cast::<u8>(), out_cap) };
    if !val.is_empty() {
        out[..val.len()].copy_from_slice(val);
    }
    if val.len() < out_cap {
        out[val.len()] = 0;
    }
    val.len() as i64
}

fn format_i64_into(val: i64, buf: &mut [u8; 32]) -> usize {
    let mut pos = 0usize;
    let mut mag: u64 = if val < 0 {
        buf[0] = b'-';
        pos = 1;
        val.unsigned_abs()
    } else {
        val as u64
    };
    let start = pos;
    if mag == 0 {
        buf[pos] = b'0';
        pos += 1;
    } else {
        while mag > 0 && pos < buf.len() {
            buf[pos] = b'0' + (mag % 10) as u8;
            mag /= 10;
            pos += 1;
        }
        buf[start..pos].reverse();
    }
    pos
}

fn format_cap_into(raw: u32, buf: &mut [u8; 32]) -> usize {
    buf[0] = b'@';
    let mut pos = 1usize;
    let mut val = raw as u64;
    if val == 0 {
        buf[pos] = b'0';
        pos += 1;
    } else {
        while val > 0 && pos < buf.len() {
            buf[pos] = b'0' + (val % 10) as u8;
            val /= 10;
            pos += 1;
        }
        buf[1..pos].reverse();
    }
    pos
}

/// Reads scoped environment variable `key` (checking the mutable in-process overlay first,
/// then falling back to `LaunchBlock` slot-15 typed properties).
///
/// - Copies UTF-8 value bytes into `out_buf[0..out_cap]` and writes a convenience `'\0'`
///   terminator whenever `len < out_cap`.
/// - Passing `out_buf == NULL` and `out_cap == 0` queries the value byte length without copying.
/// - Returns byte length (`>= 0`), `CAIRN_ERR_OVERFLOW` if `len > out_cap`, or `CAIRN_ERR_INVAL`
///   if the key is unset or invalid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_env_get(
    key_ptr: *const c_char,
    key_len: usize,
    out_buf: *mut c_char,
    out_cap: usize,
) -> i64 {
    if key_len == 0 {
        return errno::ERR_INVAL;
    }
    let Ok(key) = (unsafe { ptr_len_to_str(key_ptr, key_len) }) else {
        return errno::ERR_INVAL;
    };
    if out_buf.is_null() && out_cap > 0 {
        return errno::ERR_INVAL;
    }

    // 1. Check mutable in-process overlay first.
    let overlay_res: Option<Result<i64, ()>> = ENV_OVERLAY.with_lock(|ov| {
        let idx = ov.find_index(key.as_bytes())?;
        let slot = &ov.entries[idx];
        match slot.state {
            ENV_SLOT_SET => Some(Ok(copy_env_value(slot.val_bytes(), out_buf, out_cap))),
            ENV_SLOT_REMOVED => Some(Err(())),
            _ => None,
        }
    });
    if let Some(res) = overlay_res {
        return match res {
            Ok(rc) => rc,
            Err(()) => errno::ERR_INVAL,
        };
    }

    // 2. Fall back to LaunchBlock slot-15 typed properties.
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_ref() else {
            return errno::ERR_INVAL;
        };
        let Some(rc) = state.with_launch_view(|view| match view.prop_by_key(key) {
            Some(LaunchPropValue::Str(s)) => copy_env_value(s.as_bytes(), out_buf, out_cap),
            Some(LaunchPropValue::Int(v)) => {
                let mut tmp = [0u8; 32];
                let n = format_i64_into(v, &mut tmp);
                copy_env_value(&tmp[..n], out_buf, out_cap)
            }
            Some(LaunchPropValue::Bool(b)) => {
                let s: &[u8] = if b { b"true" } else { b"false" };
                copy_env_value(s, out_buf, out_cap)
            }
            Some(LaunchPropValue::Cap(c)) => {
                let mut tmp = [0u8; 32];
                let n = format_cap_into(c.raw(), &mut tmp);
                copy_env_value(&tmp[..n], out_buf, out_cap)
            }
            None => errno::ERR_INVAL,
        }) else {
            return errno::ERR_INVAL;
        };
        rc
    })
}

/// Sets or updates scoped environment variable `key` to `val` in this domain's
/// in-process overlay (never implicitly inherited by child domains).
///
/// Returns `0` (`CAIRN_OK`), `CAIRN_ERR_INVAL`, or `CAIRN_ERR_NOMEM` if the overlay is full.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_env_set(
    key_ptr: *const c_char,
    key_len: usize,
    val_ptr: *const c_char,
    val_len: usize,
) -> i64 {
    if key_len == 0 {
        return errno::ERR_INVAL;
    }
    let Ok(key) = (unsafe { ptr_len_to_str(key_ptr, key_len) }) else {
        return errno::ERR_INVAL;
    };
    let Ok(val) = (unsafe { ptr_len_to_str(val_ptr, val_len) }) else {
        return errno::ERR_INVAL;
    };
    ENV_OVERLAY.with_lock(|ov| match ov.set(key.as_bytes(), val.as_bytes()) {
        Ok(()) => errno::OK,
        Err(e) => e,
    })
}

/// Removes scoped environment variable `key` from this domain's effective environment.
///
/// If `key` was provided in `LaunchBlock` slot-15 properties, installs a tombstone in the
/// in-process overlay so subsequent `cairn_env_get` calls report it absent.
/// Returns `0` (`CAIRN_OK`) if removed, `CAIRN_ERR_INVAL` if unset, or `CAIRN_ERR_NOMEM`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_env_remove(key_ptr: *const c_char, key_len: usize) -> i64 {
    if key_len == 0 {
        return errno::ERR_INVAL;
    }
    let Ok(key) = (unsafe { ptr_len_to_str(key_ptr, key_len) }) else {
        return errno::ERR_INVAL;
    };

    let in_launch_props = RUNTIME.with_lock(|slot| {
        slot.as_ref()
            .and_then(|s| s.with_launch_view(|v| v.prop_by_key(key).is_some()))
            .unwrap_or(false)
    });

    ENV_OVERLAY.with_lock(|ov| {
        if let Some(idx) = ov.find_index(key.as_bytes()) {
            let entry = &mut ov.entries[idx];
            if entry.state == ENV_SLOT_REMOVED {
                return errno::ERR_INVAL;
            }
            if in_launch_props {
                entry.state = ENV_SLOT_REMOVED;
                entry.val_len = 0;
            } else {
                entry.state = ENV_SLOT_EMPTY;
                entry.key_len = 0;
                entry.val_len = 0;
            }
            return errno::OK;
        }

        if !in_launch_props {
            return errno::ERR_INVAL;
        }
        if key.len() > ENV_MAX_KEY {
            return errno::ERR_INVAL;
        }
        let Some(idx) = ov.find_empty_index() else {
            return errno::ERR_NOMEM;
        };
        let entry = &mut ov.entries[idx];
        entry.state = ENV_SLOT_REMOVED;
        entry.key_len = key.len() as u8;
        entry.val_len = 0;
        entry.key[..key.len()].copy_from_slice(key.as_bytes());
        errno::OK
    })
}

/// Returns wall-clock UTC Unix timestamp in seconds read from the platform hardware RTC
/// via `OP_SYS_INFO(4)` (or `0` if uninitialized / unavailable).
#[unsafe(no_mangle)]
pub extern "C" fn cairn_wall_clock_unix_secs() -> u64 {
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return 0;
        };
        let ud = state.rt.next_user_data();
        match state.rt.sys().submit_sync(Sqe {
            opcode: opcode::OP_SYS_INFO,
            user_data: ud,
            args: [4, 0, 0, 0],
            ..Sqe::default()
        }) {
            Ok(cqe) if cqe.result >= 0 => cqe.aux64,
            _ => 0,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{cairn_app_init, cairn_domain_id};
    use cairn_abi::{ActiveBitmap, CapId, ConsumerControl, Cqe, ProducerControl, RingConsumer};
    use cairn_rt::UserBootstrap;
    use cairn_svc::proc::encode_fs_dir_entry;
    use cairn_svc::{
        LAUNCH_SLAB_SLOT_IDX, LaunchProp, WireWriter, encode_launch_block_with_props,
        encode_store_obj_summary,
    };
    use core::ptr::{self, NonNull};
    use std::boxed::Box;
    use std::vec;

    #[test]
    fn store_query_formatting_and_overflow() {
        let mut wire = [0u8; 256];
        let mut w = WireWriter::new(&mut wire);
        assert!(w.write_u16(2));
        assert!(encode_store_obj_summary(
            &mut w,
            1,
            "doc/readme",
            42,
            true,
            &[("lang", "en"), ("kind", "doc")],
        ));
        assert!(encode_store_obj_summary(&mut w, 2, "tmp/log", 128, false, &[]));
        let wire_len = w.finish();

        let expected = b"doc/readme\t42\t1\tlang=en,kind=doc\ntmp/log\t128\t0\t\n";
        let size_only = format_store_query_records(&wire[..wire_len], None).unwrap();
        assert_eq!(size_only, expected.len());

        let mut out = [0u8; 128];
        let written = format_store_query_records(&wire[..wire_len], Some(&mut out)).unwrap();
        assert_eq!(&out[..written], expected);

        let mut tiny = [0u8; 8];
        assert_eq!(
            format_store_query_records(&wire[..wire_len], Some(&mut tiny)),
            Err(errno::ERR_OVERFLOW)
        );
        assert_eq!(&tiny, &expected[..8]);
    }

    #[test]
    fn fs_list_dir_formatting_and_null_overflow_guards() {
        let mut wire = [0u8; 256];
        let mut w = WireWriter::new(&mut wire);
        assert!(w.write_u16(3));
        assert!(encode_fs_dir_entry(&mut w, "bin", true, 4096));
        assert!(encode_fs_dir_entry(&mut w, "notes.txt", false, 512));
        assert!(encode_fs_dir_entry(&mut w, "empty", false, 0));
        let wire_len = w.finish();

        let expected = b"bin\tdir\t4096\nnotes.txt\tfile\t512\nempty\tfile\t0\n";
        let size_only = format_fs_list_dir_records(&wire[..wire_len], None).unwrap();
        assert_eq!(size_only, expected.len());

        let mut out = [0u8; 128];
        let written = format_fs_list_dir_records(&wire[..wire_len], Some(&mut out)).unwrap();
        assert_eq!(&out[..written], expected);

        let mut tiny = [0u8; 10];
        assert_eq!(
            format_fs_list_dir_records(&wire[..wire_len], Some(&mut tiny)),
            Err(errno::ERR_OVERFLOW)
        );
        assert_eq!(&tiny, &expected[..10]);

        // Empty directory wire payload formats to 0 bytes cleanly even into an empty slice.
        let empty_dir_wire = 0u16.to_le_bytes();
        assert_eq!(format_fs_list_dir_records(&empty_dir_wire, None), Ok(0));
        assert_eq!(
            format_fs_list_dir_records(&empty_dir_wire, Some(&mut [])),
            Ok(0)
        );
        // Truncated wire payload is rejected.
        assert_eq!(
            format_fs_list_dir_records(&wire[..wire_len - 1], None),
            Err(errno::ERR_INVAL)
        );

        // Null, zero-length, non-UTF-8, and null-with-nonzero-cap guards.
        let path = b"/ext4/demo";
        let bad_utf8 = [0xFFu8, 0xFEu8];
        let mut is_dir = 0u8;
        let mut size = 0u64;

        assert_eq!(unsafe { cairn_fs_mkdir(ptr::null(), 5) }, errno::ERR_INVAL);
        assert_eq!(
            unsafe { cairn_fs_mkdir(path.as_ptr(), 0) },
            errno::ERR_INVAL
        );
        assert_eq!(
            unsafe { cairn_fs_mkdir(bad_utf8.as_ptr(), bad_utf8.len()) },
            errno::ERR_INVAL
        );

        assert_eq!(unsafe { cairn_fs_remove(ptr::null(), 5) }, errno::ERR_INVAL);
        assert_eq!(
            unsafe { cairn_fs_remove(path.as_ptr(), 0) },
            errno::ERR_INVAL
        );
        assert_eq!(
            unsafe { cairn_fs_remove(bad_utf8.as_ptr(), bad_utf8.len()) },
            errno::ERR_INVAL
        );

        assert_eq!(
            unsafe { cairn_fs_stat(ptr::null(), 5, &mut is_dir, &mut size) },
            errno::ERR_INVAL
        );
        assert_eq!(
            unsafe { cairn_fs_stat(path.as_ptr(), 0, &mut is_dir, &mut size) },
            errno::ERR_INVAL
        );
        assert_eq!(
            unsafe { cairn_fs_stat(bad_utf8.as_ptr(), bad_utf8.len(), ptr::null_mut(), ptr::null_mut()) },
            errno::ERR_INVAL
        );

        assert_eq!(
            unsafe { cairn_fs_list_dir(ptr::null(), 5, out.as_mut_ptr(), out.len()) },
            errno::ERR_INVAL
        );
        assert_eq!(
            unsafe { cairn_fs_list_dir(path.as_ptr(), 0, out.as_mut_ptr(), out.len()) },
            errno::ERR_INVAL
        );
        assert_eq!(
            unsafe { cairn_fs_list_dir(bad_utf8.as_ptr(), bad_utf8.len(), out.as_mut_ptr(), out.len()) },
            errno::ERR_INVAL
        );
        assert_eq!(
            unsafe { cairn_fs_list_dir(path.as_ptr(), path.len(), ptr::null_mut(), 16) },
            errno::ERR_INVAL
        );
    }

    #[test]
    fn net_resolve_ipv4_literal_and_null_guards() {
        let mut ip = [0u8; 4];
        let host = b"10.0.2.15";
        let rc = unsafe {
            cairn_net_resolve(host.as_ptr().cast::<c_char>(), host.len(), ip.as_mut_ptr())
        };
        assert_eq!(rc, errno::OK);
        assert_eq!(ip, [10, 0, 2, 15]);

        assert_eq!(
            unsafe { cairn_net_resolve(ptr::null(), 4, ip.as_mut_ptr()) },
            errno::ERR_INVAL
        );
        assert_eq!(
            unsafe { cairn_net_resolve(host.as_ptr().cast::<c_char>(), host.len(), ptr::null_mut()) },
            errno::ERR_INVAL
        );
        assert_eq!(unsafe { cairn_tcp_connect(ptr::null(), 80) }, errno::ERR_INVAL);
        assert_eq!(unsafe { cairn_tcp_read(1, ptr::null_mut(), 8) }, errno::ERR_INVAL);
        assert_eq!(unsafe { cairn_tcp_write(1, ptr::null(), 8) }, errno::ERR_INVAL);
        assert_eq!(
            unsafe { cairn_udp_send(ptr::null(), 53, 0, ptr::null(), 0) },
            errno::ERR_INVAL
        );
        assert_eq!(
            unsafe { cairn_udp_recv(53, ptr::null_mut(), 16, ptr::null_mut(), ptr::null_mut()) },
            errno::ERR_INVAL
        );
    }

    #[test]
    fn env_overlay_launch_props_and_wall_clock_sqe() {
        let _guard = crate::TEST_LOCK.lock().unwrap();

        const LEN: u32 = 16;
        const SLOT_SIZE: u32 = 512;
        const SLOT_COUNT: u32 = 16;

        let mut prod = Box::new(ProducerControl::new());
        let mut cons = Box::new(ConsumerControl::new());
        let mut sq = vec![Sqe::default(); LEN as usize].into_boxed_slice();
        let mut cq = vec![Cqe::default(); LEN as usize].into_boxed_slice();
        let bitmap = Box::new(ActiveBitmap::new());
        let mut slab = vec![0u8; (SLOT_SIZE * SLOT_COUNT) as usize].into_boxed_slice();

        let slot15_off = (LAUNCH_SLAB_SLOT_IDX * SLOT_SIZE) as usize;
        let props = [
            LaunchProp {
                key: "THEME",
                value: LaunchPropValue::Str("nord"),
            },
            LaunchProp {
                key: "TABSTOP",
                value: LaunchPropValue::Int(-4),
            },
            LaunchProp {
                key: "COLOR",
                value: LaunchPropValue::Bool(true),
            },
            LaunchProp {
                key: "BROKER",
                value: LaunchPropValue::Cap(CapId(7)),
            },
        ];
        encode_launch_block_with_props(
            &mut slab[slot15_off..slot15_off + SLOT_SIZE as usize],
            0,
            &["prog"],
            &[],
            &props,
        )
        .unwrap();

        let prod_nn = NonNull::new(prod.as_mut() as *mut ProducerControl).unwrap();
        let cons_nn = NonNull::new(cons.as_mut() as *mut ConsumerControl).unwrap();
        let sq_nn = NonNull::new(sq.as_mut_ptr()).unwrap();
        let cq_nn = NonNull::new(cq.as_mut_ptr()).unwrap();
        let mut consumer =
            unsafe { RingConsumer::new(prod_nn, cons_nn, sq_nn, LEN, cq_nn, LEN) };

        let boot = UserBootstrap {
            sys_prod_va: prod_nn.as_ptr() as usize,
            sys_cons_va: cons_nn.as_ptr() as usize,
            sys_sq_va: sq_nn.as_ptr() as usize,
            sys_cq_va: cq_nn.as_ptr() as usize,
            sys_sq_len: LEN,
            sys_cq_len: LEN,
            active_bitmap_va: (&*bitmap as *const ActiveBitmap) as usize,
            peer_prod_va: 0,
            peer_cons_va: 0,
            peer_sq_va: 0,
            peer_cq_va: 0,
            peer_ring_len: 0,
            slab_va: slab.as_mut_ptr() as usize,
            slab_slot: 1,
            slab_gen: 2,
            slab_slot_size: SLOT_SIZE,
            slab_slot_count: SLOT_COUNT,
            peer_doorbell_cap: 0,
            cap_endpoint_cap: 0,
            peer_watch_idx: 0,
            domain_id: 55,
            is_producer: 0,
        };

        assert_eq!(
            unsafe { cairn_app_init(&boot as *const UserBootstrap as usize, 0) },
            0
        );
        assert_eq!(cairn_domain_id(), 55);

        let mut buf = [0u8; 64];
        let get = |k: &str, b: &mut [u8]| unsafe {
            cairn_env_get(
                k.as_ptr().cast::<c_char>(),
                k.len(),
                b.as_mut_ptr().cast::<c_char>(),
                b.len(),
            )
        };

        // Read all 4 LaunchProp variants.
        assert_eq!(get("THEME", &mut buf), 4);
        assert_eq!(&buf[..4], b"nord");
        assert_eq!(buf[4], 0);

        assert_eq!(get("TABSTOP", &mut buf), 2);
        assert_eq!(&buf[..2], b"-4");

        assert_eq!(get("COLOR", &mut buf), 4);
        assert_eq!(&buf[..4], b"true");

        assert_eq!(get("BROKER", &mut buf), 2);
        assert_eq!(&buf[..2], b"@7");

        // Override launch prop via cairn_env_set.
        assert_eq!(
            unsafe {
                cairn_env_set(
                    b"THEME".as_ptr().cast::<c_char>(),
                    5,
                    b"solarized".as_ptr().cast::<c_char>(),
                    9,
                )
            },
            errno::OK
        );
        assert_eq!(get("THEME", &mut buf), 9);
        assert_eq!(&buf[..9], b"solarized");

        // Remove launch prop installs tombstone so fallback does not resurface it.
        assert_eq!(
            unsafe { cairn_env_remove(b"THEME".as_ptr().cast::<c_char>(), 5) },
            errno::OK
        );
        assert_eq!(get("THEME", &mut buf), errno::ERR_INVAL);
        assert_eq!(
            unsafe { cairn_env_remove(b"THEME".as_ptr().cast::<c_char>(), 5) },
            errno::ERR_INVAL
        );

        // Fresh in-process key set + query length + remove.
        assert_eq!(
            unsafe {
                cairn_env_set(
                    b"CUSTOM".as_ptr().cast::<c_char>(),
                    6,
                    b"hello".as_ptr().cast::<c_char>(),
                    5,
                )
            },
            errno::OK
        );
        assert_eq!(
            unsafe { cairn_env_get(b"CUSTOM".as_ptr().cast::<c_char>(), 6, ptr::null_mut(), 0) },
            5
        );
        assert_eq!(get("CUSTOM", &mut buf), 5);
        assert_eq!(&buf[..5], b"hello");
        assert_eq!(
            unsafe { cairn_env_remove(b"CUSTOM".as_ptr().cast::<c_char>(), 6) },
            errno::OK
        );
        assert_eq!(get("CUSTOM", &mut buf), errno::ERR_INVAL);

        // Wall-clock stages OP_SYS_INFO(4).
        assert_eq!(cairn_wall_clock_unix_secs(), 0);
        let wsqe = consumer.pop_sqe().expect("expected OP_SYS_INFO(4)");
        assert_eq!(wsqe.opcode, opcode::OP_SYS_INFO);
        assert_eq!(wsqe.args[0], 4);

        RUNTIME.with_lock(|slot| {
            *slot = None;
        });
        env_overlay_reset();
    }
}
