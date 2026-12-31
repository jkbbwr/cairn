//! Scoped environment overlay (`LaunchBlock` slot-15 properties) and wall-clock time C ABI.

use core::cell::UnsafeCell;
use core::ffi::c_char;
use core::slice;
use core::sync::atomic::{AtomicBool, Ordering};

use cairn_abi::{Sqe, errno, opcode};
use cairn_svc::LaunchPropValue;

use crate::RUNTIME;

use super::ptr_len_to_str;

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

/// Writes all active scoped environment variables (`LaunchBlock` string props merged with
/// the in-process overlay) into `out_buf[0..out_cap]` as NUL-terminated `"KEY=VAL\0"` entries.
/// Passing `out_buf == NULL` and `out_cap == 0` queries the required byte length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_env_list(out_buf: *mut u8, out_cap: usize) -> i64 {
    if out_buf.is_null() && out_cap != 0 {
        return errno::ERR_INVAL;
    }
    let out = if out_buf.is_null() {
        &mut [][..]
    } else {
        unsafe { slice::from_raw_parts_mut(out_buf, out_cap) }
    };

    let mut pos = 0usize;
    let mut total = 0usize;
    let mut emit_pair = |k: &[u8], v: &[u8]| {
        let need = k.len() + 1 + v.len() + 1;
        total += need;
        if !out.is_empty() && pos + need <= out.len() {
            out[pos..pos + k.len()].copy_from_slice(k);
            pos += k.len();
            out[pos] = b'=';
            pos += 1;
            out[pos..pos + v.len()].copy_from_slice(v);
            pos += v.len();
            out[pos] = 0;
            pos += 1;
        }
    };

    ENV_OVERLAY.with_lock(|ov| {
        RUNTIME.with_lock(|slot| {
            if let Some(state) = slot.as_ref() {
                state.with_launch_view(|view| {
                    let count = view.prop_count();
                    for idx in 0..count {
                        if let Some(prop) = view.prop(idx)
                            && let LaunchPropValue::Str(val) = prop.value
                        {
                            let kb = prop.key.as_bytes();
                            if ov.find_index(kb).is_none() {
                                emit_pair(kb, val.as_bytes());
                            }
                        }
                    }
                });
            }
        });

        for slot in &ov.entries {
            if slot.state == ENV_SLOT_SET {
                emit_pair(slot.key_bytes(), slot.val_bytes());
            }
        }
    });

    if out_buf.is_null() {
        total as i64
    } else if total > out_cap {
        errno::ERR_OVERFLOW
    } else {
        pos as i64
    }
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
