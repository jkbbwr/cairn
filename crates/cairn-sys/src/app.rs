//! High-level Cairn OS application runtime C ABI (`cairn_app_*`).
//!
//! Layers over [`Runtime`], [`ProcClient`] (`cairn.proc.v1`), and [`DemandZeroHeap`]
//! so C11, C++20, and Zig programs can access arguments, buffered stdout/stdin,
//! `cairn-store` objects, filesystem files, monotonic time/sleep, capability grant
//! claiming, and clean exit without constructing raw SQEs.

use core::ffi::{CStr, c_char, c_int};
use core::mem::size_of;
use core::slice;

use cairn_abi::{CapId, Sqe, enter_flags, errno, opcode};
use cairn_rt::{UserBootstrap, ring_enter};
use cairn_std::app::Runtime;
use cairn_svc::{
    LAUNCH_FLAG_INTERACTIVE, LAUNCH_SLAB_SLOT_IDX, LaunchGrant, LaunchHeader, LaunchView,
    ProcClient,
};

use crate::{AppState, DEFAULT_HEAP_BASE_VA, GLOBAL_HEAP, RUNTIME};

#[inline]
fn write_raw_parts(
    rt: &mut Runtime,
    proc: Option<&mut ProcClient>,
    bytes: &[u8],
) -> Result<usize, i64> {
    if bytes.is_empty() {
        return Ok(0);
    }
    match proc {
        Some(pc) => pc.write_stdout(rt.sys(), bytes),
        None => rt.write_console(bytes),
    }
}

impl AppState {
    fn with_launch_view<R>(&self, f: impl FnOnce(LaunchView<'_>) -> R) -> Option<R> {
        if let Some(pc) = self.proc.as_ref() {
            return pc.launch_view().map(f);
        }
        let boot = self.rt.bootstrap();
        if boot.slab_va == 0
            || boot.slab_slot_count <= LAUNCH_SLAB_SLOT_IDX
            || (boot.slab_slot_size as usize) < size_of::<LaunchHeader>()
        {
            return None;
        }
        // SAFETY: `boot` slab pointers were validated at `cairn_app_init` / `cairn_runtime_init`.
        let slab = unsafe { boot.slab_view() };
        let slice = slab.slot_slice(LAUNCH_SLAB_SLOT_IDX, 0, slab.slot_size())?;
        LaunchView::parse(slice).map(f)
    }

    fn flush_out(&mut self) -> Result<(), i64> {
        let pending = self.out_len;
        if pending == 0 {
            return Ok(());
        }
        let res = write_raw_parts(&mut self.rt, self.proc.as_mut(), &self.out_buf[..pending]);
        match res {
            Ok(written) => {
                if written >= pending {
                    self.out_len = 0;
                } else {
                    let rem = pending - written;
                    self.out_buf.copy_within(written..pending, 0);
                    self.out_len = rem;
                }
                Ok(())
            }
            Err(e) => {
                self.out_len = 0;
                Err(e)
            }
        }
    }

    fn write_buffered(&mut self, bytes: &[u8]) -> Result<usize, i64> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let has_newline = bytes.contains(&b'\n');
        let fits = self.out_len + bytes.len() <= self.out_buf.len();

        if !has_newline && fits {
            self.out_buf[self.out_len..self.out_len + bytes.len()].copy_from_slice(bytes);
            self.out_len += bytes.len();
            return Ok(bytes.len());
        }

        if self.out_len > 0 {
            if fits {
                self.out_buf[self.out_len..self.out_len + bytes.len()].copy_from_slice(bytes);
                self.out_len += bytes.len();
                self.flush_out()?;
                return Ok(bytes.len());
            }
            self.flush_out()?;
        }

        write_raw_parts(&mut self.rt, self.proc.as_mut(), bytes)
    }

    fn read_in(&mut self, out: &mut [u8]) -> Result<usize, i64> {
        if self.out_len > 0 {
            let _ = self.flush_out();
        }
        if out.is_empty() {
            return Ok(0);
        }
        match self.proc.as_mut() {
            Some(pc) => pc.read_stdin(self.rt.sys(), out),
            None => self.rt.read_console(out),
        }
    }

    fn finish_exit(&mut self, code: i32) -> Result<(), i64> {
        let _ = self.flush_out();
        if let Some(pc) = self.proc.as_mut() {
            pc.exit(self.rt.sys(), code as i64)?;
        }
        Ok(())
    }
}

#[inline]
unsafe fn cstr_to_str<'a>(ptr: *const c_char) -> Result<&'a str, i64> {
    if ptr.is_null() {
        return Err(errno::ERR_INVAL);
    }
    let cstr = unsafe { CStr::from_ptr(ptr) };
    cstr.to_str().map_err(|_| errno::ERR_INVAL)
}

/// Initializes the high-level Cairn application runtime from `_start(boot_ptr)`.
///
/// - Validates the bootstrap descriptor and sets up the domain's [`Runtime`].
/// - If `heap_bytes > 0` and the global demand-zero heap is not yet configured, registers
///   `[DEFAULT_HEAP_BASE_VA, DEFAULT_HEAP_BASE_VA + heap_bytes)` lazily (non-fatal on
///   restricted domains). Pass `0` to skip heap registration.
/// - Attaches `cairn.proc.v1` ([`ProcClient`]) when the domain was launched as an IPC
///   producer with a peer ring and shared slab; otherwise falls back to direct console I/O.
///
/// Returns `0` on success or a negative Cairn error code (`ERR_INVAL`) on invalid bootstrap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_app_init(boot_ptr: usize, heap_bytes: usize) -> i32 {
    #[cfg(not(target_os = "none"))]
    if boot_ptr == 0 {
        return errno::ERR_INVAL as i32;
    }

    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    if boot.sys_prod_va == 0
        || boot.sys_cons_va == 0
        || boot.sys_sq_va == 0
        || boot.sys_cq_va == 0
        || !boot.sys_sq_len.is_power_of_two()
        || boot.sys_sq_len < 2
        || !boot.sys_cq_len.is_power_of_two()
        || boot.sys_cq_len < 2
    {
        return errno::ERR_INVAL as i32;
    }

    let mut rt = unsafe { Runtime::from_bootstrap(boot) };
    let proc = unsafe { ProcClient::from_bootstrap(rt.bootstrap()) };

    if heap_bytes > 0 && GLOBAL_HEAP.bytes_capacity() == 0 {
        let _ = rt.enable_heap(&GLOBAL_HEAP, DEFAULT_HEAP_BASE_VA, heap_bytes);
    }

    RUNTIME.with_lock(|slot| {
        *slot = Some(AppState::new(rt, proc));
    });
    0
}

/// Returns the number of launch arguments provided in the `LaunchBlock` (`0` if none).
#[unsafe(no_mangle)]
pub extern "C" fn cairn_app_argc() -> usize {
    RUNTIME.with_lock(|slot| match slot.as_ref() {
        Some(state) => state.with_launch_view(|v| v.argc()).unwrap_or(0),
        None => 0,
    })
}

/// Copies the `idx`-th UTF-8 launch argument into `buf` as a NUL-terminated string.
///
/// - On success, writes the argument and trailing `'\0'` and returns its byte length
///   (excluding the NUL terminator).
/// - If `buf` is null and `cap == 0`, returns the argument's byte length without copying.
/// - Returns `ERR_INVAL` if uninitialized, `idx >= argc`, or `buf` is null with `cap > 0`.
/// - Returns `ERR_OVERFLOW` if `cap < len + 1` (writing a truncated NUL-terminated prefix
///   when `cap > 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_app_arg(idx: usize, buf: *mut c_char, cap: usize) -> i64 {
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_ref() else {
            return errno::ERR_INVAL;
        };
        let Some(rc) = state.with_launch_view(|v| {
            let Some(arg) = v.arg(idx) else {
                return errno::ERR_INVAL;
            };
            let bytes = arg.as_bytes();
            if buf.is_null() {
                return if cap == 0 {
                    bytes.len() as i64
                } else {
                    errno::ERR_INVAL
                };
            }
            if cap == 0 {
                return errno::ERR_OVERFLOW;
            }
            let out = unsafe { slice::from_raw_parts_mut(buf.cast::<u8>(), cap) };
            if bytes.len() + 1 > cap {
                let copy_len = cap - 1;
                out[..copy_len].copy_from_slice(&bytes[..copy_len]);
                out[copy_len] = 0;
                return errno::ERR_OVERFLOW;
            }
            out[..bytes.len()].copy_from_slice(bytes);
            out[bytes.len()] = 0;
            bytes.len() as i64
        }) else {
            return errno::ERR_INVAL;
        };
        rc
    })
}

/// Returns `1` if the launch block carries `LAUNCH_FLAG_INTERACTIVE`, otherwise `0`.
#[unsafe(no_mangle)]
pub extern "C" fn cairn_app_is_interactive() -> i32 {
    RUNTIME.with_lock(|slot| match slot.as_ref() {
        Some(state) => state
            .with_launch_view(|v| i32::from((v.flags() & LAUNCH_FLAG_INTERACTIVE) != 0))
            .unwrap_or(0),
        None => 0,
    })
}

/// Writes `len` bytes from `buf` to stdout (`cairn.proc.v1` if attached, else console).
///
/// Small writes without `'\n'` are staged in an internal buffer and flushed on newline,
/// buffer saturation, [`cairn_flush`], [`cairn_read`], or [`cairn_app_exit`].
/// Returns bytes written (`>= 0`) or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_write(buf: *const u8, len: usize) -> i64 {
    if len == 0 {
        return 0;
    }
    if buf.is_null() {
        return errno::ERR_INVAL;
    }
    let bytes = unsafe { slice::from_raw_parts(buf, len) };
    RUNTIME.with_lock(|slot| match slot.as_mut() {
        Some(state) => match state.write_buffered(bytes) {
            Ok(n) => n as i64,
            Err(e) => e,
        },
        None => errno::ERR_INVAL,
    })
}

/// Writes the NUL-terminated string `s` to stdout without adding an implicit newline.
///
/// Returns bytes written (`>= 0`) or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_puts(s: *const c_char) -> i64 {
    if s.is_null() {
        return errno::ERR_INVAL;
    }
    let bytes = unsafe { CStr::from_ptr(s).to_bytes() };
    if bytes.is_empty() {
        return 0;
    }
    RUNTIME.with_lock(|slot| match slot.as_mut() {
        Some(state) => match state.write_buffered(bytes) {
            Ok(n) => n as i64,
            Err(e) => e,
        },
        None => errno::ERR_INVAL,
    })
}

/// Non-blocking read of up to `cap` bytes from stdin (`cairn.proc.v1` or console) into `buf`.
///
/// Flushes any pending buffered stdout first. Returns bytes read (`>= 0`, `0` if empty)
/// or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_read(buf: *mut u8, cap: usize) -> i64 {
    if cap > 0 && buf.is_null() {
        return errno::ERR_INVAL;
    }
    let out = if cap == 0 {
        &mut [][..]
    } else {
        unsafe { slice::from_raw_parts_mut(buf, cap) }
    };
    RUNTIME.with_lock(|slot| match slot.as_mut() {
        Some(state) => match state.read_in(out) {
            Ok(n) => n as i64,
            Err(e) => e,
        },
        None => errno::ERR_INVAL,
    })
}

/// Flushes any buffered stdout bytes to the supervisor or console.
///
/// Returns `0` (`CAIRN_OK`) on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub extern "C" fn cairn_flush() -> i64 {
    RUNTIME.with_lock(|slot| match slot.as_mut() {
        Some(state) => match state.flush_out() {
            Ok(()) => errno::OK,
            Err(e) => e,
        },
        None => errno::ERR_INVAL,
    })
}

/// Reads a named `cairn-store` object into `buf[0..cap]` via `cairn.proc.v1`.
///
/// Returns bytes read (`>= 0`), `ERR_NOSYS` if no supervisor channel is attached,
/// or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_store_get(name: *const c_char, buf: *mut u8, cap: usize) -> i64 {
    let Ok(name_str) = (unsafe { cstr_to_str(name) }) else {
        return errno::ERR_INVAL;
    };
    if cap > 0 && buf.is_null() {
        return errno::ERR_INVAL;
    }
    let out = if cap == 0 {
        &mut [][..]
    } else {
        unsafe { slice::from_raw_parts_mut(buf, cap) }
    };
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.store_get(state.rt.sys(), name_str, out) {
            Ok(n) => n as i64,
            Err(e) => e,
        }
    })
}

/// Writes or creates a named `cairn-store` object from `data[0..len]` via `cairn.proc.v1`.
///
/// Returns `0` (`CAIRN_OK`) on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_store_put(
    name: *const c_char,
    data: *const u8,
    len: usize,
) -> i64 {
    let Ok(name_str) = (unsafe { cstr_to_str(name) }) else {
        return errno::ERR_INVAL;
    };
    if len > 0 && data.is_null() {
        return errno::ERR_INVAL;
    }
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
        match pc.store_put(state.rt.sys(), name_str, payload) {
            Ok(()) => errno::OK,
            Err(e) => e,
        }
    })
}

/// Reads a `/ext4/...` or `/boot/...` file into `buf[0..cap]` via `cairn.proc.v1`.
///
/// Returns bytes read (`>= 0`) or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_fs_read(path: *const c_char, buf: *mut u8, cap: usize) -> i64 {
    let Ok(path_str) = (unsafe { cstr_to_str(path) }) else {
        return errno::ERR_INVAL;
    };
    if cap > 0 && buf.is_null() {
        return errno::ERR_INVAL;
    }
    let out = if cap == 0 {
        &mut [][..]
    } else {
        unsafe { slice::from_raw_parts_mut(buf, cap) }
    };
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_mut() else {
            return errno::ERR_NOSYS;
        };
        match pc.fs_read(state.rt.sys(), path_str, out) {
            Ok(n) => n as i64,
            Err(e) => e,
        }
    })
}

/// Writes a `/ext4/...` file from `data[0..len]` via `cairn.proc.v1`.
///
/// Returns `0` (`CAIRN_OK`) on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_fs_write(
    path: *const c_char,
    data: *const u8,
    len: usize,
) -> i64 {
    let Ok(path_str) = (unsafe { cstr_to_str(path) }) else {
        return errno::ERR_INVAL;
    };
    if len > 0 && data.is_null() {
        return errno::ERR_INVAL;
    }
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
        match pc.fs_write(state.rt.sys(), path_str, payload) {
            Ok(()) => errno::OK,
            Err(e) => e,
        }
    })
}

/// Returns the monotonic kernel timestamp in nanoseconds via `OP_SYS_INFO(3)`
/// (or `0` if uninitialized / unavailable).
#[unsafe(no_mangle)]
pub extern "C" fn cairn_clock_ns() -> u64 {
    RUNTIME.with_lock(|slot| match slot.as_mut() {
        Some(state) => state.rt.monotonic_ns(),
        None => 0,
    })
}

/// Parks the calling VCore for at least `ns` nanoseconds.
#[unsafe(no_mangle)]
pub extern "C" fn cairn_sleep_ns(ns: u64) {
    RUNTIME.with_lock(|slot| {
        if let Some(state) = slot.as_mut() {
            state.rt.sleep_ns(ns);
        }
    });
}

/// Returns the number of pre-staged capability grants in the `LaunchBlock` (`0` if none).
#[unsafe(no_mangle)]
pub extern "C" fn cairn_cap_grant_count() -> usize {
    RUNTIME.with_lock(|slot| match slot.as_ref() {
        Some(state) => state.with_launch_view(|v| v.grant_count()).unwrap_or(0),
        None => 0,
    })
}

/// Claims the `grant_idx`-th pre-staged capability grant into CSpace slot `dst_slot`.
///
/// Returns the claimed capability slot (`>= 0`) on success, `ERR_NOSYS` if no
/// `cairn.proc.v1` endpoint is attached, `ERR_INVAL` if `grant_idx` is out of bounds,
/// or the negative Cairn error code from `OP_CAP_RECV`.
#[unsafe(no_mangle)]
pub extern "C" fn cairn_cap_claim(grant_idx: usize, dst_slot: u32) -> i64 {
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(grant): Option<LaunchGrant> = state.with_launch_view(|v| v.grant(grant_idx)).flatten() else {
            return errno::ERR_INVAL;
        };
        let Some(pc) = state.proc.as_ref() else {
            return errno::ERR_NOSYS;
        };
        let ud = state.rt.next_user_data();
        match pc.claim_grant(state.rt.sys(), grant, CapId(dst_slot), ud) {
            Ok(cap) => cap.raw() as i64,
            Err(e) => e,
        }
    })
}

/// Closes CSpace slot `cap` synchronously via `OP_CAP_CLOSE`.
///
/// Returns `0` (`CAIRN_OK`) on success or a negative Cairn error code.
#[unsafe(no_mangle)]
pub extern "C" fn cairn_cap_close(cap: u32) -> i64 {
    if cap == CapId::INVALID.raw() {
        return errno::ERR_BADCAP;
    }
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let ud = state.rt.next_user_data();
        let sqe = Sqe {
            opcode: opcode::OP_CAP_CLOSE,
            cap_or_grant: cap,
            user_data: ud,
            ..Sqe::default()
        };
        match state.rt.sys().submit_sync(sqe) {
            Ok(cqe) => cqe.result,
            Err(e) => e,
        }
    })
}

/// Flushes pending stdout, notifies the supervisor via `PROC_OP_EXIT` (when attached),
/// and parks the calling VCore forever.
#[unsafe(no_mangle)]
pub extern "C" fn cairn_app_exit(code: c_int) -> ! {
    RUNTIME.with_lock(|slot| {
        if let Some(state) = slot.as_mut() {
            let _ = state.finish_exit(code);
            state.rt.park_forever();
        }
    });
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
        core::hint::spin_loop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cairn_domain_id;
    use cairn_abi::{ActiveBitmap, ConsumerControl, Cqe, ProducerControl, RingConsumer};
    use cairn_svc::{PROC_DATA_SLOT_IDX, PROC_REQ_SLOT_IDX, encode_launch_block, proc_op};
    use core::ptr::{self, NonNull};
    use std::boxed::Box;
    use std::ffi::CString;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::vec;
    use std::vec::Vec;

    const RING_LEN: u32 = 16;
    const SLAB_SLOT: u16 = 3;
    const SLAB_GEN: u16 = 9;
    const SLAB_SLOT_SIZE: u32 = 512;
    const SLAB_SLOT_COUNT: u32 = 16;

    struct RingPair {
        prod: *mut ProducerControl,
        cons: *mut ConsumerControl,
        sq: Box<[Sqe]>,
        cq: Box<[Cqe]>,
    }

    impl RingPair {
        fn new() -> Self {
            Self {
                prod: Box::into_raw(Box::new(ProducerControl::new())),
                cons: Box::into_raw(Box::new(ConsumerControl::new())),
                sq: vec![Sqe::default(); RING_LEN as usize].into_boxed_slice(),
                cq: vec![Cqe::default(); RING_LEN as usize].into_boxed_slice(),
            }
        }

        fn consumer(&mut self) -> RingConsumer {
            unsafe {
                RingConsumer::new(
                    NonNull::new(self.prod).unwrap(),
                    NonNull::new(self.cons).unwrap(),
                    NonNull::new(self.sq.as_mut_ptr()).unwrap(),
                    RING_LEN,
                    NonNull::new(self.cq.as_mut_ptr()).unwrap(),
                    RING_LEN,
                )
            }
        }
    }

    impl Drop for RingPair {
        fn drop(&mut self) {
            unsafe {
                drop(Box::from_raw(self.prod));
                drop(Box::from_raw(self.cons));
            }
        }
    }

    struct SendConsumer(RingConsumer);
    unsafe impl Send for SendConsumer {}

    struct SendSlabPtr(*mut u8);
    unsafe impl Send for SendSlabPtr {}

    #[test]
    fn app_init_console_fallback_args_buffering_and_cap_close() {
        let _guard = crate::TEST_LOCK.lock().unwrap();

        assert_eq!(unsafe { cairn_app_init(0, 0) }, errno::ERR_INVAL as i32);

        let mut sys_ring = RingPair::new();
        let mut sys_cons = sys_ring.consumer();
        let bitmap = Box::new(ActiveBitmap::new());
        let mut slab = vec![0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();

        // Populate launch block in slot 15 even without peer ring to verify parsing helpers.
        let slot15_off = (LAUNCH_SLAB_SLOT_IDX * SLAB_SLOT_SIZE) as usize;
        let grants = [LaunchGrant {
            tag: 1,
            grant_id: 42,
            seq_token: 99,
        }];
        encode_launch_block(
            &mut slab[slot15_off..slot15_off + SLAB_SLOT_SIZE as usize],
            LAUNCH_FLAG_INTERACTIVE,
            &["prog", "--flag", "value"],
            &grants,
        )
        .unwrap();

        let boot = UserBootstrap {
            sys_prod_va: sys_ring.prod as usize,
            sys_cons_va: sys_ring.cons as usize,
            sys_sq_va: sys_ring.sq.as_mut_ptr() as usize,
            sys_cq_va: sys_ring.cq.as_mut_ptr() as usize,
            sys_sq_len: RING_LEN,
            sys_cq_len: RING_LEN,
            active_bitmap_va: (&*bitmap as *const ActiveBitmap) as usize,
            peer_prod_va: 0,
            peer_cons_va: 0,
            peer_sq_va: 0,
            peer_cq_va: 0,
            peer_ring_len: 0,
            slab_va: slab.as_mut_ptr() as usize,
            slab_slot: SLAB_SLOT,
            slab_gen: SLAB_GEN,
            slab_slot_size: SLAB_SLOT_SIZE,
            slab_slot_count: SLAB_SLOT_COUNT,
            peer_doorbell_cap: 0,
            cap_endpoint_cap: 0,
            peer_watch_idx: 0,
            domain_id: 91,
            is_producer: 0,
        };

        // heap_bytes = 0 should NOT stage OP_ANON_RANGE_ADD.
        assert_eq!(
            unsafe { cairn_app_init(&boot as *const UserBootstrap as usize, 0) },
            0
        );
        assert!(sys_cons.pop_sqe().is_none());
        assert_eq!(cairn_domain_id(), 91);
        assert_eq!(cairn_app_argc(), 3);
        assert_eq!(cairn_app_is_interactive(), 1);
        assert_eq!(cairn_cap_grant_count(), 1);

        // Size query (buf == NULL, cap == 0) & normal arg copy.
        assert_eq!(unsafe { cairn_app_arg(1, ptr::null_mut(), 0) }, 6);
        assert_eq!(
            unsafe { cairn_app_arg(1, ptr::null_mut(), 8) },
            errno::ERR_INVAL
        );
        assert_eq!(
            unsafe { cairn_app_arg(9, ptr::null_mut(), 0) },
            errno::ERR_INVAL
        );

        let mut arg_buf = [0i8; 16];
        let n = unsafe { cairn_app_arg(1, arg_buf.as_mut_ptr(), arg_buf.len()) };
        assert_eq!(n, 6);
        let cstr = unsafe { CStr::from_ptr(arg_buf.as_ptr()) };
        assert_eq!(cstr.to_str().unwrap(), "--flag");

        // Overflow returns ERR_OVERFLOW and NUL-terminates prefix.
        let mut tiny = [0i8; 4];
        assert_eq!(
            unsafe { cairn_app_arg(1, tiny.as_mut_ptr(), tiny.len()) },
            errno::ERR_OVERFLOW
        );
        let tiny_str = unsafe { CStr::from_ptr(tiny.as_ptr()) };
        assert_eq!(tiny_str.to_str().unwrap(), "--f");

        // Buffered write without newline stages locally (no SQE yet).
        let part1 = CString::new("hello ").unwrap();
        assert_eq!(unsafe { cairn_puts(part1.as_ptr()) }, 6);
        assert!(sys_cons.pop_sqe().is_none());

        // Write with newline combines and flushes to console slab slot 0.
        let part2 = CString::new("world\n").unwrap();
        assert_eq!(unsafe { cairn_puts(part2.as_ptr()) }, errno::ERR_NOSYS);
        let wsqe = sys_cons.pop_sqe().expect("expected flushed OP_CONSOLE_WRITE");
        assert_eq!(wsqe.opcode, opcode::OP_CONSOLE_WRITE);
        assert_eq!(wsqe.len, 12);
        assert_eq!(&slab[..12], b"hello world\n");

        // No ProcClient attached -> store/fs/claim return ERR_NOSYS.
        let key = CString::new("k").unwrap();
        let mut dst = [0u8; 8];
        assert_eq!(
            unsafe { cairn_store_get(key.as_ptr(), dst.as_mut_ptr(), dst.len()) },
            errno::ERR_NOSYS
        );
        assert_eq!(
            unsafe { cairn_store_put(key.as_ptr(), b"v".as_ptr(), 1) },
            errno::ERR_NOSYS
        );
        assert_eq!(
            unsafe { cairn_fs_read(key.as_ptr(), dst.as_mut_ptr(), dst.len()) },
            errno::ERR_NOSYS
        );
        assert_eq!(
            unsafe { cairn_fs_write(key.as_ptr(), b"v".as_ptr(), 1) },
            errno::ERR_NOSYS
        );
        assert_eq!(cairn_cap_claim(0, 12), errno::ERR_NOSYS);

        // Null pointer validation.
        assert_eq!(unsafe { cairn_puts(ptr::null()) }, errno::ERR_INVAL);
        assert_eq!(unsafe { cairn_write(ptr::null(), 4) }, errno::ERR_INVAL);
        assert_eq!(unsafe { cairn_read(ptr::null_mut(), 4) }, errno::ERR_INVAL);
        assert_eq!(
            unsafe { cairn_store_get(ptr::null(), dst.as_mut_ptr(), 4) },
            errno::ERR_INVAL
        );

        // Clock, sleep_ns, and cap_close stage expected SystemRing SQEs.
        assert_eq!(cairn_clock_ns(), 0);
        let tsqe = sys_cons.pop_sqe().expect("expected OP_SYS_INFO");
        assert_eq!(tsqe.opcode, opcode::OP_SYS_INFO);
        assert_eq!(tsqe.args[0], 3);

        cairn_sleep_ns(2_500_000);
        let sleep_sqe = sys_cons.pop_sqe().expect("expected pure timer OP_WAIT_ANY");
        assert_eq!(sleep_sqe.opcode, opcode::OP_WAIT_ANY);
        assert_eq!(sleep_sqe.args[0], CapId::INVALID.raw() as u64);
        assert_eq!(sleep_sqe.args[1], CapId::INVALID.raw() as u64);
        assert_eq!(sleep_sqe.args[2], CapId::INVALID.raw() as u64);
        assert_eq!(sleep_sqe.args[3], 2_500_000);

        assert_eq!(cairn_cap_close(CapId::INVALID.raw()), errno::ERR_BADCAP);
        assert_eq!(cairn_cap_close(17), errno::ERR_NOSYS);
        let close_sqe = sys_cons.pop_sqe().expect("expected OP_CAP_CLOSE");
        assert_eq!(close_sqe.opcode, opcode::OP_CAP_CLOSE);
        assert_eq!(close_sqe.cap_or_grant, 17);

        RUNTIME.with_lock(|slot| {
            *slot = None;
        });
    }

    #[test]
    fn app_proc_client_roundtrip_io_store_fs_and_exit() {
        let _guard = crate::TEST_LOCK.lock().unwrap();

        let mut sys_ring = RingPair::new();
        let mut peer_ring = RingPair::new();
        let bitmap = Box::new(ActiveBitmap::new());
        let mut slab = vec![0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();

        let slot15_off = (LAUNCH_SLAB_SLOT_IDX * SLAB_SLOT_SIZE) as usize;
        encode_launch_block(
            &mut slab[slot15_off..slot15_off + SLAB_SLOT_SIZE as usize],
            0,
            &["hello", "world"],
            &[],
        )
        .unwrap();

        let boot = UserBootstrap {
            sys_prod_va: sys_ring.prod as usize,
            sys_cons_va: sys_ring.cons as usize,
            sys_sq_va: sys_ring.sq.as_mut_ptr() as usize,
            sys_cq_va: sys_ring.cq.as_mut_ptr() as usize,
            sys_sq_len: RING_LEN,
            sys_cq_len: RING_LEN,
            active_bitmap_va: (&*bitmap as *const ActiveBitmap) as usize,
            peer_prod_va: peer_ring.prod as usize,
            peer_cons_va: peer_ring.cons as usize,
            peer_sq_va: peer_ring.sq.as_mut_ptr() as usize,
            peer_cq_va: peer_ring.cq.as_mut_ptr() as usize,
            peer_ring_len: RING_LEN,
            slab_va: slab.as_mut_ptr() as usize,
            slab_slot: SLAB_SLOT,
            slab_gen: SLAB_GEN,
            slab_slot_size: SLAB_SLOT_SIZE,
            slab_slot_count: SLAB_SLOT_COUNT,
            peer_doorbell_cap: CapId::INVALID.raw(),
            cap_endpoint_cap: 5,
            peer_watch_idx: 0,
            domain_id: 102,
            is_producer: 1,
        };

        assert_eq!(
            unsafe { cairn_app_init(&boot as *const UserBootstrap as usize, 0) },
            0
        );
        assert_eq!(cairn_app_argc(), 2);
        assert_eq!(cairn_app_is_interactive(), 0);

        // Spawn mock cairn.proc.v1 supervisor thread over the peer SPSC ring.
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let mut peer_cons = SendConsumer(peer_ring.consumer());
        let slab_ptr = SendSlabPtr(slab.as_mut_ptr());

        let supervisor = thread::spawn(move || {
            let mut stdout_log = Vec::<u8>::new();
            let mut stored_val = Vec::<u8>::new();
            let mut fs_val = Vec::<u8>::new();
            let mut exit_code: Option<i64> = None;

            let slab_ptr = slab_ptr;
            let slab_base = slab_ptr.0;
            while !stop_bg.load(Ordering::Acquire) {
                while let Some(sqe) = peer_cons.0.pop_sqe() {
                    let req_off = (PROC_REQ_SLOT_IDX * SLAB_SLOT_SIZE) as usize;
                    let data_off = (PROC_DATA_SLOT_IDX * SLAB_SLOT_SIZE) as usize;
                    let cqe = match sqe.opcode {
                        proc_op::WRITE_STDOUT => {
                            let bytes = unsafe {
                                slice::from_raw_parts(slab_base.add(req_off), sqe.len as usize)
                            };
                            stdout_log.extend_from_slice(bytes);
                            Cqe::slab(
                                sqe.user_data,
                                bytes.len() as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                PROC_REQ_SLOT_IDX,
                                0,
                            )
                        }
                        proc_op::READ_STDIN => {
                            let reply = b"ok";
                            let take = reply.len().min(sqe.len as usize);
                            unsafe {
                                ptr::copy_nonoverlapping(
                                    reply.as_ptr(),
                                    slab_base.add(req_off),
                                    take,
                                );
                            }
                            Cqe::slab(
                                sqe.user_data,
                                take as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                PROC_REQ_SLOT_IDX,
                                0,
                            )
                        }
                        proc_op::STORE_PUT => {
                            let len = sqe.args[1] as usize;
                            let bytes =
                                unsafe { slice::from_raw_parts(slab_base.add(data_off), len) };
                            stored_val = bytes.to_vec();
                            Cqe::simple(sqe.user_data, errno::OK, 0)
                        }
                        proc_op::STORE_GET => {
                            let max_len = sqe.args[1] as usize;
                            let take = stored_val.len().min(max_len);
                            unsafe {
                                ptr::copy_nonoverlapping(
                                    stored_val.as_ptr(),
                                    slab_base.add(data_off),
                                    take,
                                );
                            }
                            Cqe::slab(
                                sqe.user_data,
                                take as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                PROC_DATA_SLOT_IDX,
                                0,
                            )
                        }
                        proc_op::FS_WRITE => {
                            let len = sqe.args[1] as usize;
                            let bytes =
                                unsafe { slice::from_raw_parts(slab_base.add(data_off), len) };
                            fs_val = bytes.to_vec();
                            Cqe::simple(sqe.user_data, errno::OK, 0)
                        }
                        proc_op::FS_READ => {
                            let max_len = sqe.args[1] as usize;
                            let take = fs_val.len().min(max_len);
                            unsafe {
                                ptr::copy_nonoverlapping(
                                    fs_val.as_ptr(),
                                    slab_base.add(data_off),
                                    take,
                                );
                            }
                            Cqe::slab(
                                sqe.user_data,
                                take as i64,
                                0,
                                SLAB_SLOT,
                                SLAB_GEN,
                                PROC_DATA_SLOT_IDX,
                                0,
                            )
                        }
                        proc_op::EXIT => {
                            exit_code = Some(sqe.args[0] as i64);
                            Cqe::simple(sqe.user_data, errno::OK, 0)
                        }
                        _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
                    };
                    let _ = peer_cons.0.push_cqe(cqe);
                    peer_cons.0.commit_sq();
                    peer_cons.0.flush_cq();
                }
                thread::yield_now();
            }
            (stdout_log, exit_code)
        });

        // Exercise buffered puts, flush, read, store put/get, fs write/read, and exit.
        let s1 = CString::new("cairn ").unwrap();
        let s2 = CString::new("sdk").unwrap();
        assert_eq!(unsafe { cairn_puts(s1.as_ptr()) }, 6);
        assert_eq!(unsafe { cairn_write(s2.as_ptr().cast::<u8>(), 3) }, 3);
        assert_eq!(cairn_flush(), 0);

        let mut in_buf = [0u8; 8];
        assert_eq!(unsafe { cairn_read(in_buf.as_mut_ptr(), in_buf.len()) }, 2);
        assert_eq!(&in_buf[..2], b"ok");

        let obj_name = CString::new("notes").unwrap();
        assert_eq!(
            unsafe { cairn_store_put(obj_name.as_ptr(), b"stored-42".as_ptr(), 9) },
            0
        );
        let mut out_buf = [0u8; 32];
        let got =
            unsafe { cairn_store_get(obj_name.as_ptr(), out_buf.as_mut_ptr(), out_buf.len()) };
        assert_eq!(got, 9);
        assert_eq!(&out_buf[..9], b"stored-42");

        let path = CString::new("/ext4/test.txt").unwrap();
        assert_eq!(
            unsafe { cairn_fs_write(path.as_ptr(), b"file-body".as_ptr(), 9) },
            0
        );
        let read_n = unsafe { cairn_fs_read(path.as_ptr(), out_buf.as_mut_ptr(), out_buf.len()) };
        assert_eq!(read_n, 9);
        assert_eq!(&out_buf[..9], b"file-body");

        // Stage trailing buffered output and exercise finish_exit (flush + PROC_OP_EXIT).
        let tail = CString::new("!").unwrap();
        assert_eq!(unsafe { cairn_puts(tail.as_ptr()) }, 1);
        RUNTIME.with_lock(|slot| {
            slot.as_mut().unwrap().finish_exit(7).unwrap();
        });

        stop.store(true, Ordering::Release);
        let (stdout_log, exit_code) = supervisor.join().unwrap();
        assert_eq!(stdout_log, b"cairn sdk!");
        assert_eq!(exit_code, Some(7));

        RUNTIME.with_lock(|slot| {
            *slot = None;
        });
    }
}
