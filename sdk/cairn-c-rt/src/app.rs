//! High-level Cairn OS application runtime C ABI (`cairn_app_*`, buffered I/O,
//! `cairn_store_get`/`put`, `cairn_fs_read`/`write`, clock/sleep, and capability grants).
//!
//! Supports multi-chunk streaming over `cairn.proc.v1` for files and objects larger than
//! a single shared `BufferSlab` slot.

use core::ffi::{CStr, c_char, c_int};
use core::mem::size_of;
use core::ptr::NonNull;
use core::slice;
use core::sync::atomic::{AtomicUsize, Ordering};

use cairn_abi::{
    CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingProducer, Sqe, enter_flags, errno,
    opcode,
};
use cairn_rt::{SlabView, UserBootstrap, ring_enter};
use cairn_std::app::Runtime;
use cairn_svc::{
    LAUNCH_FLAG_INTERACTIVE, LAUNCH_SLAB_SLOT_IDX, LaunchGrant, LaunchHeader, LaunchPropValue,
    LaunchView, NetServiceClient, ProcClient,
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
    pub(crate) fn with_launch_view<R>(&self, f: impl FnOnce(LaunchView<'_>) -> R) -> Option<R> {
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
    // Cache the read-only ClockVdsoPage VA lock-free so `cairn_clock_ns()` avoids
    // acquiring the `RUNTIME` spinlock.
    if let Some(page) = rt.clock_vdso_page() {
        CLOCK_VDSO_PAGE_VA.store(
            page as *const cairn_abi::ClockVdsoPage as usize,
            Ordering::Release,
        );
    }
    let raw_proc = unsafe { ProcClient::from_bootstrap(rt.bootstrap()) };
    let net_direct = raw_proc.as_ref().and_then(|p| {
        let prop_u64 = |k: &str| match p.prop_by_key(k) {
            Some(LaunchPropValue::Int(v)) if v > 0 => Some(v as u64),
            _ => None,
        };
        let base_va = prop_u64("NET_PROD_VA")? as usize;
        let slab_slot = prop_u64("NET_SLAB_SLOT")? as u16;
        let slab_gen = prop_u64("NET_SLAB_GEN")? as u16;
        let slot_size = prop_u64("NET_SLAB_SLOT_SIZE")? as u32;
        let ring_len = prop_u64("NET_RING_LEN")? as u32;
        let db_cap = prop_u64("NET_DB_CAP")? as u32;
        if slot_size == 0 || ring_len < 2 || !ring_len.is_power_of_two() {
            return None;
        }
        let slot_count = if slot_size <= 4096 { 16 } else { 8 };
        let prod_ptr = NonNull::new(base_va as *mut ProducerControl)?;
        let cons_ptr = NonNull::new((base_va + PAGE_SIZE) as *mut ConsumerControl)?;
        let sq_ptr = NonNull::new((base_va + 64) as *mut Sqe)?;
        let cq_ptr = NonNull::new((base_va + PAGE_SIZE + 64) as *mut Cqe)?;
        // SAFETY: `NET_*` properties describe a supervisor-mapped 32 KiB `net-svc` ring/slab.
        let ring =
            unsafe { RingProducer::new(prod_ptr, cons_ptr, sq_ptr, ring_len, cq_ptr, ring_len) };
        let slab = unsafe {
            SlabView::new(
                (base_va + 2 * PAGE_SIZE) as *mut u8,
                slab_slot,
                slab_gen,
                slot_size,
                slot_count,
            )
        };
        Some(NetServiceClient::new(ring, slab, CapId(db_cap)))
    });

    // When the bootstrap peer ring belongs to `fb-svc` (GUI app launched via Start Menu),
    // do not bind `ProcClient` to that ring so stdout/exit RPCs never corrupt `fb-svc`.
    // If the supervisor also provisioned a secondary `PROC_GRANT_ID` channel, attach it.
    let proc_ring_is_external = raw_proc.as_ref().is_some_and(|p| {
        boot.peer_prod_va != 0
            && matches!(
                p.prop_by_key("FB_PROD_VA"),
                Some(LaunchPropValue::Int(va)) if va as usize == boot.peer_prod_va
            )
    });
    let proc = if proc_ring_is_external {
        const AUX_PROC_RING_VA: u64 = 0x0000_0000_0C80_0000;
        raw_proc.as_ref().and_then(|p| {
            let grant_id = match p.prop_by_key("PROC_GRANT_ID") {
                Some(LaunchPropValue::Int(v)) if v > 0 => v as u64,
                _ => return None,
            };
            let seq_tok = match p.prop_by_key("PROC_SEQ_TOKEN") {
                Some(LaunchPropValue::Int(v)) if v >= 0 => v as u64,
                _ => 0,
            };
            let fb_ep = match p.prop_by_key("FB_ENDPOINT_CAP") {
                Some(LaunchPropValue::Cap(c)) => c,
                _ => CapId(boot.cap_endpoint_cap),
            };
            if fb_ep == CapId::INVALID {
                return None;
            }
            let ud_recv = rt.next_user_data();
            let recv = rt
                .sys()
                .submit_sync(Sqe {
                    opcode: opcode::OP_CAP_RECV,
                    cap_or_grant: fb_ep.raw(),
                    user_data: ud_recv,
                    args: [grant_id, 0, seq_tok, 0],
                    ..Sqe::default()
                })
                .ok()?;
            if recv.result <= 0 {
                return None;
            }
            let aux_ep_cap = CapId(recv.result as u32);
            let ud_ring = rt.next_user_data();
            let ring_cqe = rt
                .sys()
                .submit_sync(Sqe {
                    opcode: opcode::OP_RING_CREATE,
                    cap_or_grant: aux_ep_cap.raw(),
                    user_data: ud_ring,
                    // role=1 (PRODUCER): maps producer page RW, consumer page RO, slab RW.
                    args: [AUX_PROC_RING_VA, 1, 0, 0],
                    ..Sqe::default()
                })
                .ok()?;
            if ring_cqe.result < 0 {
                return None;
            }
            let db_cap = CapId(ring_cqe.result as u32);
            let slab_slot = (ring_cqe.aux32 & 0xFFFF) as u16;
            let slab_gen = (ring_cqe.aux32 >> 16) as u16;
            let ring_len = (ring_cqe.aux64 & 0xFFFF_FFFF) as u32;
            let slot_size = (ring_cqe.aux64 >> 32) as u32;
            if ring_len < 2 || !ring_len.is_power_of_two() || slot_size < PAGE_SIZE as u32 {
                return None;
            }
            let ring = unsafe {
                RingProducer::new(
                    NonNull::new(AUX_PROC_RING_VA as usize as *mut ProducerControl)?,
                    NonNull::new((AUX_PROC_RING_VA + PAGE_SIZE as u64) as usize as *mut ConsumerControl)?,
                    NonNull::new((AUX_PROC_RING_VA + 64) as usize as *mut Sqe)?,
                    ring_len,
                    NonNull::new((AUX_PROC_RING_VA + PAGE_SIZE as u64 + 64) as usize as *mut Cqe)?,
                    ring_len,
                )
            };
            let slab = unsafe {
                SlabView::new(
                    (AUX_PROC_RING_VA + (2 * PAGE_SIZE) as u64) as usize as *mut u8,
                    slab_slot,
                    slab_gen,
                    slot_size,
                    16,
                )
            };
            Some(ProcClient::new(ring, slab, db_cap, aux_ep_cap))
        })
    } else {
        raw_proc
    };

    if heap_bytes > 0 && GLOBAL_HEAP.bytes_capacity() == 0 {
        let _ = rt.enable_heap(&GLOBAL_HEAP, DEFAULT_HEAP_BASE_VA, heap_bytes);
    }

    crate::l0::env_overlay_reset();
    crate::l0::init_vcore0_tls(&mut rt);
    RUNTIME.with_lock(|slot| {
        *slot = Some(AppState::new(rt, proc, net_direct));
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

/// Returns the current Cairn domain ID (used as `std::process::id()`).
#[unsafe(no_mangle)]
pub extern "C" fn cairn_app_pid() -> u32 {
    RUNTIME.with_lock(|slot| match slot.as_ref() {
        Some(state) => state.rt.bootstrap().domain_id,
        None => 0,
    })
}

/// Writes `len` bytes from `buf` to stdout (`cairn.proc.v1` if attached, else console).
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

/// Reads a named `cairn-store` object into `buf[0..cap]` via `cairn.proc.v1`
/// (streaming across multiple slab chunks when `cap > slab.slot_size()`).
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
        if out.is_empty() {
            return match pc.store_get(state.rt.sys(), name_str, &mut []) {
                Ok(n) => n as i64,
                Err(e) => e,
            };
        }
        let slot_size = pc.slab().slot_size() as usize;
        if slot_size == 0 {
            return errno::ERR_INVAL;
        }
        let mut total = 0usize;
        while total < out.len() {
            let req = (out.len() - total).min(slot_size);
            match pc.store_get_at(
                state.rt.sys(),
                name_str,
                total as u64,
                &mut out[total..total + req],
            ) {
                Ok(n) => {
                    total += n;
                    if n < req {
                        break;
                    }
                }
                Err(e) => return e,
            }
        }
        total as i64
    })
}

/// Writes or creates a named `cairn-store` object from `data[0..len]` via `cairn.proc.v1`
/// (streaming across multiple slab chunks when `len > slab.slot_size()`).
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
        let slot_size = pc.slab().slot_size() as usize;
        if slot_size == 0 {
            return errno::ERR_INVAL;
        }
        if payload.is_empty() {
            return match pc.store_put_chunk(state.rt.sys(), name_str, &[], false) {
                Ok(()) => errno::OK,
                Err(e) => e,
            };
        }
        for (idx, chunk) in payload.chunks(slot_size).enumerate() {
            if let Err(e) = pc.store_put_chunk(state.rt.sys(), name_str, chunk, idx > 0) {
                return e;
            }
        }
        errno::OK
    })
}

/// Reads a `/ext4/...` or `/boot/...` file into `buf[0..cap]` via `cairn.proc.v1`
/// (streaming across multiple slab chunks when `cap > slab.slot_size()`).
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
        if out.is_empty() {
            return match pc.fs_read(state.rt.sys(), path_str, &mut []) {
                Ok(n) => n as i64,
                Err(e) => e,
            };
        }
        let slot_size = pc.slab().slot_size() as usize;
        if slot_size == 0 {
            return errno::ERR_INVAL;
        }
        let mut total = 0usize;
        while total < out.len() {
            let req = (out.len() - total).min(slot_size);
            match pc.fs_read_at(
                state.rt.sys(),
                path_str,
                total as u64,
                &mut out[total..total + req],
            ) {
                Ok(n) => {
                    total += n;
                    if n < req {
                        break;
                    }
                }
                Err(e) => return e,
            }
        }
        total as i64
    })
}

/// Writes a `/ext4/...` file from `data[0..len]` via `cairn.proc.v1`
/// (streaming across multiple slab chunks when `len > slab.slot_size()`).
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
        let slot_size = pc.slab().slot_size() as usize;
        if slot_size == 0 {
            return errno::ERR_INVAL;
        }
        if payload.is_empty() {
            return match pc.fs_write_chunk(state.rt.sys(), path_str, &[], false) {
                Ok(()) => errno::OK,
                Err(e) => e,
            };
        }
        for (idx, chunk) in payload.chunks(slot_size).enumerate() {
            if let Err(e) = pc.fs_write_chunk(state.rt.sys(), path_str, chunk, idx > 0) {
                return e;
            }
        }
        errno::OK
    })
}

/// Reads a named `cairn-store` object slice starting at `offset` into `buf[0..cap]`
/// via `cairn.proc.v1` (streaming across multiple slab chunks when needed).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_store_get_at(
    name: *const c_char,
    offset: u64,
    buf: *mut u8,
    cap: usize,
) -> i64 {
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
        if out.is_empty() {
            return match pc.store_get_at(state.rt.sys(), name_str, offset, &mut []) {
                Ok(n) => n as i64,
                Err(e) => e,
            };
        }
        let slot_size = pc.slab().slot_size() as usize;
        if slot_size == 0 {
            return errno::ERR_INVAL;
        }
        let mut total = 0usize;
        while total < out.len() {
            let req = (out.len() - total).min(slot_size);
            match pc.store_get_at(
                state.rt.sys(),
                name_str,
                offset.saturating_add(total as u64),
                &mut out[total..total + req],
            ) {
                Ok(n) => {
                    total += n;
                    if n < req {
                        break;
                    }
                }
                Err(e) => return e,
            }
        }
        total as i64
    })
}

/// Alias for [`cairn_store_get`] matching the explicit name-keyed store API.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_store_get_by_name(
    name: *const c_char,
    buf: *mut u8,
    cap: usize,
) -> i64 {
    unsafe { cairn_store_get(name, buf, cap) }
}

/// Alias for [`cairn_store_put`] matching the explicit name-keyed store API.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_store_put_by_name(
    name: *const c_char,
    data: *const u8,
    len: usize,
) -> i64 {
    unsafe { cairn_store_put(name, data, len) }
}

/// Reads a `/ext4/...` or `/boot/...` file slice starting at `offset` into `buf[0..cap]`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cairn_fs_read_at(
    path: *const c_char,
    offset: u64,
    buf: *mut u8,
    cap: usize,
) -> i64 {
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
        if out.is_empty() {
            return match pc.fs_read_at(state.rt.sys(), path_str, offset, &mut []) {
                Ok(n) => n as i64,
                Err(e) => e,
            };
        }
        let slot_size = pc.slab().slot_size() as usize;
        if slot_size == 0 {
            return errno::ERR_INVAL;
        }
        let mut total = 0usize;
        while total < out.len() {
            let req = (out.len() - total).min(slot_size);
            match pc.fs_read_at(
                state.rt.sys(),
                path_str,
                offset.saturating_add(total as u64),
                &mut out[total..total + req],
            ) {
                Ok(n) => {
                    total += n;
                    if n < req {
                        break;
                    }
                }
                Err(e) => return e,
            }
        }
        total as i64
    })
}

/// Lock-free cached address of Ring-0's read-only [`ClockVdsoPage`] (`0` if unmapped).
static CLOCK_VDSO_PAGE_VA: AtomicUsize = AtomicUsize::new(0);

/// Returns the monotonic kernel timestamp in nanoseconds via lock-free Clock vDSO
/// (falling back to `RUNTIME` / `OP_SYS_INFO(3)` if unmapped).
#[unsafe(no_mangle)]
pub extern "C" fn cairn_clock_ns() -> u64 {
    let va = CLOCK_VDSO_PAGE_VA.load(Ordering::Acquire);
    if va != 0 {
        // SAFETY: `CLOCK_VDSO_PAGE_VA` is published only after `ClockVdso::map()` validates
        // `CLOCK_VDSO_MAGIC` on Ring-0's permanently mapped read-only vDSO page.
        if let Some(ns) = unsafe { (&*(va as *const cairn_abi::ClockVdsoPage)).read_mono_ns() } {
            return ns;
        }
    }
    RUNTIME.with_lock(|slot| match slot.as_mut() {
        Some(state) => state.rt.monotonic_ns(),
        None => 0,
    })
}

/// Returns the monotonic kernel timestamp in milliseconds (or `0` if unavailable).
#[unsafe(no_mangle)]
pub extern "C" fn cairn_time_ms() -> u64 {
    cairn_clock_ns() / 1_000_000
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
#[unsafe(no_mangle)]
pub extern "C" fn cairn_cap_claim(grant_idx: usize, dst_slot: u32) -> i64 {
    RUNTIME.with_lock(|slot| {
        let Some(state) = slot.as_mut() else {
            return errno::ERR_INVAL;
        };
        let Some(grant): Option<LaunchGrant> =
            state.with_launch_view(|v| v.grant(grant_idx)).flatten()
        else {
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
