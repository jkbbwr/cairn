//! Cairn OS Layer-0 Native Platform C ABI Bridge (`cairn-store`, `fs`, `net`, `env`, wall-clock time).
//!
//! Exposes full L0 platform parity for standalone C11, C++20, and Zig applications
//! over the unified `RUNTIME` (`SystemRing` + `ProcClient` `cairn.proc.v1`).

mod audio;
mod env;
mod fb;
mod fs;
mod ipc;
mod net;
mod store;
mod sys;
mod thread;
#[cfg(test)]
mod tests;

use core::ffi::c_char;
use core::slice;

use cairn_abi::errno;

pub(crate) use audio::AudioClientState;
pub use audio::{
    CAIRN_AUDIO_FMT_F32LE, CAIRN_AUDIO_FMT_S16LE, CAIRN_AUDIO_FMT_U8, CairnAudio,
    cairn_audio_close, cairn_audio_open, cairn_audio_write,
};
pub(crate) use env::env_overlay_reset;
pub use env::{
    cairn_env_get, cairn_env_list, cairn_env_remove, cairn_env_set, cairn_wall_clock_unix_secs,
};
pub(crate) use fb::FbClientState;
pub use fb::{
    CAIRN_FB_EVENT_CLOSE, CAIRN_FB_EVENT_KEY, CAIRN_FB_EVENT_NONE, CAIRN_FB_EVENT_POINTER_BUTTON,
    CAIRN_FB_EVENT_POINTER_MOVE, CAIRN_FB_EVENT_POINTER_SCROLL, CAIRN_FB_EVENT_RESIZE,
    CAIRN_FB_EVENT_SAK_TOGGLE, CAIRN_FB_FLAG_FIXED_SIZE, CAIRN_FB_FLAG_RESIZABLE, CairnFbEvent,
    CairnFbWindow, cairn_fb_poll_event, cairn_fb_present, cairn_fb_set_title,
    cairn_fb_window_close, cairn_fb_window_open,
};
pub use fs::{cairn_fs_list, cairn_fs_list_dir, cairn_fs_mkdir, cairn_fs_remove, cairn_fs_stat};
pub use ipc::{
    CairnIpcChannel, cairn_ipc_attach_parent, cairn_ipc_call, cairn_ipc_poll_reply,
    cairn_ipc_recv, cairn_ipc_reply, cairn_ipc_send, cairn_ipc_spawn, cairn_ipc_wait,
};
pub use net::{
    cairn_net_http_get, cairn_net_resolve, cairn_net_tcp_accept, cairn_net_tcp_close,
    cairn_net_tcp_connect, cairn_net_tcp_listen, cairn_net_tcp_recv, cairn_net_tcp_send,
    cairn_tcp_accept, cairn_tcp_close, cairn_tcp_connect, cairn_tcp_listen, cairn_tcp_read,
    cairn_tcp_write, cairn_udp_recv, cairn_udp_send,
};
pub use store::{
    cairn_store_delete, cairn_store_find, cairn_store_put_tagged, cairn_store_query,
    cairn_store_rollback, cairn_store_seal, cairn_store_snap_create, cairn_store_snapshot,
    cairn_store_tag,
};
pub(crate) use sys::WxState;
pub use sys::{
    cairn_lifecycle_poll, cairn_mem_alloc_wx, cairn_mem_free_wx, cairn_mem_protect_rx,
    cairn_perm_poll, cairn_perm_request, cairn_proc_run, cairn_random_fill, cairn_sys_hwcap,
    cairn_sys_mono_ns, cairn_sys_wall_secs,
};
pub(crate) use thread::init_vcore0_tls;
pub use thread::{
    cairn_futex_wait, cairn_futex_wake, cairn_thread_available_parallelism, cairn_thread_join,
    cairn_thread_spawn, cairn_tls_get, cairn_tls_set,
};

// ---------------------------------------------------------------------------
// Internal helpers shared across L0 submodules
// ---------------------------------------------------------------------------

#[inline]
pub(super) unsafe fn ptr_len_to_str<'a>(ptr: *const c_char, len: usize) -> Result<&'a str, i64> {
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
pub(super) unsafe fn bytes_ptr_len_to_str<'a>(ptr: *const u8, len: usize) -> Result<&'a str, i64> {
    if len == 0 {
        return Ok("");
    }
    if ptr.is_null() {
        return Err(errno::ERR_INVAL);
    }
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    core::str::from_utf8(bytes).map_err(|_| errno::ERR_INVAL)
}

/// Zero-allocation byte formatter writing into an optional bounded slice while
/// tracking total uncompressed byte count.
pub(super) struct OutWriter<'a> {
    dst: Option<&'a mut [u8]>,
    pub(super) total: usize,
    pub(super) overflowed: bool,
}

impl<'a> OutWriter<'a> {
    pub(super) fn new(dst: Option<&'a mut [u8]>) -> Self {
        Self {
            dst,
            total: 0,
            overflowed: false,
        }
    }

    pub(super) fn push_bytes(&mut self, bytes: &[u8]) {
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
    pub(super) fn push_str(&mut self, s: &str) {
        self.push_bytes(s.as_bytes());
    }

    #[inline]
    pub(super) fn push_byte(&mut self, b: u8) {
        self.push_bytes(&[b]);
    }

    pub(super) fn push_u64(&mut self, mut val: u64) {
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
