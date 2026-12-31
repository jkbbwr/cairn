//! Cairn OS Platform Abstraction Layer (`library/std/src/sys/pal/cairn/mod.rs`).
//!
//! Thin glue over Cairn's stable C ABI (`libcairn_c_rt.a`).

#![allow(unsafe_op_in_unsafe_fn)]

use crate::io;

/// Default lazy demand-zero heap virtual reservation (256 MiB, faulted on demand).
pub const CAIRN_DEFAULT_HEAP_BYTES: usize = 256 * 1024 * 1024;

pub mod ffi {
    use core::ffi::c_char;

    #[link(name = "cairn_c_rt", kind = "static")]
    unsafe extern "C" {
        pub fn cairn_app_init(boot_ptr: usize, heap_bytes: usize) -> i32;
        pub fn cairn_app_argc() -> usize;
        pub fn cairn_app_arg(idx: usize, buf: *mut c_char, cap: usize) -> i64;
        pub fn cairn_app_is_interactive() -> i32;
        pub fn cairn_app_pid() -> u32;
        pub fn cairn_app_exit(code: i32) -> !;

        pub fn cairn_alloc(size: usize, align: usize) -> *mut u8;
        pub fn cairn_free(ptr: *mut u8, size: usize, align: usize);

        pub fn cairn_write(buf: *const u8, len: usize) -> i64;
        pub fn cairn_read(buf: *mut u8, cap: usize) -> i64;
        pub fn cairn_flush() -> i64;

        pub fn cairn_env_get(
            key_ptr: *const c_char,
            key_len: usize,
            out_buf: *mut c_char,
            out_cap: usize,
        ) -> i64;
        pub fn cairn_env_set(
            key_ptr: *const c_char,
            key_len: usize,
            val_ptr: *const c_char,
            val_len: usize,
        ) -> i64;
        pub fn cairn_env_remove(key_ptr: *const c_char, key_len: usize) -> i64;
        pub fn cairn_env_list(out_buf: *mut u8, out_cap: usize) -> i64;

        pub fn cairn_clock_ns() -> u64;
        pub fn cairn_wall_clock_unix_secs() -> u64;
        pub fn cairn_sleep_ns(ns: u64);
        pub fn cairn_yield() -> i64;
        pub fn cairn_random_fill(buf: *mut u8, len: usize) -> i64;

        pub fn cairn_futex_wait(addr: *const u32, expected: u32, timeout_ns: u64) -> i32;
        pub fn cairn_futex_wake(addr: *const u32, count: u32) -> u32;
        pub fn cairn_thread_spawn(
            entry: extern "C" fn(usize),
            arg: usize,
            stack_bytes: usize,
        ) -> i64;
        pub fn cairn_thread_join(handle: u64) -> i64;
        pub fn cairn_thread_available_parallelism() -> u32;
        pub fn cairn_tls_get(key: usize) -> *mut u8;
        pub fn cairn_tls_set(key: usize, val: *mut u8);

        pub fn cairn_fs_read_at(
            path: *const c_char,
            offset: u64,
            buf: *mut u8,
            cap: usize,
        ) -> i64;
        pub fn cairn_fs_write(path: *const c_char, data: *const u8, len: usize) -> i64;
        pub fn cairn_fs_mkdir(path_ptr: *const c_char, path_len: usize) -> i64;
        pub fn cairn_fs_remove(path_ptr: *const c_char, path_len: usize) -> i64;
        pub fn cairn_fs_stat(
            path_ptr: *const c_char,
            path_len: usize,
            out_is_dir: *mut u8,
            out_size: *mut u64,
        ) -> i64;
        pub fn cairn_fs_list_dir(
            path_ptr: *const c_char,
            path_len: usize,
            out_buf: *mut u8,
            out_cap: usize,
        ) -> i64;

        pub fn cairn_net_resolve(host_ptr: *const c_char, host_len: usize, out_ip4: *mut u8)
            -> i64;
        pub fn cairn_tcp_connect(ip4: *const u8, port: u16) -> i64;
        pub fn cairn_tcp_listen(port: u16) -> i64;
        pub fn cairn_tcp_accept(
            port: u16,
            max_polls: u32,
            out_peer_ip4: *mut u8,
            out_peer_port: *mut u16,
        ) -> i64;
        pub fn cairn_tcp_read(conn_id: u32, out_buf: *mut u8, out_cap: usize) -> i64;
        pub fn cairn_tcp_write(conn_id: u32, data_ptr: *const u8, data_len: usize) -> i64;
        pub fn cairn_tcp_close(conn_id: u32) -> i64;
        pub fn cairn_udp_send(
            dst_ip4: *const u8,
            dst_port: u16,
            src_port: u16,
            data_ptr: *const u8,
            data_len: usize,
        ) -> i64;
        pub fn cairn_udp_recv(
            local_port: u16,
            out_buf: *mut u8,
            out_cap: usize,
            out_src_ip4: *mut u8,
            out_src_port: *mut u16,
        ) -> i64;

        pub fn cairn_proc_run(
            prog: *const c_char,
            args_nul_sep: *const c_char,
            args_len: usize,
            out_buf: *mut u8,
            out_cap: usize,
            exit_code_out: *mut i32,
        ) -> i64;
    }
}

pub(crate) fn map_cairn_error(code: i64) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub unsafe extern "C" fn _start(boot_ptr: usize) -> ! {
    let rc = unsafe { ffi::cairn_app_init(boot_ptr, CAIRN_DEFAULT_HEAP_BYTES) };
    if rc < 0 {
        unsafe { ffi::cairn_app_exit(rc) };
    }

    unsafe extern "C" {
        fn main(_: isize, _: *const *const u8, _: u8) -> i32;
    }
    let result = unsafe { main(0, core::ptr::null(), 0) };
    unsafe { ffi::cairn_app_exit(result) }
}

pub unsafe fn init(_argc: isize, _argv: *const *const u8, _sigpipe: u8) {}

pub unsafe fn cleanup() {
    let _ = unsafe { ffi::cairn_flush() };
}

pub fn unsupported<T>() -> io::Result<T> {
    Err(unsupported_err())
}

pub fn unsupported_err() -> io::Error {
    io::Error::UNSUPPORTED_PLATFORM
}

pub fn abort_internal() -> ! {
    unsafe { ffi::cairn_app_exit(101) }
}
