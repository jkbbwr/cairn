//! Cairn OS `std::env::args()` backend reading `LaunchBlock` slot 15.

pub use super::common::Args;
use crate::ffi::{OsString, c_char};
use crate::sys::pal::ffi;

pub fn args() -> Args {
    let count = unsafe { ffi::cairn_app_argc() };
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let len = unsafe { ffi::cairn_app_arg(i, core::ptr::null_mut(), 0) };
        if len < 0 {
            continue;
        }
        let mut buf = vec![0u8; (len as usize) + 1];
        let n = unsafe { ffi::cairn_app_arg(i, buf.as_mut_ptr() as *mut c_char, buf.len()) };
        if n >= 0 {
            buf.truncate(n as usize);
            if let Ok(s) = String::from_utf8(buf) {
                out.push(OsString::from(s));
            }
        }
    }
    Args::new(out)
}
