//! Cairn OS `std::env::{var, vars, set_var, remove_var}` backend.

pub use super::common::Env;
use crate::ffi::{OsStr, OsString, c_char};
use crate::io;
use crate::sys::pal::{ffi, map_cairn_error};

pub fn env() -> Env {
    let need = unsafe { ffi::cairn_env_list(core::ptr::null_mut(), 0) };
    if need <= 0 {
        return Env::new(Vec::new());
    }
    let mut buf = vec![0u8; need as usize];
    let n = unsafe { ffi::cairn_env_list(buf.as_mut_ptr(), buf.len()) };
    if n <= 0 {
        return Env::new(Vec::new());
    }
    let mut pairs = Vec::new();
    for entry in buf[..n as usize].split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        if let Some(eq) = entry.iter().position(|&b| b == b'=') {
            if let (Ok(k), Ok(v)) = (
                core::str::from_utf8(&entry[..eq]),
                core::str::from_utf8(&entry[eq + 1..]),
            ) {
                pairs.push((OsString::from(k), OsString::from(v)));
            }
        }
    }
    Env::new(pairs)
}

pub fn getenv(k: &OsStr) -> Option<OsString> {
    let kb = k.as_encoded_bytes();
    let len = unsafe {
        ffi::cairn_env_get(kb.as_ptr() as *const c_char, kb.len(), core::ptr::null_mut(), 0)
    };
    if len < 0 {
        return None;
    }
    let mut buf = vec![0u8; len as usize];
    let n = unsafe {
        ffi::cairn_env_get(
            kb.as_ptr() as *const c_char,
            kb.len(),
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
        )
    };
    if n < 0 {
        return None;
    }
    buf.truncate(n as usize);
    String::from_utf8(buf).ok().map(OsString::from)
}

pub unsafe fn setenv(k: &OsStr, v: &OsStr) -> io::Result<()> {
    let kb = k.as_encoded_bytes();
    let vb = v.as_encoded_bytes();
    let rc = unsafe {
        ffi::cairn_env_set(
            kb.as_ptr() as *const c_char,
            kb.len(),
            vb.as_ptr() as *const c_char,
            vb.len(),
        )
    };
    if rc < 0 { Err(map_cairn_error(rc)) } else { Ok(()) }
}

pub unsafe fn unsetenv(k: &OsStr) -> io::Result<()> {
    let kb = k.as_encoded_bytes();
    let rc = unsafe { ffi::cairn_env_remove(kb.as_ptr() as *const c_char, kb.len()) };
    if rc < 0 && rc != -1 { Err(map_cairn_error(rc)) } else { Ok(()) }
}
