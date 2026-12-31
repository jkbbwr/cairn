//! Cairn OS paths (`getcwd`, `chdir`, `temp_dir`, `home_dir`, `current_exe`,
//! `split_paths`, `join_paths`).

#![allow(unsafe_op_in_unsafe_fn)]

use crate::ffi::{OsStr, OsString, c_char};
use crate::path::{Path, PathBuf};
use crate::sync::Mutex;
use crate::sys::pal::ffi;
use crate::{env, fmt, io, iter, slice};

const PATH_SEPARATOR: u8 = b':';

static CWD: Mutex<Option<PathBuf>> = Mutex::new(None);

pub fn getcwd() -> io::Result<PathBuf> {
    let guard = CWD.lock().unwrap_or_else(|e| e.into_inner());
    Ok(guard.clone().unwrap_or_else(|| PathBuf::from("/ext4")))
}

pub fn chdir(path: &Path) -> io::Result<()> {
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        getcwd()?.join(path)
    };
    let mut guard = CWD.lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some(resolved);
    Ok(())
}

pub fn temp_dir() -> PathBuf {
    env::var_os("TMPDIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"))
}

pub fn home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| Some(PathBuf::from("/ext4")))
}

pub fn current_exe() -> io::Result<PathBuf> {
    let argc = unsafe { ffi::cairn_app_argc() };
    if argc > 0 {
        let len = unsafe { ffi::cairn_app_arg(0, core::ptr::null_mut(), 0) };
        if len > 0 {
            let mut buf = vec![0u8; (len as usize) + 1];
            let n = unsafe { ffi::cairn_app_arg(0, buf.as_mut_ptr() as *mut c_char, buf.len()) };
            if n > 0 {
                buf.truncate(n as usize);
                if let Ok(s) = String::from_utf8(buf) {
                    return Ok(PathBuf::from(s));
                }
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "executable path unavailable",
    ))
}

pub type SplitPaths<'a> = iter::Map<
    slice::Split<'a, u8, fn(&u8) -> bool>,
    fn(&[u8]) -> PathBuf,
>;

fn is_path_sep(b: &u8) -> bool {
    *b == PATH_SEPARATOR
}

fn bytes_to_pathbuf(part: &[u8]) -> PathBuf {
    // SAFETY: `part` is a subslice split on ASCII `:` from valid `OsStr` encoded bytes.
    let os = unsafe { OsStr::from_encoded_bytes_unchecked(part) };
    PathBuf::from(os)
}

fn bytes_to_path(part: &[u8]) -> &Path {
    // SAFETY: `part` is a subslice split on ASCII `:` from valid `OsStr` encoded bytes.
    Path::new(unsafe { OsStr::from_encoded_bytes_unchecked(part) })
}

pub fn split_paths(unparsed: &OsStr) -> SplitPaths<'_> {
    unparsed
        .as_encoded_bytes()
        .split(is_path_sep as fn(&u8) -> bool)
        .map(bytes_to_pathbuf as fn(&[u8]) -> PathBuf)
}

pub type SplitPathsRef<'a> = iter::Map<
    slice::Split<'a, u8, fn(&u8) -> bool>,
    fn(&[u8]) -> &Path,
>;

pub fn split_paths_ref(unparsed: &OsStr) -> Option<SplitPathsRef<'_>> {
    Some(
        unparsed
            .as_encoded_bytes()
            .split(is_path_sep as fn(&u8) -> bool)
            .map(bytes_to_path as fn(&[u8]) -> &Path),
    )
}

#[derive(Debug)]
pub struct JoinPathsError;

impl fmt::Display for JoinPathsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("path segment contains separator `:`")
    }
}

impl crate::error::Error for JoinPathsError {}

pub fn join_paths<I, T>(paths: I) -> Result<OsString, JoinPathsError>
where
    I: Iterator<Item = T>,
    T: AsRef<OsStr>,
{
    let mut joined = Vec::new();
    for (i, path) in paths.enumerate() {
        let bytes = path.as_ref().as_encoded_bytes();
        if i > 0 {
            joined.push(PATH_SEPARATOR);
        }
        if bytes.contains(&PATH_SEPARATOR) {
            return Err(JoinPathsError);
        }
        joined.extend_from_slice(bytes);
    }
    // SAFETY: concatenation of valid `OsStr` encoded byte slices separated by ASCII `:`.
    Ok(unsafe { OsString::from_encoded_bytes_unchecked(joined) })
}
