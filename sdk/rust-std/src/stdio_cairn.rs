//! Cairn OS `std::io::{stdin, stdout, stderr}` backend.

use crate::io;
use crate::sys::pal::{ffi, map_cairn_error};

pub const STDIN_BUF_SIZE: usize = crate::sys::io::DEFAULT_BUF_SIZE;

pub struct Stdin;
pub struct Stdout;
pub struct Stderr;

impl Stdin {
    pub const fn new() -> Stdin {
        Stdin
    }
}

impl io::Read for Stdin {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let rc = unsafe { ffi::cairn_read(buf.as_mut_ptr(), buf.len()) };
        if rc < 0 { Err(map_cairn_error(rc)) } else { Ok(rc as usize) }
    }
}

impl Stdout {
    pub const fn new() -> Stdout {
        Stdout
    }
}

impl io::Write for Stdout {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let rc = unsafe { ffi::cairn_write(buf.as_ptr(), buf.len()) };
        if rc < 0 { Err(map_cairn_error(rc)) } else { Ok(rc as usize) }
    }

    fn flush(&mut self) -> io::Result<()> {
        let rc = unsafe { ffi::cairn_flush() };
        if rc < 0 { Err(map_cairn_error(rc)) } else { Ok(()) }
    }
}

impl Stderr {
    pub const fn new() -> Stderr {
        Stderr
    }
}

impl io::Write for Stderr {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let rc = unsafe { ffi::cairn_write(buf.as_ptr(), buf.len()) };
        if rc < 0 { Err(map_cairn_error(rc)) } else { Ok(rc as usize) }
    }

    fn flush(&mut self) -> io::Result<()> {
        let rc = unsafe { ffi::cairn_flush() };
        if rc < 0 { Err(map_cairn_error(rc)) } else { Ok(()) }
    }
}

pub fn is_ebadf(_err: &io::Error) -> bool {
    false
}

pub fn panic_output() -> Option<impl io::Write> {
    Some(Stderr::new())
}
