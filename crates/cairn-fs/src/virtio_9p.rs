//! VirtIO-9p (`9P2000.L`) host-share filesystem client and VirtIO-PCI 1.0 modern driver.
//!
//! Designed for QEMU's native `-virtfs local,path=...,mount_tag=host,security_model=none`
//! (zero external daemons on both macOS and Linux).
//!
//! Provides:
//! - Complete `9P2000.L` wire protocol encoder & decoder ([`TMessage`], [`RMessage`]).
//! - [`NinePTransport`] transport abstraction.
//! - [`Virtio9pDevice`]: VirtIO-PCI 1.0 modern driver (`0x1AF4:0x1009` / `0x1049`) reading
//!   the mount tag from device config space and submitting 2-descriptor chains on virtqueue 0.
//! - [`NinePFs`]: high-level client with automatic FID allocation & `Tclunk` cleanup,
//!   implementing [`MountFs`].

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::ptr;

use cairn_abi::errno;
use cairn_rt::SystemRing;
use cairn_virtio::{
    DEFAULT_QUEUE_SIZE, DeviceCfgMode, ProbeConfig, SplitVirtqueue, VIRTQ_DESC_F_WRITE,
    VirtioPciTransport, count_virtio_pci_devices, dma_rmb,
};

use crate::vfs::{MountFs, VfsDirEntry, VfsStat};

/// Transitional VirtIO-9p PCI device ID (`0x1AF4:0x1009`).
pub const VIRTIO_DEV_9P_TRANSITIONAL: u16 = 0x1009;
/// Modern VirtIO-9p PCI device ID (`0x1AF4:0x1049`).
pub const VIRTIO_DEV_9P_MODERN: u16 = 0x1049;

/// VirtIO-9p feature bit 0: device exposes mount tag in device-specific config space.
pub const VIRTIO_9P_F_MOUNT_TAG_LO: u32 = 1 << 0;

/// Default non-identity IOVA used for VirtIO-9p DMA mappings.
pub const DEFAULT_DMA_IOVA: u64 = 0x0000_0000_2600_0000;

/// Maximum 9P2000.L message payload size supported by [`Virtio9pDevice`] (16 KiB).
pub const MAX_MSG_SIZE: usize = 16 * 1024;

/// Size in bytes of the 9-page contiguous DMA buffer required by [`Virtio9pDevice`]:
/// - Page 0 (`0x0000..0x0FFF`): virtqueue 0 descriptor/avail/used rings.
/// - Pages 1..5 (`0x1000..0x4FFF`): 16 KiB device-readable request buffer.
/// - Pages 5..9 (`0x5000..0x8FFF`): 16 KiB device-writable response buffer.
pub const DMA_LEN: u64 = 0x9000;

/// Virtual address stride per PCI BAR slot mapped via `OP_PCI_BAR_MAP`.
pub const BAR_MAP_STRIDE: u64 = cairn_virtio::BAR_MAP_STRIDE;

const QUEUE_SIZE: usize = DEFAULT_QUEUE_SIZE;
const DESC_OFF: usize = 0x0000;
const AVAIL_OFF: usize = 0x0200;
const USED_OFF: usize = 0x0400;
const REQ_BUF_OFF: usize = 0x1000;
const RESP_BUF_OFF: usize = 0x5000;

// ============================================================================
// 9P2000.L Protocol Constants & Types
// ============================================================================

/// Protocol version string negotiated with QEMU `virtfs` / Linux 9p servers.
pub const P9_VERSION_2000L: &str = "9P2000.L";
/// Special tag used exclusively by `Tversion` / `Rversion`.
pub const P9_NOTAG: u16 = 0xFFFF;
/// Sentinel FID indicating "no authentication FID".
pub const P9_NOFID: u32 = 0xFFFF_FFFF;
/// Maximum path elements permitted per single `Twalk` message.
pub const P9_MAXWELEM: usize = 16;

// 9P2000.L message opcodes.
pub const P9_RLERROR: u8 = 7;
pub const P9_TLOPEN: u8 = 12;
pub const P9_RLOPEN: u8 = 13;
pub const P9_TLCREATE: u8 = 14;
pub const P9_RLCREATE: u8 = 15;
pub const P9_TGETATTR: u8 = 24;
pub const P9_RGETATTR: u8 = 25;
pub const P9_TREADDIR: u8 = 40;
pub const P9_RREADDIR: u8 = 41;
pub const P9_TMKDIR: u8 = 72;
pub const P9_RMKDIR: u8 = 73;
pub const P9_TRENAMEAT: u8 = 74;
pub const P9_RRENAMEAT: u8 = 75;
pub const P9_TUNLINKAT: u8 = 76;
pub const P9_RUNLINKAT: u8 = 77;
pub const P9_TVERSION: u8 = 100;
pub const P9_RVERSION: u8 = 101;
pub const P9_TATTACH: u8 = 104;
pub const P9_RATTACH: u8 = 105;
pub const P9_TWALK: u8 = 110;
pub const P9_RWALK: u8 = 111;
pub const P9_TREAD: u8 = 116;
pub const P9_RREAD: u8 = 117;
pub const P9_TWRITE: u8 = 118;
pub const P9_RWRITE: u8 = 119;
pub const P9_TCLUNK: u8 = 120;
pub const P9_RCLUNK: u8 = 121;

// Qid type bits.
pub const QTDIR: u8 = 0x80;
pub const QTSYMLINK: u8 = 0x02;
pub const QTFILE: u8 = 0x00;

// Linux open flags (`Tlopen` / `Tlcreate`).
pub const P9_O_RDONLY: u32 = 0;
pub const P9_O_WRONLY: u32 = 1;
pub const P9_O_RDWR: u32 = 2;
pub const P9_O_TRUNC: u32 = 0o1000;
pub const P9_O_DIRECTORY: u32 = 0o200000;

// `Tunlinkat` flags.
pub const P9_AT_REMOVEDIR: u32 = 0x200;

// `Tgetattr` request masks.
pub const P9_GETATTR_BASIC: u64 = 0x0000_07FF;

// `Rreaddir` entry d_type values.
pub const P9_DT_DIR: u8 = 4;
pub const P9_DT_REG: u8 = 8;
pub const P9_DT_LNK: u8 = 10;

// Common Linux errno codes returned inside `Rlerror`.
pub const LINUX_EPERM: u32 = 1;
pub const LINUX_ENOENT: u32 = 2;
pub const LINUX_EIO: u32 = 5;
pub const LINUX_EAGAIN: u32 = 11;
pub const LINUX_ENOMEM: u32 = 12;
pub const LINUX_EACCES: u32 = 13;
pub const LINUX_EBUSY: u32 = 16;
pub const LINUX_EEXIST: u32 = 17;
pub const LINUX_ENOTDIR: u32 = 20;
pub const LINUX_EISDIR: u32 = 21;
pub const LINUX_EINVAL: u32 = 22;
pub const LINUX_ENOSPC: u32 = 28;
pub const LINUX_ENOSYS: u32 = 38;
pub const LINUX_ENOTEMPTY: u32 = 39;
pub const LINUX_EOVERFLOW: u32 = 75;
pub const LINUX_EOPNOTSUPP: u32 = 95;
pub const LINUX_ETIMEDOUT: u32 = 110;

/// Maps a Linux `Rlerror` `ecode` to a Cairn `errno` status code.
pub const fn linux_errno_to_cairn(ecode: u32) -> i64 {
    match ecode {
        LINUX_EPERM | LINUX_EACCES => errno::ERR_PERM,
        LINUX_EEXIST => errno::ERR_DUP_SLOT,
        LINUX_EBUSY | LINUX_ENOTEMPTY => errno::ERR_BUSY,
        LINUX_ENOMEM | LINUX_ENOSPC => errno::ERR_NOMEM,
        LINUX_ENOSYS | LINUX_EOPNOTSUPP => errno::ERR_NOSYS,
        LINUX_EAGAIN => errno::ERR_AGAIN,
        LINUX_ETIMEDOUT => errno::ERR_TIMEOUT,
        LINUX_EOVERFLOW => errno::ERR_OVERFLOW,
        _ => errno::ERR_INVAL,
    }
}

/// 13-byte 9P server-unique file identifier (`Qid`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Qid {
    pub qtype: u8,
    pub version: u32,
    pub path: u64,
}

impl Qid {
    /// Returns `true` if this Qid refers to a directory.
    #[inline]
    pub const fn is_dir(&self) -> bool {
        (self.qtype & QTDIR) != 0
    }

    /// Returns `true` if this Qid refers to a symbolic link (`QTSYMLINK`).
    #[inline]
    pub const fn is_symlink(&self) -> bool {
        (self.qtype & QTSYMLINK) != 0
    }
}

/// File/directory attributes returned by `Rgetattr` and [`NinePFs::stat`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NinePStat {
    pub valid: u64,
    pub qid: Qid,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u64,
    pub rdev: u64,
    pub size: u64,
    pub blksize: u64,
    pub blocks: u64,
    pub atime_sec: u64,
    pub atime_nsec: u64,
    pub mtime_sec: u64,
    pub mtime_nsec: u64,
    pub ctime_sec: u64,
    pub ctime_nsec: u64,
    pub btime_sec: u64,
    pub btime_nsec: u64,
    pub generation: u64,
    pub data_version: u64,
}

impl NinePStat {
    /// Returns `true` if this entry is a directory (by Qid or POSIX mode bits).
    #[inline]
    pub const fn is_dir(&self) -> bool {
        self.qid.is_dir() || ((self.mode & 0o170000) == 0o040000)
    }
}

/// Raw directory entry decoded from an `Rreaddir` payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NinePDirEntry {
    pub qid: Qid,
    pub offset: u64,
    pub dtype: u8,
    pub name: String,
}

impl NinePDirEntry {
    /// Returns `true` if this entry is a directory.
    #[inline]
    pub const fn is_dir(&self) -> bool {
        self.qid.is_dir() || self.dtype == P9_DT_DIR
    }
}

// ============================================================================
// Wire Encoder / Decoder Primitives
// ============================================================================

struct WireWriter {
    buf: Vec<u8>,
}

impl WireWriter {
    fn new(msg_type: u8, tag: u16) -> Self {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(&0u32.to_le_bytes()); // size placeholder
        buf.push(msg_type);
        buf.extend_from_slice(&tag.to_le_bytes());
        Self { buf }
    }

    fn put_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn put_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn put_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn put_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn put_qid(&mut self, q: Qid) {
        self.put_u8(q.qtype);
        self.put_u32(q.version);
        self.put_u64(q.path);
    }

    fn put_str(&mut self, s: &str) -> Result<(), i64> {
        let len = u16::try_from(s.len()).map_err(|_| errno::ERR_OVERFLOW)?;
        self.put_u16(len);
        self.buf.extend_from_slice(s.as_bytes());
        Ok(())
    }

    fn put_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    fn finish(mut self) -> Result<Vec<u8>, i64> {
        let total = u32::try_from(self.buf.len()).map_err(|_| errno::ERR_OVERFLOW)?;
        self.buf[0..4].copy_from_slice(&total.to_le_bytes());
        Ok(self.buf)
    }
}

struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], i64> {
        let end = self.pos.checked_add(n).ok_or(errno::ERR_OVERFLOW)?;
        if end > self.buf.len() {
            return Err(errno::ERR_INVAL);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn get_u8(&mut self) -> Result<u8, i64> {
        Ok(self.take(1)?[0])
    }

    fn get_u16(&mut self) -> Result<u16, i64> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn get_u32(&mut self) -> Result<u32, i64> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn get_u64(&mut self) -> Result<u64, i64> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn get_qid(&mut self) -> Result<Qid, i64> {
        let qtype = self.get_u8()?;
        let version = self.get_u32()?;
        let path = self.get_u64()?;
        Ok(Qid {
            qtype,
            version,
            path,
        })
    }

    fn get_str(&mut self) -> Result<String, i64> {
        let len = self.get_u16()? as usize;
        let bytes = self.take(len)?;
        let s = core::str::from_utf8(bytes).map_err(|_| errno::ERR_INVAL)?;
        Ok(s.to_string())
    }
}

/// Client-to-server `9P2000.L` request messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TMessage {
    Version {
        msize: u32,
        version: String,
    },
    Attach {
        fid: u32,
        afid: u32,
        uname: String,
        aname: String,
        n_uname: u32,
    },
    Walk {
        fid: u32,
        newfid: u32,
        wnames: Vec<String>,
    },
    Lopen {
        fid: u32,
        flags: u32,
    },
    Lcreate {
        fid: u32,
        name: String,
        flags: u32,
        mode: u32,
        gid: u32,
    },
    Read {
        fid: u32,
        offset: u64,
        count: u32,
    },
    Write {
        fid: u32,
        offset: u64,
        data: Vec<u8>,
    },
    Getattr {
        fid: u32,
        request_mask: u64,
    },
    Readdir {
        fid: u32,
        offset: u64,
        count: u32,
    },
    Mkdir {
        dfid: u32,
        name: String,
        mode: u32,
        gid: u32,
    },
    Unlinkat {
        dirfd: u32,
        name: String,
        flags: u32,
    },
    Renameat {
        olddirfid: u32,
        oldname: String,
        newdirfid: u32,
        newname: String,
    },
    Clunk {
        fid: u32,
    },
}

impl TMessage {
    /// Serializes this `TMessage` into a complete length-prefixed `9P2000.L` frame.
    pub fn encode(&self, tag: u16) -> Result<Vec<u8>, i64> {
        match self {
            TMessage::Version { msize, version } => {
                let mut w = WireWriter::new(P9_TVERSION, tag);
                w.put_u32(*msize);
                w.put_str(version)?;
                w.finish()
            }
            TMessage::Attach {
                fid,
                afid,
                uname,
                aname,
                n_uname,
            } => {
                let mut w = WireWriter::new(P9_TATTACH, tag);
                w.put_u32(*fid);
                w.put_u32(*afid);
                w.put_str(uname)?;
                w.put_str(aname)?;
                w.put_u32(*n_uname);
                w.finish()
            }
            TMessage::Walk {
                fid,
                newfid,
                wnames,
            } => {
                if wnames.len() > P9_MAXWELEM {
                    return Err(errno::ERR_INVAL);
                }
                let mut w = WireWriter::new(P9_TWALK, tag);
                w.put_u32(*fid);
                w.put_u32(*newfid);
                w.put_u16(wnames.len() as u16);
                for name in wnames {
                    w.put_str(name)?;
                }
                w.finish()
            }
            TMessage::Lopen { fid, flags } => {
                let mut w = WireWriter::new(P9_TLOPEN, tag);
                w.put_u32(*fid);
                w.put_u32(*flags);
                w.finish()
            }
            TMessage::Lcreate {
                fid,
                name,
                flags,
                mode,
                gid,
            } => {
                let mut w = WireWriter::new(P9_TLCREATE, tag);
                w.put_u32(*fid);
                w.put_str(name)?;
                w.put_u32(*flags);
                w.put_u32(*mode);
                w.put_u32(*gid);
                w.finish()
            }
            TMessage::Read { fid, offset, count } => {
                let mut w = WireWriter::new(P9_TREAD, tag);
                w.put_u32(*fid);
                w.put_u64(*offset);
                w.put_u32(*count);
                w.finish()
            }
            TMessage::Write { fid, offset, data } => {
                let count = u32::try_from(data.len()).map_err(|_| errno::ERR_OVERFLOW)?;
                let mut w = WireWriter::new(P9_TWRITE, tag);
                w.put_u32(*fid);
                w.put_u64(*offset);
                w.put_u32(count);
                w.put_bytes(data);
                w.finish()
            }
            TMessage::Getattr { fid, request_mask } => {
                let mut w = WireWriter::new(P9_TGETATTR, tag);
                w.put_u32(*fid);
                w.put_u64(*request_mask);
                w.finish()
            }
            TMessage::Readdir { fid, offset, count } => {
                let mut w = WireWriter::new(P9_TREADDIR, tag);
                w.put_u32(*fid);
                w.put_u64(*offset);
                w.put_u32(*count);
                w.finish()
            }
            TMessage::Mkdir {
                dfid,
                name,
                mode,
                gid,
            } => {
                let mut w = WireWriter::new(P9_TMKDIR, tag);
                w.put_u32(*dfid);
                w.put_str(name)?;
                w.put_u32(*mode);
                w.put_u32(*gid);
                w.finish()
            }
            TMessage::Unlinkat { dirfd, name, flags } => {
                let mut w = WireWriter::new(P9_TUNLINKAT, tag);
                w.put_u32(*dirfd);
                w.put_str(name)?;
                w.put_u32(*flags);
                w.finish()
            }
            TMessage::Renameat {
                olddirfid,
                oldname,
                newdirfid,
                newname,
            } => {
                let mut w = WireWriter::new(P9_TRENAMEAT, tag);
                w.put_u32(*olddirfid);
                w.put_str(oldname)?;
                w.put_u32(*newdirfid);
                w.put_str(newname)?;
                w.finish()
            }
            TMessage::Clunk { fid } => {
                let mut w = WireWriter::new(P9_TCLUNK, tag);
                w.put_u32(*fid);
                w.finish()
            }
        }
    }

    /// Decodes a length-prefixed `9P2000.L` request frame into `(tag, TMessage)`.
    pub fn decode(frame: &[u8]) -> Result<(u16, Self), i64> {
        if frame.len() < 7 {
            return Err(errno::ERR_INVAL);
        }
        let mut r = WireReader::new(frame);
        let size = r.get_u32()? as usize;
        if size < 7 || size > frame.len() {
            return Err(errno::ERR_INVAL);
        }
        let mut r = WireReader::new(&frame[4..size]);
        let msg_type = r.get_u8()?;
        let tag = r.get_u16()?;

        let msg = match msg_type {
            P9_TVERSION => Self::Version {
                msize: r.get_u32()?,
                version: r.get_str()?,
            },
            P9_TATTACH => Self::Attach {
                fid: r.get_u32()?,
                afid: r.get_u32()?,
                uname: r.get_str()?,
                aname: r.get_str()?,
                n_uname: r.get_u32()?,
            },
            P9_TWALK => {
                let fid = r.get_u32()?;
                let newfid = r.get_u32()?;
                let nwname = r.get_u16()? as usize;
                if nwname > P9_MAXWELEM {
                    return Err(errno::ERR_INVAL);
                }
                let mut wnames = Vec::with_capacity(nwname);
                for _ in 0..nwname {
                    wnames.push(r.get_str()?);
                }
                Self::Walk {
                    fid,
                    newfid,
                    wnames,
                }
            }
            P9_TLOPEN => Self::Lopen {
                fid: r.get_u32()?,
                flags: r.get_u32()?,
            },
            P9_TLCREATE => Self::Lcreate {
                fid: r.get_u32()?,
                name: r.get_str()?,
                flags: r.get_u32()?,
                mode: r.get_u32()?,
                gid: r.get_u32()?,
            },
            P9_TREAD => Self::Read {
                fid: r.get_u32()?,
                offset: r.get_u64()?,
                count: r.get_u32()?,
            },
            P9_TWRITE => {
                let fid = r.get_u32()?;
                let offset = r.get_u64()?;
                let count = r.get_u32()? as usize;
                let data = r.take(count)?.to_vec();
                Self::Write { fid, offset, data }
            }
            P9_TGETATTR => Self::Getattr {
                fid: r.get_u32()?,
                request_mask: r.get_u64()?,
            },
            P9_TREADDIR => Self::Readdir {
                fid: r.get_u32()?,
                offset: r.get_u64()?,
                count: r.get_u32()?,
            },
            P9_TMKDIR => Self::Mkdir {
                dfid: r.get_u32()?,
                name: r.get_str()?,
                mode: r.get_u32()?,
                gid: r.get_u32()?,
            },
            P9_TUNLINKAT => Self::Unlinkat {
                dirfd: r.get_u32()?,
                name: r.get_str()?,
                flags: r.get_u32()?,
            },
            P9_TRENAMEAT => Self::Renameat {
                olddirfid: r.get_u32()?,
                oldname: r.get_str()?,
                newdirfid: r.get_u32()?,
                newname: r.get_str()?,
            },
            P9_TCLUNK => Self::Clunk { fid: r.get_u32()? },
            _ => return Err(errno::ERR_NOSYS),
        };
        Ok((tag, msg))
    }
}

/// Server-to-client `9P2000.L` reply messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RMessage {
    Lerror { ecode: u32 },
    Version { msize: u32, version: String },
    Attach { qid: Qid },
    Walk { wqids: Vec<Qid> },
    Lopen { qid: Qid, iounit: u32 },
    Lcreate { qid: Qid, iounit: u32 },
    Read { data: Vec<u8> },
    Write { count: u32 },
    Getattr(NinePStat),
    Readdir { entries: Vec<NinePDirEntry> },
    Mkdir { qid: Qid },
    Unlinkat,
    Renameat,
    Clunk,
}

impl RMessage {
    /// Serializes this `RMessage` into a complete length-prefixed `9P2000.L` frame.
    pub fn encode(&self, tag: u16) -> Result<Vec<u8>, i64> {
        match self {
            RMessage::Lerror { ecode } => {
                let mut w = WireWriter::new(P9_RLERROR, tag);
                w.put_u32(*ecode);
                w.finish()
            }
            RMessage::Version { msize, version } => {
                let mut w = WireWriter::new(P9_RVERSION, tag);
                w.put_u32(*msize);
                w.put_str(version)?;
                w.finish()
            }
            RMessage::Attach { qid } => {
                let mut w = WireWriter::new(P9_RATTACH, tag);
                w.put_qid(*qid);
                w.finish()
            }
            RMessage::Walk { wqids } => {
                let nwqid = u16::try_from(wqids.len()).map_err(|_| errno::ERR_OVERFLOW)?;
                let mut w = WireWriter::new(P9_RWALK, tag);
                w.put_u16(nwqid);
                for &q in wqids {
                    w.put_qid(q);
                }
                w.finish()
            }
            RMessage::Lopen { qid, iounit } => {
                let mut w = WireWriter::new(P9_RLOPEN, tag);
                w.put_qid(*qid);
                w.put_u32(*iounit);
                w.finish()
            }
            RMessage::Lcreate { qid, iounit } => {
                let mut w = WireWriter::new(P9_RLCREATE, tag);
                w.put_qid(*qid);
                w.put_u32(*iounit);
                w.finish()
            }
            RMessage::Read { data } => {
                let count = u32::try_from(data.len()).map_err(|_| errno::ERR_OVERFLOW)?;
                let mut w = WireWriter::new(P9_RREAD, tag);
                w.put_u32(count);
                w.put_bytes(data);
                w.finish()
            }
            RMessage::Write { count } => {
                let mut w = WireWriter::new(P9_RWRITE, tag);
                w.put_u32(*count);
                w.finish()
            }
            RMessage::Getattr(st) => {
                let mut w = WireWriter::new(P9_RGETATTR, tag);
                w.put_u64(st.valid);
                w.put_qid(st.qid);
                w.put_u32(st.mode);
                w.put_u32(st.uid);
                w.put_u32(st.gid);
                w.put_u64(st.nlink);
                w.put_u64(st.rdev);
                w.put_u64(st.size);
                w.put_u64(st.blksize);
                w.put_u64(st.blocks);
                w.put_u64(st.atime_sec);
                w.put_u64(st.atime_nsec);
                w.put_u64(st.mtime_sec);
                w.put_u64(st.mtime_nsec);
                w.put_u64(st.ctime_sec);
                w.put_u64(st.ctime_nsec);
                w.put_u64(st.btime_sec);
                w.put_u64(st.btime_nsec);
                w.put_u64(st.generation);
                w.put_u64(st.data_version);
                w.finish()
            }
            RMessage::Readdir { entries } => {
                let mut payload = Vec::new();
                for entry in entries {
                    let name_len =
                        u16::try_from(entry.name.len()).map_err(|_| errno::ERR_OVERFLOW)?;
                    payload.push(entry.qid.qtype);
                    payload.extend_from_slice(&entry.qid.version.to_le_bytes());
                    payload.extend_from_slice(&entry.qid.path.to_le_bytes());
                    payload.extend_from_slice(&entry.offset.to_le_bytes());
                    payload.push(entry.dtype);
                    payload.extend_from_slice(&name_len.to_le_bytes());
                    payload.extend_from_slice(entry.name.as_bytes());
                }
                let count = u32::try_from(payload.len()).map_err(|_| errno::ERR_OVERFLOW)?;
                let mut w = WireWriter::new(P9_RREADDIR, tag);
                w.put_u32(count);
                w.put_bytes(&payload);
                w.finish()
            }
            RMessage::Mkdir { qid } => {
                let mut w = WireWriter::new(P9_RMKDIR, tag);
                w.put_qid(*qid);
                w.finish()
            }
            RMessage::Unlinkat => WireWriter::new(P9_RUNLINKAT, tag).finish(),
            RMessage::Renameat => WireWriter::new(P9_RRENAMEAT, tag).finish(),
            RMessage::Clunk => WireWriter::new(P9_RCLUNK, tag).finish(),
        }
    }

    /// Decodes a length-prefixed `9P2000.L` reply frame into `(tag, RMessage)`.
    pub fn decode(frame: &[u8]) -> Result<(u16, Self), i64> {
        if frame.len() < 7 {
            return Err(errno::ERR_INVAL);
        }
        let mut hdr = WireReader::new(frame);
        let size = hdr.get_u32()? as usize;
        if size < 7 || size > frame.len() {
            return Err(errno::ERR_INVAL);
        }
        let mut r = WireReader::new(&frame[4..size]);
        let msg_type = r.get_u8()?;
        let tag = r.get_u16()?;

        let msg = match msg_type {
            P9_RLERROR => Self::Lerror {
                ecode: r.get_u32()?,
            },
            P9_RVERSION => Self::Version {
                msize: r.get_u32()?,
                version: r.get_str()?,
            },
            P9_RATTACH => Self::Attach { qid: r.get_qid()? },
            P9_RWALK => {
                let nwqid = r.get_u16()? as usize;
                if nwqid > P9_MAXWELEM {
                    return Err(errno::ERR_INVAL);
                }
                let mut wqids = Vec::with_capacity(nwqid);
                for _ in 0..nwqid {
                    wqids.push(r.get_qid()?);
                }
                Self::Walk { wqids }
            }
            P9_RLOPEN => Self::Lopen {
                qid: r.get_qid()?,
                iounit: r.get_u32()?,
            },
            P9_RLCREATE => Self::Lcreate {
                qid: r.get_qid()?,
                iounit: r.get_u32()?,
            },
            P9_RREAD => {
                let count = r.get_u32()? as usize;
                let data = r.take(count)?.to_vec();
                Self::Read { data }
            }
            P9_RWRITE => Self::Write {
                count: r.get_u32()?,
            },
            P9_RGETATTR => Self::Getattr(NinePStat {
                valid: r.get_u64()?,
                qid: r.get_qid()?,
                mode: r.get_u32()?,
                uid: r.get_u32()?,
                gid: r.get_u32()?,
                nlink: r.get_u64()?,
                rdev: r.get_u64()?,
                size: r.get_u64()?,
                blksize: r.get_u64()?,
                blocks: r.get_u64()?,
                atime_sec: r.get_u64()?,
                atime_nsec: r.get_u64()?,
                mtime_sec: r.get_u64()?,
                mtime_nsec: r.get_u64()?,
                ctime_sec: r.get_u64()?,
                ctime_nsec: r.get_u64()?,
                btime_sec: r.get_u64()?,
                btime_nsec: r.get_u64()?,
                generation: r.get_u64()?,
                data_version: r.get_u64()?,
            }),
            P9_RREADDIR => {
                let count = r.get_u32()? as usize;
                let payload = r.take(count)?;
                let mut er = WireReader::new(payload);
                let mut entries = Vec::new();
                while er.remaining() > 0 {
                    let qid = er.get_qid()?;
                    let offset = er.get_u64()?;
                    let dtype = er.get_u8()?;
                    let name = er.get_str()?;
                    entries.push(NinePDirEntry {
                        qid,
                        offset,
                        dtype,
                        name,
                    });
                }
                Self::Readdir { entries }
            }
            P9_RMKDIR => Self::Mkdir { qid: r.get_qid()? },
            P9_RUNLINKAT => Self::Unlinkat,
            P9_RRENAMEAT => Self::Renameat,
            P9_RCLUNK => Self::Clunk,
            _ => return Err(errno::ERR_NOSYS),
        };
        Ok((tag, msg))
    }
}

// ============================================================================
// NinePTransport Trait & Concrete VirtIO-PCI 9p Driver
// ============================================================================

/// Transport abstraction exchanging serialized `9P2000.L` request/response frames.
pub trait NinePTransport {
    /// Maximum single message size supported by this transport.
    fn max_message_size(&self) -> u32;

    /// Sends one serialized `9P2000.L` request frame and returns the response frame.
    fn transact(&mut self, request: &[u8]) -> Result<Vec<u8>, i64>;
}

/// Userspace VirtIO-PCI 1.0 modern `virtio-9p-pci` driver (`0x1AF4:0x1009` / `0x1049`)
/// with hardware IOMMU DMA isolation.
pub struct Virtio9pDevice {
    transport: VirtioPciTransport,
    queue: SplitVirtqueue<QUEUE_SIZE>,
    mount_tag: String,
}

impl Virtio9pDevice {
    /// Counts VirtIO-9p PCIe devices (`0x1AF4:0x1009` or `0x1AF4:0x1049`) across slots `0..32`.
    pub fn count_9p_devices(sys: &mut SystemRing, next_ud: &mut u64) -> usize {
        count_virtio_pci_devices(
            sys,
            next_ud,
            VIRTIO_DEV_9P_TRANSITIONAL,
            VIRTIO_DEV_9P_MODERN,
        )
    }

    /// Probes the first `virtio-9p-pci` device (ordinal `0`), reads its mount tag from
    /// VirtIO-9p config space, and initializes virtqueue 0.
    pub fn probe_and_init(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        bar_map_base_va: u64,
        dma_user_va: u64,
        dma_iova: u64,
    ) -> Result<Self, i64> {
        Self::probe_nth(sys, next_ud, 0, bar_map_base_va, dma_user_va, dma_iova)
    }

    /// Probes the `ordinal`-th `virtio-9p-pci` device, attaches a hardware `IommuDomain`
    /// over `DMA_LEN` bytes, negotiates `VIRTIO_9P_F_MOUNT_TAG`, reads the mount tag,
    /// and initializes virtqueue 0.
    pub fn probe_nth(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        ordinal: usize,
        bar_map_base_va: u64,
        dma_user_va: u64,
        dma_iova: u64,
    ) -> Result<Self, i64> {
        let transport = VirtioPciTransport::probe_and_attach(
            sys,
            next_ud,
            ProbeConfig {
                transitional_id: VIRTIO_DEV_9P_TRANSITIONAL,
                modern_id: VIRTIO_DEV_9P_MODERN,
                ordinal,
                bar_map_base_va,
                dma_user_va,
                dma_iova,
                dma_len: DMA_LEN,
                device_cfg: DeviceCfgMode::Required,
                require_hw_iommu: true,
            },
        )?;

        let init_res = unsafe { Self::init_device(&transport) };
        let (queue, mount_tag) = match init_res {
            Ok(res) => res,
            Err(err) => {
                transport.abort_and_unmap(sys, next_ud);
                return Err(err);
            }
        };

        Ok(Self {
            transport,
            queue,
            mount_tag,
        })
    }

    unsafe fn read_mount_tag(transport: &VirtioPciTransport) -> Result<String, i64> {
        let tag_len = unsafe { transport.read_device_cfg_u16(0) }.ok_or(errno::ERR_INVAL)? as usize;
        if tag_len > 256 {
            return Err(errno::ERR_INVAL);
        }
        let mut raw = Vec::with_capacity(tag_len);
        for i in 0..tag_len {
            let b = unsafe { transport.read_device_cfg_u8(2 + i) }.ok_or(errno::ERR_INVAL)?;
            raw.push(b);
        }
        let tag = core::str::from_utf8(&raw).map_err(|_| errno::ERR_INVAL)?;
        Ok(tag.to_string())
    }

    unsafe fn init_device(
        transport: &VirtioPciTransport,
    ) -> Result<(SplitVirtqueue<QUEUE_SIZE>, String), i64> {
        let negotiated = unsafe { transport.negotiate_features(VIRTIO_9P_F_MOUNT_TAG_LO, 0)? };
        let mount_tag = if (negotiated as u32 & VIRTIO_9P_F_MOUNT_TAG_LO) != 0 {
            unsafe { Self::read_mount_tag(transport)? }
        } else {
            String::new()
        };
        let queue = unsafe { transport.setup_queue(0, DESC_OFF, AVAIL_OFF, USED_OFF)? };
        unsafe { transport.set_driver_ok() };
        Ok((queue, mount_tag))
    }

    /// Returns the VirtIO-9p mount tag advertised in device config space (e.g. `"host"`).
    #[inline]
    pub fn mount_tag(&self) -> &str {
        &self.mount_tag
    }

    /// Returns the native hardware IOMMU backend kind.
    #[inline]
    pub fn iommu_kind(&self) -> u32 {
        self.transport.iommu_kind()
    }

    /// Returns the discovered PCIe device index.
    #[inline]
    pub fn pci_dev_idx(&self) -> u32 {
        self.transport.pci_dev_idx()
    }

    /// Resets the VirtIO-9p device and unmaps its DMA buffer from the IOMMU.
    pub fn shutdown_and_unmap(
        self,
        sys: &mut SystemRing,
        next_ud: &mut u64,
    ) -> Result<(), i64> {
        self.transport.shutdown_and_unmap(sys, next_ud)
    }

    /// Submits a 2-descriptor chain (`out-req` -> `in-resp`) on virtqueue 0 and
    /// returns the received `9P2000.L` response frame.
    pub fn transact(&mut self, request: &[u8]) -> Result<Vec<u8>, i64> {
        if request.len() < 7 || request.len() > MAX_MSG_SIZE {
            return Err(errno::ERR_INVAL);
        }

        let dma_va = self.transport.dma_va();
        let dma_iova = self.transport.dma_iova();

        unsafe {
            let req_ptr = dma_va.add(REQ_BUF_OFF);
            for (i, &b) in request.iter().enumerate() {
                ptr::write_volatile(req_ptr.add(i), b);
            }

            // 2-descriptor chain on virtqueue 0:
            //   desc 0: device-readable request bytes
            //   desc 1: device-writable response buffer
            self.queue.write_chain(
                0,
                &[
                    (dma_iova + REQ_BUF_OFF as u64, request.len() as u32, 0),
                    (
                        dma_iova + RESP_BUF_OFF as u64,
                        MAX_MSG_SIZE as u32,
                        VIRTQ_DESC_F_WRITE,
                    ),
                ],
            );

            let elem = self.queue.submit_and_wait(0)?;
            dma_rmb();

            let used_len = (elem.len as usize).min(MAX_MSG_SIZE);
            if used_len < 7 {
                return Err(errno::ERR_INVAL);
            }

            let resp_ptr = dma_va.add(RESP_BUF_OFF);
            let mut size_bytes = [0u8; 4];
            for (i, b) in size_bytes.iter_mut().enumerate() {
                *b = ptr::read_volatile(resp_ptr.add(i));
            }
            let frame_size = u32::from_le_bytes(size_bytes) as usize;
            if frame_size < 7 || frame_size > used_len {
                return Err(errno::ERR_INVAL);
            }

            let mut out = vec![0u8; frame_size];
            for (i, byte) in out.iter_mut().enumerate() {
                *byte = ptr::read_volatile(resp_ptr.add(i));
            }
            Ok(out)
        }
    }
}

impl NinePTransport for Virtio9pDevice {
    #[inline]
    fn max_message_size(&self) -> u32 {
        MAX_MSG_SIZE as u32
    }

    #[inline]
    fn transact(&mut self, request: &[u8]) -> Result<Vec<u8>, i64> {
        Virtio9pDevice::transact(self, request)
    }
}

// ============================================================================
// High-Level 9P2000.L Filesystem Client (`NinePFs`)
// ============================================================================

const ROOT_FID: u32 = 1;
/// Conservative 9P header overhead reserve when computing chunk sizes from `msize`.
const P9_IO_HDR_OVERHEAD: u32 = 24;

/// Maximum `Treaddir` pagination RPCs per `list_dir` call (guards against runaway servers).
const P9_MAX_READDIR_PAGES: usize = 4096;
/// Maximum directory entries accumulated per `list_dir` call.
const P9_MAX_READDIR_ENTRIES: usize = 65_536;

/// High-level `9P2000.L` filesystem client with automatic FID management & `clunk` cleanup.
pub struct NinePFs<T: NinePTransport> {
    transport: T,
    msize: u32,
    root_qid: Qid,
    next_tag: u16,
    next_fid: u32,
}

impl<T: NinePTransport> NinePFs<T> {
    /// Performs `Tversion` ("9P2000.L") and `Tattach` on `transport` and returns a mounted client.
    pub fn mount(transport: T, aname: &str) -> Result<Self, i64> {
        let req_msize = transport.max_message_size().max(256);
        Self::mount_with_msize(transport, aname, req_msize)
    }

    /// Mounts with an explicit requested `msize`.
    pub fn mount_with_msize(
        mut transport: T,
        aname: &str,
        requested_msize: u32,
    ) -> Result<Self, i64> {
        let want_msize = requested_msize.min(transport.max_message_size());
        if want_msize < 256 {
            return Err(errno::ERR_INVAL);
        }

        // 1. Negotiate 9P2000.L version.
        let tver = TMessage::Version {
            msize: want_msize,
            version: P9_VERSION_2000L.to_string(),
        }
        .encode(P9_NOTAG)?;
        let rver_raw = transport.transact(&tver)?;
        let (rtag, rver) = RMessage::decode(&rver_raw)?;
        if rtag != P9_NOTAG {
            return Err(errno::ERR_INVAL);
        }
        let negotiated_msize = match rver {
            RMessage::Version { msize, version } => {
                if version != P9_VERSION_2000L || msize < 256 {
                    return Err(errno::ERR_NOSYS);
                }
                msize.min(want_msize)
            }
            RMessage::Lerror { ecode } => return Err(linux_errno_to_cairn(ecode)),
            _ => return Err(errno::ERR_INVAL),
        };

        let mut client = Self {
            transport,
            msize: negotiated_msize,
            root_qid: Qid::default(),
            next_tag: 1,
            next_fid: ROOT_FID + 1,
        };

        // 2. Attach root FID.
        let attach_reply = client.rpc(TMessage::Attach {
            fid: ROOT_FID,
            afid: P9_NOFID,
            uname: String::from("root"),
            aname: aname.to_string(),
            n_uname: 0,
        })?;
        match attach_reply {
            RMessage::Attach { qid } => {
                client.root_qid = qid;
                Ok(client)
            }
            _ => Err(errno::ERR_INVAL),
        }
    }

    /// Returns the negotiated maximum 9P message size in bytes.
    #[inline]
    pub const fn msize(&self) -> u32 {
        self.msize
    }

    /// Returns the attached root directory Qid.
    #[inline]
    pub const fn root_qid(&self) -> Qid {
        self.root_qid
    }

    /// Borrows the underlying transport.
    #[inline]
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Mutably borrows the underlying transport.
    #[inline]
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Consumes this client and returns the underlying transport (clunking root FID first).
    pub fn into_inner(mut self) -> T {
        self.clunk_best_effort(ROOT_FID);
        self.transport
    }

    fn alloc_tag(&mut self) -> u16 {
        let tag = self.next_tag;
        self.next_tag = self.next_tag.wrapping_add(1);
        if self.next_tag == P9_NOTAG {
            self.next_tag = 1;
        }
        tag
    }

    fn alloc_fid(&mut self) -> u32 {
        let fid = self.next_fid;
        self.next_fid = self.next_fid.wrapping_add(1);
        if self.next_fid <= ROOT_FID || self.next_fid == P9_NOFID {
            self.next_fid = ROOT_FID + 1;
        }
        fid
    }

    fn rpc(&mut self, req: TMessage) -> Result<RMessage, i64> {
        let tag = self.alloc_tag();
        let bytes = req.encode(tag)?;
        if bytes.len() > self.msize as usize {
            return Err(errno::ERR_OVERFLOW);
        }
        let resp_bytes = self.transport.transact(&bytes)?;
        let (rtag, reply) = RMessage::decode(&resp_bytes)?;
        if rtag != tag {
            return Err(errno::ERR_INVAL);
        }
        if let RMessage::Lerror { ecode } = reply {
            return Err(linux_errno_to_cairn(ecode));
        }
        Ok(reply)
    }

    fn clunk_best_effort(&mut self, fid: u32) {
        let _ = self.rpc(TMessage::Clunk { fid });
    }

    fn split_path(path: &str) -> Result<Vec<String>, i64> {
        if path.contains('\0') || path.contains('\\') {
            return Err(errno::ERR_INVAL);
        }
        let mut parts = Vec::new();
        for comp in path.split('/') {
            match comp {
                "" | "." => {}
                ".." => return Err(errno::ERR_INVAL),
                name => parts.push(name.to_string()),
            }
        }
        Ok(parts)
    }

    /// Walks from `ROOT_FID` through `components`, returning `(new_fid, final_qid)`.
    ///
    /// Automatically splits paths deeper than [`P9_MAXWELEM`] into multiple `Twalk` RPCs,
    /// rejects any symlink component (`QTSYMLINK`) unless `allow_final_symlink` is true for
    /// the final path component, and clunks any intermediate FIDs on error.
    fn walk_components_checked(
        &mut self,
        components: &[String],
        allow_final_symlink: bool,
    ) -> Result<(u32, Qid), i64> {
        if components.is_empty() {
            if !allow_final_symlink && self.root_qid.is_symlink() {
                return Err(errno::ERR_PERM);
            }
            let newfid = self.alloc_fid();
            match self.rpc(TMessage::Walk {
                fid: ROOT_FID,
                newfid,
                wnames: Vec::new(),
            })? {
                RMessage::Walk { wqids } if wqids.is_empty() => Ok((newfid, self.root_qid)),
                _ => {
                    self.clunk_best_effort(newfid);
                    Err(errno::ERR_INVAL)
                }
            }
        } else {
            let mut cur_fid = ROOT_FID;
            let mut cur_qid = self.root_qid;
            let mut owned_cur = false;
            let mut walked_so_far = 0usize;

            for chunk in components.chunks(P9_MAXWELEM) {
                let next_fid = self.alloc_fid();
                let res = self.rpc(TMessage::Walk {
                    fid: cur_fid,
                    newfid: next_fid,
                    wnames: chunk.to_vec(),
                });
                match res {
                    Ok(RMessage::Walk { wqids }) => {
                        if owned_cur {
                            self.clunk_best_effort(cur_fid);
                        }
                        if wqids.len() != chunk.len() {
                            // Partial walk: per 9P spec, newfid is NOT established when
                            // nwqid < nwname (except nwname == 0).
                            return Err(errno::ERR_INVAL);
                        }
                        for (i, qid) in wqids.iter().enumerate() {
                            let is_final = walked_so_far + i + 1 == components.len();
                            if qid.is_symlink() && (!is_final || !allow_final_symlink) {
                                self.clunk_best_effort(next_fid);
                                return Err(errno::ERR_PERM);
                            }
                        }
                        walked_so_far += chunk.len();
                        cur_qid = *wqids.last().unwrap_or(&cur_qid);
                        cur_fid = next_fid;
                        owned_cur = true;
                    }
                    Ok(_) => {
                        if owned_cur {
                            self.clunk_best_effort(cur_fid);
                        }
                        return Err(errno::ERR_INVAL);
                    }
                    Err(e) => {
                        if owned_cur {
                            self.clunk_best_effort(cur_fid);
                        }
                        return Err(e);
                    }
                }
            }
            Ok((cur_fid, cur_qid))
        }
    }

    fn effective_iounit(&self, server_iounit: u32) -> u32 {
        let max_io = self.msize.saturating_sub(P9_IO_HDR_OVERHEAD).max(1);
        if server_iounit == 0 {
            max_io
        } else {
            server_iounit.min(max_io)
        }
    }

    /// Lists entries in the directory at `path` (excluding `.` and `..`).
    pub fn list_dir(&mut self, path: &str) -> Result<Vec<NinePDirEntry>, i64> {
        let parts = Self::split_path(path)?;
        let (fid, _) = self.walk_components_checked(&parts, false)?;
        let res = (|| {
            match self.rpc(TMessage::Lopen {
                fid,
                flags: P9_O_RDONLY | P9_O_DIRECTORY,
            })? {
                RMessage::Lopen { qid, .. } => {
                    if qid.is_symlink() {
                        return Err(errno::ERR_PERM);
                    }
                }
                _ => return Err(errno::ERR_INVAL),
            }

            let count = self.msize.saturating_sub(P9_IO_HDR_OVERHEAD).max(64);
            let mut offset = 0u64;
            let mut out = Vec::new();
            let mut pages = 0usize;

            loop {
                if pages >= P9_MAX_READDIR_PAGES {
                    return Err(errno::ERR_OVERFLOW);
                }
                pages += 1;
                match self.rpc(TMessage::Readdir { fid, offset, count })? {
                    RMessage::Readdir { entries } => {
                        if entries.is_empty() {
                            break;
                        }
                        let mut last_off = offset;
                        for entry in entries {
                            if entry.offset <= last_off {
                                return Err(errno::ERR_INVAL);
                            }
                            last_off = entry.offset;
                            if entry.name != "." && entry.name != ".." {
                                if out.len() >= P9_MAX_READDIR_ENTRIES {
                                    return Err(errno::ERR_OVERFLOW);
                                }
                                out.push(entry);
                            }
                        }
                        offset = last_off;
                    }
                    _ => return Err(errno::ERR_INVAL),
                }
            }
            Ok(out)
        })();
        self.clunk_best_effort(fid);
        res
    }

    /// Returns file/directory attributes for `path` via `Tgetattr`.
    pub fn stat(&mut self, path: &str) -> Result<NinePStat, i64> {
        let parts = Self::split_path(path)?;
        let (fid, _) = self.walk_components_checked(&parts, true)?;
        let res = match self.rpc(TMessage::Getattr {
            fid,
            request_mask: P9_GETATTR_BASIC,
        }) {
            Ok(RMessage::Getattr(st)) => Ok(st),
            Ok(_) => Err(errno::ERR_INVAL),
            Err(e) => Err(e),
        };
        self.clunk_best_effort(fid);
        res
    }

    /// Reads the entire contents of the regular file at `path`.
    pub fn read_file(&mut self, path: &str) -> Result<Vec<u8>, i64> {
        let parts = Self::split_path(path)?;
        let (fid, qid) = self.walk_components_checked(&parts, false)?;
        let res = (|| {
            if qid.is_dir() {
                return Err(errno::ERR_INVAL);
            }
            let iounit = match self.rpc(TMessage::Lopen {
                fid,
                flags: P9_O_RDONLY,
            })? {
                RMessage::Lopen { qid: opened_qid, iounit } => {
                    if opened_qid.is_symlink() {
                        return Err(errno::ERR_PERM);
                    }
                    self.effective_iounit(iounit)
                }
                _ => return Err(errno::ERR_INVAL),
            };

            let mut out = Vec::new();
            let mut offset = 0u64;
            loop {
                match self.rpc(TMessage::Read {
                    fid,
                    offset,
                    count: iounit,
                })? {
                    RMessage::Read { data } => {
                        if data.is_empty() {
                            break;
                        }
                        offset = offset
                            .checked_add(data.len() as u64)
                            .ok_or(errno::ERR_OVERFLOW)?;
                        out.extend_from_slice(&data);
                    }
                    _ => return Err(errno::ERR_INVAL),
                }
            }
            Ok(out)
        })();
        self.clunk_best_effort(fid);
        res
    }

    /// Creates or overwrites the regular file at `path` with `data`.
    pub fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), i64> {
        let parts = Self::split_path(path)?;
        let (name, parent) = parts.split_last().ok_or(errno::ERR_INVAL)?;

        // If target already exists, open & truncate it; otherwise walk parent and Tlcreate.
        // Never fall through to Tlcreate if a symlink traversal was rejected with ERR_PERM.
        let (fid, iounit) = match self.walk_components_checked(&parts, false) {
            Ok((existing_fid, qid)) => {
                if qid.is_dir() {
                    self.clunk_best_effort(existing_fid);
                    return Err(errno::ERR_INVAL);
                }
                match self.rpc(TMessage::Lopen {
                    fid: existing_fid,
                    flags: P9_O_WRONLY | P9_O_TRUNC,
                }) {
                    Ok(RMessage::Lopen { qid: opened_qid, iounit }) => {
                        if opened_qid.is_symlink() {
                            self.clunk_best_effort(existing_fid);
                            return Err(errno::ERR_PERM);
                        }
                        (existing_fid, self.effective_iounit(iounit))
                    }
                    Ok(_) => {
                        self.clunk_best_effort(existing_fid);
                        return Err(errno::ERR_INVAL);
                    }
                    Err(e) => {
                        self.clunk_best_effort(existing_fid);
                        return Err(e);
                    }
                }
            }
            Err(errno::ERR_PERM) => return Err(errno::ERR_PERM),
            Err(_) => {
                let (dir_fid, _) = self.walk_components_checked(parent, false)?;
                // Per 9P2000.L, Tlcreate transforms `dir_fid` into the opened file FID on success.
                match self.rpc(TMessage::Lcreate {
                    fid: dir_fid,
                    name: name.clone(),
                    flags: P9_O_WRONLY | P9_O_TRUNC,
                    mode: 0o644,
                    gid: 0,
                }) {
                    Ok(RMessage::Lcreate { iounit, .. }) => {
                        (dir_fid, self.effective_iounit(iounit))
                    }
                    Ok(_) => {
                        self.clunk_best_effort(dir_fid);
                        return Err(errno::ERR_INVAL);
                    }
                    Err(e) => {
                        self.clunk_best_effort(dir_fid);
                        return Err(e);
                    }
                }
            }
        };

        let res = (|| {
            let chunk_cap = iounit as usize;
            let mut offset = 0usize;
            while offset < data.len() {
                let end = (offset + chunk_cap).min(data.len());
                let chunk_len = end - offset;
                let slice = data[offset..end].to_vec();
                match self.rpc(TMessage::Write {
                    fid,
                    offset: offset as u64,
                    data: slice,
                })? {
                    RMessage::Write { count } => {
                        if count == 0 || (count as usize) > chunk_len {
                            return Err(errno::ERR_INVAL);
                        }
                        offset = offset
                            .checked_add(count as usize)
                            .ok_or(errno::ERR_OVERFLOW)?;
                    }
                    _ => return Err(errno::ERR_INVAL),
                }
            }
            Ok(())
        })();

        self.clunk_best_effort(fid);
        res
    }

    /// Creates a directory at `path` via `Tmkdir`.
    pub fn mkdir(&mut self, path: &str) -> Result<(), i64> {
        let parts = Self::split_path(path)?;
        let (name, parent) = parts.split_last().ok_or(errno::ERR_INVAL)?;
        let (dfid, _) = self.walk_components_checked(parent, false)?;
        let res = match self.rpc(TMessage::Mkdir {
            dfid,
            name: name.clone(),
            mode: 0o755,
            gid: 0,
        }) {
            Ok(RMessage::Mkdir { .. }) => Ok(()),
            Ok(_) => Err(errno::ERR_INVAL),
            Err(e) => Err(e),
        };
        self.clunk_best_effort(dfid);
        res
    }

    /// Removes a regular file or empty directory at `path` via `Tunlinkat`.
    pub fn remove(&mut self, path: &str) -> Result<(), i64> {
        let parts = Self::split_path(path)?;
        let (name, parent) = parts.split_last().ok_or(errno::ERR_INVAL)?;

        // Determine whether target is a directory so we pass P9_AT_REMOVEDIR appropriately.
        let (target_fid, target_qid) = self.walk_components_checked(&parts, true)?;
        let is_dir = target_qid.is_dir();
        self.clunk_best_effort(target_fid);

        let (dfid, _) = self.walk_components_checked(parent, false)?;
        let res = match self.rpc(TMessage::Unlinkat {
            dirfd: dfid,
            name: name.clone(),
            flags: if is_dir { P9_AT_REMOVEDIR } else { 0 },
        }) {
            Ok(RMessage::Unlinkat) => Ok(()),
            Ok(_) => Err(errno::ERR_INVAL),
            Err(e) => Err(e),
        };
        self.clunk_best_effort(dfid);
        res
    }

    /// Renames or moves `old` to `new` via `Trenameat`.
    pub fn rename(&mut self, old: &str, new: &str) -> Result<(), i64> {
        let old_parts = Self::split_path(old)?;
        let new_parts = Self::split_path(new)?;
        let (old_name, old_parent) = old_parts.split_last().ok_or(errno::ERR_INVAL)?;
        let (new_name, new_parent) = new_parts.split_last().ok_or(errno::ERR_INVAL)?;

        let (old_dfid, _) = self.walk_components_checked(old_parent, false)?;
        let new_dfid = match self.walk_components_checked(new_parent, false) {
            Ok((fid, _)) => fid,
            Err(e) => {
                self.clunk_best_effort(old_dfid);
                return Err(e);
            }
        };

        let res = match self.rpc(TMessage::Renameat {
            olddirfid: old_dfid,
            oldname: old_name.clone(),
            newdirfid: new_dfid,
            newname: new_name.clone(),
        }) {
            Ok(RMessage::Renameat) => Ok(()),
            Ok(_) => Err(errno::ERR_INVAL),
            Err(e) => Err(e),
        };
        self.clunk_best_effort(new_dfid);
        self.clunk_best_effort(old_dfid);
        res
    }
}

impl<T: NinePTransport> MountFs for NinePFs<T> {
    fn list_dir(&mut self, path: &str) -> Result<Vec<VfsDirEntry>, i64> {
        let entries = NinePFs::list_dir(self, path)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let is_dir = entry.is_dir();
            let size = if is_dir {
                0
            } else {
                let child_path = if path == "/" || path.is_empty() {
                    let mut p = String::with_capacity(1 + entry.name.len());
                    p.push('/');
                    p.push_str(&entry.name);
                    p
                } else {
                    let mut p = String::with_capacity(path.len() + 1 + entry.name.len());
                    p.push_str(path.trim_end_matches('/'));
                    p.push('/');
                    p.push_str(&entry.name);
                    p
                };
                NinePFs::stat(self, &child_path).map(|s| s.size).unwrap_or(0)
            };
            out.push(VfsDirEntry {
                name: entry.name,
                size,
                is_dir,
            });
        }
        Ok(out)
    }

    fn stat(&mut self, path: &str) -> Result<VfsStat, i64> {
        let st = NinePFs::stat(self, path)?;
        Ok(VfsStat {
            size: st.size,
            is_dir: st.is_dir(),
            mode: st.mode,
        })
    }

    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, i64> {
        NinePFs::read_file(self, path)
    }

    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), i64> {
        NinePFs::write_file(self, path, data)
    }

    fn mkdir(&mut self, path: &str) -> Result<(), i64> {
        NinePFs::mkdir(self, path)
    }

    fn remove(&mut self, path: &str) -> Result<(), i64> {
        NinePFs::remove(self, path)
    }

    fn rename(&mut self, old: &str, new: &str) -> Result<(), i64> {
        NinePFs::rename(self, old, new)
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::collections::BTreeMap;
    use alloc::format;
    use core::hint::spin_loop;
    use core::sync::atomic::{Ordering, fence};
    use std::thread;

    use cairn_abi::iommu_kind;
    use cairn_rt::CapId;
    use cairn_virtio::{
        VIRTQ_DESC_F_NEXT, VirtqAvail, VirtqDesc, VirtqUsed, VirtqUsedElem,
        is_virtio_device_identity,
    };

    use crate::vfs::{DirRights, MountTable};

    use super::*;

    // ========================================================================
    // Mock in-memory 9P2000.L server implementing NinePTransport
    // ========================================================================

    #[derive(Clone)]
    enum MockNode {
        File {
            qid_path: u64,
            mode: u32,
            data: Vec<u8>,
        },
        Dir {
            qid_path: u64,
            mode: u32,
            children: BTreeMap<String, MockNode>,
        },
    }

    impl MockNode {
        fn qid(&self) -> Qid {
            match self {
                MockNode::File { qid_path, .. } => Qid {
                    qtype: QTFILE,
                    version: 1,
                    path: *qid_path,
                },
                MockNode::Dir { qid_path, .. } => Qid {
                    qtype: QTDIR,
                    version: 1,
                    path: *qid_path,
                },
            }
        }
    }

    struct MockFid {
        path: Vec<String>,
        opened: bool,
    }

    struct MockNinePServer {
        msize: u32,
        next_qid: u64,
        root: MockNode,
        fids: BTreeMap<u32, MockFid>,
        op_counts: BTreeMap<u8, usize>,
    }

    impl MockNinePServer {
        fn new(msize: u32) -> Self {
            Self {
                msize,
                next_qid: 2,
                root: MockNode::Dir {
                    qid_path: 1,
                    mode: 0o040755,
                    children: BTreeMap::new(),
                },
                fids: BTreeMap::new(),
                op_counts: BTreeMap::new(),
            }
        }

        fn alloc_qid(&mut self) -> u64 {
            let id = self.next_qid;
            self.next_qid += 1;
            id
        }

        fn get_node(&self, path: &[String]) -> Option<&MockNode> {
            let mut cur = &self.root;
            for comp in path {
                match cur {
                    MockNode::Dir { children, .. } => cur = children.get(comp)?,
                    MockNode::File { .. } => return None,
                }
            }
            Some(cur)
        }

        fn get_node_mut(&mut self, path: &[String]) -> Option<&mut MockNode> {
            let mut cur = &mut self.root;
            for comp in path {
                match cur {
                    MockNode::Dir { children, .. } => cur = children.get_mut(comp)?,
                    MockNode::File { .. } => return None,
                }
            }
            Some(cur)
        }

        fn active_fids(&self) -> usize {
            self.fids.len()
        }

        fn handle(&mut self, msg: TMessage) -> RMessage {
            match msg {
                TMessage::Version { msize, version } => {
                    *self.op_counts.entry(P9_TVERSION).or_insert(0) += 1;
                    if version != P9_VERSION_2000L {
                        return RMessage::Version {
                            msize: self.msize,
                            version: String::from("unknown"),
                        };
                    }
                    let agreed = msize.min(self.msize);
                    self.msize = agreed;
                    RMessage::Version {
                        msize: agreed,
                        version,
                    }
                }
                TMessage::Attach { fid, .. } => {
                    *self.op_counts.entry(P9_TATTACH).or_insert(0) += 1;
                    let qid = self.root.qid();
                    self.fids.insert(
                        fid,
                        MockFid {
                            path: Vec::new(),
                            opened: false,
                        },
                    );
                    RMessage::Attach { qid }
                }
                TMessage::Walk {
                    fid,
                    newfid,
                    wnames,
                } => {
                    *self.op_counts.entry(P9_TWALK).or_insert(0) += 1;
                    let Some(base) = self.fids.get(&fid) else {
                        return RMessage::Lerror { ecode: LINUX_ENOENT };
                    };
                    let mut path = base.path.clone();
                    let mut wqids = Vec::new();
                    for comp in &wnames {
                        path.push(comp.clone());
                        if let Some(node) = self.get_node(&path) {
                            wqids.push(node.qid());
                        } else {
                            path.pop();
                            break;
                        }
                    }
                    if wqids.len() == wnames.len() {
                        self.fids.insert(
                            newfid,
                            MockFid {
                                path,
                                opened: false,
                            },
                        );
                    } else if wqids.is_empty() && !wnames.is_empty() {
                        return RMessage::Lerror { ecode: LINUX_ENOENT };
                    }
                    RMessage::Walk { wqids }
                }
                TMessage::Lopen { fid, flags } => {
                    *self.op_counts.entry(P9_TLOPEN).or_insert(0) += 1;
                    let Some(path) = self.fids.get(&fid).map(|f| f.path.clone()) else {
                        return RMessage::Lerror { ecode: LINUX_ENOENT };
                    };
                    let Some(node) = self.get_node_mut(&path) else {
                        return RMessage::Lerror { ecode: LINUX_ENOENT };
                    };
                    match node {
                        MockNode::Dir { .. } => {
                            if (flags & P9_O_WRONLY) != 0 {
                                return RMessage::Lerror { ecode: LINUX_EISDIR };
                            }
                        }
                        MockNode::File { data, .. } => {
                            if (flags & P9_O_DIRECTORY) != 0 {
                                return RMessage::Lerror {
                                    ecode: LINUX_ENOTDIR,
                                };
                            }
                            if (flags & P9_O_TRUNC) != 0 {
                                data.clear();
                            }
                        }
                    }
                    let qid = node.qid();
                    if let Some(f) = self.fids.get_mut(&fid) {
                        f.opened = true;
                    }
                    RMessage::Lopen {
                        qid,
                        iounit: self.msize.saturating_sub(24),
                    }
                }
                TMessage::Lcreate {
                    fid, name, mode, ..
                } => {
                    *self.op_counts.entry(P9_TLCREATE).or_insert(0) += 1;
                    let Some(dir_path) = self.fids.get(&fid).map(|f| f.path.clone()) else {
                        return RMessage::Lerror { ecode: LINUX_ENOENT };
                    };
                    let new_qid_path = self.alloc_qid();
                    let Some(MockNode::Dir { children, .. }) = self.get_node_mut(&dir_path) else {
                        return RMessage::Lerror {
                            ecode: LINUX_ENOTDIR,
                        };
                    };
                    if children.contains_key(&name) {
                        return RMessage::Lerror { ecode: LINUX_EEXIST };
                    }
                    let node = MockNode::File {
                        qid_path: new_qid_path,
                        mode: 0o100000 | (mode & 0o777),
                        data: Vec::new(),
                    };
                    let qid = node.qid();
                    children.insert(name.clone(), node);

                    let mut file_path = dir_path;
                    file_path.push(name);
                    if let Some(f) = self.fids.get_mut(&fid) {
                        f.path = file_path;
                        f.opened = true;
                    }
                    RMessage::Lcreate {
                        qid,
                        iounit: self.msize.saturating_sub(24),
                    }
                }
                TMessage::Read { fid, offset, count } => {
                    *self.op_counts.entry(P9_TREAD).or_insert(0) += 1;
                    let Some(f) = self.fids.get(&fid) else {
                        return RMessage::Lerror { ecode: LINUX_ENOENT };
                    };
                    if !f.opened {
                        return RMessage::Lerror { ecode: LINUX_EINVAL };
                    }
                    let path = f.path.clone();
                    match self.get_node(&path) {
                        Some(MockNode::File { data, .. }) => {
                            let off = offset as usize;
                            if off >= data.len() {
                                RMessage::Read { data: Vec::new() }
                            } else {
                                let end = (off + count as usize).min(data.len());
                                RMessage::Read {
                                    data: data[off..end].to_vec(),
                                }
                            }
                        }
                        Some(MockNode::Dir { .. }) => RMessage::Lerror { ecode: LINUX_EISDIR },
                        None => RMessage::Lerror { ecode: LINUX_ENOENT },
                    }
                }
                TMessage::Write { fid, offset, data } => {
                    *self.op_counts.entry(P9_TWRITE).or_insert(0) += 1;
                    let Some(f) = self.fids.get(&fid) else {
                        return RMessage::Lerror { ecode: LINUX_ENOENT };
                    };
                    if !f.opened {
                        return RMessage::Lerror { ecode: LINUX_EINVAL };
                    }
                    let path = f.path.clone();
                    match self.get_node_mut(&path) {
                        Some(MockNode::File { data: file_buf, .. }) => {
                            let off = offset as usize;
                            let end = off + data.len();
                            if file_buf.len() < end {
                                file_buf.resize(end, 0);
                            }
                            file_buf[off..end].copy_from_slice(&data);
                            RMessage::Write {
                                count: data.len() as u32,
                            }
                        }
                        Some(MockNode::Dir { .. }) => RMessage::Lerror { ecode: LINUX_EISDIR },
                        None => RMessage::Lerror { ecode: LINUX_ENOENT },
                    }
                }
                TMessage::Getattr { fid, request_mask } => {
                    *self.op_counts.entry(P9_TGETATTR).or_insert(0) += 1;
                    let Some(path) = self.fids.get(&fid).map(|f| f.path.clone()) else {
                        return RMessage::Lerror { ecode: LINUX_ENOENT };
                    };
                    let Some(node) = self.get_node(&path) else {
                        return RMessage::Lerror { ecode: LINUX_ENOENT };
                    };
                    let (mode, size, nlink) = match node {
                        MockNode::File { mode, data, .. } => (*mode, data.len() as u64, 1),
                        MockNode::Dir { mode, children, .. } => {
                            (*mode, 0, 2 + children.len() as u64)
                        }
                    };
                    RMessage::Getattr(NinePStat {
                        valid: request_mask,
                        qid: node.qid(),
                        mode,
                        nlink,
                        size,
                        blksize: 4096,
                        blocks: size.div_ceil(512),
                        ..NinePStat::default()
                    })
                }
                TMessage::Readdir { fid, offset, count } => {
                    *self.op_counts.entry(P9_TREADDIR).or_insert(0) += 1;
                    let Some(path) = self.fids.get(&fid).map(|f| f.path.clone()) else {
                        return RMessage::Lerror { ecode: LINUX_ENOENT };
                    };
                    let Some(MockNode::Dir { children, .. }) = self.get_node(&path) else {
                        return RMessage::Lerror {
                            ecode: LINUX_ENOTDIR,
                        };
                    };
                    // Include "." and ".." as real 9p servers do, and paginate strictly within `count`.
                    let mut all = Vec::new();
                    all.push((String::from("."), self.root.qid(), P9_DT_DIR));
                    all.push((String::from(".."), self.root.qid(), P9_DT_DIR));
                    for (name, child) in children {
                        let dt = match child {
                            MockNode::Dir { .. } => P9_DT_DIR,
                            MockNode::File { .. } => P9_DT_REG,
                        };
                        all.push((name.clone(), child.qid(), dt));
                    }

                    let mut entries = Vec::new();
                    let mut used_bytes = 0usize;
                    let max_bytes = count as usize;
                    for (idx, (name, qid, dtype)) in all.into_iter().enumerate() {
                        let cookie = (idx + 1) as u64;
                        if cookie <= offset {
                            continue;
                        }
                        let entry_wire_len = 13 + 8 + 1 + 2 + name.len();
                        if used_bytes + entry_wire_len > max_bytes && !entries.is_empty() {
                            break;
                        }
                        used_bytes += entry_wire_len;
                        entries.push(NinePDirEntry {
                            qid,
                            offset: cookie,
                            dtype,
                            name,
                        });
                    }
                    RMessage::Readdir { entries }
                }
                TMessage::Mkdir {
                    dfid, name, mode, ..
                } => {
                    *self.op_counts.entry(P9_TMKDIR).or_insert(0) += 1;
                    let Some(dir_path) = self.fids.get(&dfid).map(|f| f.path.clone()) else {
                        return RMessage::Lerror { ecode: LINUX_ENOENT };
                    };
                    let new_qid_path = self.alloc_qid();
                    let Some(MockNode::Dir { children, .. }) = self.get_node_mut(&dir_path) else {
                        return RMessage::Lerror {
                            ecode: LINUX_ENOTDIR,
                        };
                    };
                    if children.contains_key(&name) {
                        return RMessage::Lerror { ecode: LINUX_EEXIST };
                    }
                    let node = MockNode::Dir {
                        qid_path: new_qid_path,
                        mode: 0o040000 | (mode & 0o777),
                        children: BTreeMap::new(),
                    };
                    let qid = node.qid();
                    children.insert(name, node);
                    RMessage::Mkdir { qid }
                }
                TMessage::Unlinkat { dirfd, name, flags } => {
                    *self.op_counts.entry(P9_TUNLINKAT).or_insert(0) += 1;
                    let Some(dir_path) = self.fids.get(&dirfd).map(|f| f.path.clone()) else {
                        return RMessage::Lerror { ecode: LINUX_ENOENT };
                    };
                    let Some(MockNode::Dir { children, .. }) = self.get_node_mut(&dir_path) else {
                        return RMessage::Lerror {
                            ecode: LINUX_ENOTDIR,
                        };
                    };
                    match children.get(&name) {
                        None => return RMessage::Lerror { ecode: LINUX_ENOENT },
                        Some(MockNode::Dir { children: sub, .. }) => {
                            if (flags & P9_AT_REMOVEDIR) == 0 {
                                return RMessage::Lerror { ecode: LINUX_EISDIR };
                            }
                            if !sub.is_empty() {
                                return RMessage::Lerror {
                                    ecode: LINUX_ENOTEMPTY,
                                };
                            }
                        }
                        Some(MockNode::File { .. }) => {
                            if (flags & P9_AT_REMOVEDIR) != 0 {
                                return RMessage::Lerror {
                                    ecode: LINUX_ENOTDIR,
                                };
                            }
                        }
                    }
                    children.remove(&name);
                    RMessage::Unlinkat
                }
                TMessage::Renameat {
                    olddirfid,
                    oldname,
                    newdirfid,
                    newname,
                } => {
                    *self.op_counts.entry(P9_TRENAMEAT).or_insert(0) += 1;
                    let Some(old_dir_path) = self.fids.get(&olddirfid).map(|f| f.path.clone())
                    else {
                        return RMessage::Lerror { ecode: LINUX_ENOENT };
                    };
                    let Some(new_dir_path) = self.fids.get(&newdirfid).map(|f| f.path.clone())
                    else {
                        return RMessage::Lerror { ecode: LINUX_ENOENT };
                    };
                    let removed = {
                        let Some(MockNode::Dir { children, .. }) =
                            self.get_node_mut(&old_dir_path)
                        else {
                            return RMessage::Lerror {
                                ecode: LINUX_ENOTDIR,
                            };
                        };
                        match children.remove(&oldname) {
                            Some(n) => n,
                            None => return RMessage::Lerror { ecode: LINUX_ENOENT },
                        }
                    };
                    let Some(MockNode::Dir { children, .. }) = self.get_node_mut(&new_dir_path)
                    else {
                        return RMessage::Lerror {
                            ecode: LINUX_ENOTDIR,
                        };
                    };
                    children.insert(newname, removed);
                    RMessage::Renameat
                }
                TMessage::Clunk { fid } => {
                    *self.op_counts.entry(P9_TCLUNK).or_insert(0) += 1;
                    if self.fids.remove(&fid).is_some() {
                        RMessage::Clunk
                    } else {
                        RMessage::Lerror { ecode: LINUX_EINVAL }
                    }
                }
            }
        }
    }

    impl NinePTransport for MockNinePServer {
        fn max_message_size(&self) -> u32 {
            self.msize
        }

        fn transact(&mut self, request: &[u8]) -> Result<Vec<u8>, i64> {
            let (tag, tmsg) = TMessage::decode(request)?;
            let rmsg = self.handle(tmsg);
            rmsg.encode(tag)
        }
    }

    #[test]
    fn wire_protocol_roundtrips_all_9p2000l_messages() {
        let q = Qid {
            qtype: QTFILE,
            version: 7,
            path: 0xDEAD_BEEF_1234_5678,
        };
        let tmsgs = [
            (
                P9_NOTAG,
                TMessage::Version {
                    msize: 16384,
                    version: P9_VERSION_2000L.to_string(),
                },
            ),
            (
                1,
                TMessage::Attach {
                    fid: 1,
                    afid: P9_NOFID,
                    uname: "root".into(),
                    aname: "host".into(),
                    n_uname: 0,
                },
            ),
            (
                2,
                TMessage::Walk {
                    fid: 1,
                    newfid: 2,
                    wnames: vec!["etc".into(), "hosts".into()],
                },
            ),
            (
                3,
                TMessage::Lopen {
                    fid: 2,
                    flags: P9_O_RDONLY,
                },
            ),
            (
                4,
                TMessage::Lcreate {
                    fid: 2,
                    name: "hello.txt".into(),
                    flags: P9_O_WRONLY,
                    mode: 0o644,
                    gid: 1000,
                },
            ),
            (
                5,
                TMessage::Read {
                    fid: 2,
                    offset: 128,
                    count: 4096,
                },
            ),
            (
                6,
                TMessage::Write {
                    fid: 2,
                    offset: 0,
                    data: b"cairn-9p".to_vec(),
                },
            ),
            (
                7,
                TMessage::Getattr {
                    fid: 2,
                    request_mask: P9_GETATTR_BASIC,
                },
            ),
            (
                8,
                TMessage::Readdir {
                    fid: 2,
                    offset: 0,
                    count: 1024,
                },
            ),
            (
                9,
                TMessage::Mkdir {
                    dfid: 1,
                    name: "dir".into(),
                    mode: 0o755,
                    gid: 0,
                },
            ),
            (
                10,
                TMessage::Unlinkat {
                    dirfd: 1,
                    name: "dir".into(),
                    flags: P9_AT_REMOVEDIR,
                },
            ),
            (
                11,
                TMessage::Renameat {
                    olddirfid: 1,
                    oldname: "a".into(),
                    newdirfid: 2,
                    newname: "b".into(),
                },
            ),
            (12, TMessage::Clunk { fid: 2 }),
        ];
        for (tag, msg) in tmsgs {
            let encoded = msg.encode(tag).expect("encode TMessage");
            let (dtag, decoded) = TMessage::decode(&encoded).expect("decode TMessage");
            assert_eq!(dtag, tag);
            assert_eq!(decoded, msg);
        }

        let rmsgs = [
            (1, RMessage::Lerror { ecode: LINUX_ENOENT }),
            (
                P9_NOTAG,
                RMessage::Version {
                    msize: 8192,
                    version: P9_VERSION_2000L.to_string(),
                },
            ),
            (2, RMessage::Attach { qid: q }),
            (3, RMessage::Walk { wqids: vec![q, q] }),
            (
                4,
                RMessage::Lopen {
                    qid: q,
                    iounit: 4096,
                },
            ),
            (
                5,
                RMessage::Lcreate {
                    qid: q,
                    iounit: 4096,
                },
            ),
            (
                6,
                RMessage::Read {
                    data: b"payload".to_vec(),
                },
            ),
            (7, RMessage::Write { count: 7 }),
            (
                8,
                RMessage::Getattr(NinePStat {
                    valid: P9_GETATTR_BASIC,
                    qid: q,
                    mode: 0o100644,
                    uid: 1000,
                    gid: 1000,
                    nlink: 1,
                    rdev: 0,
                    size: 12345,
                    blksize: 4096,
                    blocks: 32,
                    atime_sec: 1,
                    atime_nsec: 2,
                    mtime_sec: 3,
                    mtime_nsec: 4,
                    ctime_sec: 5,
                    ctime_nsec: 6,
                    btime_sec: 7,
                    btime_nsec: 8,
                    generation: 9,
                    data_version: 10,
                }),
            ),
            (
                9,
                RMessage::Readdir {
                    entries: vec![NinePDirEntry {
                        qid: q,
                        offset: 1,
                        dtype: P9_DT_REG,
                        name: "file.txt".into(),
                    }],
                },
            ),
            (10, RMessage::Mkdir { qid: q }),
            (11, RMessage::Unlinkat),
            (12, RMessage::Renameat),
            (13, RMessage::Clunk),
        ];
        for (tag, msg) in rmsgs {
            let encoded = msg.encode(tag).expect("encode RMessage");
            let (dtag, decoded) = RMessage::decode(&encoded).expect("decode RMessage");
            assert_eq!(dtag, tag);
            assert_eq!(decoded, msg);
        }
    }

    #[test]
    fn ninep_fs_full_lifecycle_chunked_io_pagination_and_zero_fid_leaks() {
        // Use a small msize (256 bytes) to force multi-chunk Tread, Twrite, and paginated Treaddir!
        let server = MockNinePServer::new(256);
        let mut fs = NinePFs::mount(server, "host").expect("mount 9P");
        assert_eq!(fs.msize(), 256);
        assert_eq!(fs.transport().active_fids(), 1); // only ROOT_FID

        // mkdir & nested directories.
        fs.mkdir("/docs").unwrap();
        fs.mkdir("/docs/nested").unwrap();
        fs.mkdir("/archive").unwrap();
        assert_eq!(fs.mkdir("/docs"), Err(errno::ERR_DUP_SLOT));

        // Create & read multi-chunk file (1500 bytes >> 256-byte msize).
        let big: Vec<u8> = (0..1500).map(|i| ((i * 13 + 5) & 0xFF) as u8).collect();
        fs.write_file("/docs/nested/data.bin", &big).unwrap();
        assert_eq!(fs.read_file("/docs/nested/data.bin").unwrap(), big);

        let st = fs.stat("/docs/nested/data.bin").unwrap();
        assert_eq!(st.size, 1500);
        assert!(!st.is_dir());

        // Overwrite with shorter content (tests O_TRUNC).
        fs.write_file("/docs/nested/data.bin", b"short").unwrap();
        assert_eq!(fs.read_file("/docs/nested/data.bin").unwrap(), b"short");
        assert_eq!(fs.stat("/docs/nested/data.bin").unwrap().size, 5);

        // Create 15 files in /docs to exercise paginated Treaddir across multiple RPCs.
        for i in 0..15 {
            let p = format!("/docs/entry_{i:02}.txt");
            fs.write_file(&p, format!("val-{i}").as_bytes()).unwrap();
        }
        let entries = fs.list_dir("/docs").unwrap();
        assert_eq!(entries.len(), 16); // 15 files + "nested" dir

        // Rename across directories.
        fs.rename("/docs/nested/data.bin", "/archive/moved.bin")
            .unwrap();
        assert_eq!(fs.read_file("/archive/moved.bin").unwrap(), b"short");
        assert!(fs.stat("/docs/nested/data.bin").is_err());

        // Error handling: non-empty dir removal -> ERR_BUSY; missing file -> ERR_INVAL.
        assert_eq!(fs.remove("/docs"), Err(errno::ERR_BUSY));
        assert_eq!(fs.read_file("/does/not/exist"), Err(errno::ERR_INVAL));

        // Clean up files and directories.
        for i in 0..15 {
            fs.remove(&format!("/docs/entry_{i:02}.txt")).unwrap();
        }
        fs.remove("/docs/nested").unwrap();
        fs.remove("/docs").unwrap();
        fs.remove("/archive/moved.bin").unwrap();
        fs.remove("/archive").unwrap();
        assert!(fs.list_dir("/").unwrap().is_empty());

        // Verify zero leaked FIDs (only ROOT_FID remains active until into_inner).
        assert_eq!(fs.transport().active_fids(), 1);

        // Verify all major 9P2000.L opcodes were exercised.
        let ops = &fs.transport().op_counts;
        for &op in &[
            P9_TVERSION,
            P9_TATTACH,
            P9_TWALK,
            P9_TLOPEN,
            P9_TLCREATE,
            P9_TREAD,
            P9_TWRITE,
            P9_TGETATTR,
            P9_TREADDIR,
            P9_TMKDIR,
            P9_TUNLINKAT,
            P9_TRENAMEAT,
            P9_TCLUNK,
        ] {
            assert!(
                ops.get(&op).copied().unwrap_or(0) > 0,
                "expected opcode {op} to be exercised"
            );
        }

        // Consuming client clunks ROOT_FID leaving 0 active FIDs.
        let server = fs.into_inner();
        assert_eq!(server.active_fids(), 0);
    }

    #[test]
    fn virtio_9p_identity_config_tag_and_two_desc_virtqueue_roundtrip() {
        assert!(is_virtio_device_identity(
            0x1AF4_1009,
            VIRTIO_DEV_9P_TRANSITIONAL,
            VIRTIO_DEV_9P_MODERN
        ));
        assert!(is_virtio_device_identity(
            0x1AF4_1049,
            VIRTIO_DEV_9P_TRANSITIONAL,
            VIRTIO_DEV_9P_MODERN
        ));
        assert!(!is_virtio_device_identity(
            0x1AF4_1042,
            VIRTIO_DEV_9P_TRANSITIONAL,
            VIRTIO_DEV_9P_MODERN
        ));

        #[repr(align(4096))]
        struct AlignedDma([u8; DMA_LEN as usize]);
        #[repr(align(4096))]
        struct FakeCfg([u8; 4096]);

        let mut dma = Box::new(AlignedDma([0u8; DMA_LEN as usize]));
        let mut dev_cfg = Box::new(FakeCfg([0u8; 4096]));
        let mut notify = 0xFFFFu16;

        // Populate virtio_9p_config: tag_len = 4, tag = "host".
        dev_cfg.0[0..2].copy_from_slice(&4u16.to_le_bytes());
        dev_cfg.0[2..6].copy_from_slice(b"host");

        let base = dma.0.as_mut_ptr();
        let transport = unsafe {
            VirtioPciTransport::from_raw(
                1,
                CapId(2),
                iommu_kind::ARM_SMMUV3,
                ptr::null_mut(),
                &mut notify as *mut u16 as *mut u8,
                0,
                None,
                Some(dev_cfg.0.as_ptr()),
                base,
                DEFAULT_DMA_IOVA,
                DMA_LEN,
            )
        };
        let mount_tag = unsafe { Virtio9pDevice::read_mount_tag(&transport) }.unwrap();
        assert_eq!(mount_tag, "host");

        let queue = unsafe {
            SplitVirtqueue::from_raw(
                0,
                base.add(DESC_OFF) as *mut VirtqDesc,
                base.add(AVAIL_OFF) as *mut VirtqAvail<QUEUE_SIZE>,
                base.add(USED_OFF) as *const VirtqUsed<QUEUE_SIZE>,
                &mut notify as *mut u16,
            )
        };
        let mut dev = Virtio9pDevice {
            transport,
            queue,
            mount_tag,
        };
        assert_eq!(dev.mount_tag(), "host");

        let dma_addr = base as usize;
        let dev_thread = thread::spawn(move || {
            let base = dma_addr as *mut u8;
            let avail = unsafe { base.add(AVAIL_OFF) as *const VirtqAvail<QUEUE_SIZE> };
            let used = unsafe { base.add(USED_OFF) as *mut VirtqUsed<QUEUE_SIZE> };
            let descs = unsafe { base.add(DESC_OFF) as *const VirtqDesc };

            for _ in 0..10_000_000 {
                fence(Ordering::Acquire);
                if unsafe { ptr::read_volatile(ptr::addr_of!((*avail).idx)) } == 1 {
                    break;
                }
                spin_loop();
            }

            unsafe {
                let d0 = ptr::read_volatile(descs.add(0));
                let d1 = ptr::read_volatile(descs.add(1));
                assert_eq!(d0.addr, DEFAULT_DMA_IOVA + REQ_BUF_OFF as u64);
                assert_eq!(d0.flags, VIRTQ_DESC_F_NEXT);
                assert_eq!(d0.next, 1);

                assert_eq!(d1.addr, DEFAULT_DMA_IOVA + RESP_BUF_OFF as u64);
                assert_eq!(d1.len, MAX_MSG_SIZE as u32);
                assert_eq!(d1.flags, VIRTQ_DESC_F_WRITE);
                assert_eq!(d1.next, 0);

                // Decode incoming Tversion from REQ_BUF_OFF and write Rversion into RESP_BUF_OFF.
                let mut req_bytes = vec![0u8; d0.len as usize];
                for (i, b) in req_bytes.iter_mut().enumerate() {
                    *b = ptr::read_volatile(base.add(REQ_BUF_OFF + i));
                }
                let (tag, tmsg) = TMessage::decode(&req_bytes).unwrap();
                assert_eq!(tag, P9_NOTAG);
                assert_eq!(
                    tmsg,
                    TMessage::Version {
                        msize: MAX_MSG_SIZE as u32,
                        version: P9_VERSION_2000L.to_string(),
                    }
                );

                let resp = RMessage::Version {
                    msize: 8192,
                    version: P9_VERSION_2000L.to_string(),
                }
                .encode(P9_NOTAG)
                .unwrap();
                for (i, &b) in resp.iter().enumerate() {
                    ptr::write_volatile(base.add(RESP_BUF_OFF + i), b);
                }

                ptr::write_volatile(
                    ptr::addr_of_mut!((*used).ring[0]),
                    VirtqUsedElem {
                        id: 0,
                        len: resp.len() as u32,
                    },
                );
                fence(Ordering::SeqCst);
                ptr::write_volatile(ptr::addr_of_mut!((*used).idx), 1);
                fence(Ordering::SeqCst);
            }
        });

        let req = TMessage::Version {
            msize: MAX_MSG_SIZE as u32,
            version: P9_VERSION_2000L.to_string(),
        }
        .encode(P9_NOTAG)
        .unwrap();
        let resp = dev.transact(&req).expect("virtio-9p transact");
        let (rtag, rmsg) = RMessage::decode(&resp).unwrap();
        assert_eq!(rtag, P9_NOTAG);
        assert_eq!(
            rmsg,
            RMessage::Version {
                msize: 8192,
                version: P9_VERSION_2000L.to_string(),
            }
        );

        dev_thread.join().expect("mock virtio-9p device thread");
        assert_eq!(notify, 0);
    }

    #[test]
    fn ninep_fs_mounts_into_vfs_mount_table_with_dircap() {
        let server = MockNinePServer::new(4096);
        let ninep = NinePFs::mount(server, "host").unwrap();

        let mut table = MountTable::new();
        let host_cap = table.mount("/host", Box::new(ninep)).unwrap();

        table.mkdir(&host_cap, "shared").unwrap();
        table
            .write_file(&host_cap, "shared/hello.txt", b"hello-from-host")
            .unwrap();

        let ro_shared = host_cap
            .attenuate("shared", DirRights::READ | DirRights::LIST)
            .unwrap();
        assert_eq!(
            table.read_file(&ro_shared, "hello.txt").unwrap(),
            b"hello-from-host"
        );
        let listing = table.list_dir(&ro_shared, "").unwrap();
        assert_eq!(listing.len(), 1);
        assert_eq!(listing[0].name, "hello.txt");
        assert_eq!(listing[0].size, 15);
        assert_eq!(
            table.write_file(&ro_shared, "hello.txt", b"denied"),
            Err(errno::ERR_PERM)
        );
    }

    #[test]
    fn ninep_deep_walk_empty_files_and_error_mapping() {
        let server = MockNinePServer::new(1024);
        let mut fs = NinePFs::mount(server, "host").unwrap();

        // Build a 20-level nested directory (> P9_MAXWELEM = 16) to exercise multi-Twalk chunking.
        let mut cur = String::new();
        for depth in 0..20 {
            cur.push_str(&format!("/d{depth}"));
            fs.mkdir(&cur).unwrap();
        }
        let deep_file = format!("{cur}/leaf.txt");
        fs.write_file(&deep_file, b"").unwrap();
        assert_eq!(fs.read_file(&deep_file).unwrap(), b"");
        fs.write_file(&deep_file, b"deep-data").unwrap();
        assert_eq!(fs.read_file(&deep_file).unwrap(), b"deep-data");
        // Truncate back to 0 bytes.
        fs.write_file(&deep_file, b"").unwrap();
        assert_eq!(fs.stat(&deep_file).unwrap().size, 0);
        assert_eq!(fs.transport().active_fids(), 1);

        // Verify Linux errno -> Cairn errno mapping.
        assert_eq!(linux_errno_to_cairn(LINUX_EPERM), errno::ERR_PERM);
        assert_eq!(linux_errno_to_cairn(LINUX_EACCES), errno::ERR_PERM);
        assert_eq!(linux_errno_to_cairn(LINUX_EEXIST), errno::ERR_DUP_SLOT);
        assert_eq!(linux_errno_to_cairn(LINUX_ENOTEMPTY), errno::ERR_BUSY);
        assert_eq!(linux_errno_to_cairn(LINUX_ENOSPC), errno::ERR_NOMEM);
        assert_eq!(linux_errno_to_cairn(LINUX_ENOSYS), errno::ERR_NOSYS);
        assert_eq!(linux_errno_to_cairn(LINUX_ENOENT), errno::ERR_INVAL);
    }
}
