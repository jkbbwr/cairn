//! Capability-scoped PTY backend abstraction (`pty-svc` SPSC client with local fallback)
//! for `cairn-sshd`.

use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::ptr::NonNull;

use cairn::abi::{
    CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingProducer, Sqe, errno, opcode,
};
use cairn::lowlevel::SlabView;
use cairn::rt::{OnDemandSysRing, with_vcore_sys};
use cairn::std::env;
use cairn::svc::pty::{
    PTY_MODE_DEFAULT, PTY_RING_CAP, PtyClient, PtyPair, PtySide, PtyState,
};

/// Dedicated virtual address window for attaching the `pty-svc` (`cairn.pty.v1`) PRODUCER
/// SPSC ring when `PTY_GRANT_ID` is passed by the supervisor.
pub const PTY_RING_VA: u64 = 0x0000_0000_0D40_0000;

/// Reserved CSpace slot used to claim the escrowed `pty-svc` `CapEndpoint` via `OP_CAP_RECV`.
pub const PTY_EP_CAP: CapId = CapId(42);

const DEFAULT_PTY_SLAB_SLOTS: u32 = 16;

/// Claims a supervisor-escrowed `pty-svc` (`cairn.pty.v1`) `CapEndpoint` via `OP_CAP_RECV`
/// on `CapId::BOOTSTRAP_ENDPOINT` using `PTY_GRANT_ID` / `PTY_SEQ_TOKEN`, then attaches a
/// PRODUCER SPSC ring (`args: [PTY_RING_VA, 1, 0, 0]`).
///
/// Returns `None` cleanly when `PTY_GRANT_ID` is absent (allowing graceful fallback to
/// in-process [`PtyPair`]).
#[allow(unsafe_code)]
pub fn connect_pty_from_env() -> Option<PtyClient> {
    let grant_id = env::var::<u64>("PTY_GRANT_ID").unwrap_or(0);
    if grant_id == 0 {
        return None;
    }
    let seq_token = env::var::<u64>("PTY_SEQ_TOKEN").unwrap_or(0);

    let ring_cqe = with_vcore_sys(|sys, vc| {
        // Ensure destination slot is vacant before claiming the escrowed endpoint capability.
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_CLOSE,
            cap_or_grant: PTY_EP_CAP.raw(),
            user_data: vc.alloc_ud(),
            ..Sqe::default()
        });

        let recv_cqe = sys
            .submit_sync(Sqe {
                opcode: opcode::OP_CAP_RECV,
                cap_or_grant: CapId::BOOTSTRAP_ENDPOINT.raw(),
                user_data: vc.alloc_ud(),
                args: [grant_id, PTY_EP_CAP.raw() as u64, seq_token, 0],
                ..Sqe::default()
            })
            .ok()?;
        if recv_cqe.result < 0 {
            return None;
        }

        let ring_cqe = sys
            .submit_sync(Sqe {
                opcode: opcode::OP_RING_CREATE,
                flags: 0,
                cap_or_grant: PTY_EP_CAP.raw(),
                user_data: vc.alloc_ud(),
                // role = 1 (PRODUCER): maps producer page RW, consumer page RO, slab RW.
                args: [PTY_RING_VA, 1, 0, 0],
                ..Sqe::default()
            })
            .ok()?;
        if ring_cqe.result < 0 {
            let _ = sys.submit_sync(Sqe {
                opcode: opcode::OP_CAP_CLOSE,
                cap_or_grant: PTY_EP_CAP.raw(),
                user_data: vc.alloc_ud(),
                ..Sqe::default()
            });
            return None;
        }
        Some(ring_cqe)
    })??;

    let db_cap = CapId(ring_cqe.result as u32);
    let slab_slot = (ring_cqe.aux32 & 0xFFFF) as u16;
    let slab_gen = (ring_cqe.aux32 >> 16) as u16;
    let ring_len = (ring_cqe.aux64 & 0xFFFF_FFFF) as u32;
    let slot_size = (ring_cqe.aux64 >> 32) as u32;
    if ring_len < 16 || !ring_len.is_power_of_two() || slot_size < PAGE_SIZE as u32 {
        return None;
    }
    let slot_count = if slot_size <= PAGE_SIZE as u32 {
        DEFAULT_PTY_SLAB_SLOTS
    } else {
        8
    };
    let base = PTY_RING_VA as usize;
    // SAFETY: `OP_RING_CREATE` (role=1 PRODUCER) mapped the producer ring and shared
    // BufferSlab at `PTY_RING_VA` with validated `ring_len` and `slot_size`.
    let ring = unsafe {
        RingProducer::new(
            NonNull::new(base as *mut ProducerControl)?,
            NonNull::new((base + PAGE_SIZE) as *mut ConsumerControl)?,
            NonNull::new((base + 64) as *mut Sqe)?,
            ring_len,
            NonNull::new((base + PAGE_SIZE + 64) as *mut Cqe)?,
            ring_len,
        )
    };
    let slab = unsafe {
        SlabView::new(
            (base + 2 * PAGE_SIZE) as *mut u8,
            slab_slot,
            slab_gen,
            slot_size,
            slot_count,
        )
    };
    Some(PtyClient::new(ring, slab, db_cap))
}

/// Live PTY pair allocated on the out-of-process `pty-svc` (`cairn.pty.v1`) daemon.
pub struct RemotePty {
    client: Rc<RefCell<PtyClient>>,
    pty_id: u32,
    master_token: u64,
    slave_token: u64,
    cols: u16,
    rows: u16,
    closed: bool,
}

impl RemotePty {
    /// Opens a fresh capability-isolated PTY pair on `pty-svc`.
    pub fn open(client: &Rc<RefCell<PtyClient>>, cols: u16, rows: u16) -> Result<Self, i64> {
        let mut sys = OnDemandSysRing;
        let opened = client.borrow_mut().open(&mut sys, cols, rows)?;
        Ok(Self {
            client: Rc::clone(client),
            pty_id: opened.pty_id,
            master_token: opened.master_token,
            slave_token: opened.slave_token,
            cols,
            rows,
            closed: false,
        })
    }

    #[inline]
    pub const fn pty_id(&self) -> u32 {
        self.pty_id
    }

    #[inline]
    pub const fn cols(&self) -> u16 {
        self.cols
    }

    #[inline]
    pub const fn rows(&self) -> u16 {
        self.rows
    }

    pub fn master_write(&mut self, data: &[u8]) -> Result<usize, i64> {
        let mut sys = OnDemandSysRing;
        self.client
            .borrow_mut()
            .master_write(&mut sys, self.pty_id, self.master_token, data)
    }

    pub fn master_read(&mut self, out: &mut [u8]) -> Result<usize, i64> {
        let mut sys = OnDemandSysRing;
        self.client
            .borrow_mut()
            .master_read(&mut sys, self.pty_id, self.master_token, out)
    }

    pub fn slave_write(&mut self, data: &[u8]) -> Result<usize, i64> {
        let mut sys = OnDemandSysRing;
        self.client
            .borrow_mut()
            .slave_write(&mut sys, self.pty_id, self.slave_token, data)
    }

    pub fn slave_read(&mut self, out: &mut [u8]) -> Result<usize, i64> {
        let mut sys = OnDemandSysRing;
        self.client
            .borrow_mut()
            .slave_read(&mut sys, self.pty_id, self.slave_token, out)
    }

    pub fn resize(&mut self, cols: u16, rows: u16) -> Result<u64, i64> {
        let mut sys = OnDemandSysRing;
        let epoch = self
            .client
            .borrow_mut()
            .resize(&mut sys, self.pty_id, self.master_token, cols, rows)?;
        self.cols = cols;
        self.rows = rows;
        Ok(epoch)
    }

    pub fn send_interrupt(&mut self) -> Result<u64, i64> {
        let mut sys = OnDemandSysRing;
        self.client
            .borrow_mut()
            .post_interrupt(&mut sys, self.pty_id, self.master_token)
    }

    pub fn state(&self) -> PtyState {
        if self.closed {
            return PtyState {
                cols: self.cols,
                rows: self.rows,
                mode_flags: PTY_MODE_DEFAULT,
                resize_epoch: 0,
                interrupt_epoch: 0,
                master_closed: true,
                slave_closed: true,
            };
        }
        let mut sys = OnDemandSysRing;
        self.client
            .borrow_mut()
            .get_state(&mut sys, self.pty_id, self.master_token)
            .unwrap_or(PtyState {
                cols: self.cols,
                rows: self.rows,
                mode_flags: PTY_MODE_DEFAULT,
                resize_epoch: 0,
                interrupt_epoch: 0,
                master_closed: self.closed,
                slave_closed: self.closed,
            })
    }

    /// Closes both master and slave capability tokens on `pty-svc` idempotently.
    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        let mut sys = OnDemandSysRing;
        let mut client = self.client.borrow_mut();
        let _ = client.close(&mut sys, self.pty_id, self.master_token);
        let _ = client.close(&mut sys, self.pty_id, self.slave_token);
    }
}

impl Drop for RemotePty {
    fn drop(&mut self) {
        self.close();
    }
}

/// Active PTY implementation backing an SSH session: prefers real out-of-process `pty-svc`
/// (`Remote`) and gracefully falls back to an in-process [`PtyPair`] (`Local`) when
/// `PTY_GRANT_ID` is absent.
pub enum PtyBackend {
    Remote(RemotePty),
    Local(Box<PtyPair>),
}

impl PtyBackend {
    /// Opens a PTY pair on `pty-svc` when `remote_client` is available, falling back to
    /// [`PtyPair::new_local`] otherwise.
    pub fn open(remote_client: Option<&Rc<RefCell<PtyClient>>>, cols: u16, rows: u16) -> Self {
        if let Some(client) = remote_client
            && let Ok(remote) = RemotePty::open(client, cols, rows)
        {
            return Self::Remote(remote);
        }
        Self::Local(Box::new(PtyPair::new_local(cols, rows)))
    }

    /// Human-readable backend identifier (`"pty-svc"` or `"local"`).
    #[inline]
    pub const fn backend_name(&self) -> &'static str {
        match self {
            Self::Remote(_) => "pty-svc",
            Self::Local(_) => "local",
        }
    }

    /// Numeric PTY identifier (`pty_id`).
    #[inline]
    pub const fn pty_id(&self) -> u32 {
        match self {
            Self::Remote(r) => r.pty_id(),
            Self::Local(p) => p.pty_id(),
        }
    }

    #[inline]
    pub const fn cols(&self) -> u16 {
        match self {
            Self::Remote(r) => r.cols(),
            Self::Local(p) => p.cols(),
        }
    }

    #[inline]
    pub const fn rows(&self) -> u16 {
        match self {
            Self::Remote(r) => r.rows(),
            Self::Local(p) => p.rows(),
        }
    }

    pub fn master_write(&mut self, data: &[u8]) -> Result<usize, i64> {
        match self {
            Self::Remote(r) => r.master_write(data),
            Self::Local(p) => p.master_write(data),
        }
    }

    pub fn master_read(&mut self, out: &mut [u8]) -> Result<usize, i64> {
        match self {
            Self::Remote(r) => r.master_read(out),
            Self::Local(p) => p.master_read(out),
        }
    }

    pub fn slave_write(&mut self, data: &[u8]) -> Result<usize, i64> {
        match self {
            Self::Remote(r) => r.slave_write(data),
            Self::Local(p) => p.slave_write(data),
        }
    }

    pub fn slave_read(&mut self, out: &mut [u8]) -> Result<usize, i64> {
        match self {
            Self::Remote(r) => r.slave_read(out),
            Self::Local(p) => p.slave_read(out),
        }
    }

    pub fn resize(&mut self, cols: u16, rows: u16) -> Result<u64, i64> {
        match self {
            Self::Remote(r) => r.resize(cols, rows),
            Self::Local(p) => p.resize(cols, rows),
        }
    }

    pub fn send_interrupt(&mut self) -> Result<u64, i64> {
        match self {
            Self::Remote(r) => r.send_interrupt(),
            Self::Local(p) => p.post_interrupt(),
        }
    }

    pub fn state(&self) -> PtyState {
        match self {
            Self::Remote(r) => r.state(),
            Self::Local(p) => p.state(),
        }
    }

    pub fn close(&mut self) {
        match self {
            Self::Remote(r) => r.close(),
            Self::Local(p) => {
                let _ = p.close_side(PtySide::Master);
                let _ = p.close_side(PtySide::Slave);
            }
        }
    }

    /// Streams `raw` through `slave_write` + `master_read` so output obeys the live PTY
    /// `ONLCR` line discipline on both `pty-svc` and local backends.
    pub fn format_output(&mut self, raw: &[u8]) -> Vec<u8> {
        match self {
            Self::Local(p) => p.format_output(raw),
            Self::Remote(_) => {
                let mut out = Vec::with_capacity(raw.len() + 32);
                let mut read_buf = [0u8; 512];
                while let Ok(n) = self.master_read(&mut read_buf) {
                    if n == 0 {
                        break;
                    }
                    out.extend_from_slice(&read_buf[..n]);
                }
                for chunk in raw.chunks(PTY_RING_CAP / 2) {
                    let mut off = 0usize;
                    while off < chunk.len() {
                        match self.slave_write(&chunk[off..]) {
                            Ok(n) => off += n,
                            Err(errno::ERR_AGAIN) => {}
                            Err(_) => {
                                out.extend_from_slice(&chunk[off..]);
                                return out;
                            }
                        }
                        while let Ok(n) = self.master_read(&mut read_buf) {
                            if n == 0 {
                                break;
                            }
                            out.extend_from_slice(&read_buf[..n]);
                        }
                    }
                }
                out
            }
        }
    }
}
