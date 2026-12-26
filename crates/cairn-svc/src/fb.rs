//! Out-of-process VirtIO-GPU framebuffer SPSC service protocol (`cairn.fb.v1`).
//!
//! Connects a client domain to an isolated out-of-process display daemon (`fb-svc`)
//! over a direct SPSC `RingProducer`/`RingConsumer` pair, shared `BufferSlab`, and
//! Dekker `Doorbell`/`ActiveBitmap` wakeup channel.

use cairn_abi::{CapId, RingProducer, Sqe, errno};
use cairn_rt::{SlabView, SystemRing, UserBootstrap};

use crate::rpc::RpcClient;
use crate::wire::{WireReader, WireWriter};

/// Protocol identifier registered with `brokerd` and returned in `SVC_OP_DESCRIBE`.
pub const FB_SVC_PROTOCOL: &str = "cairn.fb.v1";

/// Completion marker emitted via `OP_NOP` by `fb-svc` after cleanly shutting down
/// its display backend and unmapping any IOMMU DMA regions on [`fb_op::SHUTDOWN`].
pub const FB_SVC_SHUTDOWN_MARKER: u64 = 0xCAFE_BABE_0000_000C;

/// Default shared `BufferSlab` slot index used by synchronous [`FbServiceClient`] RPCs.
pub const DEFAULT_IO_SLOT_IDX: u32 = 0;

/// Default byte offset within the shared `BufferSlab` slot for framebuffer transfers.
pub const DEFAULT_IO_SLAB_OFFSET: u32 = 0;

/// Wire size in bytes of an encoded [`FbInfo`] record (4 × `u32`).
pub const FB_INFO_SIZE: usize = 16;

/// Wire size in bytes of an encoded [`FbFillRectReq`] record (5 × `u32`).
pub const FB_FILL_RECT_SIZE: usize = 20;

/// Minimum wire header size in bytes of [`FbDrawTextReq`] (4 × `u32` + `u16` length prefix).
pub const FB_DRAW_TEXT_HDR_SIZE: usize = 18;

/// Pixel format identifier matching `VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM` (`2`).
pub const FB_FORMAT_BGRX8888: u32 = 2;

/// High-bit tag applied to `OP_DOORBELL_RING` `user_data` values submitted on the
/// client's `SystemRing` so they remain distinct from caller-issued opcodes.
const SYS_DOORBELL_UD_TAG: u64 = 0xFB00_0000_0000_0000;

/// Wire opcodes for the Cairn out-of-process framebuffer service (`fb-svc`, `cairn.fb.v1`).
pub mod fb_op {
    /// Query display dimensions, stride, and pixel format.
    ///
    /// Server writes a 16-byte [`FbInfo`](super::FbInfo) into shared `BufferSlab`
    /// `(slab_slot, slab_gen, slot_idx, slab_offset)` and replies
    /// `Cqe::slab(ud, FB_INFO_SIZE as i64, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const INFO: u16 = 1;

    /// Clear the entire framebuffer to RGB color `args[0] as u32` (`0x00RRGGBB`).
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)`.
    pub const CLEAR: u16 = 2;

    /// Fill a clipped rectangle `(x, y, width, height)` with RGB color `rgb`:
    /// - `args[0]`: `pack_u32_pair(x, y)`
    /// - `args[1]`: `pack_u32_pair(width, height)`
    /// - `args[2]`: `rgb as u64` (`0x00RRGGBB`)
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)`.
    pub const FILL_RECT: u16 = 3;

    /// Render a UTF-8 string encoded as [`FbDrawTextReq`](super::FbDrawTextReq) inside
    /// shared `BufferSlab` `(slab_slot, slab_gen, slot_idx, slab_offset, len)`.
    ///
    /// Completion: `Cqe::slab(ud, OK, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const DRAW_TEXT: u16 = 4;

    /// Present accumulated dirty regions to the display backend (`TRANSFER_TO_HOST_2D` +
    /// `RESOURCE_FLUSH` on VirtIO-GPU, or no-op commit on software fallback).
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)`.
    pub const FLUSH: u16 = 5;

    /// Cleanly detach/unmap the display backend, reply `OK`, emit
    /// [`FB_SVC_SHUTDOWN_MARKER`](super::FB_SVC_SHUTDOWN_MARKER), and park cleanly.
    pub const SHUTDOWN: u16 = 6;
}

/// Packs two `u32` values into a single `u64` SQE argument (`(hi << 32) | lo`).
#[inline]
pub const fn pack_u32_pair(hi: u32, lo: u32) -> u64 {
    ((hi as u64) << 32) | (lo as u64)
}

/// Unpacks a `u64` SQE argument produced by [`pack_u32_pair`] into `(hi, lo)`.
#[inline]
pub const fn unpack_u32_pair(packed: u64) -> (u32, u32) {
    ((packed >> 32) as u32, packed as u32)
}

/// Display geometry and pixel format metadata returned by [`fb_op::INFO`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FbInfo {
    /// Visible width in pixels.
    pub width: u32,
    /// Visible height in pixels.
    pub height: u32,
    /// Row stride in pixels (`>= width`).
    pub stride: u32,
    /// Pixel format code (e.g. [`FB_FORMAT_BGRX8888`]).
    pub format: u32,
}

/// Wire payload for rectangle fill requests (`x, y, width, height, rgb`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FbFillRectReq {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub rgb: u32,
}

/// Wire payload for [`fb_op::DRAW_TEXT`] requests stored in a shared `BufferSlab` slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FbDrawTextReq<'a> {
    pub x: u32,
    pub y: u32,
    pub fg: u32,
    pub bg: u32,
    pub text: &'a str,
}

/// Encodes [`FbInfo`] into `dst` using [`WireWriter`], returning bytes written (`16`).
pub fn encode_fb_info(info: &FbInfo, dst: &mut [u8]) -> Option<usize> {
    let mut w = WireWriter::new(dst);
    if !w.write_u32(info.width)
        || !w.write_u32(info.height)
        || !w.write_u32(info.stride)
        || !w.write_u32(info.format)
    {
        return None;
    }
    Some(w.finish())
}

/// Decodes [`FbInfo`] from `src` using [`WireReader`].
pub fn decode_fb_info(src: &[u8]) -> Option<FbInfo> {
    let mut r = WireReader::new(src);
    Some(FbInfo {
        width: r.read_u32()?,
        height: r.read_u32()?,
        stride: r.read_u32()?,
        format: r.read_u32()?,
    })
}

/// Encodes [`FbFillRectReq`] into `dst` using [`WireWriter`], returning bytes written (`20`).
pub fn encode_fill_rect_req(req: &FbFillRectReq, dst: &mut [u8]) -> Option<usize> {
    let mut w = WireWriter::new(dst);
    if !w.write_u32(req.x)
        || !w.write_u32(req.y)
        || !w.write_u32(req.width)
        || !w.write_u32(req.height)
        || !w.write_u32(req.rgb)
    {
        return None;
    }
    Some(w.finish())
}

/// Decodes [`FbFillRectReq`] from `src` using [`WireReader`].
pub fn decode_fill_rect_req(src: &[u8]) -> Option<FbFillRectReq> {
    let mut r = WireReader::new(src);
    Some(FbFillRectReq {
        x: r.read_u32()?,
        y: r.read_u32()?,
        width: r.read_u32()?,
        height: r.read_u32()?,
        rgb: r.read_u32()?,
    })
}

/// Encodes [`FbDrawTextReq`] into `dst` using [`WireWriter`], returning total bytes written.
pub fn encode_draw_text_req(req: &FbDrawTextReq<'_>, dst: &mut [u8]) -> Option<usize> {
    let mut w = WireWriter::new(dst);
    if !w.write_u32(req.x)
        || !w.write_u32(req.y)
        || !w.write_u32(req.fg)
        || !w.write_u32(req.bg)
        || !w.write_str16(req.text)
    {
        return None;
    }
    Some(w.finish())
}

/// Decodes [`FbDrawTextReq`] from `src` using [`WireReader`].
pub fn decode_draw_text_req(src: &[u8]) -> Option<FbDrawTextReq<'_>> {
    let mut r = WireReader::new(src);
    Some(FbDrawTextReq {
        x: r.read_u32()?,
        y: r.read_u32()?,
        fg: r.read_u32()?,
        bg: r.read_u32()?,
        text: r.read_str16()?,
    })
}

/// Client handle for an out-of-process Cairn framebuffer daemon (`fb-svc`, `cairn.fb.v1`).
pub struct FbServiceClient {
    rpc: RpcClient,
}

impl FbServiceClient {
    /// Creates a new [`FbServiceClient`] over an established peer SPSC ring, shared
    /// `BufferSlab`, and peer wakeup `Doorbell` capability.
    pub fn new(ring: RingProducer, slab: SlabView, doorbell: CapId) -> Self {
        Self {
            rpc: RpcClient::new(ring, slab, doorbell).with_doorbell_tag(SYS_DOORBELL_UD_TAG),
        }
    }

    /// Constructs an [`FbServiceClient`] from a producer domain's [`UserBootstrap`] descriptor.
    ///
    /// # Safety
    /// Must be called at most once per domain; the peer ring and shared slab mappings in
    /// `boot` must be valid and properly aligned.
    pub unsafe fn from_bootstrap(boot: &UserBootstrap) -> Option<Self> {
        let rpc = unsafe { RpcClient::from_bootstrap(boot, 1)? }
            .with_doorbell_tag(SYS_DOORBELL_UD_TAG);
        Some(Self { rpc })
    }

    /// Queries the display geometry, stride, and pixel format ([`fb_op::INFO`]).
    pub fn info(&mut self, sys: &mut SystemRing) -> Result<FbInfo, i64> {
        if self
            .rpc
            .slab()
            .validate_range(
                DEFAULT_IO_SLOT_IDX,
                DEFAULT_IO_SLAB_OFFSET,
                FB_INFO_SIZE as u32,
            )
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fb_op::INFO,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            FB_INFO_SIZE as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
        if (cqe.result as usize) < FB_INFO_SIZE {
            return Err(errno::ERR_INVAL);
        }

        let mut buf = [0u8; FB_INFO_SIZE];
        if !self
            .rpc
            .slab()
            .read_into(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut buf)
        {
            return Err(errno::ERR_INVAL);
        }
        decode_fb_info(&buf).ok_or(errno::ERR_INVAL)
    }

    /// Clears the entire framebuffer to `rgb` (`0x00RRGGBB`) via [`fb_op::CLEAR`].
    pub fn clear(&mut self, sys: &mut SystemRing, rgb: u32) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: fb_op::CLEAR,
                user_data: ud,
                args: [rgb as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Fills rectangle `(x, y, width, height)` with `rgb` (`0x00RRGGBB`) via [`fb_op::FILL_RECT`].
    pub fn fill_rect(
        &mut self,
        sys: &mut SystemRing,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
        rgb: u32,
    ) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: fb_op::FILL_RECT,
                user_data: ud,
                args: [pack_u32_pair(x, y), pack_u32_pair(width, height), rgb as u64, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Draws UTF-8 `text` at `(x, y)` with foreground `fg` and background `bg` via
    /// [`fb_op::DRAW_TEXT`] over shared `BufferSlab` slot 0.
    pub fn draw_text(
        &mut self,
        sys: &mut SystemRing,
        x: u32,
        y: u32,
        fg: u32,
        bg: u32,
        text: &str,
    ) -> Result<(), i64> {
        let needed = FB_DRAW_TEXT_HDR_SIZE
            .checked_add(text.len())
            .ok_or(errno::ERR_INVAL)?;
        let slot_size = self.rpc.slab().slot_size() as usize;
        if needed > slot_size {
            return Err(errno::ERR_INVAL);
        }

        let req = FbDrawTextReq {
            x,
            y,
            fg,
            bg,
            text,
        };
        let encoded_len = {
            let dst = self
                .rpc
                .slab_mut()
                .slot_slice_mut(DEFAULT_IO_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, needed as u32)
                .ok_or(errno::ERR_INVAL)?;
            encode_draw_text_req(&req, dst).ok_or(errno::ERR_INVAL)?
        };

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            fb_op::DRAW_TEXT,
            ud,
            DEFAULT_IO_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            encoded_len as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, DEFAULT_IO_SLOT_IDX)?;
        Ok(())
    }

    /// Flushes accumulated dirty rectangles to the display output via [`fb_op::FLUSH`].
    pub fn flush(&mut self, sys: &mut SystemRing) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: fb_op::FLUSH,
                user_data: ud,
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Queries the service's universal self-description (`SVC_OP_DESCRIBE`) into `out`,
    /// returning the number of UTF-8 bytes written.
    pub fn describe(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.rpc.describe_slot(sys, DEFAULT_IO_SLOT_IDX, out)
    }

    /// Cleanly shuts down `fb-svc`, unmapping any VirtIO-GPU IOMMU regions.
    pub fn shutdown_service(&mut self, sys: &mut SystemRing) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: fb_op::SHUTDOWN,
                user_data: ud,
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::{DEFAULT_MAX_BATCH, RpcServer, ServerAction};
    use cairn_abi::{ActiveBitmap, ConsumerControl, Cqe, ProducerControl, RingConsumer};
    use core::ptr::NonNull;
    use std::boxed::Box;
    use std::string::String;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::vec;
    use std::vec::Vec;

    const RING_LEN: u32 = 16;
    const SLAB_SLOT: u16 = 5;
    const SLAB_GEN: u16 = 3;
    const SLAB_SLOT_SIZE: u32 = 512;
    const SLAB_SLOT_COUNT: u32 = 4;

    struct RingBacking {
        prod: *mut ProducerControl,
        cons: *mut ConsumerControl,
        sq: Box<[Sqe]>,
        cq: Box<[Cqe]>,
    }

    impl RingBacking {
        fn new() -> Self {
            Self {
                prod: Box::into_raw(Box::new(ProducerControl::new())),
                cons: Box::into_raw(Box::new(ConsumerControl::new())),
                sq: vec![Sqe::default(); RING_LEN as usize].into_boxed_slice(),
                cq: vec![Cqe::default(); RING_LEN as usize].into_boxed_slice(),
            }
        }

        fn split(&mut self) -> (RingProducer, RingConsumer) {
            let prod_nn = NonNull::new(self.prod).unwrap();
            let cons_nn = NonNull::new(self.cons).unwrap();
            let sq_nn = NonNull::new(self.sq.as_mut_ptr()).unwrap();
            let cq_nn = NonNull::new(self.cq.as_mut_ptr()).unwrap();
            unsafe {
                (
                    RingProducer::new(prod_nn, cons_nn, sq_nn, RING_LEN, cq_nn, RING_LEN),
                    RingConsumer::new(prod_nn, cons_nn, sq_nn, RING_LEN, cq_nn, RING_LEN),
                )
            }
        }
    }

    impl Drop for RingBacking {
        fn drop(&mut self) {
            unsafe {
                drop(Box::from_raw(self.prod));
                drop(Box::from_raw(self.cons));
            }
        }
    }

    #[test]
    fn fb_wire_codecs_roundtrip_and_bounds() {
        let info = FbInfo {
            width: 1280,
            height: 800,
            stride: 1280,
            format: FB_FORMAT_BGRX8888,
        };
        let mut buf = [0u8; 64];
        assert_eq!(encode_fb_info(&info, &mut buf[..15]), None);
        assert_eq!(encode_fb_info(&info, &mut buf), Some(FB_INFO_SIZE));
        assert_eq!(decode_fb_info(&buf[..FB_INFO_SIZE]), Some(info));
        assert_eq!(decode_fb_info(&buf[..8]), None);

        let rect = FbFillRectReq {
            x: 10,
            y: 20,
            width: 300,
            height: 150,
            rgb: 0x38BDF8,
        };
        assert_eq!(encode_fill_rect_req(&rect, &mut buf[..19]), None);
        assert_eq!(
            encode_fill_rect_req(&rect, &mut buf),
            Some(FB_FILL_RECT_SIZE)
        );
        assert_eq!(decode_fill_rect_req(&buf[..FB_FILL_RECT_SIZE]), Some(rect));
        assert_eq!(unpack_u32_pair(pack_u32_pair(10, 20)), (10, 20));

        let draw = FbDrawTextReq {
            x: 16,
            y: 32,
            fg: 0xF8FAFC,
            bg: 0x0F172A,
            text: "Cairn OS Display",
        };
        let n = encode_draw_text_req(&draw, &mut buf).expect("encode draw_text");
        assert_eq!(n, FB_DRAW_TEXT_HDR_SIZE + draw.text.len());
        assert_eq!(decode_draw_text_req(&buf[..n]), Some(draw));
        assert_eq!(decode_draw_text_req(&buf[..n - 1]), None);
        assert_eq!(encode_draw_text_req(&draw, &mut buf[..n - 1]), None);

        // Corrupt UTF-8 bytes in encoded text must be rejected.
        buf[FB_DRAW_TEXT_HDR_SIZE] = 0xFF;
        assert_eq!(decode_draw_text_req(&buf[..n]), None);
    }

    #[test]
    fn fb_service_client_server_roundtrip() {
        let mut client_sys_backing = RingBacking::new();
        let (client_sys_prod, mut _client_sys_cons) = client_sys_backing.split();
        let mut client_sys = SystemRing::new(client_sys_prod);

        let mut srv_sys_backing = RingBacking::new();
        let (srv_sys_prod, mut _srv_sys_cons) = srv_sys_backing.split();
        let mut srv_sys = SystemRing::new(srv_sys_prod);

        let mut peer_backing = RingBacking::new();
        let (peer_prod, peer_cons) = peer_backing.split();

        let mut slab_mem =
            vec![0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();
        let slab_base = slab_mem.as_mut_ptr() as usize;
        let client_slab = unsafe {
            SlabView::new(
                slab_base as *mut u8,
                SLAB_SLOT,
                SLAB_GEN,
                SLAB_SLOT_SIZE,
                SLAB_SLOT_COUNT,
            )
        };

        #[derive(Default)]
        struct MockFbLog {
            clears: Vec<u32>,
            rects: Vec<(u32, u32, u32, u32, u32)>,
            texts: Vec<(u32, u32, u32, u32, String)>,
            flushes: u32,
        }

        let log = Arc::new(Mutex::new(MockFbLog::default()));
        let log_srv = Arc::clone(&log);

        let server_thread = thread::spawn(move || {
            let srv_slab = unsafe {
                SlabView::new(
                    slab_base as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLAB_SLOT_SIZE,
                    SLAB_SLOT_COUNT,
                )
            };
            let bitmap = ActiveBitmap::new();
            let mut server = RpcServer::new(peer_cons, srv_slab, CapId::INVALID, 1);
            let mut info = FbInfo {
                width: 800,
                height: 600,
                stride: 800,
                format: FB_FORMAT_BGRX8888,
            };

            server.run_loop::<DEFAULT_MAX_BATCH, FbInfo>(
                &mut srv_sys,
                &bitmap,
                &mut info,
                |_st, _idx| {},
                |_st, _sys| {},
                |sqe, slab, inflight| match sqe.opcode {
                    fb_op::INFO => {
                        if (sqe.len as usize) < FB_INFO_SIZE {
                            errno::ERR_INVAL
                        } else {
                            RpcServer::acquire_slab_range(slab, inflight, sqe, true)
                        }
                    }
                    fb_op::DRAW_TEXT => RpcServer::acquire_slab_range(slab, inflight, sqe, true),
                    _ => errno::OK,
                },
                |op| op == fb_op::SHUTDOWN,
                |st, srv, _sys, sqe, err| match sqe.opcode {
                    fb_op::INFO => {
                        let res = if err != errno::OK {
                            err
                        } else {
                            let r = match srv.slab_mut().slot_slice_mut(
                                sqe.slot_idx,
                                sqe.slab_offset,
                                FB_INFO_SIZE as u32,
                            ) {
                                Some(dst) => match encode_fb_info(st, dst) {
                                    Some(n) => n as i64,
                                    None => errno::ERR_INVAL,
                                },
                                None => errno::ERR_INVAL,
                            };
                            let _ = srv.release_slot(sqe.slot_idx);
                            r
                        };
                        ServerAction::Reply(Cqe::slab(
                            sqe.user_data,
                            res,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        ))
                    }
                    fb_op::CLEAR => {
                        log_srv.lock().unwrap().clears.push(sqe.args[0] as u32);
                        ServerAction::Reply(Cqe::simple(sqe.user_data, errno::OK, 0))
                    }
                    fb_op::FILL_RECT => {
                        let (x, y) = unpack_u32_pair(sqe.args[0]);
                        let (w, h) = unpack_u32_pair(sqe.args[1]);
                        let rgb = sqe.args[2] as u32;
                        log_srv.lock().unwrap().rects.push((x, y, w, h, rgb));
                        ServerAction::Reply(Cqe::simple(sqe.user_data, errno::OK, 0))
                    }
                    fb_op::DRAW_TEXT => {
                        let res = if err != errno::OK {
                            err
                        } else {
                            let r = match srv.slab().slot_slice(
                                sqe.slot_idx,
                                sqe.slab_offset,
                                sqe.len,
                            ) {
                                Some(src) => match decode_draw_text_req(src) {
                                    Some(req) => {
                                        log_srv.lock().unwrap().texts.push((
                                            req.x,
                                            req.y,
                                            req.fg,
                                            req.bg,
                                            String::from(req.text),
                                        ));
                                        errno::OK
                                    }
                                    None => errno::ERR_INVAL,
                                },
                                None => errno::ERR_INVAL,
                            };
                            let _ = srv.release_slot(sqe.slot_idx);
                            r
                        };
                        ServerAction::Reply(Cqe::slab(
                            sqe.user_data,
                            res,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        ))
                    }
                    fb_op::FLUSH => {
                        log_srv.lock().unwrap().flushes += 1;
                        ServerAction::Reply(Cqe::simple(sqe.user_data, errno::OK, 0))
                    }
                    crate::SVC_OP_DESCRIBE => ServerAction::Reply(
                        srv.handle_describe_static(
                            &sqe,
                            err,
                            b"service: fb-svc\nprotocol: cairn.fb.v1\n",
                        ),
                    ),
                    fb_op::SHUTDOWN => {
                        ServerAction::Shutdown(Cqe::simple(sqe.user_data, errno::OK, 0))
                    }
                    _ => ServerAction::Reply(Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0)),
                },
            );
        });

        let mut client = FbServiceClient::new(peer_prod, client_slab, CapId::INVALID);

        let info = client.info(&mut client_sys).expect("fb info");
        assert_eq!(
            info,
            FbInfo {
                width: 800,
                height: 600,
                stride: 800,
                format: FB_FORMAT_BGRX8888,
            }
        );

        client.clear(&mut client_sys, 0x0F172A).expect("clear");
        client
            .fill_rect(&mut client_sys, 12, 24, 100, 40, 0x22C55E)
            .expect("fill_rect");
        client
            .draw_text(&mut client_sys, 20, 36, 0xFFFFFF, 0x0F172A, "Hello Cairn")
            .expect("draw_text");
        client.flush(&mut client_sys).expect("flush");

        let mut desc_buf = [0u8; 128];
        let desc_len = client
            .describe(&mut client_sys, &mut desc_buf)
            .expect("describe");
        assert_eq!(
            core::str::from_utf8(&desc_buf[..desc_len]).unwrap(),
            "service: fb-svc\nprotocol: cairn.fb.v1\n"
        );

        client
            .shutdown_service(&mut client_sys)
            .expect("shutdown_service");
        server_thread.join().unwrap();

        let recorded = log.lock().unwrap();
        assert_eq!(recorded.clears, vec![0x0F172A]);
        assert_eq!(recorded.rects, vec![(12, 24, 100, 40, 0x22C55E)]);
        assert_eq!(
            recorded.texts,
            vec![(20, 36, 0xFFFFFF, 0x0F172A, String::from("Hello Cairn"))]
        );
        assert_eq!(recorded.flushes, 1);
    }
}
