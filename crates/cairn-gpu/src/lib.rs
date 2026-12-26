#![no_std]
//! Pure `#![no_std]` VirtIO-GPU 2D PCIe display driver, 8×8 bitmap font, and
//! dirty-tracked framebuffer canvas for Cairn OS.

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod canvas;
pub mod driver;
pub mod font;
pub mod proto;

pub use canvas::{Canvas, DirtyRect, pack_bgrx, rgb_to_bgrx};
pub use driver::{
    CTRL_DMA_LEN, DEFAULT_FALLBACK_HEIGHT, DEFAULT_FALLBACK_WIDTH, IOMMU_MAP_CHUNK,
    PRIMARY_RESOURCE_ID, VirtioGpuDriver, select_display_mode,
};
pub use font::{
    FALLBACK_GLYPH, FONT_8X8, FONT_FIRST_CHAR, FONT_GLYPH_COUNT, FONT_HEIGHT, FONT_LAST_CHAR,
    FONT_WIDTH, glyph, glyph_pixel,
};
pub use proto::{
    VIRTIO_DEV_GPU_MODERN, VIRTIO_GPU_CMD_GET_DISPLAY_INFO,
    VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING, VIRTIO_GPU_CMD_RESOURCE_CREATE_2D,
    VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING, VIRTIO_GPU_CMD_RESOURCE_FLUSH,
    VIRTIO_GPU_CMD_RESOURCE_UNREF, VIRTIO_GPU_CMD_SET_SCANOUT,
    VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D, VIRTIO_GPU_FLAG_FENCE, VIRTIO_GPU_FORMAT_A8B8G8R8_UNORM,
    VIRTIO_GPU_FORMAT_A8R8G8B8_UNORM, VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM,
    VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM, VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM,
    VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM, VIRTIO_GPU_FORMAT_X8B8G8R8_UNORM,
    VIRTIO_GPU_FORMAT_X8R8G8B8_UNORM, VIRTIO_GPU_MAX_SCANOUTS, VIRTIO_GPU_RESP_ERR_INVALID_CONTEXT_ID,
    VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID,
    VIRTIO_GPU_RESP_ERR_INVALID_SCANOUT_ID, VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY,
    VIRTIO_GPU_RESP_ERR_UNSPEC, VIRTIO_GPU_RESP_OK_DISPLAY_INFO, VIRTIO_GPU_RESP_OK_NODATA,
    VirtioGpuCtrlHdr, VirtioGpuDisplayOne, VirtioGpuMemEntry, VirtioGpuRect,
    VirtioGpuResourceAttachBacking, VirtioGpuResourceAttachBackingSingle,
    VirtioGpuResourceCreate2d, VirtioGpuResourceDetachBacking, VirtioGpuResourceFlush,
    VirtioGpuResourceUnref, VirtioGpuRespDisplayInfo, VirtioGpuSetScanout,
    VirtioGpuTransferToHost2d,
};

#[cfg(test)]
mod tests {
    use core::mem::{offset_of, size_of};
    use core::ptr;
    use std::boxed::Box;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::vec;
    use std::vec::Vec;

    use cairn_abi::{errno, iommu_kind};
    use cairn_rt::CapId;
    use cairn_virtio::{
        DEFAULT_QUEUE_SIZE, SplitVirtqueue, VirtioPciTransport, VirtqAvail, VirtqDesc, VirtqUsed,
        VirtqUsedElem, dma_rmb, dma_wmb, is_virtio_device_identity,
    };

    use super::*;

    #[repr(align(4096))]
    struct AlignedCtrlDma([u8; CTRL_DMA_LEN as usize]);

    #[test]
    fn virtio_gpu_struct_sizes_and_wire_encoding() {
        assert_eq!(size_of::<VirtioGpuCtrlHdr>(), 24);
        assert_eq!(size_of::<VirtioGpuRect>(), 16);
        assert_eq!(size_of::<VirtioGpuDisplayOne>(), 24);
        assert_eq!(size_of::<VirtioGpuRespDisplayInfo>(), 408);
        assert_eq!(size_of::<VirtioGpuResourceCreate2d>(), 40);
        assert_eq!(size_of::<VirtioGpuMemEntry>(), 16);
        assert_eq!(size_of::<VirtioGpuResourceAttachBacking>(), 32);
        assert_eq!(size_of::<VirtioGpuResourceAttachBackingSingle>(), 48);
        assert_eq!(size_of::<VirtioGpuResourceDetachBacking>(), 32);
        assert_eq!(size_of::<VirtioGpuSetScanout>(), 48);
        assert_eq!(size_of::<VirtioGpuTransferToHost2d>(), 56);
        assert_eq!(size_of::<VirtioGpuResourceFlush>(), 48);
        assert_eq!(size_of::<VirtioGpuResourceUnref>(), 32);

        assert_eq!(offset_of!(VirtioGpuTransferToHost2d, r), 24);
        assert_eq!(offset_of!(VirtioGpuTransferToHost2d, offset), 40);
        assert_eq!(offset_of!(VirtioGpuTransferToHost2d, resource_id), 48);

        assert!(is_virtio_device_identity(
            0x1AF4_1050,
            VIRTIO_DEV_GPU_MODERN,
            VIRTIO_DEV_GPU_MODERN
        ));
        assert!(!is_virtio_device_identity(
            0x1AF4_1042,
            VIRTIO_DEV_GPU_MODERN,
            VIRTIO_DEV_GPU_MODERN
        ));

        let create = VirtioGpuResourceCreate2d::new(1, VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM, 1280, 800);
        assert_eq!(create.hdr.hdr_type, VIRTIO_GPU_CMD_RESOURCE_CREATE_2D);
        assert_eq!(create.resource_id, 1);
        assert_eq!(create.format, 2);
        assert_eq!(create.width, 1280);
        assert_eq!(create.height, 800);

        let attach = VirtioGpuResourceAttachBackingSingle::new(1, 0x2C00_0000, 1280 * 800 * 4);
        assert_eq!(
            attach.attach.hdr.hdr_type,
            VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING
        );
        assert_eq!(attach.attach.nr_entries, 1);
        assert_eq!(attach.entry.addr, 0x2C00_0000);
        assert_eq!(attach.entry.length, 4_096_000);

        let unref = VirtioGpuResourceUnref::new(1);
        assert_eq!(unref.hdr.hdr_type, VIRTIO_GPU_CMD_RESOURCE_UNREF);
        assert_eq!(unref.resource_id, 1);
    }

    #[test]
    fn select_display_mode_picks_enabled_scanout_and_handles_fallback() {
        let mut info = VirtioGpuRespDisplayInfo::default();
        info.hdr.hdr_type = VIRTIO_GPU_RESP_OK_DISPLAY_INFO;
        // No enabled scanouts -> fallback 640x480.
        assert_eq!(
            select_display_mode(&info, 4 * 1024 * 1024),
            Ok((0, 640, 480))
        );
        // Too small buffer even for 640x480 -> ERR_INVAL.
        assert_eq!(select_display_mode(&info, 4096), Err(errno::ERR_INVAL));

        // Enabled scanout 1 at 1024x768.
        info.pmodes[1] = VirtioGpuDisplayOne {
            r: VirtioGpuRect::new(0, 0, 1024, 768),
            enabled: 1,
            flags: 0,
        };
        assert_eq!(
            select_display_mode(&info, 4 * 1024 * 1024),
            Ok((1, 1024, 768))
        );
        // Mode exceeds 2 MiB buffer -> falls back cleanly to 640x480.
        assert_eq!(
            select_display_mode(&info, 2 * 1024 * 1024),
            Ok((1, 640, 480))
        );
    }

    #[test]
    fn font_8x8_table_coverage_and_glyph_pixels() {
        assert_eq!(FONT_GLYPH_COUNT, 95);
        assert_eq!(glyph(' '), &[0u8; 8]);
        // Every non-space printable ASCII char must have at least one lit pixel.
        for code in (FONT_FIRST_CHAR + 1)..=FONT_LAST_CHAR {
            let ch = code as char;
            let bits = glyph(ch);
            assert!(
                bits.iter().any(|&row| row != 0),
                "glyph for {:?} (0x{:02X}) must not be blank",
                ch,
                code
            );
        }
        // Out-of-range chars map to FALLBACK_GLYPH.
        assert_eq!(glyph('\0'), &FALLBACK_GLYPH);
        assert_eq!(glyph('\x7F'), &FALLBACK_GLYPH);
        assert_eq!(glyph('€'), &FALLBACK_GLYPH);
        // Check specific pixel lookups for 'A' and bounds safety.
        assert!(glyph_pixel('A', 3, 0));
        assert!(glyph_pixel('A', 4, 0));
        assert!(!glyph_pixel('A', 0, 0));
        assert!(!glyph_pixel('A', 8, 0));
        assert!(!glyph_pixel('A', 0, 8));
    }

    #[test]
    fn canvas_pixels_rects_clipping_and_dirty_bounds() {
        let mut fb = vec![0u32; 64 * 48];
        let mut canvas = Canvas::new(64, 48, 64, &mut fb);
        assert_eq!(canvas.dirty_rect(), None);

        // Out-of-bounds pixel is a no-op and leaves dirty clean.
        canvas.put_pixel(64, 0, 0xFF0000);
        canvas.put_pixel(0, 48, 0xFF0000);
        assert_eq!(canvas.dirty_rect(), None);

        // Put pixel at (10, 12).
        canvas.put_pixel(10, 12, 0x112233);
        assert_eq!(canvas.get_pixel(10, 12), Some(pack_bgrx(0x11, 0x22, 0x33)));
        assert_eq!(canvas.dirty_rect(), DirtyRect::new(10, 12, 1, 1));

        // Fill rect clipped against bottom-right corner.
        canvas.fill_rect(60, 44, 10, 10, 0x00FF00);
        assert_eq!(canvas.get_pixel(63, 47), Some(rgb_to_bgrx(0x00FF00)));
        assert_eq!(canvas.get_pixel(59, 44), Some(0));
        // Union of (10,12,1,1) and (60,44,4,4) => (10, 12, 54, 36).
        assert_eq!(canvas.dirty_rect(), DirtyRect::new(10, 12, 54, 36));

        let taken = canvas.take_dirty_rect();
        assert_eq!(taken, DirtyRect::new(10, 12, 54, 36));
        assert_eq!(canvas.dirty_rect(), None);

        // Outline draws border without modifying interior.
        canvas.clear(0x000000);
        canvas.clear_dirty();
        canvas.draw_rect_outline(5, 6, 10, 8, 0xFFFFFF);
        assert_eq!(canvas.get_pixel(5, 6), Some(rgb_to_bgrx(0xFFFFFF)));
        assert_eq!(canvas.get_pixel(14, 13), Some(rgb_to_bgrx(0xFFFFFF)));
        assert_eq!(canvas.get_pixel(6, 7), Some(rgb_to_bgrx(0x000000)));
        assert_eq!(canvas.dirty_rect(), DirtyRect::new(5, 6, 10, 8));
    }

    #[test]
    fn canvas_text_rendering_clipping_and_banner() {
        let mut fb = vec![0u32; 320 * 200];
        let mut canvas = Canvas::new(320, 200, 320, &mut fb);

        canvas.clear(0x102030);
        canvas.clear_dirty();
        canvas.draw_str(16, 20, "Hi\nOS!", 0xFFFFFF, 0x000000);

        // Verify 'H' at (16, 20) has lit foreground pixels and background pixels.
        let mut fg_hits = 0usize;
        let mut bg_hits = 0usize;
        for row in 0..FONT_HEIGHT as u32 {
            for col in 0..FONT_WIDTH as u32 {
                let px = canvas.get_pixel(16 + col, 20 + row).unwrap();
                if px == rgb_to_bgrx(0xFFFFFF) {
                    fg_hits += 1;
                } else if px == rgb_to_bgrx(0x000000) {
                    bg_hits += 1;
                }
            }
        }
        assert!(fg_hits > 10);
        assert!(bg_hits > 10);

        // Dirty rect spans two lines: x=16..40 (width 24 for "OS!"), y=20..38 (height 18).
        assert_eq!(canvas.dirty_rect(), DirtyRect::new(16, 20, 24, 18));

        // Text partially clipped at right edge must not panic and must clip dirty rect.
        canvas.clear_dirty();
        canvas.draw_str(316, 196, "ABC", 0xFF0000, 0x0000FF);
        assert_eq!(canvas.dirty_rect(), DirtyRect::new(316, 196, 4, 4));

        // Cairn banner draws cleanly across the full 320x200 frame.
        canvas.clear_dirty();
        canvas.draw_cairn_banner("virtio-gpu (test)");
        assert_eq!(canvas.dirty_rect(), DirtyRect::new(0, 0, 320, 200));
    }

    #[test]
    fn virtio_gpu_driver_full_2d_command_and_dirty_present_sequence() {
        let mut ctrl_dma = Box::new(AlignedCtrlDma([0u8; CTRL_DMA_LEN as usize]));
        let mut fb_mem = vec![0u32; 64 * 48].into_boxed_slice();
        let mut notify = 0xFFFFu16;

        let ctrl_base = ctrl_dma.0.as_mut_ptr() as usize;
        let fb_ptr = fb_mem.as_mut_ptr();
        let fb_iova = 0x2C00_0000u64;
        let ctrl_iova = 0x2A00_0000u64;

        let transport = unsafe {
            VirtioPciTransport::from_raw(
                0,
                CapId(1),
                iommu_kind::ARM_SMMUV3,
                ptr::null_mut(),
                &mut notify as *mut u16 as *mut u8,
                2,
                None,
                None,
                ctrl_base as *mut u8,
                ctrl_iova,
                CTRL_DMA_LEN,
            )
        };
        let controlq: SplitVirtqueue<DEFAULT_QUEUE_SIZE> = unsafe {
            SplitVirtqueue::from_raw(
                0,
                ctrl_base as *mut VirtqDesc,
                (ctrl_base + 0x0200) as *mut VirtqAvail<DEFAULT_QUEUE_SIZE>,
                (ctrl_base + 0x0400) as *const VirtqUsed<DEFAULT_QUEUE_SIZE>,
                &mut notify as *mut u16,
            )
        };

        let observed_cmds: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
        let observed_transfer: Arc<Mutex<Option<(VirtioGpuRect, u64)>>> =
            Arc::new(Mutex::new(None));
        let cmds_dev = Arc::clone(&observed_cmds);
        let xfer_dev = Arc::clone(&observed_transfer);

        // Simulated VirtIO-GPU device handling 6 commands:
        // GET_DISPLAY_INFO, RESOURCE_CREATE_2D, RESOURCE_ATTACH_BACKING,
        // SET_SCANOUT, TRANSFER_TO_HOST_2D, RESOURCE_FLUSH.
        let dev_thread = thread::spawn(move || {
            let base = ctrl_base as *mut u8;
            let avail = unsafe { base.add(0x0200) as *const VirtqAvail<DEFAULT_QUEUE_SIZE> };
            let used = unsafe { base.add(0x0400) as *mut VirtqUsed<DEFAULT_QUEUE_SIZE> };
            let cmd_ptr = unsafe { base.add(0x1000) };
            let resp_ptr = unsafe { base.add(0x2000) };

            for step in 0u16..6 {
                let target_idx = step + 1;
                while unsafe { ptr::read_volatile(ptr::addr_of!((*avail).idx)) } != target_idx {
                    thread::yield_now();
                }
                dma_rmb();

                let hdr = unsafe { ptr::read_volatile(cmd_ptr as *const VirtioGpuCtrlHdr) };
                cmds_dev.lock().unwrap().push(hdr.hdr_type);

                let resp_len: u32 = match hdr.hdr_type {
                    VIRTIO_GPU_CMD_GET_DISPLAY_INFO => {
                        let mut info = VirtioGpuRespDisplayInfo::default();
                        info.hdr.hdr_type = VIRTIO_GPU_RESP_OK_DISPLAY_INFO;
                        info.pmodes[0] = VirtioGpuDisplayOne {
                            r: VirtioGpuRect::new(0, 0, 64, 48),
                            enabled: 1,
                            flags: 0,
                        };
                        unsafe {
                            ptr::write_volatile(resp_ptr as *mut VirtioGpuRespDisplayInfo, info);
                        }
                        size_of::<VirtioGpuRespDisplayInfo>() as u32
                    }
                    VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D => {
                        let t2d = unsafe {
                            ptr::read_volatile(cmd_ptr as *const VirtioGpuTransferToHost2d)
                        };
                        *xfer_dev.lock().unwrap() = Some((t2d.r, t2d.offset));
                        unsafe {
                            ptr::write_volatile(
                                resp_ptr as *mut VirtioGpuCtrlHdr,
                                VirtioGpuCtrlHdr::new(VIRTIO_GPU_RESP_OK_NODATA),
                            );
                        }
                        size_of::<VirtioGpuCtrlHdr>() as u32
                    }
                    _ => {
                        unsafe {
                            ptr::write_volatile(
                                resp_ptr as *mut VirtioGpuCtrlHdr,
                                VirtioGpuCtrlHdr::new(VIRTIO_GPU_RESP_OK_NODATA),
                            );
                        }
                        size_of::<VirtioGpuCtrlHdr>() as u32
                    }
                };

                let slot = (step as usize) % DEFAULT_QUEUE_SIZE;
                unsafe {
                    ptr::write_volatile(
                        ptr::addr_of_mut!((*used).ring[slot]),
                        VirtqUsedElem {
                            id: 0,
                            len: resp_len,
                        },
                    );
                    dma_wmb();
                    ptr::write_volatile(ptr::addr_of_mut!((*used).idx), target_idx);
                }
            }
        });

        let mut drv = unsafe {
            VirtioGpuDriver::init_over_transport(
                transport,
                controlq,
                fb_ptr,
                fb_iova,
                64 * 48 * 4,
            )
            .expect("init_over_transport")
        };

        assert_eq!(drv.width(), 64);
        assert_eq!(drv.height(), 48);
        assert_eq!(drv.format(), VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM);
        assert_eq!(drv.iommu_kind(), iommu_kind::ARM_SMMUV3);

        // Clear initial full-screen dirty flag, draw a small sub-rect, and verify present()
        // transfers ONLY that exact sub-rect with the proper byte offset!
        drv.canvas_mut().clear_dirty();
        drv.canvas_mut().fill_rect(8, 10, 12, 6, 0x38BDF8);
        assert_eq!(drv.dirty_rect(), DirtyRect::new(8, 10, 12, 6));

        drv.present().expect("present dirty rect");
        assert_eq!(drv.dirty_rect(), None);

        // Second present() with no changes must be a no-op (no extra command submitted).
        drv.present().expect("no-op present");

        dev_thread.join().unwrap();

        let cmds = observed_cmds.lock().unwrap().clone();
        assert_eq!(
            cmds,
            vec![
                VIRTIO_GPU_CMD_GET_DISPLAY_INFO,
                VIRTIO_GPU_CMD_RESOURCE_CREATE_2D,
                VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING,
                VIRTIO_GPU_CMD_SET_SCANOUT,
                VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D,
                VIRTIO_GPU_CMD_RESOURCE_FLUSH,
            ]
        );

        let expected_offset = (10u64 * 64 + 8) * 4;
        assert_eq!(
            *observed_transfer.lock().unwrap(),
            Some((VirtioGpuRect::new(8, 10, 12, 6), expected_offset))
        );
    }
}
