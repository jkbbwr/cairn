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

pub use canvas::{
    CURSOR_SPRITE_H, CURSOR_SPRITE_W, Canvas, DirtyRect, MAX_DIRTY_RECTS, blend_bgrx, pack_bgrx,
    rgb_to_bgrx,
};
pub use driver::{
    CTRL_DMA_LEN, DEFAULT_FALLBACK_HEIGHT, DEFAULT_FALLBACK_WIDTH, IOMMU_MAP_CHUNK,
    PRIMARY_RESOURCE_ID, VirtioGpuDriver, select_display_mode,
};
pub use font::{
    FALLBACK_GLYPH, FALLBACK_GLYPH_8X16, FONT_8X8, FONT_8X16, FONT_FIRST_CHAR, FONT_GLYPH_COUNT,
    FONT_HEIGHT, FONT_LAST_CHAR, FONT_WIDTH, GLYPH_8X16_H, GLYPH_8X16_W, GLYPH_H, GLYPH_W, glyph,
    glyph_8x16, glyph_8x16_pixel, glyph_bitmap, glyph_pixel,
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
    fn font_8x16_ascii_descenders_symbols_box_drawing_and_sparklines() {
        assert_eq!(GLYPH_W, 8);
        assert_eq!(GLYPH_H, 8);
        assert_eq!(GLYPH_8X16_W, 8);
        assert_eq!(GLYPH_8X16_H, 16);
        assert_eq!(glyph_bitmap('A'), glyph('A'));

        // Space is blank; every other printable ASCII char has lit pixels.
        assert_eq!(glyph_8x16(' '), [0u8; 16]);
        for code in (FONT_FIRST_CHAR + 1)..=FONT_LAST_CHAR {
            let ch = code as char;
            let bits = glyph_8x16(ch);
            assert!(
                bits.iter().any(|&r| r != 0),
                "8x16 ASCII glyph {:?} (0x{:02X}) must not be blank",
                ch,
                code
            );
        }

        // Verify authentic 8x16 proportions: descenders extend into rows 12..=14 while
        // baseline letters ('A', 'H', 'a', 'x') end on row 11.
        for ch in ['g', 'j', 'p', 'q', 'y'] {
            let bits = glyph_8x16(ch);
            assert!(
                bits[12..=14].iter().any(|&r| r != 0),
                "descender {:?} must have lit pixels in rows 12..=14",
                ch
            );
        }
        for ch in ['A', 'H', 'a', 'x'] {
            let bits = glyph_8x16(ch);
            assert!(bits[11] != 0, "baseline letter {:?} should sit on row 11", ch);
            assert_eq!(
                bits[12..16],
                [0, 0, 0, 0],
                "non-descender {:?} should stay above row 12",
                ch
            );
        }

        // UI prompt arrows & status symbols must render distinct non-fallback bitmaps.
        let ui_symbols = [
            '▸', '▾', '◂', '▴', '→', '←', '↑', '↓', '•', '●', '○', '✓', '✗', '…', '—', '·',
        ];
        for ch in ui_symbols {
            let bits = glyph_8x16(ch);
            assert_ne!(
                bits, FALLBACK_GLYPH_8X16,
                "UI symbol {:?} must not fall back",
                ch
            );
            assert!(bits.iter().any(|&r| r != 0));
        }
        // Prompt arrow ▸ points right: rightmost tip at row 7 is narrower vertically than left stem.
        let prompt = glyph_8x16('▸');
        assert_eq!(prompt[7], 0x3E);
        assert!(glyph_8x16_pixel('▸', 6, 7));
        assert!(!glyph_8x16_pixel('▸', 6, 4));
        assert!(!glyph_8x16_pixel('▸', 8, 7));
        assert!(!glyph_8x16_pixel('▸', 0, 16));

        // Box-drawing edge-to-edge pixel connectivity (single, double, rounded).
        let h_single = glyph_8x16('─');
        let v_single = glyph_8x16('│');
        assert_eq!(h_single[7], 0xFF);
        assert!(v_single.iter().all(|&r| r == 0x10));

        // Single corners & junctions match horizontal row 7 edges and vertical col 3 edges.
        let tl = glyph_8x16('┌');
        let tr = glyph_8x16('┐');
        let bl = glyph_8x16('└');
        let br = glyph_8x16('┘');
        assert_eq!(tl[7] & 0x01, h_single[7] & 0x80 >> 7); // right edge connects to ─ left edge
        assert_eq!(tl[15], v_single[0]); // bottom connects to │ top
        assert_eq!(tr[7] & 0x80, 0x80); // left edge connects to ─ right edge
        assert_eq!(tr[15], v_single[0]);
        assert_eq!(bl[0], v_single[15]);
        assert_eq!(bl[7] & 0x01, 0x01);
        assert_eq!(br[0], v_single[15]);
        assert_eq!(br[7] & 0x80, 0x80);

        for ch in ['├', '┤', '┬', '┴', '┼'] {
            let g = glyph_8x16(ch);
            assert_ne!(g, FALLBACK_GLYPH_8X16);
        }

        // Double box-drawing edge-to-edge connectivity.
        let h_dbl = glyph_8x16('═');
        let v_dbl = glyph_8x16('║');
        assert_eq!(h_dbl[6], 0xFF);
        assert_eq!(h_dbl[7], 0x00);
        assert_eq!(h_dbl[8], 0xFF);
        assert!(v_dbl.iter().all(|&r| r == 0x28));

        let dtl = glyph_8x16('╔');
        assert_eq!(dtl[6] & 0x01, 0x01);
        assert_eq!(dtl[8] & 0x01, 0x01);
        assert_eq!(dtl[15], 0x28);
        let dcross = glyph_8x16('╬');
        assert_eq!(dcross[0], 0x28);
        assert_eq!(dcross[15], 0x28);
        assert_eq!(dcross[6], 0xEF);
        assert_eq!(dcross[7], 0x00);
        assert_eq!(dcross[8], 0xEF);

        // Rounded corners connect seamlessly to ─ (row 7) and │ (col 3).
        assert_eq!(glyph_8x16('╭')[7] & 0x01, 0x01);
        assert_eq!(glyph_8x16('╭')[15], 0x10);
        assert_eq!(glyph_8x16('╮')[7] & 0x80, 0x80);
        assert_eq!(glyph_8x16('╮')[15], 0x10);
        assert_eq!(glyph_8x16('╰')[0], 0x10);
        assert_eq!(glyph_8x16('╰')[7] & 0x01, 0x01);
        assert_eq!(glyph_8x16('╯')[0], 0x10);
        assert_eq!(glyph_8x16('╯')[7] & 0x80, 0x80);

        // Full U+2500..=U+257F coverage: no codepoint falls back.
        for code in 0x2500u32..=0x257F {
            let ch = char::from_u32(code).unwrap();
            assert_ne!(
                glyph_8x16(ch),
                FALLBACK_GLYPH_8X16,
                "box drawing U+{:04X} must be defined",
                code
            );
        }

        // Sparkline blocks U+2581..=U+2588 have strictly increasing bottom row counts 2..=16.
        for (idx, ch) in ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'].iter().enumerate() {
            let g = glyph_8x16(*ch);
            let filled = g.iter().filter(|&&r| r == 0xFF).count();
            assert_eq!(filled, (idx + 1) * 2);
            assert!(g[16 - filled..16].iter().all(|&r| r == 0xFF));
            assert!(g[0..16 - filled].iter().all(|&r| r == 0x00));
        }
        assert_eq!(glyph_8x16('▀')[0..8], [0xFF; 8]);
        assert_eq!(glyph_8x16('▀')[8..16], [0x00; 8]);
        assert_eq!(glyph_8x16('▌'), [0xF0; 16]);
        assert_eq!(glyph_8x16('▐'), [0x0F; 16]);

        // Shade densities strictly increase: ░ (32) < ▒ (64) < ▓ (96) < █ (128).
        let pop = |ch: char| -> u32 { glyph_8x16(ch).iter().map(|b| b.count_ones()).sum() };
        assert_eq!(pop('░'), 32);
        assert_eq!(pop('▒'), 64);
        assert_eq!(pop('▓'), 96);
        assert_eq!(pop('█'), 128);
    }

    #[test]
    fn canvas_alpha_blending_rounded_rects_8x16_text_and_cursor_sprite() {
        let mut fb = vec![0u32; 128 * 96];
        let mut canvas = Canvas::new(128, 96, 128, &mut fb);

        // Alpha blending: white (0xFFFFFF) at alpha 128 over black (0x000000) -> ~0x808080.
        canvas.clear(0x000000);
        canvas.clear_dirty();
        canvas.blend_pixel(4, 4, 0xFFFFFF, 0); // alpha=0 is a no-op
        assert_eq!(canvas.get_pixel(4, 4), Some(rgb_to_bgrx(0x000000)));
        assert_eq!(canvas.dirty_rect(), None);

        canvas.blend_pixel(4, 4, 0xFFFFFF, 128);
        // (255 * 128 + 0 * 127 + 127) / 255 = 128 = 0x80; BGRX top byte stays 0xFF.
        assert_eq!(canvas.get_pixel(4, 4), Some(0xFF80_8080));
        assert_eq!(canvas.dirty_rect(), DirtyRect::new(4, 4, 1, 1));

        // fill_rect_alpha: blend 0xFF0000 at 50% (alpha=128) over 0x0000FF.
        canvas.clear(0x0000FF);
        canvas.clear_dirty();
        canvas.fill_rect_alpha(10, 10, 16, 12, 0xFF0000, 128);
        let blended = canvas.get_pixel(15, 15).unwrap();
        assert_eq!(blended >> 24, 0xFF);
        assert_eq!((blended >> 16) & 0xFF, 128);
        assert_eq!((blended >> 8) & 0xFF, 0);
        assert_eq!(blended & 0xFF, 127);
        assert_eq!(canvas.dirty_rect(), DirtyRect::new(10, 10, 16, 12));

        // Rounded rect: corner pixel (20, 20) untouched, interior (26, 26) filled.
        canvas.clear(0x112233);
        canvas.clear_dirty();
        canvas.fill_rounded_rect(20, 20, 40, 20, 6, 0x38BDF8);
        assert_eq!(canvas.get_pixel(20, 20), Some(rgb_to_bgrx(0x112233)));
        assert_eq!(canvas.get_pixel(59, 20), Some(rgb_to_bgrx(0x112233)));
        assert_eq!(canvas.get_pixel(20, 39), Some(rgb_to_bgrx(0x112233)));
        assert_eq!(canvas.get_pixel(59, 39), Some(rgb_to_bgrx(0x112233)));
        assert_eq!(canvas.get_pixel(40, 30), Some(rgb_to_bgrx(0x38BDF8)));
        assert_eq!(canvas.dirty_rect(), DirtyRect::new(20, 20, 40, 20));

        // Alpha-blended rounded rect over solid background.
        canvas.clear(0x000000);
        canvas.clear_dirty();
        canvas.fill_rounded_rect_alpha(10, 10, 30, 16, 4, 0xFFFFFF, 128);
        assert_eq!(canvas.get_pixel(10, 10), Some(rgb_to_bgrx(0x000000)));
        assert_eq!(canvas.get_pixel(25, 18), Some(0xFF80_8080));

        // 8x16 text rendering: transparent bg preserves existing background pixels.
        canvas.clear(0x102030);
        canvas.clear_dirty();
        let w = canvas.draw_str_8x16(8, 8, "▸ Cairn ▁▄█", 0xFFFFFF, None);
        assert_eq!(w, 11 * (GLYPH_8X16_W as u32));
        // Top-left corner of '▸' cell is background (transparent), center tip is white.
        assert_eq!(canvas.get_pixel(8, 8), Some(rgb_to_bgrx(0x102030)));
        assert_eq!(canvas.get_pixel(8 + 6, 8 + 7), Some(rgb_to_bgrx(0xFFFFFF)));
        // Full block '█' at char index 10 fills every pixel in its 8x16 cell.
        let block_x = 8 + 10 * 8;
        assert_eq!(canvas.get_pixel(block_x, 8), Some(rgb_to_bgrx(0xFFFFFF)));
        assert_eq!(
            canvas.get_pixel(block_x + 7, 8 + 15),
            Some(rgb_to_bgrx(0xFFFFFF))
        );

        // Opaque bg fills cell background.
        canvas.clear(0x102030);
        canvas.draw_char_8x16(0, 0, 'A', 0xFFFFFF, Some(0x000000));
        assert_eq!(canvas.get_pixel(0, 0), Some(rgb_to_bgrx(0x000000)));

        // Cursor sprite: tip at (10, 10) is black outline, interior (11, 12) is white,
        // exterior (21, 10) stays unchanged; clips safely at bottom-right edge.
        canvas.clear(0x334455);
        canvas.clear_dirty();
        canvas.draw_cursor_sprite(10, 10);
        assert_eq!(canvas.get_pixel(10, 10), Some(rgb_to_bgrx(0x000000)));
        assert_eq!(canvas.get_pixel(11, 12), Some(rgb_to_bgrx(0xFFFFFF)));
        assert_eq!(canvas.get_pixel(21, 10), Some(rgb_to_bgrx(0x334455)));
        assert_eq!(
            canvas.dirty_rect(),
            DirtyRect::new(10, 10, CURSOR_SPRITE_W, CURSOR_SPRITE_H)
        );

        canvas.clear_dirty();
        canvas.draw_cursor_sprite(124, 90);
        assert_eq!(canvas.dirty_rect(), DirtyRect::new(124, 90, 4, 6));
    }

    #[test]
    fn canvas_multi_rect_damage_tracking_coalescing_and_overflow() {
        let mut fb = vec![0u32; 256 * 128];
        let mut canvas = Canvas::new(256, 128, 256, &mut fb);
        let mut out = [DirtyRect::default(); MAX_DIRTY_RECTS];

        // Three disjoint rects stay separate in take_dirty_rects while union covers all.
        canvas.fill_rect(0, 0, 20, 10, 0xFF0000);
        canvas.fill_rect(100, 50, 16, 16, 0x00FF00);
        canvas.fill_rect(220, 100, 12, 18, 0x0000FF);

        assert_eq!(canvas.dirty_rect_count(), 3);
        assert_eq!(canvas.dirty_rect(), DirtyRect::new(0, 0, 232, 118));

        let n = canvas.take_dirty_rects(&mut out);
        assert_eq!(n, 3);
        assert_eq!(out[0], DirtyRect::new(0, 0, 20, 10).unwrap());
        assert_eq!(out[1], DirtyRect::new(100, 50, 16, 16).unwrap());
        assert_eq!(out[2], DirtyRect::new(220, 100, 12, 18).unwrap());
        assert_eq!(canvas.dirty_rect(), None);
        assert_eq!(canvas.dirty_rect_count(), 0);

        // Flush-adjacent characters coalesce into a single dirty rect!
        canvas.draw_str_8x16(16, 16, "Hello!", 0xFFFFFF, Some(0x000000));
        assert_eq!(canvas.dirty_rect_count(), 1);
        let n = canvas.take_dirty_rects(&mut out);
        assert_eq!(n, 1);
        assert_eq!(out[0], DirtyRect::new(16, 16, 48, 16).unwrap());

        // Overflow beyond MAX_DIRTY_RECTS (8) coalesces cleanly without losing any pixel.
        for i in 0..10u32 {
            canvas.fill_rect(i * 20, (i % 4) * 24, 8, 8, 0xABCDEF);
        }
        assert_eq!(canvas.dirty_rect_count(), MAX_DIRTY_RECTS);
        let expected_union = canvas.dirty_rect().unwrap();
        let n = canvas.take_dirty_rects(&mut out);
        assert_eq!(n, MAX_DIRTY_RECTS);
        let merged = out[..n]
            .iter()
            .copied()
            .reduce(|a, b| a.union(b))
            .unwrap();
        assert_eq!(merged, expected_union);

        // Backward-compatible take_dirty() returns union and clears multi-rect list.
        canvas.fill_rect(4, 4, 10, 10, 0x111111);
        canvas.fill_rect(60, 60, 10, 10, 0x222222);
        assert_eq!(canvas.take_dirty(), DirtyRect::new(4, 4, 66, 66));
        assert_eq!(canvas.take_dirty_rects(&mut out), 0);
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
        let observed_transfers: Arc<Mutex<Vec<(VirtioGpuRect, u64)>>> =
            Arc::new(Mutex::new(Vec::new()));
        let cmds_dev = Arc::clone(&observed_cmds);
        let xfers_dev = Arc::clone(&observed_transfers);

        // Simulated VirtIO-GPU device handling 9 commands across 4 init cmds +
        // 1 single-rect pipelined present (2 cmds) + 1 two-rect coalesced present
        // (2 TRANSFER_TO_HOST_2D + 1 union RESOURCE_FLUSH = 3 cmds).
        let observed_flushes: Arc<Mutex<Vec<VirtioGpuRect>>> = Arc::new(Mutex::new(Vec::new()));
        let flushes_dev = Arc::clone(&observed_flushes);
        let dev_thread = thread::spawn(move || {
            let base = ctrl_base as *mut u8;
            let descs = base as *const VirtqDesc;
            let avail = unsafe { base.add(0x0200) as *const VirtqAvail<DEFAULT_QUEUE_SIZE> };
            let used = unsafe { base.add(0x0400) as *mut VirtqUsed<DEFAULT_QUEUE_SIZE> };

            for step in 0u16..9 {
                while unsafe { ptr::read_volatile(ptr::addr_of!((*avail).idx)) }
                    .wrapping_sub(step)
                    == 0
                {
                    thread::yield_now();
                }
                dma_rmb();

                let slot = (step as usize) % DEFAULT_QUEUE_SIZE;
                let head = unsafe { ptr::read_volatile(ptr::addr_of!((*avail).ring[slot])) };
                let d0 = unsafe { ptr::read_volatile(descs.add(head as usize)) };
                let d1 = unsafe { ptr::read_volatile(descs.add(d0.next as usize)) };
                let cmd_ptr = unsafe { base.add((d0.addr - ctrl_iova) as usize) };
                let resp_ptr = unsafe { base.add((d1.addr - ctrl_iova) as usize) };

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
                        xfers_dev.lock().unwrap().push((t2d.r, t2d.offset));
                        unsafe {
                            ptr::write_volatile(
                                resp_ptr as *mut VirtioGpuCtrlHdr,
                                VirtioGpuCtrlHdr::new(VIRTIO_GPU_RESP_OK_NODATA),
                            );
                        }
                        size_of::<VirtioGpuCtrlHdr>() as u32
                    }
                    VIRTIO_GPU_CMD_RESOURCE_FLUSH => {
                        let flush = unsafe {
                            ptr::read_volatile(cmd_ptr as *const VirtioGpuResourceFlush)
                        };
                        flushes_dev.lock().unwrap().push(flush.r);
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

                unsafe {
                    ptr::write_volatile(
                        ptr::addr_of_mut!((*used).ring[slot]),
                        VirtqUsedElem {
                            id: head as u32,
                            len: resp_len,
                        },
                    );
                    dma_wmb();
                    ptr::write_volatile(ptr::addr_of_mut!((*used).idx), step.wrapping_add(1));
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

        // Multi-rect pipelined present: two disjoint rects submitted in a single virtqueue kick.
        drv.canvas_mut().fill_rect(0, 0, 8, 8, 0x10B981);
        drv.canvas_mut().fill_rect(40, 30, 10, 10, 0xF59E0B);
        drv.present().expect("present 2 disjoint rects");
        assert_eq!(drv.dirty_rect(), None);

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
                VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D,
                VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D,
                VIRTIO_GPU_CMD_RESOURCE_FLUSH,
            ]
        );

        let xfers = observed_transfers.lock().unwrap().clone();
        assert_eq!(
            xfers,
            vec![
                (VirtioGpuRect::new(8, 10, 12, 6), (10u64 * 64 + 8) * 4),
                (VirtioGpuRect::new(0, 0, 8, 8), 0),
                (VirtioGpuRect::new(40, 30, 10, 10), (30u64 * 64 + 40) * 4),
            ]
        );

        let flushes = observed_flushes.lock().unwrap().clone();
        assert_eq!(
            flushes,
            vec![
                VirtioGpuRect::new(8, 10, 12, 6),
                VirtioGpuRect::new(0, 0, 50, 40),
            ]
        );
    }
}
