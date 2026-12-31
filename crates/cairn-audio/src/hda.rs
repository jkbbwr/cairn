//! Intel High Definition Audio (HDA 1.0a) PCIe MMIO + IOMMU DMA driver.
//!
//! Designed for `ich9-intel-hda` (`8086:293e`) + `hda-duplex` on QEMU (`aarch64`, `x86_64`,
//! `riscv64`) as well as standard bare-metal Intel/AMD HDA controllers. Uses pure 64-bit MMIO
//! BAR0 and a private 64 KiB DMA pool behind a native hardware `IommuDomain`.

use core::hint::spin_loop;
use core::mem::size_of;
use core::ptr;

use cairn_abi::errno;
use cairn_rt::pci::{
    MmioRegion, close_cap_best_effort, count_pci_devices, create_iommu_domain, find_pci_device,
    iommu_map_range, iommu_unmap_range, map_pci_bar,
};
use cairn_rt::{CapId, SystemRing, enter_flags, ring_enter};
use cairn_virtio::{dma_mb, dma_rmb, dma_wmb};

// ============================================================================
// PCI Class & DMA Pool Layout (64 KiB, fits inside a single 64 KiB IOMMU map)
// ============================================================================

/// PCI base class for Multimedia devices (`0x04`).
pub const PCI_CLASS_MULTIMEDIA: u8 = 0x04;
/// PCI subclass for Intel High Definition Audio (`0x03`).
pub const PCI_SUBCLASS_HDA: u8 = 0x03;

/// Returns `true` when `(class, subclass)` identifies an Intel HDA PCIe controller (`04:03`).
#[inline]
pub const fn is_hda_pci_class(class: u8, subclass: u8) -> bool {
    class == PCI_CLASS_MULTIMEDIA && subclass == PCI_SUBCLASS_HDA
}

/// Total contiguous DMA pool size required by [`HdaController`] (64 KiB = 16 pages).
pub const HDA_DMA_LEN: u64 = 64 * 1024;

/// Number of cyclic BDL periods per stream (4 × 4 KiB = 16 KiB ≈ 85.3 ms at 48 kHz stereo S16LE).
pub const HDA_PCM_PERIODS: usize = 4;
/// Size of one BDL period in bytes (1 page = 4 KiB = 1,024 stereo S16LE frames).
pub const HDA_PCM_PERIOD_BYTES: usize = 4096;
/// Total cyclic PCM DMA ring size per stream (16 KiB = 4,096 stereo S16LE frames).
pub const HDA_PCM_BUF_BYTES: usize = HDA_PCM_PERIODS * HDA_PCM_PERIOD_BYTES;
/// Wall-clock ticks (at 24 MHz nominal) corresponding to one full `HDA_PCM_BUF_BYTES` cycle
/// (4,096 frames / 48,000 Hz * 24,000,000 Hz = 2,048,000 ticks ≈ 85.33 ms).
const HDA_PCM_BUF_WALCLK_TICKS: u32 = 2_048_000;

// 64 KiB DMA pool offsets (128-byte aligned per Intel HDA spec §3.3.18 / §3.6.3).
const OFF_CORB: usize = 0x0000; // 256 * 4B = 1 KiB
const OFF_RIRB: usize = 0x1000; // 256 * 8B = 2 KiB
const OFF_BDL_OUT: usize = 0x2000; // 4 * 16B = 64B (128B aligned)
const OFF_BDL_IN: usize = 0x2100; // 4 * 16B = 64B (128B aligned)
const OFF_PCM_OUT: usize = 0x4000; // 16 KiB cyclic output PCM ring (0x4000..0x7FFF)
const OFF_PCM_IN: usize = 0x8000; // 16 KiB cyclic input PCM ring (0x8000..0xBFFF)

const CORB_ENTRIES: usize = 256;
const RIRB_ENTRIES: usize = 256;

/// Output stream tag (`1..=15`) assigned to `OSD0` and DAC widget.
const OUT_STREAM_TAG: u8 = 1;
/// Input stream tag (`1..=15`) assigned to `ISD0` and ADC widget.
const IN_STREAM_TAG: u8 = 2;

const RESET_POLL_SPINS: usize = 2_000_000;
const VERB_POLL_SPINS: usize = 500_000;
const YIELD_EVERY: usize = 4096;

// ============================================================================
// Intel HDA MMIO Register Offsets (BAR0)
// ============================================================================

const REG_GCAP: usize = 0x00; // u16 Global Capabilities
const REG_VMIN: usize = 0x02; // u8 Minor Version
const REG_VMAJ: usize = 0x03; // u8 Major Version
const REG_GCTL: usize = 0x08; // u32 Global Control
const REG_WAKEEN: usize = 0x0C; // u16 Wake Enable
const REG_STATESTS: usize = 0x0E; // u16 State Change Status
const REG_INTCTL: usize = 0x20; // u32 Interrupt Control
const REG_INTSTS: usize = 0x24; // u32 Interrupt Status
const REG_WALCLK: usize = 0x30; // u32 Wall Clock Counter
const REG_CORBLBASE: usize = 0x40; // u32 CORB Lower Base
const REG_CORBUBASE: usize = 0x44; // u32 CORB Upper Base
const REG_CORBWP: usize = 0x48; // u16 CORB Write Pointer
const REG_CORBRP: usize = 0x4A; // u16 CORB Read Pointer
const REG_CORBCTL: usize = 0x4C; // u8 CORB Control
const REG_CORBSTS: usize = 0x4D; // u8 CORB Status
const REG_CORBSIZE: usize = 0x4E; // u8 CORB Size
const REG_RIRBLBASE: usize = 0x50; // u32 RIRB Lower Base
const REG_RIRBUBASE: usize = 0x54; // u32 RIRB Upper Base
const REG_RIRBWP: usize = 0x58; // u16 RIRB Write Pointer
const REG_RINTCNT: usize = 0x5A; // u16 Response Interrupt Count
const REG_RIRBCTL: usize = 0x5C; // u8 RIRB Control
const REG_RIRBSTS: usize = 0x5D; // u8 RIRB Status
const REG_RIRBSIZE: usize = 0x5E; // u8 RIRB Size
const REG_DPLBASE: usize = 0x70; // u32 DMA Position Lower Base
const REG_DPUBASE: usize = 0x74; // u32 DMA Position Upper Base

// Stream Descriptor registers: base = 0x80 + stream_idx * 0x20
const SD_BASE: usize = 0x80;
const SD_STRIDE: usize = 0x20;
const SD_CTL: usize = 0x00; // 24-bit control (accessed as u32 low 24 bits / u8+u16)
const SD_STS: usize = 0x03; // u8 status
const SD_LPIB: usize = 0x04; // u32 Link Position in Current Buffer
const SD_CBL: usize = 0x08; // u32 Cyclic Buffer Length
const SD_LVI: usize = 0x0C; // u16 Last Valid Index
const SD_FMT: usize = 0x12; // u16 Stream Format
const SD_BDPL: usize = 0x18; // u32 BDL Pointer Lower
const SD_BDPU: usize = 0x1C; // u32 BDL Pointer Upper

// GCTL bits
const GCTL_CRST: u32 = 1 << 0;
const GCTL_UNSOL: u32 = 1 << 8;

// CORB / RIRB control bits
const CORBRP_RST: u16 = 1 << 15;
const CORBCTL_RUN: u8 = 1 << 1;
const RIRBWP_RST: u16 = 1 << 15;
const RIRBCTL_DMAEN: u8 = 1 << 1;

// Stream Descriptor Control bits (in 24-bit SD_CTL)
const SD_CTL_SRST: u32 = 1 << 0;
const SD_CTL_RUN: u32 = 1 << 1;
const SD_CTL_IOCE: u32 = 1 << 2;
const SD_CTL_STRIPE_SHIFT: u32 = 16;
const SD_CTL_STRM_SHIFT: u32 = 20;
const SD_STS_CLEAR_ALL: u8 = 0x1C; // BCIS | FIFOE | DESE

// HDA Codec Verbs (Intel HDA 1.0a §7.3.3)
const VERB_GET_PARAM: u32 = 0xF00;
const VERB_GET_CONN_LIST_ENTRY: u32 = 0xF02;
const VERB_SET_STREAM_FORMAT: u32 = 0x200;
const VERB_SET_AMP_GAIN_MUTE: u32 = 0x300;
const VERB_SET_POWER_STATE: u32 = 0x705;
const VERB_SET_CHANNEL_STREAMID: u32 = 0x706;
const VERB_SET_PIN_WIDGET_CTRL: u32 = 0x707;
const VERB_SET_EAPD_BTLENABLE: u32 = 0x70C;
const VERB_GET_CONFIG_DEFAULT: u32 = 0xF1C;

// Codec Parameter IDs
const PARAM_VENDOR_ID: u32 = 0x00;
const PARAM_SUB_NODE_COUNT: u32 = 0x04;
const PARAM_FN_GROUP_TYPE: u32 = 0x05;
const PARAM_AUDIO_WIDGET_CAP: u32 = 0x09;
const PARAM_PIN_CAP: u32 = 0x0C;

// Audio Widget Types (AWC bits 23:20)
const WIDGET_AUDIO_OUT: u8 = 0x0; // DAC
const WIDGET_AUDIO_IN: u8 = 0x1; // ADC
const WIDGET_AUDIO_MIXER: u8 = 0x2;
const WIDGET_AUDIO_SELECTOR: u8 = 0x3;
const WIDGET_PIN_COMPLEX: u8 = 0x4;

/// 16-byte Intel HDA Buffer Descriptor List entry (`BDLE`, §3.6.3).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HdaBdlEntry {
    pub addr: u64,
    pub len: u32,
    pub ioc: u32,
}

const _: () = {
    assert!(size_of::<HdaBdlEntry>() == 16);
};

/// 8-byte Intel HDA RIRB response entry (§3.6.2).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct HdaRirbEntry {
    response: u32,
    response_ex: u32,
}

const _: () = {
    assert!(size_of::<HdaRirbEntry>() == 8);
};

/// Intel HDA 16-bit stream format word (`SDnFMT` & `SET_CONVERTER_FORMAT`, §3.7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HdaStreamFormat(pub u16);

impl HdaStreamFormat {
    /// 48 kHz, 16-bit signed PCM, 2 channels (stereo):
    /// `BASE=0 (48kHz) | MULT=0 (x1) | DIV=0 (/1) | BITS=001 (16-bit) | CHAN=1 (2ch)` = `0x0011`.
    pub const PCM_48KHZ_S16_STEREO: Self = Self(0x0011);

    /// Encodes `(sample_rate_hz, bits_per_sample, channels)` into an HDA format word.
    pub const fn encode(sample_rate_hz: u32, bits: u8, channels: u8) -> Option<Self> {
        let base_mult_div: u16 = match sample_rate_hz {
            48_000 => 0x0000,
            44_100 => 1 << 14,
            24_000 => 1 << 8,
            22_050 => (1 << 14) | (1 << 8),
            16_000 => 2 << 8,
            11_025 => (1 << 14) | (3 << 8),
            8_000 => 5 << 8,
            _ => return None,
        };
        let bits_code: u16 = match bits {
            8 => 0 << 4,
            16 => 1 << 4,
            20 => 2 << 4,
            24 => 3 << 4,
            32 => 4 << 4,
            _ => return None,
        };
        if channels == 0 || channels > 16 {
            return None;
        }
        Some(Self(base_mult_div | bits_code | ((channels - 1) as u16)))
    }
}

/// Discovered HDA codec and widget routing summary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HdaCodecInfo {
    pub codec_addr: u8,
    pub vendor_id: u32,
    pub afg_nid: u8,
    pub dac_nid: Option<u8>,
    pub out_pin_nid: Option<u8>,
    pub adc_nid: Option<u8>,
    pub in_pin_nid: Option<u8>,
}

/// Encodes a 32-bit Intel HDA CORB verb command (§7.3.1).
#[inline]
pub const fn encode_hda_verb(cad: u8, nid: u8, verb: u32, payload: u32) -> u32 {
    let base = ((cad as u32 & 0x0F) << 28) | ((nid as u32) << 20);
    if matches!(
        verb,
        0x200 | 0x300 | 0x400 | 0x500 | 0xA00 | 0xB00 | 0xC00 | 0xD00
    ) {
        // 4-bit verb (0x200 / 0x300 / 0xA00 / 0xB00, etc.) + 16-bit payload
        base | ((verb & 0xF00) << 8) | (payload & 0xFFFF)
    } else {
        // 12-bit verb + 8-bit payload
        base | ((verb & 0xFFF) << 8) | (payload & 0xFF)
    }
}

/// Active Intel HDA PCIe controller driver backed by BAR0 MMIO and an isolated IOMMU DMA pool.
pub struct HdaController {
    pci_dev_idx: u32,
    pci_vendor_device: u32,
    iommu_cap: CapId,
    iommu_kind: u32,
    bar0: MmioRegion,
    dma_va: *mut u8,
    dma_iova: u64,
    iss: usize,
    oss: usize,
    corb_wp: u16,
    rirb_rp: u16,
    corb_mask: usize,
    rirb_mask: usize,
    codec: HdaCodecInfo,
    out_running: bool,
    in_running: bool,
    out_write_pos: usize,
    out_last_lpib: usize,
    out_last_walclk: u32,
    out_buffered: usize,
    in_read_pos: usize,
}

impl HdaController {
    /// Counts PCIe Intel HDA controllers (`class 0x04, subclass 0x03`) in PCI slots `0..32`.
    pub fn count_hda_devices(sys: &mut SystemRing, next_ud: &mut u64) -> usize {
        count_pci_devices(sys, next_ud, |dev| {
            is_hda_pci_class(dev.base_class, dev.sub_class)
        })
    }

    /// Probes the first Intel HDA PCIe controller (`class 0x04, subclass 0x03`), maps BAR0
    /// to `bar_map_va`, attaches a native hardware `IommuDomain`, maps `HDA_DMA_LEN` bytes
    /// (`dma_user_va` -> `dma_iova`), resets the controller, discovers the codec, and configures
    /// full-duplex 48 kHz stereo S16LE output (`OSD0`) and input (`ISD0`) BDL streams.
    pub fn probe_and_init(
        sys: &mut SystemRing,
        next_ud: &mut u64,
        bar_map_va: u64,
        dma_user_va: u64,
        dma_iova: u64,
    ) -> Result<Self, i64> {
        let dev = find_pci_device(sys, next_ud, 0, |d| {
            is_hda_pci_class(d.base_class, d.sub_class)
        })?;
        let pci_dev_idx = dev.dev_idx as u32;
        let pci_vendor_device = dev.packed_vendor_device();

        // 1. Map BAR0 (HDA MMIO registers, 16 KiB) with Device-nGnRnE / UC attributes.
        let bar0 = map_pci_bar(sys, next_ud, dev.dev_idx, 0, bar_map_va)?;

        // 2. Create hardware IOMMU domain and attach this PCIe device.
        let (iommu_cap, iommu_kind) = create_iommu_domain(sys, next_ud, dev.dev_idx, false)?;

        // 3. Zero the 64 KiB DMA pool (also faults in all demand-zero pages) and IOMMU-map it.
        unsafe {
            ptr::write_bytes(dma_user_va as *mut u8, 0, HDA_DMA_LEN as usize);
        }
        if let Err(err) =
            iommu_map_range(sys, next_ud, iommu_cap, dma_user_va, dma_iova, HDA_DMA_LEN)
        {
            close_cap_best_effort(sys, next_ud, iommu_cap);
            return Err(err);
        }

        let mut ctrl = Self {
            pci_dev_idx,
            pci_vendor_device,
            iommu_cap,
            iommu_kind,
            bar0,
            dma_va: dma_user_va as *mut u8,
            dma_iova,
            iss: 0,
            oss: 0,
            corb_wp: 0,
            rirb_rp: 0,
            corb_mask: CORB_ENTRIES - 1,
            rirb_mask: RIRB_ENTRIES - 1,
            codec: HdaCodecInfo::default(),
            out_running: false,
            in_running: false,
            out_write_pos: 0,
            out_last_lpib: 0,
            out_last_walclk: 0,
            out_buffered: 0,
            in_read_pos: 0,
        };

        if let Err(e) = ctrl.init_hardware() {
            ctrl.teardown_iommu(sys, next_ud);
            return Err(e);
        }

        Ok(ctrl)
    }

    #[inline]
    fn mmio_read8(&self, off: usize) -> u8 {
        unsafe { self.bar0.read8(off) }
    }
    #[inline]
    fn mmio_write8(&self, off: usize, val: u8) {
        unsafe { self.bar0.write8(off, val) }
    }
    #[inline]
    fn mmio_read16(&self, off: usize) -> u16 {
        unsafe { self.bar0.read16(off) }
    }
    #[inline]
    fn mmio_write16(&self, off: usize, val: u16) {
        unsafe { self.bar0.write16(off, val) }
    }
    #[inline]
    fn mmio_read32(&self, off: usize) -> u32 {
        unsafe { self.bar0.read32(off) }
    }
    #[inline]
    fn mmio_write32(&self, off: usize, val: u32) {
        unsafe { self.bar0.write32(off, val) }
    }

    #[inline]
    fn sd_offset(&self, stream_idx: usize) -> usize {
        SD_BASE + stream_idx * SD_STRIDE
    }

    #[inline]
    fn out_sd_idx(&self) -> usize {
        self.iss // Output streams immediately follow `iss` input streams (Intel HDA §3.3.2)
    }

    #[inline]
    fn in_sd_idx(&self) -> usize {
        0 // Input stream 0 is always at index 0 when `iss > 0`
    }

    /// Executes full Intel HDA controller reset, CORB/RIRB setup, codec discovery, and
    /// full-duplex 48 kHz stereo S16LE stream setup.
    fn init_hardware(&mut self) -> Result<(), i64> {
        let gcap = self.mmio_read16(REG_GCAP);
        self.iss = ((gcap >> 8) & 0x0F) as usize;
        self.oss = ((gcap >> 12) & 0x0F) as usize;
        if self.oss == 0 {
            return Err(errno::ERR_INVAL);
        }

        // Disable interrupts (polled service loop) and clear stale status.
        self.mmio_write32(REG_INTCTL, 0);
        self.mmio_write16(REG_WAKEEN, 0);

        // 1. Assert Controller Reset (`GCTL.CRST = 0`), then de-assert (`GCTL.CRST = 1`).
        let gctl = self.mmio_read32(REG_GCTL);
        self.mmio_write32(REG_GCTL, gctl & !GCTL_CRST);
        let mut reset_entered = false;
        for spin in 0..RESET_POLL_SPINS {
            if (self.mmio_read32(REG_GCTL) & GCTL_CRST) == 0 {
                reset_entered = true;
                break;
            }
            if (spin + 1) % YIELD_EVERY == 0 {
                let _ = ring_enter(enter_flags::YIELD, 0, 0);
            } else {
                spin_loop();
            }
        }
        if !reset_entered {
            return Err(errno::ERR_TIMEOUT);
        }

        self.mmio_write32(REG_GCTL, GCTL_CRST | GCTL_UNSOL);
        let mut reset_exited = false;
        for spin in 0..RESET_POLL_SPINS {
            if (self.mmio_read32(REG_GCTL) & GCTL_CRST) != 0 {
                reset_exited = true;
                break;
            }
            if (spin + 1) % YIELD_EVERY == 0 {
                let _ = ring_enter(enter_flags::YIELD, 0, 0);
            } else {
                spin_loop();
            }
        }
        if !reset_exited {
            return Err(errno::ERR_TIMEOUT);
        }

        // Give attached codecs time to enumerate into STATESTS (spec requires >= 521 us).
        let mut statests = 0u16;
        for spin in 0..50_000 {
            statests = self.mmio_read16(REG_STATESTS) & 0x7FFF;
            if statests != 0 {
                break;
            }
            if (spin + 1) % 256 == 0 {
                let _ = ring_enter(enter_flags::YIELD, 0, 0);
            } else {
                spin_loop();
            }
        }

        // Disable DMA Position-in-Buffer writeback (we read SDnLPIB directly).
        self.mmio_write32(REG_DPLBASE, 0);
        self.mmio_write32(REG_DPUBASE, 0);

        // 2. Configure CORB and RIRB rings in our IOMMU DMA pool.
        self.init_corb_rirb()?;

        // 3. Discover first responding codec and configure DAC (output) & ADC (input) paths.
        let cad = if statests != 0 {
            statests.trailing_zeros() as u8
        } else {
            0
        };
        self.codec = self.configure_codec(cad)?;

        // 4. Populate cyclic 4-period (16 KiB) BDL tables for output (`OSD0`) and input (`ISD0`).
        self.setup_bdl(OFF_BDL_OUT, OFF_PCM_OUT);
        self.setup_stream(
            self.out_sd_idx(),
            OUT_STREAM_TAG,
            OFF_BDL_OUT,
            HdaStreamFormat::PCM_48KHZ_S16_STEREO,
        )?;
        self.out_write_pos = 0;

        if self.iss > 0 {
            self.setup_bdl(OFF_BDL_IN, OFF_PCM_IN);
            self.setup_stream(
                self.in_sd_idx(),
                IN_STREAM_TAG,
                OFF_BDL_IN,
                HdaStreamFormat::PCM_48KHZ_S16_STEREO,
            )?;
            self.in_read_pos = 0;
        }

        Ok(())
    }

    fn init_corb_rirb(&mut self) -> Result<(), i64> {
        // Stop CORB & RIRB DMA before reconfiguring.
        self.mmio_write8(REG_CORBCTL, 0);
        self.mmio_write8(REG_RIRBCTL, 0);
        for _ in 0..10_000 {
            if (self.mmio_read8(REG_CORBCTL) & CORBCTL_RUN) == 0
                && (self.mmio_read8(REG_RIRBCTL) & RIRBCTL_DMAEN) == 0
            {
                break;
            }
            spin_loop();
        }

        // Select largest supported CORB size (prefer 256 entries, code 0b10).
        let corb_cap = self.mmio_read8(REG_CORBSIZE);
        let (corb_sz_code, corb_entries) = if (corb_cap & (1 << 6)) != 0 {
            (0x02u8, 256usize)
        } else if (corb_cap & (1 << 5)) != 0 {
            (0x01u8, 16usize)
        } else {
            (0x00u8, 2usize)
        };
        self.corb_mask = corb_entries - 1;
        self.mmio_write8(REG_CORBSIZE, (corb_cap & 0xFC) | corb_sz_code);

        let corb_iova = self.dma_iova + (OFF_CORB as u64);
        self.mmio_write32(REG_CORBLBASE, corb_iova as u32);
        self.mmio_write32(REG_CORBUBASE, (corb_iova >> 32) as u32);

        // Reset CORB Read Pointer per spec §3.3.21.
        self.mmio_write16(REG_CORBRP, CORBRP_RST);
        for _ in 0..100_000 {
            if (self.mmio_read16(REG_CORBRP) & CORBRP_RST) != 0 {
                break;
            }
            spin_loop();
        }
        self.mmio_write16(REG_CORBRP, 0);
        for _ in 0..100_000 {
            if (self.mmio_read16(REG_CORBRP) & CORBRP_RST) == 0 {
                break;
            }
            spin_loop();
        }
        self.mmio_write16(REG_CORBWP, 0);
        self.corb_wp = 0;

        // Select largest supported RIRB size (prefer 256 entries, code 0b10).
        let rirb_cap = self.mmio_read8(REG_RIRBSIZE);
        let (rirb_sz_code, rirb_entries) = if (rirb_cap & (1 << 6)) != 0 {
            (0x02u8, 256usize)
        } else if (rirb_cap & (1 << 5)) != 0 {
            (0x01u8, 16usize)
        } else {
            (0x00u8, 2usize)
        };
        self.rirb_mask = rirb_entries - 1;
        self.mmio_write8(REG_RIRBSIZE, (rirb_cap & 0xFC) | rirb_sz_code);

        let rirb_iova = self.dma_iova + (OFF_RIRB as u64);
        self.mmio_write32(REG_RIRBLBASE, rirb_iova as u32);
        self.mmio_write32(REG_RIRBUBASE, (rirb_iova >> 32) as u32);
        self.mmio_write16(REG_RIRBWP, RIRBWP_RST);
        self.mmio_write16(REG_RINTCNT, 0xFF);
        self.rirb_rp = 0;

        self.mmio_write8(REG_CORBSTS, 0x01);
        self.mmio_write8(REG_RIRBSTS, 0x05);
        dma_mb();

        // Start CORB & RIRB DMA engines.
        self.mmio_write8(REG_CORBCTL, CORBCTL_RUN);
        self.mmio_write8(REG_RIRBCTL, RIRBCTL_DMAEN);
        dma_mb();
        Ok(())
    }

    /// Sends one 32-bit HDA verb over CORB and waits for the matching RIRB response.
    fn send_verb(&mut self, cad: u8, nid: u8, verb: u32, payload: u32) -> Result<u32, i64> {
        let cmd = encode_hda_verb(cad, nid, verb, payload);
        let next_wp = ((self.corb_wp as usize) + 1) & self.corb_mask;
        unsafe {
            let corb = self.dma_va.add(OFF_CORB) as *mut u32;
            ptr::write_volatile(corb.add(next_wp), cmd);
        }
        dma_wmb();
        self.corb_wp = next_wp as u16;
        self.mmio_write16(REG_CORBWP, self.corb_wp);
        dma_mb();

        for spin in 0..VERB_POLL_SPINS {
            let wp = (self.mmio_read16(REG_RIRBWP) as usize) & self.rirb_mask;
            if wp != (self.rirb_rp as usize) {
                dma_rmb();
                while (self.rirb_rp as usize) != wp {
                    let next_rp = ((self.rirb_rp as usize) + 1) & self.rirb_mask;
                    self.rirb_rp = next_rp as u16;
                    let entry = unsafe {
                        let rirb = self.dma_va.add(OFF_RIRB) as *const HdaRirbEntry;
                        ptr::read_volatile(rirb.add(next_rp))
                    };
                    // Acknowledge RIRB response interrupt/overrun flags so controllers that
                    // throttle CORB on RINTCNT resume immediately.
                    self.mmio_write8(REG_RIRBSTS, 0x05);
                    // Skip unsolicited responses (bit 4 of response_ex).
                    if (entry.response_ex & (1 << 4)) == 0 {
                        return Ok(entry.response);
                    }
                }
            }
            if (spin + 1) % YIELD_EVERY == 0 {
                let _ = ring_enter(enter_flags::YIELD, 0, 0);
            } else {
                spin_loop();
            }
        }
        Err(errno::ERR_TIMEOUT)
    }

    fn configure_codec(&mut self, cad: u8) -> Result<HdaCodecInfo, i64> {
        let vendor_id = self.send_verb(cad, 0, VERB_GET_PARAM, PARAM_VENDOR_ID)?;
        let root_nodes = self.send_verb(cad, 0, VERB_GET_PARAM, PARAM_SUB_NODE_COUNT)?;
        let fg_start = ((root_nodes >> 16) & 0xFF) as u8;
        let fg_count = (root_nodes & 0xFF) as u8;

        // Locate Audio Function Group (AFG, type 0x01).
        let mut afg_nid = 1u8;
        for i in 0..fg_count {
            let nid = fg_start.wrapping_add(i);
            let fg_type = self
                .send_verb(cad, nid, VERB_GET_PARAM, PARAM_FN_GROUP_TYPE)
                .unwrap_or(0)
                & 0xFF;
            if fg_type == 0x01 {
                afg_nid = nid;
                break;
            }
        }

        // Power up AFG to D0.
        let _ = self.send_verb(cad, afg_nid, VERB_SET_POWER_STATE, 0x00);

        let afg_nodes = self.send_verb(cad, afg_nid, VERB_GET_PARAM, PARAM_SUB_NODE_COUNT)?;
        let w_start = ((afg_nodes >> 16) & 0xFF) as u8;
        let w_count = (afg_nodes & 0xFF) as u8;

        let mut dac_nid: Option<u8> = None;
        let mut out_pin_nid: Option<u8> = None;
        let mut adc_nid: Option<u8> = None;
        let mut in_pin_nid: Option<u8> = None;

        for i in 0..w_count {
            let nid = w_start.wrapping_add(i);
            let awc = self
                .send_verb(cad, nid, VERB_GET_PARAM, PARAM_AUDIO_WIDGET_CAP)
                .unwrap_or(0);
            let wtype = ((awc >> 20) & 0x0F) as u8;

            // Power up widget to D0 if power-controlled.
            if (awc & (1 << 10)) != 0 {
                let _ = self.send_verb(cad, nid, VERB_SET_POWER_STATE, 0x00);
            }

            match wtype {
                WIDGET_AUDIO_OUT if dac_nid.is_none() => {
                    dac_nid = Some(nid);
                }
                WIDGET_AUDIO_IN if adc_nid.is_none() => {
                    adc_nid = Some(nid);
                }
                WIDGET_PIN_COMPLEX => {
                    let pin_cap = self
                        .send_verb(cad, nid, VERB_GET_PARAM, PARAM_PIN_CAP)
                        .unwrap_or(0);
                    let cfg_def = self
                        .send_verb(cad, nid, VERB_GET_CONFIG_DEFAULT, 0)
                        .unwrap_or(0);
                    let port_conn = (cfg_def >> 30) & 0x03;
                    if port_conn == 0x01 {
                        continue; // No physical connection.
                    }
                    let def_dev = ((cfg_def >> 20) & 0x0F) as u8;
                    let supports_out = (pin_cap & (1 << 4)) != 0;
                    let supports_in = (pin_cap & (1 << 5)) != 0;
                    // Output devices: 0x0 Line Out, 0x1 Speaker, 0x2 HP Out
                    if supports_out && out_pin_nid.is_none() && def_dev <= 0x02 {
                        out_pin_nid = Some(nid);
                    }
                    // Input devices: 0x8 Line In, 0xA Mic In
                    if supports_in
                        && in_pin_nid.is_none()
                        && matches!(def_dev, 0x08 | 0x09 | 0x0A)
                    {
                        in_pin_nid = Some(nid);
                    }
                }
                WIDGET_AUDIO_MIXER | WIDGET_AUDIO_SELECTOR => {
                    // Unmute intermediate mixer/selector amp at 0 dB.
                    let _ = self.send_verb(cad, nid, VERB_SET_AMP_GAIN_MUTE, 0xB07F);
                }
                _ => {}
            }
        }

        // Configure Playback DAC (`OUT_STREAM_TAG = 1`, channel 0, 48 kHz stereo S16LE).
        if let Some(dac) = dac_nid {
            let _ = self.send_verb(
                cad,
                dac,
                VERB_SET_STREAM_FORMAT,
                HdaStreamFormat::PCM_48KHZ_S16_STEREO.0 as u32,
            );
            let _ = self.send_verb(
                cad,
                dac,
                VERB_SET_CHANNEL_STREAMID,
                ((OUT_STREAM_TAG as u32) << 4) | 0,
            );
            // Set Output Amp Left+Right unmuted at 0x7F (clamped to max by codec).
            let _ = self.send_verb(cad, dac, VERB_SET_AMP_GAIN_MUTE, 0xB07F);
        }
        if let Some(pin) = out_pin_nid {
            // Enable Output (bit 6 = OUT_EN, bit 7 = HP_EN) and EAPD (bit 1).
            let _ = self.send_verb(cad, pin, VERB_SET_PIN_WIDGET_CTRL, 0xC0);
            let _ = self.send_verb(cad, pin, VERB_SET_EAPD_BTLENABLE, 0x02);
            let _ = self.send_verb(cad, pin, VERB_SET_AMP_GAIN_MUTE, 0xB07F);
            // Inspect connection list for sanity (first entry).
            let _ = self.send_verb(cad, pin, VERB_GET_CONN_LIST_ENTRY, 0);
        }

        // Configure Capture ADC (`IN_STREAM_TAG = 2`, channel 0, 48 kHz stereo S16LE).
        if let Some(adc) = adc_nid {
            let _ = self.send_verb(
                cad,
                adc,
                VERB_SET_STREAM_FORMAT,
                HdaStreamFormat::PCM_48KHZ_S16_STEREO.0 as u32,
            );
            let _ = self.send_verb(
                cad,
                adc,
                VERB_SET_CHANNEL_STREAMID,
                ((IN_STREAM_TAG as u32) << 4) | 0,
            );
            // Set Input Amp Left+Right unmuted at 0x7F.
            let _ = self.send_verb(cad, adc, VERB_SET_AMP_GAIN_MUTE, 0x707F);
        }
        if let Some(pin) = in_pin_nid {
            // Enable Input (bit 5 = IN_EN).
            let _ = self.send_verb(cad, pin, VERB_SET_PIN_WIDGET_CTRL, 0x20);
            let _ = self.send_verb(cad, pin, VERB_SET_AMP_GAIN_MUTE, 0x707F);
        }

        Ok(HdaCodecInfo {
            codec_addr: cad,
            vendor_id,
            afg_nid,
            dac_nid,
            out_pin_nid,
            adc_nid,
            in_pin_nid,
        })
    }

    fn setup_bdl(&mut self, bdl_off: usize, pcm_off: usize) {
        unsafe {
            let bdl = self.dma_va.add(bdl_off) as *mut HdaBdlEntry;
            for i in 0..HDA_PCM_PERIODS {
                let entry = HdaBdlEntry {
                    addr: self.dma_iova + ((pcm_off + i * HDA_PCM_PERIOD_BYTES) as u64),
                    len: HDA_PCM_PERIOD_BYTES as u32,
                    ioc: 0,
                };
                ptr::write_volatile(bdl.add(i), entry);
            }
        }
        dma_wmb();
    }

    fn setup_stream(
        &mut self,
        sd_idx: usize,
        stream_tag: u8,
        bdl_off: usize,
        fmt: HdaStreamFormat,
    ) -> Result<(), i64> {
        let base = self.sd_offset(sd_idx);

        // 1. Stop stream and assert Stream Reset (`SRST = 1`).
        self.mmio_write32(base + SD_CTL, 0);
        for _ in 0..100_000 {
            if (self.mmio_read32(base + SD_CTL) & SD_CTL_RUN) == 0 {
                break;
            }
            spin_loop();
        }
        self.mmio_write32(base + SD_CTL, SD_CTL_SRST);
        for _ in 0..100_000 {
            if (self.mmio_read32(base + SD_CTL) & SD_CTL_SRST) != 0 {
                break;
            }
            spin_loop();
        }
        self.mmio_write32(base + SD_CTL, 0);
        for _ in 0..100_000 {
            if (self.mmio_read32(base + SD_CTL) & SD_CTL_SRST) == 0 {
                break;
            }
            spin_loop();
        }

        // 2. Clear sticky status flags, program CBL, LVI, FMT, and 64-bit BDL base IOVA.
        self.mmio_write8(base + SD_STS, SD_STS_CLEAR_ALL);
        self.mmio_write32(base + SD_CBL, HDA_PCM_BUF_BYTES as u32);
        self.mmio_write16(base + SD_LVI, (HDA_PCM_PERIODS - 1) as u16);
        self.mmio_write16(base + SD_FMT, fmt.0);

        let bdl_iova = self.dma_iova + (bdl_off as u64);
        self.mmio_write32(base + SD_BDPL, bdl_iova as u32);
        self.mmio_write32(base + SD_BDPU, (bdl_iova >> 32) as u32);

        // 3. Program stream tag (leave RUN = 0 until playback/capture starts).
        let ctl = ((stream_tag as u32 & 0x0F) << SD_CTL_STRM_SHIFT) | (0 << SD_CTL_STRIPE_SHIFT);
        self.mmio_write32(base + SD_CTL, ctl);
        dma_mb();
        Ok(())
    }

    /// Starts the hardware output DMA stream (`OSD0`) if not already running.
    pub fn start_output(&mut self) {
        if self.out_running {
            return;
        }
        let base = self.sd_offset(self.out_sd_idx());
        self.mmio_write8(base + SD_STS, SD_STS_CLEAR_ALL);
        let ctl = ((OUT_STREAM_TAG as u32) << SD_CTL_STRM_SHIFT) | SD_CTL_RUN | SD_CTL_IOCE;
        dma_wmb();
        self.mmio_write32(base + SD_CTL, ctl);
        dma_mb();
        self.out_last_walclk = self.wall_clock();
        self.out_running = true;
    }

    /// Stops the hardware output DMA stream (`OSD0`), waits for hardware quiescence, zeroes
    /// the DMA output ring, and resynchronizes the software write cursor to the frame-aligned
    /// hardware `LPIB`.
    pub fn stop_output(&mut self) {
        if !self.out_running {
            return;
        }
        let base = self.sd_offset(self.out_sd_idx());
        let ctl = (OUT_STREAM_TAG as u32) << SD_CTL_STRM_SHIFT;
        self.mmio_write32(base + SD_CTL, ctl);
        for _ in 0..100_000 {
            if (self.mmio_read32(base + SD_CTL) & SD_CTL_RUN) == 0 {
                break;
            }
            spin_loop();
        }
        dma_mb();
        unsafe {
            ptr::write_bytes(self.dma_va.add(OFF_PCM_OUT), 0, HDA_PCM_BUF_BYTES);
        }
        dma_wmb();
        self.out_running = false;
        let lpib = ((self.output_lpib() as usize) % HDA_PCM_BUF_BYTES) & !3;
        self.out_write_pos = lpib;
        self.out_last_lpib = lpib;
        self.out_last_walclk = self.wall_clock();
        self.out_buffered = 0;
    }

    /// Synchronizes `out_write_pos` / `out_last_lpib` to the current frame-aligned hardware
    /// `LPIB` while output DMA is stopped and zeroes the DMA ring so pre-filled PCM starts
    /// cleanly at `LPIB`.
    #[inline]
    pub fn sync_output_write_pos(&mut self) {
        if !self.out_running {
            unsafe {
                ptr::write_bytes(self.dma_va.add(OFF_PCM_OUT), 0, HDA_PCM_BUF_BYTES);
            }
            dma_wmb();
            let lpib = ((self.output_lpib() as usize) % HDA_PCM_BUF_BYTES) & !3;
            self.out_write_pos = lpib;
            self.out_last_lpib = lpib;
            self.out_last_walclk = self.wall_clock();
            self.out_buffered = 0;
        }
    }

    /// Advances the software playback tracker to the latest frame-aligned hardware `LPIB`,
    /// zeroes the already-played `[out_last_lpib .. lpib)` window in the DMA ring so stalled
    /// hosts can never loop stale audio, detects >= 1 full-ring wall-clock wrap stalls, and
    /// recovers cleanly from underruns (`consumed >= out_buffered`).
    ///
    /// Returns the number of bytes consumed by hardware DMA since the previous call.
    pub fn advance_output_lpib(&mut self) -> usize {
        if !self.out_running {
            return 0;
        }
        let now_walclk = self.wall_clock();
        let elapsed_walclk = now_walclk.wrapping_sub(self.out_last_walclk);
        self.out_last_walclk = now_walclk;

        let lpib = ((self.output_lpib() as usize) % HDA_PCM_BUF_BYTES) & !3;
        if elapsed_walclk >= HDA_PCM_BUF_WALCLK_TICKS {
            // Delay exceeded one full cyclic ring (>= 85.33 ms): modular LPIB delta aliases
            // across wraps, so zero the entire ring and resync cleanly to `lpib`.
            unsafe {
                ptr::write_bytes(self.dma_va.add(OFF_PCM_OUT), 0, HDA_PCM_BUF_BYTES);
            }
            dma_wmb();
            let prev_buffered = self.out_buffered;
            self.out_last_lpib = lpib;
            self.out_write_pos = lpib;
            self.out_buffered = 0;
            return prev_buffered.max(HDA_PCM_BUF_BYTES);
        }

        let consumed = (lpib + HDA_PCM_BUF_BYTES - self.out_last_lpib) % HDA_PCM_BUF_BYTES;
        if consumed > 0 {
            let first = consumed.min(HDA_PCM_BUF_BYTES - self.out_last_lpib);
            let second = consumed - first;
            unsafe {
                let base = self.dma_va.add(OFF_PCM_OUT);
                ptr::write_bytes(base.add(self.out_last_lpib), 0, first);
                if second > 0 {
                    ptr::write_bytes(base, 0, second);
                }
            }
            dma_wmb();
            self.out_last_lpib = lpib;
            if consumed >= self.out_buffered {
                // Hardware DMA caught up to or passed `out_write_pos` (underrun, e.g. host
                // audio stall / window switch): reset buffered count and resync write cursor.
                self.out_buffered = 0;
                self.out_write_pos = lpib;
            } else {
                self.out_buffered -= consumed;
            }
        }
        consumed
    }

    /// Starts the hardware input (capture) DMA stream (`ISD0`) if supported and not running.
    pub fn start_input(&mut self) -> Result<(), i64> {
        if self.iss == 0 {
            return Err(errno::ERR_NOSYS);
        }
        if self.in_running {
            return Ok(());
        }
        let base = self.sd_offset(self.in_sd_idx());
        self.mmio_write8(base + SD_STS, SD_STS_CLEAR_ALL);
        self.in_read_pos = ((self.mmio_read32(base + SD_LPIB) as usize) % HDA_PCM_BUF_BYTES) & !3;
        let ctl = ((IN_STREAM_TAG as u32) << SD_CTL_STRM_SHIFT) | SD_CTL_RUN | SD_CTL_IOCE;
        dma_wmb();
        self.mmio_write32(base + SD_CTL, ctl);
        dma_mb();
        self.in_running = true;
        Ok(())
    }

    /// Stops the hardware input DMA stream (`ISD0`) and waits for hardware quiescence.
    pub fn stop_input(&mut self) {
        if !self.in_running || self.iss == 0 {
            return;
        }
        let base = self.sd_offset(self.in_sd_idx());
        let ctl = (IN_STREAM_TAG as u32) << SD_CTL_STRM_SHIFT;
        self.mmio_write32(base + SD_CTL, ctl);
        for _ in 0..100_000 {
            if (self.mmio_read32(base + SD_CTL) & SD_CTL_RUN) == 0 {
                break;
            }
            spin_loop();
        }
        dma_mb();
        self.in_running = false;
    }

    /// Reads the current hardware Link Position in Buffer (`SDnLPIB`) for output stream `OSD0`.
    #[inline]
    pub fn output_lpib(&self) -> u32 {
        self.mmio_read32(self.sd_offset(self.out_sd_idx()) + SD_LPIB)
    }

    /// Reads the current hardware Link Position in Buffer (`SDnLPIB`) for input stream `ISD0`.
    #[inline]
    pub fn input_lpib(&self) -> u32 {
        if self.iss == 0 {
            0
        } else {
            self.mmio_read32(self.sd_offset(self.in_sd_idx()) + SD_LPIB)
        }
    }

    /// Reads the HDA Wall Clock Counter (`WALCLK`, 24 MHz nominal).
    #[inline]
    pub fn wall_clock(&self) -> u32 {
        self.mmio_read32(REG_WALCLK)
    }

    /// Returns how many bytes of PCM are currently queued in the cyclic output DMA buffer
    /// ahead of the hardware `LPIB` cursor (explicitly tracked to avoid modular wraparound
    /// misclassifying underruns as full buffers).
    #[inline]
    pub fn output_buffered_bytes(&self) -> usize {
        self.out_buffered & !3
    }

    /// Returns how many bytes of writable headroom exist in the cyclic output DMA buffer
    /// ahead of the hardware `LPIB` cursor (keeping a 1-frame safety guard).
    pub fn output_writable_bytes(&self) -> usize {
        let buffered = self.output_buffered_bytes();
        HDA_PCM_BUF_BYTES.saturating_sub(buffered + 4) & !3
    }

    /// Copies interleaved 48 kHz stereo `S16LE` bytes into the cyclic output DMA ring
    /// starting at `self.out_write_pos`, wrapping cleanly around `HDA_PCM_BUF_BYTES`.
    /// Returns bytes written (always a multiple of 4 = 1 stereo S16LE frame).
    pub fn write_output_pcm(&mut self, pcm_bytes: &[u8]) -> usize {
        let len = pcm_bytes.len() & !3;
        if len == 0 {
            return 0;
        }
        let avail = self.output_writable_bytes();
        let take = len.min(avail);
        if take == 0 {
            return 0;
        }
        let first = take.min(HDA_PCM_BUF_BYTES - self.out_write_pos);
        let second = take - first;
        unsafe {
            let base = self.dma_va.add(OFF_PCM_OUT);
            ptr::copy_nonoverlapping(pcm_bytes.as_ptr(), base.add(self.out_write_pos), first);
            if second > 0 {
                ptr::copy_nonoverlapping(pcm_bytes.as_ptr().add(first), base, second);
            }
        }
        dma_wmb();
        self.out_write_pos = (self.out_write_pos + take) % HDA_PCM_BUF_BYTES;
        self.out_buffered = (self.out_buffered + take).min(HDA_PCM_BUF_BYTES);
        take
    }

    /// Reads newly DMA-written 48 kHz stereo `S16LE` capture bytes from the cyclic input ring
    /// between `self.in_read_pos` and hardware `ISD0.LPIB`.
    pub fn read_input_pcm(&mut self, dst: &mut [u8]) -> usize {
        if !self.in_running || self.iss == 0 {
            return 0;
        }
        let max_len = dst.len() & !3;
        if max_len == 0 {
            return 0;
        }
        let lpib = (self.input_lpib() as usize) % HDA_PCM_BUF_BYTES;
        // Order DMA buffer loads strictly AFTER observing the hardware `SDnLPIB` write cursor
        // so weakly-ordered CPUs (AArch64/RISC-V) never read stale pre-DMA PCM samples.
        dma_rmb();
        let avail = ((lpib + HDA_PCM_BUF_BYTES - self.in_read_pos) % HDA_PCM_BUF_BYTES) & !3;
        let take = avail.min(max_len);
        if take == 0 {
            return 0;
        }
        let first = take.min(HDA_PCM_BUF_BYTES - self.in_read_pos);
        let second = take - first;
        unsafe {
            let base = self.dma_va.add(OFF_PCM_IN);
            ptr::copy_nonoverlapping(base.add(self.in_read_pos), dst.as_mut_ptr(), first);
            if second > 0 {
                ptr::copy_nonoverlapping(base, dst.as_mut_ptr().add(first), second);
            }
        }
        self.in_read_pos = (self.in_read_pos + take) % HDA_PCM_BUF_BYTES;
        take
    }

    #[inline]
    pub const fn pci_dev_idx(&self) -> u32 {
        self.pci_dev_idx
    }
    #[inline]
    pub const fn pci_vendor_device(&self) -> u32 {
        self.pci_vendor_device
    }
    #[inline]
    pub const fn iommu_kind(&self) -> u32 {
        self.iommu_kind
    }
    #[inline]
    pub const fn codec(&self) -> HdaCodecInfo {
        self.codec
    }
    #[inline]
    pub const fn has_input(&self) -> bool {
        self.iss > 0
    }
    #[inline]
    pub const fn output_running(&self) -> bool {
        self.out_running
    }
    #[inline]
    pub const fn input_running(&self) -> bool {
        self.in_running
    }

    /// Reads the HDA controller specification version `(major, minor)`.
    pub fn version(&self) -> (u8, u8) {
        (self.mmio_read8(REG_VMAJ), self.mmio_read8(REG_VMIN))
    }

    fn teardown_iommu(&mut self, sys: &mut SystemRing, next_ud: &mut u64) {
        let _ = iommu_unmap_range(sys, next_ud, self.iommu_cap, self.dma_iova, HDA_DMA_LEN);
        close_cap_best_effort(sys, next_ud, self.iommu_cap);
    }

    /// Cleanly halts all DMA streams, stops CORB/RIRB, resets the HDA controller, waits for
    /// hardware quiescence, and unmaps the DMA pool from the hardware IOMMU domain.
    pub fn shutdown_and_unmap(mut self, sys: &mut SystemRing, next_ud: &mut u64) -> Result<(), i64> {
        self.stop_output();
        self.stop_input();
        self.mmio_write8(REG_CORBCTL, 0);
        self.mmio_write8(REG_RIRBCTL, 0);
        for _ in 0..100_000 {
            if (self.mmio_read8(REG_CORBCTL) & CORBCTL_RUN) == 0
                && (self.mmio_read8(REG_RIRBCTL) & RIRBCTL_DMAEN) == 0
            {
                break;
            }
            spin_loop();
        }
        self.mmio_write32(REG_INTCTL, 0);
        self.mmio_write32(REG_GCTL, 0);
        for spin in 0..RESET_POLL_SPINS {
            if (self.mmio_read32(REG_GCTL) & GCTL_CRST) == 0 {
                break;
            }
            if (spin + 1) % YIELD_EVERY == 0 {
                let _ = ring_enter(enter_flags::YIELD, 0, 0);
            } else {
                spin_loop();
            }
        }
        dma_mb();
        // Acknowledge any stray interrupt status before unmapping.
        let _ = self.mmio_read32(REG_INTSTS);
        self.teardown_iommu(sys, next_ud);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hda_class_and_format_encoding() {
        assert!(is_hda_pci_class(0x04, 0x03));
        assert!(!is_hda_pci_class(0x04, 0x01));
        assert!(!is_hda_pci_class(0x03, 0x00));

        assert_eq!(
            HdaStreamFormat::encode(48_000, 16, 2),
            Some(HdaStreamFormat::PCM_48KHZ_S16_STEREO)
        );
        assert_eq!(HdaStreamFormat::encode(44_100, 16, 2), Some(HdaStreamFormat(0x4011)));
        assert_eq!(HdaStreamFormat::encode(11_025, 8, 1), Some(HdaStreamFormat(0x4300)));
        assert_eq!(HdaStreamFormat::encode(48_000, 16, 0), None);
    }

    #[test]
    fn hda_verb_encoding_matches_spec() {
        // GET_PARAM VENDOR_ID on codec 0, nid 0: 0x000F_0000
        assert_eq!(encode_hda_verb(0, 0, VERB_GET_PARAM, PARAM_VENDOR_ID), 0x000F_0000);
        // SET_STREAM_FORMAT on codec 0, nid 2, 48kHz/16b/2ch (0x0011): 0x0022_0011
        assert_eq!(
            encode_hda_verb(0, 2, VERB_SET_STREAM_FORMAT, 0x0011),
            0x0022_0011
        );
        // SET_AMP_GAIN_MUTE on codec 0, nid 3, 0xB07F: 0x0033_B07F
        assert_eq!(
            encode_hda_verb(0, 3, VERB_SET_AMP_GAIN_MUTE, 0xB07F),
            0x0033_B07F
        );
        // SET_PIN_WIDGET_CTRL on codec 0, nid 4, OUT_EN (0x40): 0x0047_0740
        assert_eq!(
            encode_hda_verb(0, 4, VERB_SET_PIN_WIDGET_CTRL, 0x40),
            0x0047_0740
        );
    }
}
