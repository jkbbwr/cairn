#![no_std]
#![no_main]

//! Cairn OS isolated out-of-process PCIe xHCI 1.2 USB Host Controller service
//! (`usb-svc`, protocol `cairn.usb.v1`).
//!
//! Runs in its own isolated `VSpace` and native hardware `IommuDomain`:
//! - Discovers PCIe xHCI (`class 0x0C, subclass 0x03, prog_if 0x30`) via `OP_PCI_ENUM_INFO`
//! - Maps BAR0 via `OP_PCI_BAR_MAP`
//! - Pins and maps a private 256 KiB DMA pool behind a hardware `IommuDomain`
//!   (`OP_IOMMU_DOMAIN_CREATE` + 64 KiB chunked `OP_IOMMU_MAP`)
//! - Claims level-triggered PCI INTx (`OP_IRQ_CLAIM` + `OP_WATCH_ADD` + `OP_IRQ_ACK`)
//! - Executes full xHCI 1.2 bring-up, root-hub port scan, slot/endpoint setup,
//!   and USB 2.0/3.0 descriptor enumeration
//! - Serves capability-scoped `cairn.usb.v1` RPCs with per-client class ACLs,
//!   exclusive interface claim tokens, and private bounce-buffer anti-TOCTOU isolation.

extern crate alloc;

use core::hint::spin_loop;
use core::panic::PanicInfo;
use core::ptr;

use cairn_abi::{iommu_kind, pci_query};
use cairn_rt::{
    CapId, ClockVdso, Cqe, InflightSlotSet, PAGE_SIZE, SlabView, Sqe, SystemRing, UserBootstrap,
    bump_ud, enter_flags, errno, opcode, ring_enter, sqe_flags,
};
use cairn_std::DemandZeroHeap;
use cairn_svc::usb::{
    MAX_USB_CLIENTS, USB_CLASS_ANY, USB_CLASS_MASK_ALL, USB_CLIENT_SLAB_SLOT_SIZE,
    USB_INTERFACE_INFO_SIZE, USB_SVC_SHUTDOWN_MARKER, UsbClaimTable, UsbClientId, UsbInterfaceInfo,
    class_allowed, encode_interface_list, unpack_setup, usb_op, validate_control_request,
};
use cairn_svc::{
    ClientSlotConfig, ClientSlotTable, DEFAULT_DESCRIBE_MAX_LEN, DEFAULT_MAX_BATCH, RpcServer,
    SVC_OP_DESCRIBE, ServerAction, TextWriter, lifecycle_mailbox_from_slab,
};
use cairn_usb::{
    CapRegs, DeviceDescriptor, EndpointContext, ErstEntry, EventRing, InputControlContext,
    ParsedEndpoint, ParsedInterface, SetupPacket, SlotContext, Trb, TrbRing, USBLEGSUP_BIOS_OWNED,
    USBLEGSUP_OS_OWNED, XECP_ID_LEGACY_SUPPORT, XhciEvent, cc, crcr, dci_from_ep_addr,
    dev_ctx_size, dma_mb, dma_rmb, dma_wmb, doorbell_offset, ep_type, ep_xfer_type,
    input_ctx_control_offset, input_ctx_ep_offset, input_ctx_size, input_ctx_slot_offset,
    is_xhci_pci_class, op_reg, parse_config_interfaces, port_speed, portsc, rt_reg, setup_trt,
    usbcmd, usbsts,
};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const XHCI_BAR_VA: u64 = 0x0000_0000_0700_0000;
const XHCI_DMA_VA: u64 = 0x0000_0000_0A00_0000;
const XHCI_DMA_IOVA: u64 = 0x0000_0000_2600_0000;
const XHCI_DMA_LEN: u64 = 256 * 1024; // 64 pages = 256 KiB
const IOMMU_MAP_CHUNK: u64 = 64 * 1024;


const MAX_PCI_DEVICES: u64 = 32;
const USB_IRQ_WATCH_IDX: u64 = 2;
const SYS_UD_DOORBELL_BASE: u64 = 0x5500_0000_0000_0000;
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_0E00;

// 256 KiB IOMMU DMA Pool Layout (matches docs/usb-hid.md §3.2)
const OFF_DCBAA: usize = 0x00000;
const OFF_ERST: usize = 0x00800;
const OFF_SCRATCHPAD_ARRAY: usize = 0x00C00;
const OFF_CMD_RING: usize = 0x01000;
const OFF_EVENT_RING: usize = 0x02000;
const OFF_INPUT_CTX: usize = 0x03000;
const OFF_DEV_CTXS: usize = 0x04000; // 32 slots * 2 KiB = 64 KiB
const OFF_SCRATCHPAD_PAGES: usize = 0x14000; // 16 * 4 KiB = 64 KiB
const OFF_XFER_RINGS: usize = 0x24000; // 64 rings * 1 KiB = 64 KiB
const OFF_EP0_BOUNCE: usize = 0x34000; // 4 KiB EP0 control bounce buffer
const OFF_INTR_BOUNCE: usize = 0x35000; // 12 KiB (up to 48 * 256 B interrupt bounce slots)
const OFF_BULK_BOUNCE: usize = 0x38000; // 32 KiB bulk bounce buffer

const CMD_RING_TRBS: usize = 256;
const EVENT_RING_TRBS: usize = 256;
const XFER_RING_TRBS: usize = 64; // 63 usable + 1 Link TRB = 1 KiB
const XFER_RING_STRIDE: usize = 1024;
const MAX_XFER_RINGS: usize = 64;
const DEV_CTX_STRIDE: usize = 2048;
const MAX_SLOTS: usize = 31; // slots 1..=31
const MAX_SCRATCHPADS: usize = 16;
const EP0_BOUNCE_LEN: usize = 4096;
const INTR_BOUNCE_STRIDE: usize = 256;
const MAX_INTR_ENDPOINTS: usize = 32;
const BULK_BOUNCE_LEN: usize = 32 * 1024;

const MAX_DISCOVERED_IFACES: usize = 32;
const INTR_QUEUE_DEPTH: usize = 8;
const INTR_MAX_REPORT_LEN: usize = 64;

const POLL_SPINS_CMD: usize = 2_000_000;
const POLL_SPINS_RESET: usize = 4_000_000;
const YIELD_STRIDE: usize = 20_000;
const SERVER_SPIN_ITERS: u32 = 32;

#[inline]
fn yield_vcore() {
    let _ = ring_enter(enter_flags::YIELD, 0, 0);
}

fn iommu_name(kind: u32) -> &'static str {
    match kind {
        iommu_kind::ARM_SMMUV3 => "SMMUv3",
        iommu_kind::INTEL_VTD => "VT-d",
        iommu_kind::RISCV_IOMMU => "RISC-V",
        _ => "identity",
    }
}

#[inline]
unsafe fn mmio_read32(base: *const u8, off: usize) -> u32 {
    unsafe { ptr::read_volatile(base.add(off) as *const u32) }
}

#[inline]
unsafe fn mmio_write32(base: *mut u8, off: usize, val: u32) {
    unsafe { ptr::write_volatile(base.add(off) as *mut u32, val) }
}

#[inline]
unsafe fn mmio_write64(base: *mut u8, off: usize, val: u64) {
    // Write low 32 bits then high 32 bits for compatibility with 32-bit PCIe MMIO bridges.
    unsafe {
        ptr::write_volatile(base.add(off) as *mut u32, val as u32);
        ptr::write_volatile(base.add(off + 4) as *mut u32, (val >> 32) as u32);
    }
}

/// Discovered PCIe xHCI identity metadata.
#[derive(Clone, Copy, Default)]
struct XhciPciMeta {
    dev_idx: u64,
    vendor_id: u16,
    device_id: u16,
    bus: u8,
    dev: u8,
    func: u8,
    irq_line: u8,
}

/// One queued Interrupt IN report received asynchronously via Event Ring.
#[derive(Clone, Copy)]
struct IntrReport {
    len: u8,
    data: [u8; INTR_MAX_REPORT_LEN],
}

impl Default for IntrReport {
    fn default() -> Self {
        Self {
            len: 0,
            data: [0; INTR_MAX_REPORT_LEN],
        }
    }
}

/// Active Interrupt IN endpoint with pre-posted TRB and completion ring buffer.
struct IntrEndpointState {
    slot_id: u8,
    iface_num: u8,
    ep_addr: u8,
    dci: u8,
    ring_idx: u8,
    bounce_idx: u8,
    mps: u16,
    pending_trb_iova: u64,
    queue: [IntrReport; INTR_QUEUE_DEPTH],
    head: usize,
    tail: usize,
    count: usize,
}

impl IntrEndpointState {
    fn push_report(&mut self, bytes: &[u8]) {
        let len = bytes.len().min(INTR_MAX_REPORT_LEN);
        if self.count >= INTR_QUEUE_DEPTH {
            // Drop oldest report to keep latest HID state fresh.
            self.head = (self.head + 1) % INTR_QUEUE_DEPTH;
            self.count -= 1;
        }
        let slot = &mut self.queue[self.tail];
        slot.len = len as u8;
        slot.data[..len].copy_from_slice(&bytes[..len]);
        self.tail = (self.tail + 1) % INTR_QUEUE_DEPTH;
        self.count += 1;
    }

    fn pop_report(&mut self, out: &mut [u8]) -> usize {
        if self.count == 0 {
            return 0;
        }
        let slot = &self.queue[self.head];
        let copy_len = (slot.len as usize).min(out.len());
        out[..copy_len].copy_from_slice(&slot.data[..copy_len]);
        self.head = (self.head + 1) % INTR_QUEUE_DEPTH;
        self.count -= 1;
        copy_len
    }
}

/// Active Bulk endpoint transfer ring metadata.
#[derive(Clone, Copy)]
struct BulkEndpointState {
    slot_id: u8,
    iface_num: u8,
    ep_addr: u8,
    dci: u8,
    ring_idx: u8,
}

/// Per-slot enumerated USB device state.
struct UsbSlotState {
    active: bool,
    port_id: u8,
    vid: u16,
    pid: u16,
    ep0_ring_idx: Option<u8>,
    ep0_mps: u16,
}

impl Default for UsbSlotState {
    fn default() -> Self {
        Self {
            active: false,
            port_id: 0,
            vid: 0,
            pid: 0,
            ep0_ring_idx: None,
            ep0_mps: 8,
        }
    }
}

/// Active xHCI 1.2 Host Controller Engine operating strictly inside its IOMMU DMA pool.
struct XhciController {
    pci: XhciPciMeta,
    iommu_cap: CapId,
    iommu_kind: u32,
    bar0: *mut u8,
    bar_size: usize,
    dma_va: *mut u8,
    dma_iova: u64,
    cap: CapRegs,
    max_slots_en: u8,
    cmd_ring: TrbRing,
    event_ring: EventRing,
    xfer_rings: [Option<TrbRing>; MAX_XFER_RINGS],
    slots: [UsbSlotState; MAX_SLOTS + 1],
    ifaces: [Option<UsbInterfaceInfo>; MAX_DISCOVERED_IFACES],
    intr_eps: [Option<IntrEndpointState>; MAX_INTR_ENDPOINTS],
    bulk_eps: [Option<BulkEndpointState>; 16],
    pending_ports: u64,
    pending_intr_recover_mask: u32,
    irq_count: u64,
    intr_data_ready: bool,
}

impl XhciController {
    /// Probes PCIe for an xHCI controller (`0x0C:0x03:0x30`), maps BAR0 + IOMMU DMA pool,
    /// executes xHCI 1.2 reset & bring-up, and enumerates attached root hub ports.
    fn probe_and_init(sys: &mut SystemRing, next_ud: &mut u64) -> Result<Self, i64> {
        let pci = find_xhci_pci(sys, next_ud)?;

        // Verify BAR0 is MMIO and >= 4 KiB.
        let bar_info = sys.submit_sync(Sqe {
            opcode: opcode::OP_PCI_ENUM_INFO,
            user_data: bump_ud(next_ud),
            args: [pci.dev_idx, pci_query::BAR_INFO, 0, 0],
            ..Sqe::default()
        })?;
        if bar_info.result < 0x1000 || (bar_info.aux32 & 1) != 0 {
            return Err(errno::ERR_INVAL);
        }

        // Map BAR0 MMIO at XHCI_BAR_VA.
        let bar_cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_PCI_BAR_MAP,
            user_data: bump_ud(next_ud),
            args: [pci.dev_idx, 0, XHCI_BAR_VA, 0],
            ..Sqe::default()
        })?;
        if bar_cqe.result < 0x1000 {
            return Err(if bar_cqe.result < 0 {
                bar_cqe.result
            } else {
                errno::ERR_INVAL
            });
        }
        let bar_size = bar_cqe.result as usize;

        // Allocate and back the 256 KiB demand-zero DMA pool.
        let anon_cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_ANON_RANGE_ADD,
            cap_or_grant: CapId::SELF_DOMAIN.raw(),
            user_data: bump_ud(next_ud),
            args: [XHCI_DMA_VA, XHCI_DMA_LEN, 0, 0],
            ..Sqe::default()
        })?;
        if anon_cqe.result < 0 {
            return Err(anon_cqe.result);
        }
        let pages = (XHCI_DMA_LEN / PAGE_SIZE as u64) as usize;
        for p in 0..pages {
            unsafe {
                ptr::write_volatile((XHCI_DMA_VA + (p * PAGE_SIZE) as u64) as *mut u64, 0);
            }
        }

        // Create and attach hardware IOMMU domain.
        let iommu_cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_IOMMU_DOMAIN_CREATE,
            user_data: bump_ud(next_ud),
            args: [pci.dev_idx, 0, 0, 0],
            ..Sqe::default()
        })?;
        if iommu_cqe.result < 0 {
            return Err(iommu_cqe.result);
        }
        let iommu_cap = CapId(iommu_cqe.result as u32);
        let kind = iommu_cqe.aux32;

        // Map 256 KiB DMA pool into hardware IOMMU in 64 KiB chunks.
        let mut mapped = 0u64;
        while mapped < XHCI_DMA_LEN {
            let chunk = (XHCI_DMA_LEN - mapped).min(IOMMU_MAP_CHUNK);
            let map_cqe = sys.submit_sync(Sqe {
                opcode: opcode::OP_IOMMU_MAP,
                cap_or_grant: iommu_cap.raw(),
                user_data: bump_ud(next_ud),
                args: [XHCI_DMA_IOVA + mapped, XHCI_DMA_VA + mapped, chunk, 1],
                ..Sqe::default()
            })?;
            if map_cqe.result < 0 {
                unmap_iommu_range(sys, next_ud, iommu_cap, XHCI_DMA_IOVA, mapped);
                return Err(map_cqe.result);
            }
            mapped += chunk;
        }

        let bar0 = XHCI_BAR_VA as *mut u8;
        let dma_va = XHCI_DMA_VA as *mut u8;
        let cap = unsafe { CapRegs::read_from_mmio(bar0 as *const u8) };
        if (cap.cap_length as usize) < 0x20 || cap.op_offset() + 0x400 > bar_size {
            unmap_iommu_range(sys, next_ud, iommu_cap, XHCI_DMA_IOVA, XHCI_DMA_LEN);
            return Err(errno::ERR_INVAL);
        }

        // Initialize Command Ring & Event Ring in DMA pool.
        let cmd_ring = unsafe {
            TrbRing::init(
                dma_va.add(OFF_CMD_RING) as *mut Trb,
                XHCI_DMA_IOVA + OFF_CMD_RING as u64,
                CMD_RING_TRBS,
            )
            .ok_or(errno::ERR_INVAL)?
        };
        let event_ring = unsafe {
            EventRing::init(
                dma_va.add(OFF_EVENT_RING) as *mut Trb,
                XHCI_DMA_IOVA + OFF_EVENT_RING as u64,
                EVENT_RING_TRBS,
            )
            .ok_or(errno::ERR_INVAL)?
        };

        let max_slots_en = cap.max_slots().min(MAX_SLOTS as u8);
        let mut ctrl = Self {
            pci,
            iommu_cap,
            iommu_kind: kind,
            bar0,
            bar_size,
            dma_va,
            dma_iova: XHCI_DMA_IOVA,
            cap,
            max_slots_en,
            cmd_ring,
            event_ring,
            xfer_rings: [const { None }; MAX_XFER_RINGS],
            slots: [const {
                UsbSlotState {
                    active: false,
                    port_id: 0,
                    vid: 0,
                    pid: 0,
                    ep0_ring_idx: None,
                    ep0_mps: 8,
                }
            }; MAX_SLOTS + 1],
            ifaces: [None; MAX_DISCOVERED_IFACES],
            intr_eps: [const { None }; MAX_INTR_ENDPOINTS],
            bulk_eps: [None; 16],
            pending_ports: 0,
            pending_intr_recover_mask: 0,
            irq_count: 0,
            intr_data_ready: false,
        };

        if let Err(e) = ctrl.bring_up() {
            unmap_iommu_range(sys, next_ud, ctrl.iommu_cap, ctrl.dma_iova, XHCI_DMA_LEN);
            return Err(e);
        }
        Ok(ctrl)
    }

    #[inline]
    fn op_read32(&self, off: usize) -> u32 {
        unsafe { mmio_read32(self.bar0 as *const u8, self.cap.op_offset() + off) }
    }

    #[inline]
    fn op_write32(&self, off: usize, val: u32) {
        unsafe { mmio_write32(self.bar0, self.cap.op_offset() + off, val) }
    }

    #[inline]
    fn op_write64(&self, off: usize, val: u64) {
        unsafe { mmio_write64(self.bar0, self.cap.op_offset() + off, val) }
    }

    #[inline]
    fn ir0_read32(&self, reg: usize) -> u32 {
        let off = self.cap.rt_offset() + rt_reg::interrupter_reg(0, reg);
        unsafe { mmio_read32(self.bar0 as *const u8, off) }
    }

    #[inline]
    fn ir0_write32(&self, reg: usize, val: u32) {
        let off = self.cap.rt_offset() + rt_reg::interrupter_reg(0, reg);
        unsafe { mmio_write32(self.bar0, off, val) }
    }

    #[inline]
    fn ir0_write64(&self, reg: usize, val: u64) {
        let off = self.cap.rt_offset() + rt_reg::interrupter_reg(0, reg);
        unsafe { mmio_write64(self.bar0, off, val) }
    }

    #[inline]
    fn ring_doorbell(&self, slot_id: u8, target: u32) {
        dma_wmb();
        let off = doorbell_offset(self.cap.dboff, slot_id);
        unsafe { mmio_write32(self.bar0, off, target) };
    }

    /// Performs optional xECP BIOS/OS handoff, controller halt/reset, ring & DCBAA setup,
    /// starts the controller (`USBCMD.RS | INTE`), and enumerates connected root hub ports.
    fn bring_up(&mut self) -> Result<(), i64> {
        // 1. Optional USB Legacy Support BIOS/OS ownership handoff via xECP.
        self.legacy_bios_handoff();

        // 2. Halt controller (`USBCMD.RS = 0`, wait `USBSTS.HCH == 1`).
        let cmd = self.op_read32(op_reg::USBCMD);
        self.op_write32(op_reg::USBCMD, cmd & !usbcmd::RS);
        dma_mb();
        let mut halted = false;
        for spin in 0..POLL_SPINS_RESET {
            if (self.op_read32(op_reg::USBSTS) & usbsts::HCH) != 0 {
                halted = true;
                break;
            }
            if (spin + 1) % YIELD_STRIDE == 0 {
                yield_vcore();
            } else {
                spin_loop();
            }
        }
        if !halted {
            return Err(errno::ERR_TIMEOUT);
        }

        // 3. Reset controller (`USBCMD.HCRST = 1`, wait `HCRST == 0 && USBSTS.CNR == 0`).
        self.op_write32(op_reg::USBCMD, usbcmd::HCRST);
        dma_mb();
        let mut ready = false;
        for spin in 0..POLL_SPINS_RESET {
            let c = self.op_read32(op_reg::USBCMD);
            let s = self.op_read32(op_reg::USBSTS);
            if (c & usbcmd::HCRST) == 0 && (s & usbsts::CNR) == 0 {
                ready = true;
                break;
            }
            if (spin + 1) % YIELD_STRIDE == 0 {
                yield_vcore();
            } else {
                spin_loop();
            }
        }
        if !ready {
            return Err(errno::ERR_TIMEOUT);
        }

        // 4. Program CONFIG.MaxSlotsEn.
        self.op_write32(op_reg::CONFIG, self.max_slots_en as u32);

        // 5. Initialize DCBAA & Scratchpad Buffer Array.
        unsafe {
            ptr::write_bytes(self.dma_va.add(OFF_DCBAA), 0, PAGE_SIZE);
        }
        let num_scratch = self.cap.max_scratchpad_bufs() as usize;
        if num_scratch > MAX_SCRATCHPADS {
            return Err(errno::ERR_NOMEM);
        }
        if num_scratch > 0 {
            let arr_va = unsafe { self.dma_va.add(OFF_SCRATCHPAD_ARRAY) as *mut u64 };
            for i in 0..num_scratch {
                let page_iova = self.dma_iova + (OFF_SCRATCHPAD_PAGES + i * PAGE_SIZE) as u64;
                unsafe {
                    ptr::write_volatile(arr_va.add(i), page_iova);
                }
            }
            let arr_iova = self.dma_iova + OFF_SCRATCHPAD_ARRAY as u64;
            unsafe {
                ptr::write_volatile(self.dma_va.add(OFF_DCBAA) as *mut u64, arr_iova);
            }
        }
        dma_wmb();
        self.op_write64(op_reg::DCBAAP, self.dma_iova + OFF_DCBAA as u64);

        // 6. Program Command Ring Control Register (`CRCR` with RCS = 1).
        self.op_write64(op_reg::CRCR, (self.cmd_ring.base_iova() & crcr::PTR_MASK) | crcr::RCS);

        // 7. Program Interrupter 0 Event Ring Segment Table (ERSTSZ, ERDP, ERSTBA) & IMAN.IE.
        let erst_entry = ErstEntry::new(self.dma_iova + OFF_EVENT_RING as u64, EVENT_RING_TRBS as u16);
        unsafe {
            ptr::write_volatile(self.dma_va.add(OFF_ERST) as *mut ErstEntry, erst_entry);
        }
        dma_wmb();
        self.ir0_write32(rt_reg::IR_ERSTSZ, 1);
        self.ir0_write64(rt_reg::IR_ERDP, self.event_ring.erdp_iova() | rt_reg::ERDP_EHB);
        self.ir0_write64(rt_reg::IR_ERSTBA, self.dma_iova + OFF_ERST as u64);
        self.ir0_write32(rt_reg::IR_IMOD, 0);
        self.ir0_write32(rt_reg::IR_IMAN, rt_reg::IMAN_IP | rt_reg::IMAN_IE);

        // 8. Clear any stale status bits and start controller (`USBCMD.RS | USBCMD.INTE`).
        self.op_write32(op_reg::USBSTS, usbsts::EINT | usbsts::PCD | usbsts::HSE);
        self.op_write32(op_reg::USBCMD, usbcmd::RS | usbcmd::INTE);
        dma_mb();

        let mut running = false;
        for spin in 0..POLL_SPINS_CMD {
            if (self.op_read32(op_reg::USBSTS) & usbsts::HCH) == 0 {
                running = true;
                break;
            }
            if (spin + 1) % YIELD_STRIDE == 0 {
                yield_vcore();
            } else {
                spin_loop();
            }
        }
        if !running {
            return Err(errno::ERR_TIMEOUT);
        }

        // 9. Scan root hub ports 1..=MaxPorts and enumerate connected USB devices.
        let max_ports = self.cap.max_ports();
        for port in 1..=max_ports {
            let ps = self.op_read32(op_reg::portsc(port));
            if (ps & portsc::CCS) != 0 {
                let _ = self.enumerate_port(port);
            }
        }
        self.ack_event_ring();
        Ok(())
    }

    fn legacy_bios_handoff(&self) {
        let mut off = self.cap.xecp_offset_bytes();
        let mut steps = 0usize;
        while off != 0 && off + 4 <= self.bar_size && steps < 32 {
            let cap_hdr = unsafe { mmio_read32(self.bar0 as *const u8, off) };
            let cap_id = (cap_hdr & 0xFF) as u8;
            let next_dwords = ((cap_hdr >> 8) & 0xFF) as usize;
            if cap_id == XECP_ID_LEGACY_SUPPORT {
                if (cap_hdr & USBLEGSUP_BIOS_OWNED) != 0 {
                    unsafe { mmio_write32(self.bar0, off, cap_hdr | USBLEGSUP_OS_OWNED) };
                    dma_mb();
                    for spin in 0..200_000usize {
                        let v = unsafe { mmio_read32(self.bar0 as *const u8, off) };
                        if (v & USBLEGSUP_BIOS_OWNED) == 0 {
                            break;
                        }
                        if (spin + 1) % YIELD_STRIDE == 0 {
                            yield_vcore();
                        } else {
                            spin_loop();
                        }
                    }
                }
                break;
            }
            if next_dwords == 0 {
                break;
            }
            off = off.saturating_add(next_dwords << 2);
            steps += 1;
        }
    }

    /// Updates `ERDP` (clearing `EHB`) and clears `IMAN.IP` & `USBSTS.EINT`.
    fn ack_event_ring(&self) {
        self.ir0_write64(rt_reg::IR_ERDP, self.event_ring.erdp_iova() | rt_reg::ERDP_EHB);
        let iman = self.ir0_read32(rt_reg::IR_IMAN);
        self.ir0_write32(rt_reg::IR_IMAN, (iman & !rt_reg::IMAN_IP) | rt_reg::IMAN_IP | rt_reg::IMAN_IE);
        self.op_write32(op_reg::USBSTS, usbsts::EINT | usbsts::PCD);
    }

    /// Allocates a 1 KiB Transfer Ring from the DMA pool.
    fn alloc_xfer_ring(&mut self) -> Option<(u8, u64)> {
        for idx in 0..MAX_XFER_RINGS {
            if self.xfer_rings[idx].is_none() {
                let off = OFF_XFER_RINGS + idx * XFER_RING_STRIDE;
                let iova = self.dma_iova + off as u64;
                let ring = unsafe {
                    TrbRing::init(self.dma_va.add(off) as *mut Trb, iova, XFER_RING_TRBS)?
                };
                self.xfer_rings[idx] = Some(ring);
                return Some((idx as u8, iova));
            }
        }
        None
    }

    /// Submits a command TRB on the Command Ring and waits for its matching `CommandCompletion`.
    fn submit_command(&mut self, trb: Trb) -> Result<(u8, u8), i64> {
        let cmd_iova = self.cmd_ring.try_push(trb).ok_or(errno::ERR_BUSY)?;
        self.ring_doorbell(0, 0);

        for spin in 0..POLL_SPINS_CMD {
            while let Some(ev_trb) = self.event_ring.pop() {
                match ev_trb.parse_event() {
                    XhciEvent::CommandCompletion(cc_ev) if cc_ev.trb_ptr == cmd_iova => {
                        self.cmd_ring.complete(1);
                        self.ack_event_ring();
                        if cc_ev.is_ok() {
                            return Ok((cc_ev.slot_id, cc_ev.completion_code));
                        }
                        return Err(errno::ERR_INVAL);
                    }
                    other => self.handle_async_event(other),
                }
            }
            if (spin + 1) % YIELD_STRIDE == 0 {
                yield_vcore();
            } else {
                spin_loop();
            }
        }
        self.ack_event_ring();
        Err(errno::ERR_TIMEOUT)
    }

    /// Recovers a halted xHCI endpoint via `Reset Endpoint` followed by `Set TR Dequeue Pointer`
    /// pointing to the ring's current enqueue position (skipping any remaining TRBs of the failed TD).
    fn recover_halted_endpoint(&mut self, slot_id: u8, dci: u8, ring_idx: usize) {
        let _ = self.submit_command(Trb::reset_endpoint(slot_id, dci));
        let Some((next_iova, pcs)) = self.xfer_rings[ring_idx].as_mut().map(|r| {
            r.reset_in_flight();
            (r.enqueue_iova(), r.pcs())
        }) else {
            return;
        };
        let _ = self.submit_command(Trb::set_tr_dequeue(slot_id, dci, next_iova, pcs));
    }

    /// Stops an endpoint after a transfer timeout and advances its TR Dequeue Pointer past the
    /// timed-out TRB(s) so the host controller cannot DMA into or from a shared bounce buffer.
    fn cancel_endpoint_on_timeout(&mut self, slot_id: u8, dci: u8, ring_idx: usize) {
        let _ = self.submit_command(Trb::stop_endpoint(slot_id, dci, false));
        // Drain any raced Transfer Event emitted by Stop Endpoint before advancing dequeue.
        let mut drained = false;
        while let Some(ev_trb) = self.event_ring.pop() {
            drained = true;
            match ev_trb.parse_event() {
                XhciEvent::TransferEvent(te) if te.slot_id == slot_id && te.ep_id == dci => {}
                other => self.handle_async_event(other),
            }
        }
        if drained {
            self.ack_event_ring();
        }
        let Some((next_iova, pcs)) = self.xfer_rings[ring_idx].as_mut().map(|r| {
            r.reset_in_flight();
            (r.enqueue_iova(), r.pcs())
        }) else {
            return;
        };
        let _ = self.submit_command(Trb::set_tr_dequeue(slot_id, dci, next_iova, pcs));
    }

    /// Returns `true` if `ep_addr` is an Interrupt or Bulk endpoint owned by `(slot_id, iface_num)`.
    fn endpoint_belongs_to_iface(&self, slot_id: u8, iface_num: u8, ep_addr: u8) -> bool {
        if ep_addr == 0 {
            return false;
        }
        if self
            .intr_eps
            .iter()
            .flatten()
            .any(|e| e.slot_id == slot_id && e.iface_num == iface_num && e.ep_addr == ep_addr)
        {
            return true;
        }
        if self
            .bulk_eps
            .iter()
            .flatten()
            .any(|e| e.slot_id == slot_id && e.iface_num == iface_num && e.ep_addr == ep_addr)
        {
            return true;
        }
        self.ifaces.iter().flatten().any(|i| {
            i.slot_id == slot_id
                && i.iface_num == iface_num
                && (i.ep_in == ep_addr || i.ep_out == ep_addr)
        })
    }

    /// Executes an EP0 Control transfer using the private EP0 bounce buffer (`OFF_EP0_BOUNCE`).
    fn control_transfer(
        &mut self,
        slot_id: u8,
        setup: SetupPacket,
        data: &mut [u8],
    ) -> Result<usize, i64> {
        let s_idx = slot_id as usize;
        if s_idx == 0 || s_idx > MAX_SLOTS || !self.slots[s_idx].active {
            return Err(errno::ERR_REVOKED);
        }
        let ring_idx = self.slots[s_idx].ep0_ring_idx.ok_or(errno::ERR_INVAL)? as usize;
        let len = data.len().min(EP0_BOUNCE_LEN);
        let dir_in = setup.is_in();
        let trbs_needed = if len > 0 { 3 } else { 2 };

        if len > 0 {
            if dir_in {
                // Zero the shared EP0 bounce buffer prior to Control IN so short packets can
                // never leak stale bytes from previous transfers.
                unsafe {
                    ptr::write_bytes(self.dma_va.add(OFF_EP0_BOUNCE), 0, len);
                }
                dma_wmb();
            } else {
                unsafe {
                    let dst = self.dma_va.add(OFF_EP0_BOUNCE);
                    for (i, &b) in data[..len].iter().enumerate() {
                        ptr::write_volatile(dst.add(i), b);
                    }
                }
                dma_wmb();
            }
        }

        let trt = if len == 0 {
            setup_trt::NO_DATA
        } else if dir_in {
            setup_trt::IN_DATA
        } else {
            setup_trt::OUT_DATA
        };

        let (setup_iova, data_iova, status_iova) = {
            let ring = self.xfer_rings[ring_idx].as_mut().ok_or(errno::ERR_INVAL)?;
            if ring.free_slots() < trbs_needed {
                return Err(errno::ERR_BUSY);
            }
            let s_iova = ring.push(Trb::setup_stage(setup.to_le_u64(), trt));
            let d_iova = if len > 0 {
                // Enable ISP on Control IN Data Stage so short packets report exact residual_len.
                Some(ring.push(Trb::data_stage_with_isp(
                    self.dma_iova + OFF_EP0_BOUNCE as u64,
                    len as u32,
                    dir_in,
                    false,
                    dir_in,
                )))
            } else {
                None
            };
            // Status stage direction is opposite to data stage (or IN when no data stage).
            let status_in = len == 0 || !dir_in;
            let st_iova = ring.push(Trb::status_stage(status_in, true));
            (s_iova, d_iova, st_iova)
        };

        self.ring_doorbell(slot_id, 1); // DCI 1 = EP0

        let mut data_actual: Option<usize> = None;
        for spin in 0..POLL_SPINS_CMD {
            while let Some(ev_trb) = self.event_ring.pop() {
                match ev_trb.parse_event() {
                    XhciEvent::TransferEvent(te)
                        if te.slot_id == slot_id
                            && te.ep_id == 1
                            && (te.trb_ptr == setup_iova
                                || data_iova == Some(te.trb_ptr)
                                || te.trb_ptr == status_iova) =>
                    {
                        if data_iova == Some(te.trb_ptr) && te.is_ok() {
                            // Short packet (or data stage completion) on IN Data Stage: record
                            // exact transferred byte count and wait for Status Stage completion.
                            data_actual = Some(len.saturating_sub(te.residual_len as usize));
                            continue;
                        }
                        self.ack_event_ring();
                        if let Some(ring) = self.xfer_rings[ring_idx].as_mut() {
                            ring.complete(trbs_needed);
                        }
                        if !te.is_ok() {
                            // Setup, Data, or Status stage error halts EP0 per xHCI §4.10.2.3:
                            // reset EP0 and advance dequeue past the failed TD before returning.
                            self.recover_halted_endpoint(slot_id, 1, ring_idx);
                            return Err(errno::ERR_AGAIN);
                        }
                        let actual_len = if len > 0 && dir_in {
                            data_actual.unwrap_or(len).min(len)
                        } else {
                            len
                        };
                        if actual_len > 0 && dir_in {
                            dma_rmb();
                            unsafe {
                                let src = self.dma_va.add(OFF_EP0_BOUNCE);
                                for (i, b) in data[..actual_len].iter_mut().enumerate() {
                                    *b = ptr::read_volatile(src.add(i));
                                }
                            }
                        }
                        return Ok(actual_len);
                    }
                    other => self.handle_async_event(other),
                }
            }
            if (spin + 1) % YIELD_STRIDE == 0 {
                yield_vcore();
            } else {
                spin_loop();
            }
        }
        self.ack_event_ring();
        self.cancel_endpoint_on_timeout(slot_id, 1, ring_idx);
        Err(errno::ERR_TIMEOUT)
    }

    /// Executes a synchronous Bulk IN/OUT transfer using the private Bulk bounce buffer,
    /// enforcing that `ep_addr` belongs to `(slot_id, iface_num)`.
    fn bulk_transfer(
        &mut self,
        slot_id: u8,
        iface_num: u8,
        ep_addr: u8,
        data: &mut [u8],
    ) -> Result<usize, i64> {
        let len = data.len().min(BULK_BOUNCE_LEN);
        if len == 0 {
            return Ok(0);
        }
        let ep = self
            .bulk_eps
            .iter()
            .flatten()
            .copied()
            .find(|e| e.slot_id == slot_id && e.ep_addr == ep_addr)
            .ok_or(errno::ERR_INVAL)?;
        if ep.iface_num != iface_num {
            return Err(errno::ERR_PERM);
        }
        let is_in = (ep_addr & 0x80) != 0;

        if is_in {
            unsafe {
                ptr::write_bytes(self.dma_va.add(OFF_BULK_BOUNCE), 0, len);
            }
            dma_wmb();
        } else {
            unsafe {
                let dst = self.dma_va.add(OFF_BULK_BOUNCE);
                for (i, &b) in data[..len].iter().enumerate() {
                    ptr::write_volatile(dst.add(i), b);
                }
            }
            dma_wmb();
        }

        let trb_iova = {
            let ring = self.xfer_rings[ep.ring_idx as usize]
                .as_mut()
                .ok_or(errno::ERR_INVAL)?;
            ring.try_push(Trb::normal(
                self.dma_iova + OFF_BULK_BOUNCE as u64,
                len as u32,
                true,
                is_in,
            ))
            .ok_or(errno::ERR_BUSY)?
        };
        self.ring_doorbell(slot_id, ep.dci as u32);

        for spin in 0..POLL_SPINS_CMD {
            while let Some(ev_trb) = self.event_ring.pop() {
                match ev_trb.parse_event() {
                    XhciEvent::TransferEvent(te)
                        if te.slot_id == slot_id
                            && te.ep_id == ep.dci
                            && te.trb_ptr == trb_iova =>
                    {
                        self.ack_event_ring();
                        if let Some(ring) = self.xfer_rings[ep.ring_idx as usize].as_mut() {
                            ring.complete(1);
                        }
                        if !te.is_ok() {
                            self.recover_halted_endpoint(slot_id, ep.dci, ep.ring_idx as usize);
                            return Err(if te.completion_code == cc::STALL_ERROR {
                                errno::ERR_AGAIN
                            } else {
                                errno::ERR_INVAL
                            });
                        }
                        let xferred = len.saturating_sub(te.residual_len as usize);
                        if is_in && xferred > 0 {
                            dma_rmb();
                            unsafe {
                                let src = self.dma_va.add(OFF_BULK_BOUNCE);
                                for (i, b) in data[..xferred].iter_mut().enumerate() {
                                    *b = ptr::read_volatile(src.add(i));
                                }
                            }
                        }
                        return Ok(xferred);
                    }
                    other => self.handle_async_event(other),
                }
            }
            if (spin + 1) % YIELD_STRIDE == 0 {
                yield_vcore();
            } else {
                spin_loop();
            }
        }
        self.ack_event_ring();
        self.cancel_endpoint_on_timeout(slot_id, ep.dci, ep.ring_idx as usize);
        Err(errno::ERR_TIMEOUT)
    }

    /// Resets and enumerates a connected root hub port `port_id` (1-based).
    fn enumerate_port(&mut self, port_id: u8) -> Result<u8, i64> {
        let mut ps = self.op_read32(op_reg::portsc(port_id));
        if (ps & portsc::CCS) == 0 {
            return Err(errno::ERR_INVAL);
        }

        // Clear initial connect status change.
        self.op_write32(
            op_reg::portsc(port_id),
            portsc::write_clear(ps, portsc::CHANGE_BITS),
        );
        ps = self.op_read32(op_reg::portsc(port_id));

        // USB 2.0 / unenabled ports require Port Reset (`PR = 1`, wait `PRC = 1` & `PED = 1`).
        let init_speed = portsc::speed(ps);
        if !port_speed::is_superspeed(init_speed) || (ps & portsc::PED) == 0 {
            self.op_write32(op_reg::portsc(port_id), portsc::write_reset(ps));
            dma_mb();
            let mut reset_done = false;
            for spin in 0..POLL_SPINS_RESET {
                ps = self.op_read32(op_reg::portsc(port_id));
                if (ps & portsc::PRC) != 0 && (ps & portsc::PR) == 0 {
                    reset_done = true;
                    break;
                }
                if (spin + 1) % YIELD_STRIDE == 0 {
                    yield_vcore();
                } else {
                    spin_loop();
                }
            }
            if !reset_done {
                return Err(errno::ERR_TIMEOUT);
            }
            self.op_write32(
                op_reg::portsc(port_id),
                portsc::write_clear(ps, portsc::PRC | portsc::CSC | portsc::PEC),
            );
            ps = self.op_read32(op_reg::portsc(port_id));
            if (ps & portsc::PED) == 0 {
                return Err(errno::ERR_INVAL);
            }
        }

        let speed = portsc::speed(ps);

        // 1. Enable Slot command.
        let (slot_id, _) = self.submit_command(Trb::enable_slot(0))?;
        let s_idx = slot_id as usize;
        if s_idx == 0 || s_idx > MAX_SLOTS {
            if slot_id != 0 {
                let _ = self.submit_command(Trb::disable_slot(slot_id));
            }
            return Err(errno::ERR_INVAL);
        }

        if let Err(e) = self.enumerate_enabled_slot(slot_id, port_id, speed) {
            self.rollback_slot(slot_id);
            return Err(e);
        }
        Ok(slot_id)
    }

    /// Cleans up a partially enumerated or disconnected slot: disables the xHCI slot,
    /// zeroes `DCBAA[slot_id]`, and frees EP0/Interrupt/Bulk transfer rings & interfaces.
    fn rollback_slot(&mut self, slot_id: u8) {
        let s_idx = slot_id as usize;
        if s_idx == 0 || s_idx > MAX_SLOTS {
            return;
        }
        let _ = self.submit_command(Trb::disable_slot(slot_id));
        unsafe {
            let dcbaa = self.dma_va.add(OFF_DCBAA) as *mut u64;
            ptr::write_volatile(dcbaa.add(s_idx), 0);
        }
        dma_wmb();
        if let Some(ep0_ring) = self.slots[s_idx].ep0_ring_idx {
            let r = ep0_ring as usize;
            if r < MAX_XFER_RINGS {
                self.xfer_rings[r] = None;
            }
        }
        self.slots[s_idx] = UsbSlotState::default();

        for slot in &mut self.ifaces {
            if let Some(info) = *slot
                && info.slot_id == slot_id
            {
                *slot = None;
            }
        }
        for (idx, ep_slot) in self.intr_eps.iter_mut().enumerate() {
            if let Some(ep) = ep_slot.as_ref()
                && ep.slot_id == slot_id
            {
                let r = ep.ring_idx as usize;
                if r < MAX_XFER_RINGS {
                    self.xfer_rings[r] = None;
                }
                self.pending_intr_recover_mask &= !(1u32 << idx);
                *ep_slot = None;
            }
        }
        for ep_slot in &mut self.bulk_eps {
            if let Some(ep) = *ep_slot
                && ep.slot_id == slot_id
            {
                let r = ep.ring_idx as usize;
                if r < MAX_XFER_RINGS {
                    self.xfer_rings[r] = None;
                }
                *ep_slot = None;
            }
        }
    }

    fn enumerate_enabled_slot(&mut self, slot_id: u8, port_id: u8, speed: u8) -> Result<(), i64> {
        let s_idx = slot_id as usize;
        let mut ep0_mps = port_speed::default_ep0_mps(speed);

        // 2. Zero Device Context & install in DCBAA[slot_id].
        let csz64 = self.cap.context_size_64();
        let dev_ctx_off = OFF_DEV_CTXS + (s_idx - 1) * DEV_CTX_STRIDE;
        unsafe {
            ptr::write_bytes(self.dma_va.add(dev_ctx_off), 0, dev_ctx_size(csz64));
            let dcbaa = self.dma_va.add(OFF_DCBAA) as *mut u64;
            ptr::write_volatile(dcbaa.add(s_idx), self.dma_iova + dev_ctx_off as u64);
        }

        // 3. Allocate EP0 Transfer Ring & populate Input Context (Slot + EP0).
        let (ep0_ring_idx, ep0_ring_iova) = self.alloc_xfer_ring().ok_or(errno::ERR_NOMEM)?;
        self.slots[s_idx].ep0_ring_idx = Some(ep0_ring_idx);
        unsafe {
            let ic = self.dma_va.add(OFF_INPUT_CTX);
            ptr::write_bytes(ic, 0, input_ctx_size(csz64));
            ptr::write_volatile(
                ic.add(input_ctx_control_offset()) as *mut InputControlContext,
                InputControlContext::for_address_device(),
            );
            ptr::write_volatile(
                ic.add(input_ctx_slot_offset(csz64)) as *mut SlotContext,
                SlotContext::new_root_device(0, speed, 1, port_id, 0),
            );
            ptr::write_volatile(
                ic.add(input_ctx_ep_offset(csz64, 1)) as *mut EndpointContext,
                EndpointContext::new_ep0(ep0_mps, ep0_ring_iova, true),
            );
        }
        dma_wmb();

        // 4. Address Device command (`BSR = 0`).
        self.submit_command(Trb::address_device(
            self.dma_iova + OFF_INPUT_CTX as u64,
            slot_id,
            false,
        ))?;

        self.slots[s_idx] = UsbSlotState {
            active: true,
            port_id,
            vid: 0,
            pid: 0,
            ep0_ring_idx: Some(ep0_ring_idx),
            ep0_mps,
        };

        // 5. Read first 8 bytes of Device Descriptor; update EP0 MPS via Evaluate Context if needed.
        let mut dev_buf = [0u8; 18];
        if self
            .control_transfer(slot_id, SetupPacket::get_device_descriptor(8), &mut dev_buf[..8])
            .is_ok()
        {
            if let Some(actual_mps) = DeviceDescriptor::parse_ep0_mps(&dev_buf[..8]) {
                if actual_mps != ep0_mps {
                    ep0_mps = actual_mps;
                    self.slots[s_idx].ep0_mps = ep0_mps;
                    unsafe {
                        let ic = self.dma_va.add(OFF_INPUT_CTX);
                        ptr::write_bytes(ic, 0, input_ctx_size(csz64));
                        ptr::write_volatile(
                            ic.add(input_ctx_control_offset()) as *mut InputControlContext,
                            InputControlContext::new(0, 1 << 1),
                        );
                        ptr::write_volatile(
                            ic.add(input_ctx_ep_offset(csz64, 1)) as *mut EndpointContext,
                            EndpointContext::new_ep0(ep0_mps, ep0_ring_iova, true),
                        );
                    }
                    dma_wmb();
                    let _ = self.submit_command(Trb::evaluate_context(
                        self.dma_iova + OFF_INPUT_CTX as u64,
                        slot_id,
                    ));
                }
            }
        }

        // 6. Read full 18-byte Device Descriptor.
        self.control_transfer(slot_id, SetupPacket::get_device_descriptor(18), &mut dev_buf)?;
        let dev_desc = DeviceDescriptor::parse(&dev_buf).ok_or(errno::ERR_INVAL)?;
        self.slots[s_idx].vid = dev_desc.vendor_id;
        self.slots[s_idx].pid = dev_desc.product_id;

        // 7. Read Configuration Descriptor header (9 B) then full wTotalLength.
        let mut cfg_hdr = [0u8; 9];
        self.control_transfer(slot_id, SetupPacket::get_config_descriptor(0, 9), &mut cfg_hdr)?;
        let cfg_len = u16::from_le_bytes([cfg_hdr[2], cfg_hdr[3]]).clamp(9, 1024) as usize;
        let mut cfg_buf = [0u8; 1024];
        self.control_transfer(
            slot_id,
            SetupPacket::get_config_descriptor(0, cfg_len as u16),
            &mut cfg_buf[..cfg_len],
        )?;
        let parsed = parse_config_interfaces(&cfg_buf[..cfg_len]).ok_or(errno::ERR_INVAL)?;

        // 8. Configure discovered Interrupt IN & Bulk endpoints via Configure Endpoint command.
        let mut staged_ifaces = [None; MAX_DISCOVERED_IFACES];
        let staged_count = self.configure_device_endpoints(
            slot_id,
            port_id,
            speed,
            dev_desc,
            &parsed,
            &mut staged_ifaces,
        )?;

        // 9. SET_CONFIGURATION(bConfigurationValue).
        let _ = self.control_transfer(
            slot_id,
            SetupPacket::set_configuration(parsed.config.configuration_value),
            &mut [],
        )?;

        // Only publish interfaces after both Configure Endpoint and SET_CONFIGURATION succeed.
        for info in staged_ifaces[..staged_count].iter().flatten() {
            self.publish_interface_info(*info);
        }

        // 10. Pre-post initial Interrupt IN TRBs for all Interrupt IN endpoints on this slot.
        for idx in 0..MAX_INTR_ENDPOINTS {
            if let Some(ep) = self.intr_eps[idx].as_ref() {
                if ep.slot_id == slot_id {
                    self.repost_intr_ep(idx);
                }
            }
        }

        Ok(())
    }

    fn has_free_intr_ep_slot(&self) -> bool {
        self.intr_eps.iter().any(|s| s.is_none())
    }

    fn has_free_bulk_ep_slot(&self) -> bool {
        self.bulk_eps.iter().any(|s| s.is_none())
    }

    fn configure_device_endpoints(
        &mut self,
        slot_id: u8,
        port_id: u8,
        speed: u8,
        dev_desc: DeviceDescriptor,
        parsed: &cairn_usb::ParsedConfig,
        staged_ifaces: &mut [Option<UsbInterfaceInfo>; MAX_DISCOVERED_IFACES],
    ) -> Result<usize, i64> {
        let csz64 = self.cap.context_size_64();
        let mut add_flags = 1u32 << 0; // Always include Slot Context (A0)
        let mut max_dci = 1u8;
        let mut staged_count = 0usize;

        // Clear Input Context before populating endpoints.
        unsafe {
            ptr::write_bytes(self.dma_va.add(OFF_INPUT_CTX), 0, input_ctx_size(csz64));
        }

        for iface in parsed.iter() {
            let mut primary_in: Option<ParsedEndpoint> = None;
            let mut primary_out: Option<ParsedEndpoint> = None;

            // Configure Interrupt IN endpoint if present and MPS fits in the 256 B bounce slot.
            if let Some(ep) = iface.find_intr_in() {
                let mps = ep.max_packet.max(8) as usize;
                if mps <= INTR_BOUNCE_STRIDE && self.has_free_intr_ep_slot() {
                    if let Some((dci, ring_idx, _)) = self.setup_endpoint_context(csz64, speed, ep)
                    {
                        add_flags |= 1u32 << dci;
                        if dci > max_dci {
                            max_dci = dci;
                        }
                        self.register_intr_endpoint(slot_id, iface.iface_num, ep, dci, ring_idx);
                        primary_in = Some(ep);
                    }
                }
            }

            // Configure Bulk IN / OUT endpoints if present.
            if let Some(ep) = iface.find_bulk_in() {
                if self.has_free_bulk_ep_slot() {
                    if let Some((dci, ring_idx, _)) = self.setup_endpoint_context(csz64, speed, ep)
                    {
                        add_flags |= 1u32 << dci;
                        if dci > max_dci {
                            max_dci = dci;
                        }
                        self.register_bulk_endpoint(slot_id, iface.iface_num, ep, dci, ring_idx);
                        if primary_in.is_none() {
                            primary_in = Some(ep);
                        }
                    }
                }
            }
            if let Some(ep) = iface.find_bulk_out() {
                if self.has_free_bulk_ep_slot() {
                    if let Some((dci, ring_idx, _)) = self.setup_endpoint_context(csz64, speed, ep)
                    {
                        add_flags |= 1u32 << dci;
                        if dci > max_dci {
                            max_dci = dci;
                        }
                        self.register_bulk_endpoint(slot_id, iface.iface_num, ep, dci, ring_idx);
                        primary_out = Some(ep);
                    }
                }
            }

            if staged_count < staged_ifaces.len() {
                staged_ifaces[staged_count] = Some(Self::build_interface_info(
                    slot_id,
                    port_id,
                    speed,
                    dev_desc,
                    iface,
                    primary_in,
                    primary_out,
                ));
                staged_count += 1;
            }
        }

        if add_flags != (1u32 << 0) {
            unsafe {
                let ic = self.dma_va.add(OFF_INPUT_CTX);
                ptr::write_volatile(
                    ic.add(input_ctx_control_offset()) as *mut InputControlContext,
                    InputControlContext::new(0, add_flags),
                );
                ptr::write_volatile(
                    ic.add(input_ctx_slot_offset(csz64)) as *mut SlotContext,
                    SlotContext::new_root_device(0, speed, max_dci, port_id, 0),
                );
            }
            dma_wmb();
            self.submit_command(Trb::configure_endpoint(
                self.dma_iova + OFF_INPUT_CTX as u64,
                slot_id,
                false,
            ))?;
        }
        Ok(staged_count)
    }

    fn setup_endpoint_context(
        &mut self,
        csz64: bool,
        speed: u8,
        ep: ParsedEndpoint,
    ) -> Option<(u8, u8, u64)> {
        let dci = dci_from_ep_addr(ep.ep_addr);
        if !(2..=31).contains(&dci) {
            return None;
        }
        let (ring_idx, ring_iova) = self.alloc_xfer_ring()?;
        let xhci_ep_ty = ep_type::from_usb(ep.ep_type, ep.is_in());
        let ep_desc = cairn_usb::EndpointDescriptor {
            ep_addr: ep.ep_addr,
            attributes: ep.ep_type,
            max_packet: ep.max_packet,
            interval: ep.interval,
        };
        let xhci_interval = ep_desc.xhci_interval(speed);
        let mps = ep.max_packet.max(8);
        let max_esit = if ep.ep_type == ep_xfer_type::INTERRUPT {
            mps as u32
        } else {
            0
        };
        let avg_trb = if ep.ep_type == ep_xfer_type::INTERRUPT {
            mps.min(1024)
        } else {
            1024
        };
        let ep_ctx = EndpointContext::new_endpoint(
            xhci_ep_ty,
            mps,
            xhci_interval,
            0,
            max_esit,
            avg_trb,
            ring_iova,
            true,
        );
        unsafe {
            let ic = self.dma_va.add(OFF_INPUT_CTX);
            ptr::write_volatile(
                ic.add(input_ctx_ep_offset(csz64, dci)) as *mut EndpointContext,
                ep_ctx,
            );
        }
        Some((dci, ring_idx, ring_iova))
    }

    fn register_intr_endpoint(
        &mut self,
        slot_id: u8,
        iface_num: u8,
        ep: ParsedEndpoint,
        dci: u8,
        ring_idx: u8,
    ) {
        let mps = ep.max_packet.max(8).min(INTR_BOUNCE_STRIDE as u16);
        for idx in 0..MAX_INTR_ENDPOINTS {
            if self.intr_eps[idx].is_none() {
                self.intr_eps[idx] = Some(IntrEndpointState {
                    slot_id,
                    iface_num,
                    ep_addr: ep.ep_addr,
                    dci,
                    ring_idx,
                    bounce_idx: idx as u8,
                    mps,
                    pending_trb_iova: 0,
                    queue: [IntrReport::default(); INTR_QUEUE_DEPTH],
                    head: 0,
                    tail: 0,
                    count: 0,
                });
                return;
            }
        }
    }

    fn register_bulk_endpoint(
        &mut self,
        slot_id: u8,
        iface_num: u8,
        ep: ParsedEndpoint,
        dci: u8,
        ring_idx: u8,
    ) {
        for slot in &mut self.bulk_eps {
            if slot.is_none() {
                *slot = Some(BulkEndpointState {
                    slot_id,
                    iface_num,
                    ep_addr: ep.ep_addr,
                    dci,
                    ring_idx,
                });
                return;
            }
        }
    }

    fn build_interface_info(
        slot_id: u8,
        port_id: u8,
        speed: u8,
        dev_desc: DeviceDescriptor,
        iface: &ParsedInterface,
        ep_in: Option<ParsedEndpoint>,
        ep_out: Option<ParsedEndpoint>,
    ) -> UsbInterfaceInfo {
        UsbInterfaceInfo {
            slot_id,
            port_id,
            speed,
            iface_num: iface.iface_num,
            class: iface.class,
            subclass: iface.subclass,
            protocol: iface.protocol,
            claimed: 0,
            vid: dev_desc.vendor_id,
            pid: dev_desc.product_id,
            ep_in: ep_in.map(|e| e.ep_addr).unwrap_or(0),
            ep_in_interval: ep_in.map(|e| e.interval).unwrap_or(0),
            ep_in_mps: ep_in.map(|e| e.max_packet).unwrap_or(0),
            ep_out: ep_out.map(|e| e.ep_addr).unwrap_or(0),
            ep_out_interval: ep_out.map(|e| e.interval).unwrap_or(0),
            ep_out_mps: ep_out.map(|e| e.max_packet).unwrap_or(0),
            hid_report_len: iface.hid_report_len,
            reserved: 0,
        }
    }

    fn publish_interface_info(&mut self, info: UsbInterfaceInfo) {
        for slot in &mut self.ifaces {
            if slot.is_none() {
                *slot = Some(info);
                return;
            }
        }
    }

    fn repost_intr_ep(&mut self, idx: usize) {
        let Some(ep) = self.intr_eps[idx].as_mut() else {
            return;
        };
        let slot_id = ep.slot_id;
        let dci = ep.dci;
        let ring_idx = ep.ring_idx as usize;
        let bounce_off = OFF_INTR_BOUNCE + (ep.bounce_idx as usize) * INTR_BOUNCE_STRIDE;
        let mps = ep.mps as u32;

        if let Some(ring) = self.xfer_rings[ring_idx].as_mut() {
            if let Some(trb_iova) =
                ring.try_push(Trb::normal(self.dma_iova + bounce_off as u64, mps, true, true))
            {
                ep.pending_trb_iova = trb_iova;
                self.ring_doorbell(slot_id, dci as u32);
            }
        }
    }

    fn handle_async_event(&mut self, ev: XhciEvent) {
        match ev {
            XhciEvent::TransferEvent(te) => {
                // Match Interrupt IN endpoint completion.
                let mut matched_idx = None;
                for idx in 0..MAX_INTR_ENDPOINTS {
                    if let Some(ep) = self.intr_eps[idx].as_ref() {
                        if ep.slot_id == te.slot_id && ep.dci == te.ep_id {
                            matched_idx = Some(idx);
                            break;
                        }
                    }
                }
                if let Some(idx) = matched_idx {
                    if let Some(ep) = self.intr_eps[idx].as_ref() {
                        if let Some(ring) = self.xfer_rings[ep.ring_idx as usize].as_mut() {
                            ring.complete(1);
                        }
                    }
                    if te.is_ok() {
                        if let Some(ep) = self.intr_eps[idx].as_mut() {
                            let expected = ep.mps as usize;
                            let got = expected.saturating_sub(te.residual_len as usize);
                            if got > 0 {
                                let bounce_off =
                                    OFF_INTR_BOUNCE + (ep.bounce_idx as usize) * INTR_BOUNCE_STRIDE;
                                dma_rmb();
                                let mut tmp = [0u8; INTR_MAX_REPORT_LEN];
                                let copy_len = got.min(INTR_MAX_REPORT_LEN);
                                unsafe {
                                    let src = self.dma_va.add(bounce_off);
                                    for (i, b) in tmp[..copy_len].iter_mut().enumerate() {
                                        *b = ptr::read_volatile(src.add(i));
                                    }
                                }
                                ep.push_report(&tmp[..copy_len]);
                                self.intr_data_ready = true;
                            }
                        }
                        self.repost_intr_ep(idx);
                    } else if matches!(
                        te.completion_code,
                        cc::STALL_ERROR
                            | cc::USB_TRANSACTION_ERROR
                            | cc::BABBLE_DETECTED
                            | cc::DATA_BUFFER_ERROR
                            | cc::TRB_ERROR
                    ) {
                        // Defer Reset Endpoint + Set TR Dequeue + repost outside the event loop.
                        self.pending_intr_recover_mask |= 1u32 << idx;
                    }
                }
            }
            XhciEvent::PortStatusChange(psc) => {
                if psc.port_id >= 1 && psc.port_id <= self.cap.max_ports() {
                    let ps = self.op_read32(op_reg::portsc(psc.port_id));
                    self.op_write32(
                        op_reg::portsc(psc.port_id),
                        portsc::write_clear(ps, portsc::CHANGE_BITS),
                    );
                    if psc.port_id <= 64 {
                        self.pending_ports |= 1u64 << (psc.port_id - 1);
                    }
                }
            }
            _ => {}
        }
    }

    /// Drains all ready Event Ring TRBs, handling Interrupt IN completions, halted endpoint
    /// recovery, and hot-plug connect/disconnect/hot-swap transitions.
    fn drain_events(&mut self, claims: &mut UsbClaimTable) -> usize {
        let mut drained = 0usize;

        while let Some(trb) = self.event_ring.pop() {
            drained += 1;
            let ev = trb.parse_event();
            self.handle_async_event(ev);
        }

        if drained > 0 {
            self.ack_event_ring();
        }

        // Recover any halted Interrupt IN endpoints outside the event-pop loop.
        let recover_mask = self.pending_intr_recover_mask;
        if recover_mask != 0 {
            self.pending_intr_recover_mask = 0;
            for idx in 0..MAX_INTR_ENDPOINTS {
                if (recover_mask & (1u32 << idx)) == 0 {
                    continue;
                }
                if let Some((slot_id, dci, ring_idx)) =
                    self.intr_eps[idx].as_ref().map(|e| (e.slot_id, e.dci, e.ring_idx as usize))
                {
                    if self.slots[slot_id as usize].active {
                        self.recover_halted_endpoint(slot_id, dci, ring_idx);
                        self.repost_intr_ep(idx);
                    }
                }
            }
        }

        // Process deferred hot-plug connect/disconnect/hot-swap transitions (including events
        // observed during synchronous commands or transfers).
        let pending_ports = self.pending_ports;
        if pending_ports != 0 {
            self.pending_ports = 0;
            let max_ports = self.cap.max_ports().min(64);
            for port_id in 1..=max_ports {
                if (pending_ports & (1u64 << (port_id - 1))) == 0 {
                    continue;
                }
                let ps = self.op_read32(op_reg::portsc(port_id));
                let existing_slot = self.find_slot_by_port(port_id);
                if let Some(slot_id) = existing_slot {
                    if (ps & portsc::CCS) == 0 || (ps & portsc::PED) == 0 {
                        self.disconnect_slot(slot_id, claims);
                        if (ps & portsc::CCS) != 0 {
                            let _ = self.enumerate_port(port_id);
                        }
                    }
                } else if (ps & portsc::CCS) != 0 {
                    let _ = self.enumerate_port(port_id);
                }
            }
        }

        drained
    }

    fn find_slot_by_port(&self, port_id: u8) -> Option<u8> {
        for s in 1..=MAX_SLOTS {
            if self.slots[s].active && self.slots[s].port_id == port_id {
                return Some(s as u8);
            }
        }
        None
    }

    fn disconnect_slot(&mut self, slot_id: u8, claims: &mut UsbClaimTable) {
        let s_idx = slot_id as usize;
        if s_idx == 0 || s_idx > MAX_SLOTS || !self.slots[s_idx].active {
            return;
        }
        claims.revoke_slot(slot_id);
        self.rollback_slot(slot_id);
    }

    fn find_interface(&self, slot_id: u8, iface_num: u8) -> Option<UsbInterfaceInfo> {
        self.ifaces
            .iter()
            .flatten()
            .copied()
            .find(|i| i.slot_id == slot_id && i.iface_num == iface_num)
    }

    fn pop_intr_report(
        &mut self,
        slot_id: u8,
        iface_num: u8,
        ep_addr: u8,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        let s_idx = slot_id as usize;
        if s_idx == 0 || s_idx > MAX_SLOTS || !self.slots[s_idx].active {
            return Err(errno::ERR_REVOKED);
        }
        for ep in self.intr_eps.iter_mut().flatten() {
            if ep.slot_id == slot_id && ep.ep_addr == ep_addr {
                if ep.iface_num != iface_num {
                    return Err(errno::ERR_PERM);
                }
                return Ok(ep.pop_report(out));
            }
        }
        Err(errno::ERR_INVAL)
    }

    fn active_device_count(&self) -> usize {
        self.slots[1..].iter().filter(|s| s.active).count()
    }

    fn interface_count(&self) -> usize {
        self.ifaces.iter().filter(|i| i.is_some()).count()
    }

    /// Halts the xHCI controller and unmaps its 256 KiB IOMMU DMA pool.
    fn shutdown_and_unmap(self, sys: &mut SystemRing, next_ud: &mut u64) -> i64 {
        let cmd = self.op_read32(op_reg::USBCMD);
        self.op_write32(op_reg::USBCMD, cmd & !(usbcmd::RS | usbcmd::INTE));
        self.ir0_write32(rt_reg::IR_IMAN, rt_reg::IMAN_IP);
        dma_mb();
        for spin in 0..500_000usize {
            if (self.op_read32(op_reg::USBSTS) & usbsts::HCH) != 0 {
                break;
            }
            if (spin + 1) % YIELD_STRIDE == 0 {
                yield_vcore();
            } else {
                spin_loop();
            }
        }
        unmap_iommu_range(sys, next_ud, self.iommu_cap, self.dma_iova, XHCI_DMA_LEN);
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_CAP_REVOKE,
            flags: sqe_flags::FORCE_CASCADE,
            cap_or_grant: self.iommu_cap.raw(),
            user_data: bump_ud(next_ud),
            ..Sqe::default()
        });
        errno::OK
    }
}

fn find_xhci_pci(sys: &mut SystemRing, next_ud: &mut u64) -> Result<XhciPciMeta, i64> {
    for dev_idx in 0..MAX_PCI_DEVICES {
        let Ok(cqe) = sys.submit_sync(Sqe {
            opcode: opcode::OP_PCI_ENUM_INFO,
            user_data: bump_ud(next_ud),
            args: [dev_idx, pci_query::IDENTITY, 0, 0],
            ..Sqe::default()
        }) else {
            break;
        };
        if cqe.result < 0 {
            break;
        }
        if is_xhci_pci_class(cqe.aux64) {
            let vendor_id = ((cqe.result as u64 >> 16) & 0xFFFF) as u16;
            let device_id = (cqe.result as u64 & 0xFFFF) as u16;
            let irq_line = (cqe.aux32 & 0xFF) as u8;
            let bdf = cqe.aux32 >> 8;
            let bus = ((bdf >> 8) & 0xFF) as u8;
            let dev = ((bdf >> 3) & 0x1F) as u8;
            let func = (bdf & 0x07) as u8;
            return Ok(XhciPciMeta {
                dev_idx,
                vendor_id,
                device_id,
                bus,
                dev,
                func,
                irq_line,
            });
        }
    }
    Err(errno::ERR_INVAL)
}

fn unmap_iommu_range(
    sys: &mut SystemRing,
    next_ud: &mut u64,
    iommu_cap: CapId,
    iova: u64,
    len: u64,
) {
    let mut off = 0u64;
    while off < len {
        let chunk = (len - off).min(IOMMU_MAP_CHUNK);
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_IOMMU_UNMAP,
            cap_or_grant: iommu_cap.raw(),
            user_data: bump_ud(next_ud),
            args: [iova + off, chunk, 0, 0],
            ..Sqe::default()
        });
        off += chunk;
    }
}

const CLIENT_SLOT_CONFIG: ClientSlotConfig = ClientSlotConfig {
    ring_va_base: cairn_rt::RING_VA_POOL_BASE,
    ring_stride: cairn_rt::RING_VA_POOL_STRIDE,
    ep_cap_base: 0,
    doorbell_tag_base: SYS_UD_DOORBELL_BASE,
    ring_create_flags: sqe_flags::RING_CREATE_RESET,
    default_slot_size: USB_CLIENT_SLAB_SLOT_SIZE,
};

struct UsbClientMeta {
    class_mask: u32,
    pending_cqe: Option<Cqe>,
    backpressured: bool,
}

type UsbClientTable = ClientSlotTable<UsbClientMeta, MAX_USB_CLIENTS>;

struct UsbState {
    ctrl: Option<XhciController>,
    irq_cap: Option<CapId>,
    supervisor_ep_cap: CapId,
    claims: UsbClaimTable,
    next_ud: u64,
    requests_served: u64,
    /// Reusable scratch buffer for `BULK_XFER` (avoids up to 32 KiB heap alloc/zero per transfer).
    bulk_scratch: alloc::vec::Vec<u8>,
}

fn write_hex_u16(w: &mut TextWriter<'_>, val: u16) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = [
        HEX[((val >> 12) & 0xF) as usize],
        HEX[((val >> 8) & 0xF) as usize],
        HEX[((val >> 4) & 0xF) as usize],
        HEX[(val & 0xF) as usize],
    ];
    if let Ok(s) = core::str::from_utf8(&bytes) {
        w.write_str(s);
    }
}

fn write_describe(dst: &mut [u8], st: &UsbState) -> usize {
    let mut w = TextWriter::new(dst);
    w.write_str("service  : usb-svc\n");
    w.write_str("protocol : cairn.usb.v1\n");
    w.write_str(
        "ops      : ENUM_INTERFACES(1) CLAIM_INTERFACE(2) RELEASE_INTERFACE(3) CONTROL_XFER(4) INTR_RECV(5) BULK_XFER(6) RESET_PORT(7) SHUTDOWN(8) DESCRIBE(65535)\n",
    );
    if let Some(ctrl) = st.ctrl.as_ref() {
        w.write_str("xhci     : pci ");
        w.write_u64(ctrl.pci.bus as u64);
        w.write_str(":");
        w.write_u64(ctrl.pci.dev as u64);
        w.write_str(".");
        w.write_u64(ctrl.pci.func as u64);
        w.write_str(" vid=0x");
        write_hex_u16(&mut w, ctrl.pci.vendor_id);
        w.write_str(" pid=0x");
        write_hex_u16(&mut w, ctrl.pci.device_id);
        w.write_str("\niommu    : ");
        w.write_str(iommu_name(ctrl.iommu_kind));
        w.write_str("\nports    : ");
        w.write_u64(ctrl.cap.max_ports() as u64);
        w.write_str(" devices=");
        w.write_u64(ctrl.active_device_count() as u64);
        w.write_str(" ifaces=");
        w.write_u64(ctrl.interface_count() as u64);
        w.write_str("\nclaims   : ");
        w.write_u64(st.claims.active_count() as u64);
        w.write_str("\nirqs     : ");
        w.write_u64(ctrl.irq_count);
        w.write_str("\n");
    } else {
        w.write_str("xhci     : unavailable\n");
    }
    w.write_str("requests : ");
    w.write_u64(st.requests_served);
    w.write_str("\n");
    w.written()
}

fn prepare_usb_sqe(sqe: &Sqe, slab: &SlabView, inflight: &mut InflightSlotSet) -> i64 {
    match sqe.opcode {
        usb_op::ENUM_INTERFACES => {
            if (sqe.len as usize) < USB_INTERFACE_INFO_SIZE {
                errno::ERR_INVAL
            } else {
                RpcServer::acquire_slab_range(slab, inflight, sqe, true)
            }
        }
        usb_op::CONTROL_XFER => {
            if sqe.len == 0 {
                errno::OK
            } else if (sqe.len as usize) > EP0_BOUNCE_LEN {
                errno::ERR_INVAL
            } else {
                RpcServer::acquire_slab_range(slab, inflight, sqe, true)
            }
        }
        usb_op::INTR_RECV => {
            if sqe.len == 0 {
                errno::ERR_INVAL
            } else {
                RpcServer::acquire_slab_range(slab, inflight, sqe, true)
            }
        }
        usb_op::BULK_XFER => {
            if sqe.len == 0 || (sqe.len as usize) > BULK_BOUNCE_LEN {
                errno::ERR_INVAL
            } else {
                RpcServer::acquire_slab_range(slab, inflight, sqe, true)
            }
        }
        _ => errno::OK,
    }
}

fn attach_direct_client(
    st: &mut UsbState,
    clients: &mut UsbClientTable,
    sys: &mut SystemRing,
    grant_id: u32,
    escrow_seq_token: u64,
    allowed_class_mask: u32,
    requested_slot_size: u32,
) -> Result<u32, i64> {
    let slot_idx = clients.attach_first_free(
        sys,
        &mut st.next_ud,
        st.supervisor_ep_cap,
        grant_id,
        escrow_seq_token,
        requested_slot_size,
        |_, _, _| {
            Ok(UsbClientMeta {
                class_mask: allowed_class_mask,
                pending_cqe: None,
                backpressured: false,
            })
        },
    )?;
    Ok(slot_idx as u32)
}

fn detach_direct_client(
    st: &mut UsbState,
    clients: &mut UsbClientTable,
    sys: &mut SystemRing,
    slot_idx: usize,
) -> i64 {
    let Ok(detached) = clients.detach(slot_idx, sys, &mut st.next_ud) else {
        return errno::ERR_INVAL;
    };
    if detached.is_some() {
        let _ = st.claims.release_owner(UsbClientId::Direct(slot_idx as u8));
    }
    errno::OK
}

fn dispatch_usb_sqe(
    st: &mut UsbState,
    clients: &mut UsbClientTable,
    srv: &mut RpcServer,
    sys: &mut SystemRing,
    sqe: Sqe,
    err: i64,
    caller: UsbClientId,
    allowed_class_mask: u32,
) -> ServerAction {
    let is_supervisor = caller == UsbClientId::Supervisor;
    let mut is_shutdown = false;

    let reply = match sqe.opcode {
        usb_op::ENUM_INTERFACES => {
            if err != errno::OK {
                Cqe::slab(
                    sqe.user_data,
                    err,
                    0,
                    sqe.slab_slot,
                    sqe.slab_gen,
                    sqe.slot_idx,
                    0,
                )
            } else {
                let class_filter = (sqe.args[0] & 0xFF) as u8;
                let mut filtered = [UsbInterfaceInfo::default(); MAX_DISCOVERED_IFACES];
                let mut n = 0usize;
                if let Some(ctrl) = st.ctrl.as_ref() {
                    for info in ctrl.ifaces.iter().flatten() {
                        if !class_allowed(allowed_class_mask, info.class) {
                            continue;
                        }
                        if class_filter != USB_CLASS_ANY && info.class != class_filter {
                            continue;
                        }
                        let mut rec = *info;
                        rec.claimed = u8::from(st.claims.is_claimed(rec.slot_id, rec.iface_num));
                        filtered[n] = rec;
                        n += 1;
                    }
                }
                let result = match srv.slab_mut().slot_slice_mut(
                    sqe.slot_idx,
                    sqe.slab_offset,
                    sqe.len,
                ) {
                    Some(dst) => {
                        let (_cnt, bytes) = encode_interface_list(&filtered[..n], dst);
                        bytes as i64
                    }
                    None => errno::ERR_INVAL,
                };
                let _ = srv.release_slot(sqe.slot_idx);
                Cqe::slab(
                    sqe.user_data,
                    result,
                    0,
                    sqe.slab_slot,
                    sqe.slab_gen,
                    sqe.slot_idx,
                    0,
                )
            }
        }

        usb_op::CLAIM_INTERFACE => {
            let slot_id = (sqe.args[0] & 0xFF) as u8;
            let iface_num = (sqe.args[1] & 0xFF) as u8;
            let iface = st
                .ctrl
                .as_ref()
                .and_then(|c| c.find_interface(slot_id, iface_num));
            match iface {
                Some(info) => match st.claims.claim(
                    caller,
                    allowed_class_mask,
                    slot_id,
                    iface_num,
                    info.class,
                ) {
                    Ok(token) => Cqe {
                        user_data: sqe.user_data,
                        result: errno::OK,
                        flags: 0,
                        aux32: info.class as u32,
                        aux64: token,
                    },
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                },
                None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
            }
        }

        usb_op::RELEASE_INTERFACE => {
            let token = sqe.args[0];
            let res = match st.claims.release(caller, token) {
                Ok(_) => errno::OK,
                Err(e) => e,
            };
            Cqe::simple(sqe.user_data, res, 0)
        }

        usb_op::CONTROL_XFER => {
            let has_slab = sqe.len > 0;
            if err != errno::OK {
                if has_slab {
                    Cqe::slab(
                        sqe.user_data,
                        err,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                } else {
                    Cqe::simple(sqe.user_data, err, 0)
                }
            } else {
                let token = sqe.args[0];
                let (bm_req, b_req, w_val, w_idx, w_len) = unpack_setup(sqe.args[1], sqe.args[2]);
                let setup = SetupPacket::new(bm_req, b_req, w_val, w_idx, w_len);
                let arg_is_in = (sqe.args[3] & 1) != 0;
                let is_in = setup.is_in();

                let res = if (w_len as usize) != (sqe.len as usize) || arg_is_in != is_in {
                    errno::ERR_INVAL
                } else {
                    match st.claims.validate(caller, token) {
                        Ok(claim) => {
                            match validate_control_request(&claim, bm_req, b_req, w_val, w_idx) {
                                Ok(()) => {
                                    let xfer_len = (sqe.len as usize).min(EP0_BOUNCE_LEN);
                                    let mut tmp = alloc::vec![0u8; xfer_len];
                                    let mut copy_ok = true;
                                    if xfer_len > 0 && !is_in {
                                        if let Some(src) = srv.slab().slot_slice(
                                            sqe.slot_idx,
                                            sqe.slab_offset,
                                            xfer_len as u32,
                                        ) {
                                            tmp.copy_from_slice(src);
                                        } else {
                                            copy_ok = false;
                                        }
                                    }
                                    if !copy_ok {
                                        errno::ERR_INVAL
                                    } else if let Some(ctrl) = st.ctrl.as_mut() {
                                        let ep_recipient_ok = if (bm_req & 0x1F) == 0x02 {
                                            ctrl.endpoint_belongs_to_iface(
                                                claim.slot_id,
                                                claim.iface_num,
                                                (w_idx & 0xFF) as u8,
                                            )
                                        } else {
                                            true
                                        };
                                        if !ep_recipient_ok {
                                            errno::ERR_PERM
                                        } else {
                                            match ctrl.control_transfer(
                                                claim.slot_id,
                                                setup,
                                                &mut tmp,
                                            ) {
                                                Ok(n) => {
                                                    if n > 0 && is_in {
                                                        match srv.slab_mut().slot_slice_mut(
                                                            sqe.slot_idx,
                                                            sqe.slab_offset,
                                                            n as u32,
                                                        ) {
                                                            Some(dst) => {
                                                                dst.copy_from_slice(&tmp[..n]);
                                                                n as i64
                                                            }
                                                            None => errno::ERR_INVAL,
                                                        }
                                                    } else {
                                                        n as i64
                                                    }
                                                }
                                                Err(e) => e,
                                            }
                                        }
                                    } else {
                                        errno::ERR_INVAL
                                    }
                                }
                                Err(e) => e,
                            }
                        }
                        Err(e) => e,
                    }
                };

                if has_slab {
                    let _ = srv.release_slot(sqe.slot_idx);
                    Cqe::slab(
                        sqe.user_data,
                        res,
                        0,
                        sqe.slab_slot,
                        sqe.slab_gen,
                        sqe.slot_idx,
                        0,
                    )
                } else {
                    Cqe::simple(sqe.user_data, res, 0)
                }
            }
        }

        usb_op::INTR_RECV => {
            if err != errno::OK {
                Cqe::slab(
                    sqe.user_data,
                    err,
                    0,
                    sqe.slab_slot,
                    sqe.slab_gen,
                    sqe.slot_idx,
                    0,
                )
            } else {
                let token = sqe.args[0];
                let ep_addr = (sqe.args[1] & 0xFF) as u8;
                let res = match st.claims.validate(caller, token) {
                    Ok(claim) => {
                        let req_len = (sqe.len as usize).min(INTR_MAX_REPORT_LEN);
                        let mut tmp = [0u8; INTR_MAX_REPORT_LEN];
                        if let Some(ctrl) = st.ctrl.as_mut() {
                            match ctrl.pop_intr_report(
                                claim.slot_id,
                                claim.iface_num,
                                ep_addr,
                                &mut tmp[..req_len],
                            ) {
                                Ok(0) => 0,
                                Ok(n) => match srv.slab_mut().slot_slice_mut(
                                    sqe.slot_idx,
                                    sqe.slab_offset,
                                    n as u32,
                                ) {
                                    Some(dst) => {
                                        dst.copy_from_slice(&tmp[..n]);
                                        n as i64
                                    }
                                    None => errno::ERR_INVAL,
                                },
                                Err(e) => e,
                            }
                        } else {
                            errno::ERR_REVOKED
                        }
                    }
                    Err(e) => e,
                };
                let _ = srv.release_slot(sqe.slot_idx);
                Cqe::slab(
                    sqe.user_data,
                    res,
                    0,
                    sqe.slab_slot,
                    sqe.slab_gen,
                    sqe.slot_idx,
                    0,
                )
            }
        }

        usb_op::BULK_XFER => {
            if err != errno::OK {
                Cqe::slab(
                    sqe.user_data,
                    err,
                    0,
                    sqe.slab_slot,
                    sqe.slab_gen,
                    sqe.slot_idx,
                    0,
                )
            } else {
                let token = sqe.args[0];
                let ep_addr = (sqe.args[1] & 0xFF) as u8;
                let is_in = (ep_addr & 0x80) != 0;
                let res = match st.claims.validate(caller, token) {
                    Ok(claim) => {
                        let len = (sqe.len as usize).min(BULK_BOUNCE_LEN);
                        if st.bulk_scratch.len() < len {
                            st.bulk_scratch.resize(len, 0);
                        }
                        let tmp = &mut st.bulk_scratch[..len];
                        let mut copy_ok = true;
                        if !is_in {
                            if let Some(src) =
                                srv.slab().slot_slice(sqe.slot_idx, sqe.slab_offset, len as u32)
                            {
                                tmp.copy_from_slice(src);
                            } else {
                                copy_ok = false;
                            }
                        }
                        if !copy_ok {
                            errno::ERR_INVAL
                        } else if let Some(ctrl) = st.ctrl.as_mut() {
                            match ctrl.bulk_transfer(
                                claim.slot_id,
                                claim.iface_num,
                                ep_addr,
                                tmp,
                            ) {
                                Ok(n) => {
                                    if is_in && n > 0 {
                                        match srv.slab_mut().slot_slice_mut(
                                            sqe.slot_idx,
                                            sqe.slab_offset,
                                            n as u32,
                                        ) {
                                            Some(dst) => {
                                                dst.copy_from_slice(&tmp[..n]);
                                                n as i64
                                            }
                                            None => errno::ERR_INVAL,
                                        }
                                    } else {
                                        n as i64
                                    }
                                }
                                Err(e) => e,
                            }
                        } else {
                            errno::ERR_REVOKED
                        }
                    }
                    Err(e) => e,
                };
                let _ = srv.release_slot(sqe.slot_idx);
                Cqe::slab(
                    sqe.user_data,
                    res,
                    0,
                    sqe.slab_slot,
                    sqe.slab_gen,
                    sqe.slot_idx,
                    0,
                )
            }
        }

        usb_op::RESET_PORT => {
            let token = sqe.args[0];
            let res = match st.claims.validate(caller, token) {
                Ok(claim) => {
                    if let Some(ctrl) = st.ctrl.as_mut() {
                        let port_id = ctrl.slots[claim.slot_id as usize].port_id;
                        if port_id != 0 {
                            ctrl.disconnect_slot(claim.slot_id, &mut st.claims);
                            match ctrl.enumerate_port(port_id) {
                                Ok(_) => errno::OK,
                                Err(e) => e,
                            }
                        } else {
                            errno::ERR_REVOKED
                        }
                    } else {
                        errno::ERR_REVOKED
                    }
                }
                Err(e) => e,
            };
            Cqe::simple(sqe.user_data, res, 0)
        }

        usb_op::ATTACH_CLIENT => {
            if !is_supervisor {
                Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
            } else {
                let grant_id = sqe.cap_or_grant;
                let class_mask = sqe.args[0] as u32;
                let slot_size = sqe.args[1] as u32;
                let seq_token = sqe.args[2];
                match attach_direct_client(
                    st,
                    clients,
                    sys,
                    grant_id,
                    seq_token,
                    class_mask,
                    slot_size,
                ) {
                    Ok(slot_idx) => Cqe::simple(sqe.user_data, slot_idx as i64, 0),
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                }
            }
        }

        usb_op::DETACH_CLIENT => {
            if !is_supervisor {
                Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
            } else {
                let res = detach_direct_client(st, clients, sys, sqe.args[0] as usize);
                Cqe::simple(sqe.user_data, res, 0)
            }
        }

        SVC_OP_DESCRIBE => srv.handle_describe(&sqe, err, DEFAULT_DESCRIBE_MAX_LEN, |dst| {
            write_describe(dst, st)
        }),

        usb_op::SHUTDOWN => {
            if !is_supervisor {
                Cqe::simple(sqe.user_data, errno::ERR_PERM, 0)
            } else {
                is_shutdown = true;
                for idx in 0..MAX_USB_CLIENTS {
                    let _ = detach_direct_client(st, clients, sys, idx);
                }
                if let Some(cap) = st.irq_cap.take() {
                    let _ = sys.submit_sync(Sqe {
                        opcode: opcode::OP_WATCH_DEL,
                        cap_or_grant: cap.raw(),
                        user_data: bump_ud(&mut st.next_ud),
                        ..Sqe::default()
                    });
                    let _ = sys.submit_sync(Sqe {
                        opcode: opcode::OP_CAP_REVOKE,
                        flags: sqe_flags::FORCE_CASCADE,
                        cap_or_grant: cap.raw(),
                        user_data: bump_ud(&mut st.next_ud),
                        ..Sqe::default()
                    });
                }
                let res = match st.ctrl.take() {
                    Some(ctrl) => ctrl.shutdown_and_unmap(sys, &mut st.next_ud),
                    None => errno::OK,
                };
                Cqe::simple(sqe.user_data, res, 0)
            }
        }

        _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
    };

    st.requests_served = st.requests_served.saturating_add(1);
    if is_shutdown {
        ServerAction::Shutdown(reply)
    } else {
        ServerAction::Reply(reply)
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let active_bitmap = unsafe { boot.active_bitmap() };
    let mut server = unsafe { RpcServer::from_bootstrap(&boot, 0) }
        .with_doorbell_tag(SYS_UD_DOORBELL_BASE);

    let mut next_ud = 1u64;
    if HEAP.init_default(&mut sys).is_err() {
        RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 1);
    }

    let ctrl = XhciController::probe_and_init(&mut sys, &mut next_ud).ok();

    let mut irq_cap: Option<CapId> = None;
    if let Some(c) = ctrl.as_ref() {
        let hw_irq = c.pci.irq_line;
        if hw_irq != 0 {
            if let Ok(claim) = sys.submit_sync(Sqe {
                opcode: opcode::OP_IRQ_CLAIM,
                user_data: bump_ud(&mut next_ud),
                args: [hw_irq as u64, 0, 0, 0],
                ..Sqe::default()
            }) && claim.result >= 0
            {
                let cap = CapId(claim.result as u32);
                if let Ok(watch) = sys.submit_sync(Sqe {
                    opcode: opcode::OP_WATCH_ADD,
                    cap_or_grant: cap.raw(),
                    user_data: bump_ud(&mut next_ud),
                    args: [USB_IRQ_WATCH_IDX, 0, 0, 0],
                    ..Sqe::default()
                }) && watch.result >= 0
                {
                    c.ack_event_ring();
                    let _ = sys.submit_sync(Sqe {
                        opcode: opcode::OP_IRQ_ACK,
                        cap_or_grant: cap.raw(),
                        user_data: bump_ud(&mut next_ud),
                        ..Sqe::default()
                    });
                    irq_cap = Some(cap);
                }
            }
        }
    }

    let clock = ClockVdso::map(&mut sys, &mut next_ud).with_fallback(1_000_000, 1_000);
    let mut state = UsbState {
        ctrl,
        irq_cap,
        supervisor_ep_cap: CapId(boot.cap_endpoint_cap),
        claims: UsbClaimTable::new(),
        next_ud,
        requests_served: 0,
        bulk_scratch: alloc::vec::Vec::new(),
    };
    let mut clients = UsbClientTable::new(CLIENT_SLOT_CONFIG);

    'service: loop {
        if let Some(mb) = lifecycle_mailbox_from_slab(server.slab()) {
            let now_ns = clock
                .mono_ns_or_sys_info(&mut sys, &mut state.next_ud)
                .unwrap_or(0);
            mb.beat(now_ns);
        }

        let mut irq_fired = false;
        server.drain_wakeups(&mut sys, active_bitmap, |watch_idx| {
            if watch_idx == USB_IRQ_WATCH_IDX as usize {
                irq_fired = true;
            }
        });
        clients.clear_all_notify_on_empty();

        // Drain xHCI Event Ring and observe level-triggered INTx discipline:
        // drain -> ERDP|EHB -> clear IMAN.IP & USBSTS.EINT -> OP_IRQ_ACK.
        let mut intr_ready = false;
        if let Some(ctrl) = state.ctrl.as_mut() {
            let drained = ctrl.drain_events(&mut state.claims);
            if ctrl.intr_data_ready {
                ctrl.intr_data_ready = false;
                intr_ready = true;
            }
            if irq_fired || drained > 0 {
                if irq_fired {
                    ctrl.irq_count = ctrl.irq_count.saturating_add(1);
                }
                ctrl.ack_event_ring();
                if irq_fired
                    && let Some(cap) = state.irq_cap
                {
                    let _ = sys.submit_sync(Sqe {
                        opcode: opcode::OP_IRQ_ACK,
                        cap_or_grant: cap.raw(),
                        user_data: bump_ud(&mut state.next_ud),
                        ..Sqe::default()
                    });
                }
            }
        }
        if intr_ready {
            // Wake waiting HID/class clients when new Interrupt IN reports arrive.
            for client in clients.iter() {
                let _ = sys.push_doorbell_ring(client.db_cap, bump_ud(&mut state.next_ud));
            }
            let _ = sys.submit();
            let _ = sys.drain_cq(|_| {});
        }

        let mut did_work = false;

        // 1. Service supervisor ring.
        let (sup_batch, sup_len) =
            server.poll_batch::<DEFAULT_MAX_BATCH>(|op| op == usb_op::SHUTDOWN, prepare_usb_sqe);
        if sup_len > 0 {
            did_work = true;
            let mut should_shutdown = false;
            for &(sqe, err) in &sup_batch[..sup_len] {
                let reply = match dispatch_usb_sqe(
                    &mut state,
                    &mut clients,
                    &mut server,
                    &mut sys,
                    sqe,
                    err,
                    UsbClientId::Supervisor,
                    USB_CLASS_MASK_ALL,
                ) {
                    ServerAction::Reply(cqe) => cqe,
                    ServerAction::Shutdown(cqe) => {
                        should_shutdown = true;
                        cqe
                    }
                };
                server.push_cqe_retry(reply);
                if should_shutdown {
                    break;
                }
            }
            server.commit_and_notify(&mut sys);
            if should_shutdown {
                break 'service;
            }
        }

        // 2. Service isolated direct client rings (`hid-svc`, etc.).
        //    Bound popped SQEs to available CQ space and stash any undeliverable reply so a
        //    stalled/malicious direct client cannot deadlock `usb-svc` or freeze input/HID.
        let mut any_backpressured = false;
        for idx in 0..MAX_USB_CLIENTS {
            let Some(mut client) = clients.take(idx) else {
                continue;
            };
            client.meta.backpressured = false;
            let mut client_did_work = false;
            if let Some(pending) = client.meta.pending_cqe {
                if client.server.peer_mut().push_cqe(pending).is_ok() {
                    client.meta.pending_cqe = None;
                    client_did_work = true;
                } else {
                    client.server.peer_mut().flush_cq();
                    client.meta.backpressured = true;
                    any_backpressured = true;
                    clients.restore(idx, client);
                    continue;
                }
            }

            let cq_free = client.server.peer_mut().cq_free_slots() as usize;
            if cq_free == 0 {
                if client_did_work {
                    did_work = true;
                    client.server.commit_and_notify(&mut sys);
                }
                if client.server.peer_mut().has_pending_sq() {
                    client.meta.backpressured = true;
                    any_backpressured = true;
                }
                clients.restore(idx, client);
                continue;
            }

            let class_mask = client.meta.class_mask;
            let max_pop = cq_free.min(DEFAULT_MAX_BATCH);
            for _ in 0..max_pop {
                let (cli_batch, cli_len) = client
                    .server
                    .poll_batch::<1>(|_| false, prepare_usb_sqe);
                if cli_len == 0 {
                    break;
                }
                client_did_work = true;
                let (sqe, err) = cli_batch[0];
                let reply = match dispatch_usb_sqe(
                    &mut state,
                    &mut clients,
                    &mut client.server,
                    &mut sys,
                    sqe,
                    err,
                    UsbClientId::Direct(idx as u8),
                    class_mask,
                ) {
                    ServerAction::Reply(cqe) | ServerAction::Shutdown(cqe) => cqe,
                };
                if client.server.peer_mut().push_cqe(reply).is_err() {
                    client.meta.pending_cqe = Some(reply);
                    client.meta.backpressured = true;
                    any_backpressured = true;
                    break;
                }
            }
            if client_did_work {
                did_work = true;
                client.server.commit_and_notify(&mut sys);
            }
            clients.restore(idx, client);
        }

        if did_work {
            continue;
        }

        // Warm user-space spin before arming Dekker idle park.
        let mut woke = false;
        for spin in 0..SERVER_SPIN_ITERS {
            if server.peer_mut().has_pending_sq() || active_bitmap.any_pending(1) {
                woke = true;
                break;
            }
            for client in clients.iter_mut() {
                if !client.meta.backpressured && client.server.peer_mut().has_pending_sq() {
                    woke = true;
                    break;
                }
            }
            if woke {
                break;
            }
            if (spin & 63) == 63 {
                if let Some(ctrl) = state.ctrl.as_ref() {
                    if ctrl.event_ring.has_pending() {
                        woke = true;
                        break;
                    }
                }
            }
            spin_loop();
        }
        if woke {
            continue;
        }

        // Arm Dekker idle notifications across supervisor and non-backpressured client rings.
        let mut all_empty = server.peer_mut().arm_notify_and_check_empty();
        if all_empty {
            all_empty = clients.arm_all_notify_and_check_empty_filtered(|m| m.backpressured);
        }
        if all_empty {
            if let Some(ctrl) = state.ctrl.as_ref() {
                if ctrl.event_ring.has_pending() {
                    all_empty = false;
                }
            }
        }
        if all_empty && !active_bitmap.any_pending(1) {
            let _ = sys.drain_cq(|_| {});
            // Poll on a 5 ms horizon when PCI INTx is unavailable or a client CQ is backpressured;
            // otherwise wake at 1 Hz to refresh the supervisor liveness heartbeat.
            let horizon_ns =
                if any_backpressured || (state.ctrl.is_some() && state.irq_cap.is_none()) {
                    5_000_000
                } else {
                    1_000_000_000
                };
            let deadline_ns = clock
                .mono_ns_or_sys_info(&mut sys, &mut state.next_ud)
                .unwrap_or(0)
                .saturating_add(horizon_ns);
            let _ = sys.wait(1, deadline_ns);
        }
    }

    RpcServer::shutdown_and_park(&mut sys, USB_SVC_SHUTDOWN_MARKER)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}
