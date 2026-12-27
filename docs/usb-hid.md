# Capability-Native USB (xHCI) & HID Architecture Plan

This document specifies Cairn OS's userspace-only USB 3.x/2.0/1.1 Host Controller (**`usb-svc`**, xHCI 1.2) and Human Interface Device (**`hid-svc`**, USB HID 1.11) architecture. It follows Cairn's existing isolated driver-service conventions (`blk-svc`, `net-svc`, `fb-svc`, `tty-svc`, `broker-svc`, and `cairn-input`).

---

## 1. Design Principle: Zero USB Stack in Ring-0

Cairn's microkernel contains **zero USB protocol, hub, descriptor, or HID parsing code**. Ring-0 provides only four narrow hardware primitives (all gated to `TrustTier <= System`):

1. **PCIe ECAM discovery** (`OP_PCI_ENUM_INFO`: `pci_query::IDENTITY`, `pci_query::BAR_INFO`).
2. **Device MMIO mapping** (`OP_PCI_BAR_MAP` → uncached `MapFlags::DEVICE` pages).
3. **Hardware IOMMU DMA isolation** (`OP_IOMMU_DOMAIN_CREATE` atomically creates an `IommuDomain` and attaches the PCIe `requester_id`, `OP_IOMMU_MAP` pins allocator-managed RAM and programs non-identity IOVAs, and `OP_IOMMU_UNMAP` unmaps + flushes IOTLBs). Because Cairn defaults Intel VT-d, ARM SMMUv3, and RISC-V IOMMU to **Block-DMA**, an xHCI controller can only touch the exact DMA pages explicitly mapped by `usb-svc`.
4. **Hardware interrupt forwarding** (`OP_IRQ_CLAIM` → `OP_WATCH_ADD` on `ActiveBitmap` → `OP_IRQ_ACK` after device-level interrupt deassertion).

Everything above MMIO and DMA — xHCI rings, USB device enumeration, control/interrupt/bulk scheduling, descriptor parsing, HID keymap translation, and mass-storage SCSI framing — lives in **separate, least-privilege userspace domains** connected by zero-copy SPSC rings and mediated by **`broker-svc` (`cairn.broker.v1`)**:

- **`usb-svc`** owns the xHCI PCIe BAR0 MMIO, IOMMU DMA rings, and PCI INTx capability. It never parses HID reports or filesystems.
- **`broker-svc`** mediates discovery and issues scoped connection grants (`broker_op::GRANT_CONNECT`) enforcing `TrustTier` and per-class ACLs.
- **Class drivers** (`hid-svc` for USB class `0x03`, future `usb-msc` for class `0x08`) hold **zero PCI, MMIO, IRQ, or IOMMU capabilities**. They receive attenuated per-interface claims from `usb-svc` and cannot issue transfers to another driver's interface or endpoints (mitigating BadUSB / composite-device cross-talk).
- **Trusted-path SAK isolation**: `Ctrl+]` (`InputEvent::SakToggle`) flows through the same `cairn_input::InputEvent` pipeline as VirtIO-Input so `fb-svc` can suspend all non-admin input delivery whenever `[SAK ADMIN]` mode is active.

---

## 2. Service Topology & Supervision

```mermaid
flowchart LR
    HW["xHCI PCIe HW\nClass 0x0C:0x03:0x30\nBAR0 MMIO + PCI INTx"]
    IOMMU["Hardware IOMMU\nSMMUv3 / VT-d / RISC-V\nDefault Block-DMA"]
    USB["usb-svc (System)\ncairn.usb.v1\nBAR0 + DMA Rings + OP_IRQ_CLAIM"]
    BROKER["broker-svc (System)\ncairn.broker.v1\nScoped Interface Grants & ACLs"]
    HID["hid-svc (System)\ncairn.hid.v1\nUSB Class 0x03 Only"]
    MSC["usb-msc (Future)\ncairn.blk.v1\nUSB Class 0x08 Only"]
    FB["fb-svc (System)\ncairn.fb.v1\nCompositor + SAK"]
    TTY["tty-svc (System)\ncairn.tty.v1\nConsole Fallback"]
    STORE["store-svc / ext4\nRemovable Storage"]

    HW <-->|"BAR0 MMIO + INTx"| USB
    HW -.->|"DMA via IOVA"| IOMMU
    IOMMU -.->|"Pinned RAM Only"| USB
    USB <-->|"REGISTER / Interface Metadata"| BROKER
    BROKER -->|"GRANT_CONNECT (Class 0x03)"| HID
    BROKER -->|"GRANT_CONNECT (Class 0x08)"| MSC
    USB <-->|"cairn.usb.v1 SPSC (Class 0x03)"| HID
    USB <-->|"cairn.usb.v1 SPSC (Class 0x08)"| MSC
    HID -->|"cairn_input::InputEvent (FbInputEvent Ring)"| FB
    HID -->|"UTF-8 / VT100 Keys (Headless Console)"| TTY
    MSC -->|"BlockDevice Sectors"| STORE
```

### Declarative `boot.tree` Integration

Matching `userspace/boot.tree`, `usb0` and `hid0` are supervised under `init` with explicit memory quotas and fault-restart isolation (restarting `hid-svc` does not reset the xHCI controller or drop mounted USB storage):

```text
supervisor init tier=system {
    service broker elf=broker-svc tier=system quota=4M  restart=on-fault
    service tty0   elf=tty-svc    tier=system quota=4M  restart=on-fault
    service blk0   elf=blk-svc    tier=system quota=4M  match=pci:1af4:1042 restart=on-fault
    service store0 elf=store-svc  tier=system quota=8M  restart=on-fault
    service net0   elf=net-svc    tier=system quota=8M  restart=on-fault
    service usb0   elf=usb-svc    tier=system quota=8M  match=pci-class:0c:03:30 restart=on-fault
    service hid0   elf=hid-svc    tier=system quota=4M  restart=on-fault
    service fb0    elf=fb-svc     tier=system quota=32M match=pci:1af4:1050 restart=on-fault
}
```

> **Note:** Supporting `match=pci-class:0c:03:30` in `boot.tree` allows `usb-svc` to match QEMU's `qemu-xhci` (`0x1B36:0x000D`) as well as Intel, AMD, ASMedia, and NEC/Renesas xHCI controllers on bare metal without hardcoding a single vendor/device pair.

---

## 3. `usb-svc` xHCI Implementation Blueprint

Core register definitions, TRB serialization, ring state machines, and USB descriptor parsers live in a pure `#![no_std]` library crate **`crates/cairn-usb/`** (unit-testable natively on macOS/Linux against mock DMA memory, matching `crates/cairn-virtio/` and `crates/cairn-nvme/`). The **`userspace/usb-svc/`** binary wraps `cairn-usb` in `cairn_svc::RpcServer` + multi-client SPSC rings.

### 3.1 PCIe Discovery, MMIO, IOMMU & IRQ Setup

1. **PCIe Discovery (`OP_PCI_ENUM_INFO`)**:
   - Scan device indices `0..32` (`pci_query::IDENTITY`).
   - Match `cqe.aux64 == 0x0C_03_30` (`class = 0x0C` Serial Bus, `subclass = 0x03` USB, `prog_if = 0x30` xHCI).
   - Extract `irq_line = (cqe.aux32 & 0xFF) as u8` and BDF `(bus, dev, func)` from `cqe.aux32 >> 8`.
   - **Small Kernel Prerequisite (`kernel/src/hw/pci.rs`)**: Extend `probe_function()` so xHCI functions (`class == 0x0C && subclass == 0x03 && prog_if == 0x30`) receive the same PCI Command setup as VirtIO/RISC-V IOMMU: set `PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER`, clear `PCI_CMD_INTX_DISABLE`, and disable any UEFI-left MSI (`0x05`) / MSI-X (`0x11`) enable bit so level-triggered PCI INTx routes cleanly.

2. **BAR0 MMIO Mapping (`OP_PCI_BAR_MAP`)**:
   - Query `pci_query::BAR_INFO` with `args[2] = 0` (BAR0). Verify `!is_io && size >= 0x1000`.
   - Map BAR0 at `XHCI_BAR_VA = 0x0000_0000_0700_0000` via `OP_PCI_BAR_MAP(dev_idx, 0, XHCI_BAR_VA)` (QEMU `qemu-xhci` BAR0 is 16 KiB; real controllers are typically 16–64 KiB, well inside `op_pci_bar_map`'s 64-page / 256 KiB cap).

3. **Hardware IOMMU DMA Region**:
   - Register a contiguous demand-zero DMA pool at `XHCI_DMA_VA = 0x0000_0000_0A00_0000` (`XHCI_DMA_LEN = 256 KiB` = 64 pages, within `OP_IOMMU_MAP`'s 2 MiB single-call limit) via `OP_ANON_RANGE_ADD(SELF_DOMAIN, XHCI_DMA_VA, XHCI_DMA_LEN)`, then touch every page so physical frames are faulted in before DMA pinning.
   - Create and attach the hardware IOMMU domain in one syscall:
     `OP_IOMMU_DOMAIN_CREATE(dev_idx)` → returns `iommu_cap` (`Cqe.result`) and `iommu_kind::*` (`Cqe.aux32`).
   - Map the DMA pool at a non-identity IOVA (`XHCI_DMA_IOVA = 0x0000_0000_2600_0000`, `writable = 1`):
     `OP_IOMMU_MAP(iommu_cap, XHCI_DMA_IOVA, XHCI_DMA_VA, XHCI_DMA_LEN, 1)`.
   - All xHCI physical address pointers (`DCBAAP`, `CRCR`, `ERSTBA`, `ERDP`, TRB data buffers, Input/Device Contexts) use `XHCI_DMA_IOVA + offset` — never host physical addresses.

4. **Interrupt Claim & Level-Triggered INTx Discipline**:
   - If `irq_line != 0`: call `OP_IRQ_CLAIM(irq_line)` → `irq_cap`, then `OP_WATCH_ADD(irq_cap, USB_IRQ_WATCH_IDX)` (`USB_IRQ_WATCH_IDX = 2`).
   - On `OP_WAIT_ANY` wakeup (with a fallback safety timer for polling if `irq_line == 0`):
     1. Drain all completed Event TRBs (`cycle == ccs`) from the Event Ring.
     2. Write `ERDP = new_erdp_iova | ERDP_EHB` (bit 3, Event Handler Busy RW1C).
     3. Clear `IMAN.IP` (bit 0, RW1C) and `USBSTS.EINT` (bit 3, RW1C) **before** unmasking.
     4. Call `OP_IRQ_ACK(irq_cap)` to unmask the GICv3 SPI / PLIC source / IOAPIC GSI (matching `net-svc`'s verified level-triggered IRQ mask order).

### 3.2 Core xHCI Register Spaces & DMA Structures

| BAR0 Region | Offset Derivation | Key Registers |
|---|---|---|
| **Capability** | `BAR0 + 0x00` | `CAPLENGTH` (`0x00`), `HCIVERSION` (`0x02`), `HCSPARAMS1` (`0x04`: `MaxSlots`, `MaxIntrs`, `MaxPorts`), `HCSPARAMS2` (`0x08`: `IST`, `ERSTMax`, `MaxScratchpadBufs`), `HCCPARAMS1` (`0x10`: `AC64`, `CSZ` 32B/64B contexts, `xECP`), `DBOFF` (`0x14`), `RTSOFF` (`0x18`) |
| **Operational** | `BAR0 + CAPLENGTH` | `USBCMD` (`0x00`), `USBSTS` (`0x04`), `PAGESIZE` (`0x08`), `DNCTRL` (`0x14`), `CRCR` (`0x18`), `DCBAAP` (`0x30`), `CONFIG` (`0x38`), `PORTSC[p]` (`0x400 + 0x10 * (p - 1)`) |
| **Runtime** | `BAR0 + (RTSOFF & !0x1F)` | `MFINDEX` (`0x00`), Interrupter 0 (`0x20`): `IMAN`, `IMOD`, `ERSTSZ`, `ERSTBA`, `ERDP` |
| **Doorbell** | `BAR0 + (DBOFF & !0x3)` | `DB[0]` (Host Controller Command Ring), `DB[slot_id]` (target = DCI `1..=31`, e.g. `1` = EP0, `2*n` = EPn OUT, `2*n + 1` = EPn IN) |

#### IOMMU DMA Pool Partitioning (`XHCI_DMA_IOVA`, 256 KiB)

| Offset | Size | Alignment | Structure |
|---|---|---|---|
| `0x00000` | 4 KiB | 4 KiB | **DCBAA** (`(MaxSlots + 1) * 8` bytes; entry `0` points to Scratchpad Buffer Array) + **ERST** (16-byte segment descriptor at `+0x0800`) + **Scratchpad Buffer Array** (at `+0x0C00`, up to 128 × 8 B) |
| `0x01000` | 4 KiB | 64 B | **Command Ring** (255 × 16 B TRBs + 1 Link TRB with `TC = 1`) |
| `0x02000` | 4 KiB | 64 B | **Event Ring Segment 0** (256 × 16 B Event TRBs) |
| `0x03000` | 4 KiB | 64 B | **Shared Input Context** (supports both `CSZ = 0` 32 B and `CSZ = 1` 64 B contexts: 33 × 64 B = 2112 B) |
| `0x04000` | 64 KiB | 4 KiB | **Per-Slot Device Contexts** (up to 32 slots × 2 KiB each, 64B-aligned) |
| `0x14000` | 64 KiB | 4 KiB | **Scratchpad Pages** (up to 16 × 4 KiB pages; dynamically expanded if `MaxScratchpadBufs > 16`) |
| `0x24000` | 64 KiB | 4 KiB | **Transfer Rings** (64 rings × 1 KiB = 63 TRBs + Link TRB per active endpoint: Control EP0 + Interrupt IN + Bulk IN/OUT) |
| `0x34000` | 48 KiB | 4 KiB | **Bounce / Data Buffers** (EP0 descriptor/control buffers + Interrupt IN report slots + Bulk staging pages; keeps client `BufferSlab` pages completely separate from DMA) |

All ring writes pair a `dma_wmb()` before toggling the TRB Cycle bit and ringing `DB[n]`; all Event Ring reads pair `dma_rmb()` after observing `trb.cycle() == ccs`.

### 3.3 Controller Bring-Up & Device Enumeration State Machine

```text
[PCI Probe & IOMMU Map]
        │
        ▼
[BIOS/OS Handoff (if xECP Legacy Cap present)]
        │
        ▼
[Halt: USBCMD.RS=0 -> wait USBSTS.HCH=1]
        │
        ▼
[Reset: USBCMD.HCRST=1 -> wait HCRST=0 && USBSTS.CNR=0]
        │
        ▼
[Configure: CONFIG.MaxSlotsEn, DCBAAP (+Scratchpads), CRCR, ERST/ERDP, IMAN.IE=1]
        │
        ▼
[Run: USBCMD.RS=1 | USBCMD.INTE=1 -> wait USBSTS.HCH=0]
        │
        ▼
[Root Hub Port Scan: for p in 1..=MaxPorts where PORTSC[p].CCS == 1]
        │
        ├─► Port Reset (USB2: set PR=1, wait PRC=1 & PED=1; USB3: already PED=1)
        ├─► Read Port Speed (FS=1, LS=2, HS=3, SS=4) → initial EP0 MaxPacketSize (8/8/64/512)
        ├─► Command: Enable Slot TRB (type 9) → obtain slot_id
        ├─► Init Device Context + EP0 Transfer Ring + Input Context (Slot + EP0)
        ├─► Command: Address Device TRB (type 11, BSR=0) → USB address assigned
        ├─► Control EP0: GET_DESCRIPTOR(Device, 8 B)
        │     └─► if FS && bMaxPacketSize0 != 8: Evaluate Context TRB (type 13)
        ├─► Control EP0: GET_DESCRIPTOR(Device, 18 B) → VID/PID, bNumConfigurations
        ├─► Control EP0: GET_DESCRIPTOR(Config, 9 B) → wTotalLength
        ├─► Control EP0: GET_DESCRIPTOR(Config, wTotalLength)
        │     └─► Parse Configuration, Interface (class/subclass/protocol),
        │         HID Class (0x21, wReportDescriptorLength), and Endpoint descriptors
        ├─► Control EP0: SET_CONFIGURATION(bConfigurationValue)
        ├─► Command: Configure Endpoint TRB (type 12) → allocate Transfer Rings for
        │            each Interrupt IN / Bulk IN / Bulk OUT endpoint
        └─► Publish per-interface records to internal table & broker-svc
```

#### Hot-Plug & Disconnect Handling
When the Event Ring delivers a **Port Status Change Event** (TRB type `34`):
- Read `PORTSC[port_id]` and write-1-to-clear change bits (`CSC`, `PEC`, `PRC`, `OCC`, `WRC`) while preserving `PP` (Port Power) and never accidentally writing `PED = 1` (RW1CS!).
- If `CCS == 1` and the port has no active slot → run the enumeration sequence above and bump `usb_topology_gen` (waking watching clients via doorbell).
- If `CCS == 0` and the port had an active `slot_id`:
  1. Issue `Stop Endpoint` (if running) and `Disable Slot` (TRB type `10`) commands.
  2. Fail any pending client `INTR_RECV` / `BULK_XFER` / `CONTROL_XFER` requests on that device with `errno::ERR_REVOKED`.
  3. Clear the slot's interfaces from the claim table and free its Transfer Rings and `DCBAA[slot_id] = 0`.

### 3.4 `cairn.usb.v1` SPSC RPC Protocol & Security Model

`usb-svc` follows Cairn's standard multi-client `RpcServer` pattern (identical to `net-svc` and `fb-svc`): a supervisor ring from `init` plus up to `MAX_USB_CLIENTS` (`8`) independent client SPSC channels attached via `OP_RING_CREATE` (`RING_CREATE_TARGET_CHILD`) after `broker-svc` grants connection tokens.

#### Wire Opcodes (`crates/cairn-svc/src/usb.rs`, `usb_op::*`)

| Opcode | Value | Slab / Args Layout | Reply & Behavior |
|---|---:|---|---|
| `ENUM_INTERFACES` | `1` | `args[0] = class_filter` (`0xFF` = all allowed by client ACL); slab slot 0 receives packed `UsbInterfaceDesc` records (64 B each: `dev_id`, `slot_id`, `port_id`, `speed`, `vid`, `pid`, `iface_num`, `class`, `subclass`, `protocol`, `ep_in`, `ep_in_mps`, `ep_in_interval`, `ep_out`, `ep_out_mps`, `hid_report_len`, `claimed_flag`) | `Cqe::slab(ud, count, 0, ..., byte_len)` filtered strictly to classes permitted by the client's ACL |
| `CLAIM_INTERFACE` | `2` | `args[0] = dev_id`, `args[1] = iface_num`, `args[2] = broker_endpoint_token` | Verifies client ACL permits `iface.class` and interface is unclaimed; binds interface exclusively to this client slot and returns `claim_handle` in `Cqe.result` (or `ERR_PERM` / `ERR_BUSY`) |
| `CONTROL_XFER` | `3` | `args[0] = claim_handle`, `args[1] = packed_setup_lo` (`bmRequestType`, `bRequest`, `wValue`), `args[2] = packed_setup_hi` (`wIndex`, `wLength`), `args[3] = timeout_ms`; optional data phase in slab slot 0 (`sqe.len`) | Validates `claim_handle` ownership and filters `bmRequestType`/`bRequest`/`wIndex` (blocks `SET_ADDRESS`, `SET_CONFIGURATION`, or recipient targeting another interface → `ERR_PERM`). Executes EP0 Setup → Data → Status TRB chain and returns transferred byte count |
| `INTR_SUBMIT` | `4` | `args[0] = claim_handle`, `args[1] = ep_addr`, `args[2] = max_len` | Pre-posts an Interrupt IN Normal TRB on the claimed interface's Interrupt IN Transfer Ring (up to `MAX_INFLIGHT_INTR = 4` per endpoint so no HID reports are dropped while `hid-svc` processes previous packets) |
| `INTR_RECV` | `5` | `args[0] = claim_handle`, `args[1] = ep_addr`; slab slot `1` receives completed interrupt report bytes (`sqe.len` max) | Non-blocking drain of the next completed Interrupt IN report from `usb-svc`'s per-endpoint completion queue (`0` if none ready, `ERR_REVOKED` if device disconnected). `usb-svc` rings the client's wakeup `Doorbell` whenever an Interrupt IN Transfer Event arrives so `hid-svc` parks at 0% CPU via `OP_WAIT_ANY` |
| `BULK_XFER` | `6` | `args[0] = claim_handle`, `args[1] = ep_addr` (bit 7: `1` = IN, `0` = OUT), `args[2] = timeout_ms`; slab slot 0 (`sqe.len` ≤ 32 KiB) | Copies OUT payload to IOMMU bounce buffer (or IN result back to slab), posts Normal TRB chain on the claimed Bulk endpoint, returns actual transferred bytes (or `ERR_AGAIN` / `ERR_REVOKED` on STALL/disconnect) |
| `RESET_PORT` | `7` | `args[0] = claim_handle` | Owner-gated port reset & re-enumeration recovery for wedged endpoints (`ERR_PERM` if caller does not own an interface on that device) |
| `SHUTDOWN` | `8` | Supervisor-only (`ERR_PERM` from non-supervisor) | Halts xHCI (`USBCMD.RS = 0`), drains DMA, calls `OP_IOMMU_UNMAP`, unmasks/unwatches IRQ cap, replies `OK`, emits `USB_SVC_SHUTDOWN_MARKER` (`0xCAFE_BABE_0000_000E`), and parks cleanly |
| `SVC_OP_DESCRIBE` | `65535` | Standard `RpcServer::handle_describe` | Human-readable status for `sv inspect usb0`: controller BDF/VID:PID, xHCI version, IOMMU backend (`SMMUv3`/`VT-d`/`RISC-V`), connected ports/slots, claimed interfaces, IRQ count, and requests served |

#### Anti-TOCTOU Slab Validation & Per-Client ACL Enforcement
- Every slab-bearing SQE (`ENUM_INTERFACES`, `CONTROL_XFER` with data, `INTR_RECV`, `BULK_XFER`) passes through `RpcServer::acquire_slab_range(slab, inflight, sqe, true)` so the `(slab_slot, slab_gen, slot_idx, slab_offset, len)` tuple is verified and locked in `InflightSlotSet` before any buffer read/write, and released via `srv.release_slot(sqe.slot_idx)` before emitting the CQE.
- **Zero DMA-to-Client-Slab TOCTOU**: `usb-svc` never hands client `BufferSlab` physical frames directly to the xHCI controller. Outbound data is copied once into `usb-svc`'s private IOMMU-mapped bounce pages before ringing the xHCI doorbell, and inbound data is copied from the bounce page into the validated slab slice after the xHCI Transfer Event completes.
- **Per-Client Class & Interface ACLs**:
  - Each attached client slot stores `allowed_class_mask: u32` (assigned by the supervisor / `broker-svc` grant, e.g., `hid-svc` = bit `0x03`, `usb-msc` = bit `0x08`) and a `claimed_mask` of interface handles it owns.
  - `CONTROL_XFER` enforces that `Recipient == Interface (0x01)` targets `wIndex == claimed.iface_num`, or that `GET_DESCRIPTOR` requests only standard/HID descriptors for that interface. Standard device-wide mutations (`SET_ADDRESS`, `SET_CONFIGURATION`, `SET_FEATURE(DEVICE)`) are rejected with `ERR_PERM`.
  - If a client domain crashes and `init` detaches its slot, `usb-svc` automatically cancels its in-flight transfers and releases all interfaces owned by that client so a restarted `hid-svc` can immediately re-claim them.

---

## 4. `hid-svc` Implementation Blueprint

`hid-svc` (`userspace/hid-svc/`, protocol `cairn.hid.v1`, helper crate **`crates/cairn-hid/`** or `crates/cairn-input/src/hid.rs`) is a pure `#![no_std]` domain with **zero hardware capabilities**. It connects to `usb-svc` as a class-`0x03` client and outputs Cairn's canonical `cairn_input::InputEvent` stream.

### 4.1 Interface Discovery & Protocol Selection

On startup (and whenever `usb-svc` signals a topology change):
1. Call `usb_op::ENUM_INTERFACES(class_filter = 0x03)`.
2. For each unclaimed HID interface (`class == 0x03`):
   - Call `usb_op::CLAIM_INTERFACE(dev_id, iface_num, token)`.
   - Determine parsing mode:
     - **HID Report Protocol (preferred for tablets, scroll-wheel mice, and generic HID)**: Fetch the HID Report Descriptor via `CONTROL_XFER`:
       `bmRequestType = 0x81`, `bRequest = 0x06` (`GET_DESCRIPTOR`), `wValue = 0x2200` (HID Report, index 0), `wIndex = iface_num`, `wLength = hid_report_len`.
       Parse the descriptor into a compact `HidReportLayout` (max 16 fields per Report ID). If the descriptor describes absolute `X`/`Y` (such as QEMU `usb-tablet`) or a wheel axis (`Usage 0x38`) and parses cleanly, keep Report Protocol (`SET_PROTOCOL(Report = 1)` if boot-capable) and use `HidReportLayout`.
     - **HID Boot Protocol fallback (`subclass == 0x01`)**:
       - `protocol == 0x01` (**Boot Keyboard**): send `SET_PROTOCOL(Boot = 0)` (`bmRequestType = 0x21, bRequest = 0x0B, wValue = 0`) and `SET_IDLE(0)` (`bRequest = 0x0A, wValue = 0`). Expect fixed 8-byte reports: `[mod_mask, reserved, k0, k1, k2, k3, k4, k5]`.
       - `protocol == 0x02` (**Boot Mouse**): send `SET_PROTOCOL(Boot = 0)` and `SET_IDLE(0)`. Expect 3-byte (or 4-byte with scroll wheel) reports: `[buttons, dx: i8, dy: i8, (wheel: i8)]`.
   - Prime 2–4 buffers on the interface's Interrupt IN endpoint via `usb_op::INTR_SUBMIT`.

### 4.2 Minimal `#![no_std]` HID Report Descriptor Parser

To support QEMU's `usb-tablet` (absolute pointer) and real USB mice with scroll wheels without bloating `hid-svc`, the report parser handles the core USB HID 1.11 Short Items (1–4 byte payloads):

- **Global items**: `Usage Page (0x04)`, `Logical Minimum (0x14)`, `Logical Maximum (0x24)`, `Report Size (0x74)`, `Report ID (0x84)`, `Report Count (0x94)`, `Push (0xA4)` / `Pop (0xB4)`.
- **Local items**: `Usage (0x08)`, `Usage Minimum (0x18)`, `Usage Maximum (0x28)`.
- **Main items**: `Input (0x80)` (inspecting bit 0 `Data/Constant`, bit 1 `Array/Variable`, bit 2 `Absolute/Relative`), `Collection (0xA0)`, `End Collection (0xC0)`.
- **Extracted fields**:
  - Usage Page `0x01` (Generic Desktop): `X (0x30)`, `Y (0x31)`, `Wheel (0x38)` — tracking bit offset, bit width, signedness (`logical_min < 0`), `logical_min..=logical_max`, and `is_relative`.
  - Usage Page `0x09` (Button): `Button 1..3` (left/right/middle) bit offsets.
  - Usage Page `0x07` (Keyboard/Keypad): modifier bits (`0xE0..=0xE7`) and keycode array (`0x00..=0xE7`).
- **Coordinate Normalization**: For absolute `X`/`Y` fields (e.g., QEMU `usb-tablet` reports `0..=32767`, some real touchpads report `0..=4095` or `0..=65535`), `hid-svc` linearly scales `raw` from `[logical_min, logical_max]` into `0..=VIRTIO_INPUT_ABS_MAX` (`0..=32767`) so `fb-svc`'s compositor cursor mapping works identically for both `virtio-tablet-pci` and `usb-tablet`.

### 4.3 Scancode Translation, Key-Repeat & SAK Pass-Through

`hid-svc` translates USB HID Usage Page `0x07` usages into the exact Linux evdev `KEY_*` constants already defined in `crates/cairn-input/src/proto.rs`, then feeds them through `cairn_input::KeymapState` (reusing 100% of Cairn's existing US-QWERTY ASCII translation, CapsLock/Shift/Ctrl/Alt/Super tracking, and `Ctrl+]` SAK detection):

| USB HID Usage (Page `0x07`) | Evdev Constant (`cairn_input::proto`) | Notes |
|---|---|---|
| `0x04..=0x1D` (`A..Z`) | `KEY_A..KEY_Z` (via 256-entry `const [u16; 256]` LUT) | Exact ASCII + `Ctrl+A..Z` via `KeymapState` |
| `0x1E..=0x27` (`1..0`) | `KEY_1..KEY_0` | Shifted punctuation via `KeymapState` |
| `0x28..=0x38` (Enter, Esc, BS, Tab, Space, punct) | `KEY_ENTER`, `KEY_ESC`, `KEY_BACKSPACE`, `KEY_TAB`, `KEY_SPACE`, `KEY_MINUS..KEY_SLASH` | Includes `0x30` → `KEY_RIGHTBRACE` (`]`) |
| `0x39` (CapsLock) | `KEY_CAPSLOCK` | Triggers optional `SET_REPORT` LED update on boot/report keyboards |
| `0x49..=0x52` (Ins/Home/PgUp/Del/End/PgDn/Arrows) | `KEY_INSERT..KEY_UP` | Directly drives `term`, `edit`, and `cairn-sh` line editor |
| Modifier byte bits `0..=7` (`0xE0..=0xE7`) | `KEY_LEFTCTRL`, `KEY_LEFTSHIFT`, `KEY_LEFTALT`, `KEY_LEFTMETA`, `KEY_RIGHTCTRL`, `KEY_RIGHTSHIFT`, `KEY_RIGHTALT`, `KEY_RIGHTMETA` | Diffed against previous report's modifier byte; feeds `MOD_SUPER` for compositor tiling hotkeys (`Super+Enter`, `Super+1..3`, etc.) |

- **6-Key Rollover Diffing**: For each incoming boot keyboard report `[mod, _, keys[6]]`:
  1. If any byte in `keys` is `0x01` (`ErrorRollOver`), ignore the phantom frame (do not release held keys).
  2. Emit modifier key press/release transitions first so new non-modifier keys in the same report see updated Ctrl/Shift/Alt/Super state.
  3. For each key in `prev_keys` absent from `keys` → synthesize release (`value = 0`).
  4. For each key in `keys` (`>= 0x04`) absent from `prev_keys` → synthesize press (`value = 1`), and arm the software key-repeat deadline (`now + 400 ms` from `ClockVdsoPage`).
- **Software Key-Repeat**: Because USB HID keyboards only transmit state changes, `hid-svc` uses `ClockVdsoPage` + `OP_WAIT_ANY` timeout (`33 ms` once repeating, `400 ms` initial delay) to emit `value = 2` repeat events for the most recently pressed non-modifier key. Critically, `KeymapState` only triggers `InputEvent::SakToggle` on `value == 1` (initial press), so holding `Ctrl+]` never double-toggles SAK!

#### Mapping to Canonical `cairn_input::InputEvent` & `FbInputEvent`

| HID Event | `cairn_input::InputEvent` | `cairn_svc::fb::FbInputEvent` Wire Encoding |
|---|---|---|
| Keyboard key press/repeat/release | `InputEvent::Key { code, ascii, pressed, ctrl, shift, alt }` | `kind = fb_input_kind::KEY (1)`, `flags = PRESSED\|CTRL\|SHIFT\|ALT`, `code`, `ascii_or_btn` |
| Relative mouse motion (`dx, dy`) | `InputEvent::PointerMove { x: dx, y: dy, abs: false }` | `kind = fb_input_kind::POINTER_MOVE (2)`, `flags = 0`, `x`, `y` |
| Absolute tablet/touch (`ax, ay`) | `InputEvent::PointerMove { x: ax, y: ay, abs: true }` (`0..=32767`) | `kind = fb_input_kind::POINTER_MOVE (2)`, `flags = fb_input_mod::ABS`, `x`, `y` |
| Mouse/tablet button (`0=L, 1=R, 2=M`) | `InputEvent::PointerButton { button, pressed }` | `kind = fb_input_kind::POINTER_BUTTON (3)`, `flags = PRESSED`, `ascii_or_btn = button` |
| Scroll wheel (`dy`) | `InputEvent::PointerScroll { dy }` | `kind = fb_input_kind::POINTER_SCROLL (6)`, `y = dy` |
| `Ctrl+]` initial press | `InputEvent::SakToggle` | `kind = fb_input_kind::SAK_TOGGLE (4)` |

### 4.4 Delivery to `fb-svc` & `tty-svc` + Hot-Plug Safety

- **GUI Mode (`fb-svc`)**: Add a single supervisor-authenticated input-source channel on `fb-svc` (e.g. `fb_op::INJECT_INPUT` over a dedicated SPSC ring from `hid-svc` carrying packed 16-byte `FbInputEvent` records). `fb-svc` drains it right alongside its existing `VirtioInputDriver` loop and dispatches into `Compositor::handle_input_event()`, so VirtIO-Input and USB HID coexist seamlessly and share identical focus gating, cursor sprite rendering, tiling shortcuts, and SAK suppression.
- **Headless / Bare-Metal Console Mode (`tty-svc`)**: When no graphical compositor owns focus (or on bare-metal hardware lacking a serial cable), `hid-svc` converts `InputEvent::Key` events into UTF-8 bytes / VT100 CSI escape sequences (e.g. `KEY_UP` → `\x1b[A`) and feeds `tty-svc`'s input buffer (preserving `0x1D` `Ctrl+]` for serial-compatible SAK handling).
- **Hot-Plug & Anti-Stuck-Key Recovery**:
  - When `usb_op::INTR_RECV` or `INTR_SUBMIT` returns `errno::ERR_REVOKED`, `hid-svc` marks that device detached, immediately synthesizes release events (`pressed = false`) for every currently held key, modifier, and mouse button on that device, cancels any active key-repeat timer, and clears the slot.
  - When `usb-svc` signals a port reconnect, `hid-svc` re-enumerates `class 0x03`, claims the newly attached interface, and resumes seamlessly without restarting `fb-svc` or losing window focus.

---

## 5. QEMU 3-Arch Test & CI Plan

QEMU's `qemu-xhci` PCIe controller (`1b36:000d`, class `0C:03:30`) + `usb-kbd` + `usb-tablet` work identically across all three Cairn architectures (`aarch64` `virt`, `x86_64` `q35`, and `riscv64` `virt`):

```sh
-device qemu-xhci,id=xhci \
-device usb-kbd,bus=xhci.0 \
-device usb-tablet,bus=xhci.0
```

*(For Phase 3 USB Mass Storage testing, append `-drive if=none,id=usb0,format=raw,file=build/usb.img -device usb-storage,bus=xhci.0,drive=usb0`.)*

### Automated Verification Strategy
1. **Host Unit Tests (`cargo test`, zero QEMU required)**:
   - `crates/cairn-usb`: TRB layout & alignment static assertions (`size_of::<Trb>() == 16`), Command/Event/Transfer ring wraparound & Cycle bit toggling (`PCS`/`CCS` across Link TRB), 32-byte vs. 64-byte context stride (`CSZ`), USB Device/Config/Interface/Endpoint/HID descriptor parser fuzz/edge cases, and mock-MMIO/mock-DMA enumeration sequence tests.
   - `crates/cairn-input` / `crates/cairn-hid`: USB HID Usage Page `0x07` → evdev LUT coverage, 6KRO diffing + `ErrorRollOver` handling, boot mouse & wheel decoding, HID Report Descriptor parser on real QEMU `usb-tablet` + `usb-kbd` + Logitech/Apple descriptors, absolute coordinate normalization to `0..=32767`, `Ctrl+]` → `InputEvent::SakToggle` (no double-toggle on repeat), and disconnect key-release synthesis.
   - `crates/cairn-svc`: `cairn.usb.v1` wire round-trip tests and ACL rejection tests (`hid-svc` denied class `0x08` / `SET_CONFIGURATION`).
2. **3-Arch QEMU Headless CI (`scripts/test-qemu-*.sh` & `.github/workflows/ci.yml`)**:
   - Boot `aarch64`, `x86_64`, and `riscv64` with `qemu-xhci` + `usb-kbd` + `usb-tablet`.
   - Assert `usb-svc` binds `0x1B36:0x000D` behind the native hardware IOMMU (`SMMUv3` / `VT-d` / `RISC-V IOMMU`), completes `HCRST` + root hub port scan, and enumerates both `usb-kbd` (boot keyboard `03:01:01`) and `usb-tablet` (HID pointer `03:00:00`).
   - Assert `hid-svc` claims both class `0x03` interfaces, `sv inspect usb0` reports both devices + active IRQ watch, and negative ACL test confirms `hid-svc` cannot issue `SET_CONFIGURATION` or claim a non-`0x03` interface.
   - Inject synthetic keyboard & absolute tablet events via QEMU QMP/monitor (`sendkey`, `input-send-event`) and verify `fb-svc` / `tty-svc` receive the exact translated `InputEvent::Key`, `InputEvent::PointerMove { abs: true }`, and `InputEvent::SakToggle`.

---

## 6. Phased Implementation Checklist

### Phase 1 — xHCI Ring Engine & Device Enumeration (`crates/cairn-usb` + `userspace/usb-svc`)
- [ ] Enable `PCI_CMD_MEM_SPACE | PCI_CMD_BUS_MASTER` and clear `INTX_DISABLE` / UEFI MSI-X for PCI class `0x0C:0x03:0x30` in `kernel/src/hw/pci.rs`; add `match=pci-class:CC:SS:PP` support to `boot.tree` parser.
- [ ] Create `#![no_std]` crate `crates/cairn-usb/` with xHCI 1.2 register accessors, 16-byte TRB builders, Command/Event/Transfer rings (Link TRB + cycle state), Scratchpad Buffer Array setup, 32B/64B Input/Device Context builders, and USB descriptor parsers.
- [ ] Implement `userspace/usb-svc/`: PCIe discovery, BAR0 `OP_PCI_BAR_MAP`, `OP_IOMMU_DOMAIN_CREATE` + `OP_IOMMU_MAP`, `OP_IRQ_CLAIM` + `OP_WATCH_ADD` + `OP_IRQ_ACK`, `HCRST` bring-up, root hub `PORTSC` scan, `Enable Slot` → `Address Device` → `GET_DESCRIPTOR` → `SET_CONFIGURATION` → `Configure Endpoint`.
- [ ] Add host unit tests for ring wraparound, context layouts, and descriptor parsing; verify 3-arch QEMU `qemu-xhci` enumeration of `usb-kbd` + `usb-tablet`.

### Phase 2 — `cairn.usb.v1` Protocol & `hid-svc` (Keyboard, Mouse & Tablet)
- [ ] Define `cairn.usb.v1` wire types, opcodes, and `UsbServiceClient` in `crates/cairn-svc/src/usb.rs` with anti-TOCTOU slab validation and per-client class/interface ACL enforcement.
- [ ] Wire multi-client SPSC rings + `broker-svc` (`REGISTER` / `GRANT_CONNECT`) into `usb-svc` (`ENUM_INTERFACES`, `CLAIM_INTERFACE`, `CONTROL_XFER`, `INTR_SUBMIT`, `INTR_RECV`, `RESET_PORT`, `SHUTDOWN`, `SVC_OP_DESCRIBE`).
- [ ] Build `#![no_std]` USB HID Usage Page `0x07` LUT, Boot Keyboard/Mouse decoders, HID Report Descriptor parser (for `usb-tablet` absolute axes + scroll wheel), software key-repeat, and hot-plug release synthesis.
- [ ] Implement `userspace/hid-svc/` claiming class `0x03` interfaces and feeding `FbInputEvent` into `fb-svc` (and console fallback into `tty-svc`), with full `Ctrl+]` SAK pass-through.
- [ ] Add `qemu-xhci` + `usb-kbd` + `usb-tablet` to `scripts/run-gui.sh` and 3-arch QEMU CI tests.

### Phase 3 — USB Mass Storage, Hubs, Hot-Plug & Real-Hardware Quirks
- [ ] Add `BULK_XFER` scatter/bounce support in `usb-svc` and build isolated `userspace/usb-msc/` (class `0x08`, Bulk-Only Transport CBW/CSW + SCSI `INQUIRY`/`READ CAPACITY`/`READ(10)`/`WRITE(10)`) exposing `cairn.blk.v1` for `cairn-ext4`.
- [ ] Add USB Hub class (`0x09`) support in `usb-svc` (Route String encoding, `Hub` + `Number of Ports` fields in Slot Context, Split Transaction Translator `TT` fields for LS/FS behind HS hubs).
- [ ] Harden hot-plug connect/disconnect (`Port Status Change` TRB stress tests, `Stop Endpoint` + `Disable Slot`, client detach cleanup).
- [ ] Add real-hardware xHCI quirks: `xECP` USB Legacy Support BIOS/OS ownership handoff, `HCCPARAMS1.CSZ == 1` 64-byte contexts, 32-bit vs. 64-bit `AC64` addressing, `IMOD` interrupt moderation tuning, and optional MSI/MSI-X support when kernel MSI routing lands.
