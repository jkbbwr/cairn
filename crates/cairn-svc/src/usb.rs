//! Capability-scoped USB host controller service protocol (`cairn.usb.v1`).
//!
//! Connects isolated USB class drivers (such as `hid-svc` for class `0x03` or
//! future mass-storage drivers for class `0x08`) to the isolated xHCI driver domain
//! (`usb-svc`) over a direct SPSC `RingProducer`/`RingConsumer` pair, shared
//! `BufferSlab`, and Dekker `Doorbell`/`ActiveBitmap` wakeup channel.
//!
//! Security model:
//! - Each client domain is granted a strict `allowed_class_mask` (e.g. `hid-svc`
//!   may only enumerate and claim USB Interface Class `0x03`).
//! - [`usb_op::CLAIM_INTERFACE`] returns an opaque, generation-tagged claim token
//!   bound to `(client_id, slot_id, iface_num, class)` and rejects double-claims
//!   (`ERR_BUSY`) or unauthorized classes (`ERR_PERM`).
//! - [`validate_control_request`] blocks device-wide mutations (`SET_ADDRESS`,
//!   `SET_CONFIGURATION`, device `SET_FEATURE`/`CLEAR_FEATURE`) and cross-interface
//!   targeting (`wIndex != claimed.iface_num`) so a compromised class driver cannot
//!   interfere with sibling interfaces on composite USB devices.

use cairn_abi::{CapId, RingProducer, Sqe, errno};
use cairn_rt::{SlabView, SystemRing, UserBootstrap};

use crate::SVC_OP_DESCRIBE;
use crate::rpc::RpcClient;
use crate::wire::{WireReader, WireWriter};

/// Protocol identifier registered with `broker-svc` and returned in `SVC_OP_DESCRIBE`.
pub const USB_SVC_PROTOCOL: &str = "cairn.usb.v1";

/// Completion marker emitted via `OP_NOP` by `usb-svc` after cleanly halting xHCI,
/// unmapping its IOMMU DMA region, and closing its IRQ capability on [`usb_op::SHUTDOWN`].
pub const USB_SVC_SHUTDOWN_MARKER: u64 = 0xCAFE_BABE_0000_000E;

/// Default shared `BufferSlab` slot index used for enumeration, control, and bulk transfers.
pub const USB_IO_SLOT_IDX: u32 = 0;

/// Shared `BufferSlab` slot index reserved for [`usb_op::INTR_RECV`] report delivery.
pub const USB_INTR_SLOT_IDX: u32 = 1;

/// Fixed wire size in bytes of a packed [`UsbInterfaceInfo`] record.
pub const USB_INTERFACE_INFO_SIZE: usize = 24;

/// Maximum concurrent client domains attached to `usb-svc` (in addition to supervisor).
pub const MAX_USB_CLIENTS: usize = 8;

/// Default per-slot byte size for direct `usb-svc` client slabs.
pub const USB_CLIENT_SLAB_SLOT_SIZE: u32 = 4096;

/// Maximum simultaneous active interface claims tracked by [`UsbClaimTable`].
pub const MAX_USB_CLAIMS: usize = 32;

/// Wildcard class filter for [`usb_op::ENUM_INTERFACES`] ("all classes permitted by my ACL").
pub const USB_CLASS_ANY: u8 = 0xFF;

/// Class bitmask allowing all standard USB interface classes (`0..32`).
pub const USB_CLASS_MASK_ALL: u32 = u32::MAX;

/// Class bitmask permitting only USB HID (`class == 0x03`).
pub const USB_CLASS_MASK_HID: u32 = 1u32 << 0x03;

/// Class bitmask permitting only USB Mass Storage (`class == 0x08`).
pub const USB_CLASS_MASK_MSC: u32 = 1u32 << 0x08;

/// High-bit tag applied to `OP_DOORBELL_RING` `user_data` values submitted on the
/// client's `SystemRing` so they remain distinct from caller-issued opcodes.
const SYS_DOORBELL_UD_TAG: u64 = 0x55B0_0000_0000_0000;

/// Computes the single-class ACL bitmask for USB interface class `class` (`0..32`).
#[inline]
pub const fn usb_class_mask_for(class: u8) -> u32 {
    if class < 32 { 1u32 << class } else { 0 }
}

/// Returns `true` if `allowed_class_mask` authorizes USB interface class `class`.
#[inline]
pub const fn class_allowed(allowed_class_mask: u32, class: u8) -> bool {
    if allowed_class_mask == USB_CLASS_MASK_ALL {
        true
    } else if class < 32 {
        (allowed_class_mask & (1u32 << class)) != 0
    } else {
        false
    }
}

/// Wire opcodes for the Cairn capability-scoped USB host controller service (`usb-svc`, `cairn.usb.v1`).
pub mod usb_op {
    /// Enumerate discovered USB device interfaces filtered by `args[0] as u8` (`0xFF` = all
    /// classes permitted by the client's ACL).
    ///
    /// Server writes packed 24-byte [`UsbInterfaceInfo`](super::UsbInterfaceInfo) records into
    /// shared `BufferSlab` slot `0` and replies:
    /// `Cqe::slab(ud, bytes_written as i64, 0, slab_slot, slab_gen, slot_idx, 0)`.
    pub const ENUM_INTERFACES: u16 = 1;

    /// Claim exclusive access to interface `(slot_id = args[0] as u8, iface_num = args[1] as u8)`.
    ///
    /// Server validates the caller's `allowed_class_mask` and ensures the interface is not
    /// already claimed. On success, returns an opaque non-zero scoped `claim_token` in
    /// `Cqe.aux64` (`Cqe.result = OK`), or fails with `ERR_PERM` / `ERR_BUSY` / `ERR_INVAL`.
    pub const CLAIM_INTERFACE: u16 = 2;

    /// Release a previously claimed interface identified by `args[0] = claim_token`.
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)` or `ERR_PERM` / `ERR_BADCAP`.
    pub const RELEASE_INTERFACE: u16 = 3;

    /// Execute a capability-validated EP0 Control transfer for `args[0] = claim_token`:
    /// - `args[1]`: `pack_setup_lo(bm_request_type, b_request, w_value)`
    /// - `args[2]`: `pack_setup_hi(w_index, w_length)`
    /// - `args[3]`: flags (`bit 0`: `1` = data IN into slab, `0` = data OUT from slab)
    /// - optional data payload in shared `BufferSlab` slot `0` (`sqe.len == w_length`)
    ///
    /// Completion: `Cqe::slab(ud, transferred_bytes as i64, 0, ...)` (or `Cqe::simple` when `len == 0`).
    pub const CONTROL_XFER: u16 = 4;

    /// Receive the next completed Interrupt IN report for `args[0] = claim_token`,
    /// `args[1] = ep_addr as u64` into shared `BufferSlab` slot `1` (up to `sqe.len` bytes).
    ///
    /// Non-blocking: returns `0` if no report is ready, `> 0` byte count if delivered,
    /// or `ERR_REVOKED` if the USB device was disconnected.
    pub const INTR_RECV: u16 = 5;

    /// Execute a synchronous Bulk IN/OUT transfer on a claimed interface endpoint:
    /// - `args[0]`: `claim_token`
    /// - `args[1]`: `ep_addr as u64` (bit 7: `1` = IN, `0` = OUT)
    /// - `args[2]`: timeout_ms
    /// - payload in shared `BufferSlab` slot `0` (`sqe.len`)
    ///
    /// Completion: `Cqe::slab(ud, transferred_bytes as i64, 0, ...)`.
    pub const BULK_XFER: u16 = 6;

    /// Owner-gated root hub port reset & recovery for `args[0] = claim_token`.
    ///
    /// Completion: `Cqe::simple(ud, OK, 0)` or `ERR_PERM` / `ERR_BADCAP`.
    pub const RESET_PORT: u16 = 7;

    /// Supervisor-only clean shutdown: halts xHCI (`USBCMD.RS = 0`), unmaps IOMMU DMA pool,
    /// closes IRQ capability, replies `OK`, emits [`USB_SVC_SHUTDOWN_MARKER`](super::USB_SVC_SHUTDOWN_MARKER),
    /// and parks cleanly.
    pub const SHUTDOWN: u16 = 8;

    /// Supervisor-only: attach an isolated direct client SPSC ring on a capability `CapEndpoint`
    /// transferred via `OP_CAP_SEND` escrow with a strict class ACL:
    /// - `cap_or_grant`: escrow `grant_id` (`u32`, non-zero) transferring the client `CapEndpoint`
    /// - `args[0]`: `allowed_class_mask` (e.g. `USB_CLASS_MASK_HID = 1 << 3`)
    /// - `args[1]`: requested slab slot size (`0` = default 4096)
    /// - `args[2]`: `escrow_seq_token: u64`
    ///
    /// Completion: `Cqe::simple(ud, client_slot as i64, 0)`.
    pub const ATTACH_CLIENT: u16 = 9;

    /// Supervisor-only: detach direct client slot `args[0]`, releasing all its interface claims.
    pub const DETACH_CLIENT: u16 = 10;

    /// Universal Cairn service self-description opcode (`0xFFFF`).
    pub const DESCRIBE: u16 = super::SVC_OP_DESCRIBE;
}

/// Packs `(bm_request_type, b_request, w_value)` into `CONTROL_XFER` `args[1]`.
#[inline]
pub const fn pack_setup_lo(bm_request_type: u8, b_request: u8, w_value: u16) -> u64 {
    (bm_request_type as u64) | ((b_request as u64) << 8) | ((w_value as u64) << 16)
}

/// Packs `(w_index, w_length)` into `CONTROL_XFER` `args[2]`.
#[inline]
pub const fn pack_setup_hi(w_index: u16, w_length: u16) -> u64 {
    (w_index as u64) | ((w_length as u64) << 16)
}

/// Unpacks `(args[1], args[2])` into `(bm_request_type, b_request, w_value, w_index, w_length)`.
#[inline]
pub const fn unpack_setup(lo: u64, hi: u64) -> (u8, u8, u16, u16, u16) {
    let bm_request_type = (lo & 0xFF) as u8;
    let b_request = ((lo >> 8) & 0xFF) as u8;
    let w_value = ((lo >> 16) & 0xFFFF) as u16;
    let w_index = (hi & 0xFFFF) as u16;
    let w_length = ((hi >> 16) & 0xFFFF) as u16;
    (bm_request_type, b_request, w_value, w_index, w_length)
}

/// Wire metadata record describing one discovered USB interface (`24` bytes packed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UsbInterfaceInfo {
    /// xHCI Slot ID (`1..=255`).
    pub slot_id: u8,
    /// Root Hub Port Number (1-based).
    pub port_id: u8,
    /// xHCI Port Speed ID (`1`=FS, `2`=LS, `3`=HS, `4`=SS).
    pub speed: u8,
    /// USB Interface Number (`bInterfaceNumber`).
    pub iface_num: u8,
    /// USB Interface Class (`bInterfaceClass`, e.g. `0x03` HID, `0x08` Mass Storage).
    pub class: u8,
    /// USB Interface Subclass (`bInterfaceSubClass`).
    pub subclass: u8,
    /// USB Interface Protocol (`bInterfaceProtocol`).
    pub protocol: u8,
    /// `1` if currently claimed by a client domain, `0` otherwise.
    pub claimed: u8,
    /// USB Vendor ID (`idVendor`).
    pub vid: u16,
    /// USB Product ID (`idProduct`).
    pub pid: u16,
    /// Primary IN endpoint address (Interrupt or Bulk), or `0` if none.
    pub ep_in: u8,
    /// Primary IN endpoint polling interval (`bInterval`).
    pub ep_in_interval: u8,
    /// Primary IN endpoint max packet size.
    pub ep_in_mps: u16,
    /// Primary OUT endpoint address (Interrupt or Bulk), or `0` if none.
    pub ep_out: u8,
    /// Primary OUT endpoint polling interval (`bInterval`).
    pub ep_out_interval: u8,
    /// Primary OUT endpoint max packet size.
    pub ep_out_mps: u16,
    /// HID Report Descriptor length in bytes (`0` for non-HID interfaces).
    pub hid_report_len: u16,
    /// Reserved alignment / future flags.
    pub reserved: u16,
}

impl UsbInterfaceInfo {
    /// Encodes this record (`24` bytes) into a [`WireWriter`].
    pub fn encode(&self, w: &mut WireWriter<'_>) -> bool {
        let mark = w.checkpoint();
        let ok = w.write_u8(self.slot_id)
            && w.write_u8(self.port_id)
            && w.write_u8(self.speed)
            && w.write_u8(self.iface_num)
            && w.write_u8(self.class)
            && w.write_u8(self.subclass)
            && w.write_u8(self.protocol)
            && w.write_u8(self.claimed)
            && w.write_u16(self.vid)
            && w.write_u16(self.pid)
            && w.write_u8(self.ep_in)
            && w.write_u8(self.ep_in_interval)
            && w.write_u16(self.ep_in_mps)
            && w.write_u8(self.ep_out)
            && w.write_u8(self.ep_out_interval)
            && w.write_u16(self.ep_out_mps)
            && w.write_u16(self.hid_report_len)
            && w.write_u16(self.reserved);
        if !ok {
            w.rewind(mark);
        }
        ok
    }

    /// Decodes a 24-byte [`UsbInterfaceInfo`] record from a [`WireReader`].
    pub fn decode(r: &mut WireReader<'_>) -> Option<Self> {
        Some(Self {
            slot_id: r.read_u8()?,
            port_id: r.read_u8()?,
            speed: r.read_u8()?,
            iface_num: r.read_u8()?,
            class: r.read_u8()?,
            subclass: r.read_u8()?,
            protocol: r.read_u8()?,
            claimed: r.read_u8()?,
            vid: r.read_u16()?,
            pid: r.read_u16()?,
            ep_in: r.read_u8()?,
            ep_in_interval: r.read_u8()?,
            ep_in_mps: r.read_u16()?,
            ep_out: r.read_u8()?,
            ep_out_interval: r.read_u8()?,
            ep_out_mps: r.read_u16()?,
            hid_report_len: r.read_u16()?,
            reserved: r.read_u16()?,
        })
    }

    /// Serializes into a fixed 24-byte array.
    pub fn to_bytes(&self) -> [u8; USB_INTERFACE_INFO_SIZE] {
        let mut buf = [0u8; USB_INTERFACE_INFO_SIZE];
        let mut w = WireWriter::new(&mut buf);
        let _ = self.encode(&mut w);
        buf
    }

    /// Deserializes from a 24-byte slice.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < USB_INTERFACE_INFO_SIZE {
            return None;
        }
        let mut r = WireReader::new(bytes);
        Self::decode(&mut r)
    }
}

/// Encodes a slice of [`UsbInterfaceInfo`] records into `dst`, returning `(count_written, bytes_written)`.
pub fn encode_interface_list(ifaces: &[UsbInterfaceInfo], dst: &mut [u8]) -> (usize, usize) {
    let mut w = WireWriter::new(dst);
    let mut count = 0usize;
    for info in ifaces {
        if !info.encode(&mut w) {
            break;
        }
        count += 1;
    }
    (count, w.finish())
}

/// Decodes up to `out.len()` packed [`UsbInterfaceInfo`] records from `src`.
pub fn decode_interface_list(src: &[u8], out: &mut [UsbInterfaceInfo]) -> usize {
    let mut r = WireReader::new(src);
    let mut count = 0usize;
    while count < out.len() && r.remaining() >= USB_INTERFACE_INFO_SIZE {
        let Some(info) = UsbInterfaceInfo::decode(&mut r) else {
            break;
        };
        out[count] = info;
        count += 1;
    }
    count
}

// ============================================================================
// Capability-Scoped Interface Claim Table & Control Request ACL Enforcement
// ============================================================================

/// Identifies the caller owning a USB interface claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsbClientId {
    Supervisor,
    Direct(u8),
}

/// Active capability-scoped interface claim bound to `(owner, slot_id, iface_num, class)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsbClaim {
    pub token: u64,
    pub owner: UsbClientId,
    pub slot_id: u8,
    pub iface_num: u8,
    pub class: u8,
}

/// Pure `#![no_std]` interface claim table enforcing exclusive interface ownership,
/// per-client USB class ACLs, generation-tagged claim tokens, and hot-plug/client revocation.
pub struct UsbClaimTable {
    entries: [Option<UsbClaim>; MAX_USB_CLAIMS],
    next_gen: u32,
}

impl Default for UsbClaimTable {
    fn default() -> Self {
        Self::new()
    }
}

impl UsbClaimTable {
    /// Creates an empty [`UsbClaimTable`].
    #[inline]
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_USB_CLAIMS],
            next_gen: 1,
        }
    }

    /// Returns `true` if `(slot_id, iface_num)` is currently claimed by any client.
    pub fn is_claimed(&self, slot_id: u8, iface_num: u8) -> bool {
        self.entries
            .iter()
            .flatten()
            .any(|c| c.slot_id == slot_id && c.iface_num == iface_num)
    }

    /// Returns the number of currently active interface claims.
    pub fn active_count(&self) -> usize {
        self.entries.iter().filter(|e| e.is_some()).count()
    }

    /// Claims `(slot_id, iface_num, class)` for `owner` under `allowed_class_mask`.
    ///
    /// - Returns `Err(ERR_PERM)` if `allowed_class_mask` does not permit `class`.
    /// - Returns `Err(ERR_BUSY)` if `(slot_id, iface_num)` is already claimed.
    /// - Returns `Err(ERR_NOMEM)` if all [`MAX_USB_CLAIMS`] slots are full.
    pub fn claim(
        &mut self,
        owner: UsbClientId,
        allowed_class_mask: u32,
        slot_id: u8,
        iface_num: u8,
        class: u8,
    ) -> Result<u64, i64> {
        if slot_id == 0 {
            return Err(errno::ERR_INVAL);
        }
        if !class_allowed(allowed_class_mask, class) {
            return Err(errno::ERR_PERM);
        }
        if self.is_claimed(slot_id, iface_num) {
            return Err(errno::ERR_BUSY);
        }
        let Some(idx) = self.entries.iter().position(Option::is_none) else {
            return Err(errno::ERR_NOMEM);
        };

        let generation = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1);
        if self.next_gen == 0 {
            self.next_gen = 1;
        }
        let token = ((generation as u64) << 32)
            | ((idx as u64) << 16)
            | ((slot_id as u64) << 8)
            | (iface_num as u64);

        self.entries[idx] = Some(UsbClaim {
            token,
            owner,
            slot_id,
            iface_num,
            class,
        });
        Ok(token)
    }

    /// Validates that `token` is active and owned by `caller`, returning its [`UsbClaim`].
    pub fn validate(&self, caller: UsbClientId, token: u64) -> Result<UsbClaim, i64> {
        if token == 0 {
            return Err(errno::ERR_BADCAP);
        }
        let idx = ((token >> 16) & 0xFFFF) as usize;
        let Some(entry) = self.entries.get(idx).and_then(|e| *e) else {
            return Err(errno::ERR_REVOKED);
        };
        if entry.token != token {
            return Err(errno::ERR_REVOKED);
        }
        if entry.owner != caller {
            return Err(errno::ERR_PERM);
        }
        Ok(entry)
    }

    /// Releases `token` if owned by `caller`.
    pub fn release(&mut self, caller: UsbClientId, token: u64) -> Result<UsbClaim, i64> {
        let claim = self.validate(caller, token)?;
        let idx = ((token >> 16) & 0xFFFF) as usize;
        self.entries[idx] = None;
        Ok(claim)
    }

    /// Revokes all claims belonging to a detached/crashed client `owner`.
    pub fn release_owner(&mut self, owner: UsbClientId) -> usize {
        let mut released = 0usize;
        for entry in &mut self.entries {
            if let Some(c) = *entry
                && c.owner == owner
            {
                *entry = None;
                released += 1;
            }
        }
        released
    }

    /// Revokes all claims targeting a disconnected USB device `slot_id`.
    pub fn revoke_slot(&mut self, slot_id: u8) -> usize {
        let mut revoked = 0usize;
        for entry in &mut self.entries {
            if let Some(c) = *entry
                && c.slot_id == slot_id
            {
                *entry = None;
                revoked += 1;
            }
        }
        revoked
    }
}

/// Validates a client-issued EP0 Control Setup Packet against its [`UsbClaim`].
///
/// Enforces least-privilege isolation on composite USB devices:
/// - Rejects device-wide standard mutations (`SET_ADDRESS = 0x05`, `SET_CONFIGURATION = 0x09`,
///   `SET_DESCRIPTOR = 0x07`, and Device-recipient `SET_FEATURE`/`CLEAR_FEATURE`).
/// - Rejects any Interface-recipient request (`bmRequestType & 0x1F == 0x01`) whose
///   target interface `(w_index & 0xFF)` does not match `claim.iface_num`.
pub fn validate_control_request(
    claim: &UsbClaim,
    bm_request_type: u8,
    b_request: u8,
    _w_value: u16,
    w_index: u16,
) -> Result<(), i64> {
    let req_type = (bm_request_type >> 5) & 0x03; // 0=Standard, 1=Class, 2=Vendor
    let recipient = bm_request_type & 0x1F; // 0=Device, 1=Interface, 2=Endpoint, 3=Other

    // Block standard device-wide configuration/address mutations.
    if req_type == 0 {
        match b_request {
            0x05 | 0x07 | 0x09 => return Err(errno::ERR_PERM), // SET_ADDRESS, SET_DESCRIPTOR, SET_CONFIGURATION
            0x01 | 0x03 if recipient == 0 => return Err(errno::ERR_PERM), // Device CLEAR/SET_FEATURE
            _ => {}
        }
    }

    // Interface-recipient requests MUST target the exact claimed interface number.
    if recipient == 1 && (w_index & 0xFF) as u8 != claim.iface_num {
        return Err(errno::ERR_PERM);
    }

    // Class-specific requests with Device recipient are also denied for per-interface claims.
    if req_type == 1 && recipient == 0 {
        return Err(errno::ERR_PERM);
    }

    Ok(())
}

// ============================================================================
// #![no_std] UsbServiceClient over RpcClient
// ============================================================================

/// Client handle for an out-of-process Cairn USB host controller service (`usb-svc`, `cairn.usb.v1`).
pub struct UsbServiceClient {
    rpc: RpcClient,
}

impl UsbServiceClient {
    /// Returns the shared `BufferSlab` backing this supervisor/client channel.
    #[inline]
    pub fn slab(&self) -> &SlabView {
        self.rpc.slab()
    }

    /// Creates a new [`UsbServiceClient`] over an established peer SPSC ring, shared
    /// `BufferSlab`, and peer wakeup `Doorbell` capability.
    #[inline]
    pub const fn new(ring: RingProducer, slab: SlabView, doorbell: CapId) -> Self {
        Self {
            rpc: RpcClient::new(ring, slab, doorbell).with_doorbell_tag(SYS_DOORBELL_UD_TAG),
        }
    }

    /// Constructs a [`UsbServiceClient`] from a producer domain's [`UserBootstrap`].
    ///
    /// # Safety
    /// Must be called at most once per domain with valid peer ring and slab mappings.
    pub unsafe fn from_bootstrap(boot: &UserBootstrap) -> Option<Self> {
        let rpc = unsafe { RpcClient::from_bootstrap(boot, 2)? }
            .with_doorbell_tag(SYS_DOORBELL_UD_TAG);
        Some(Self { rpc })
    }

    /// Shared reference to the underlying [`RpcClient`].
    #[inline]
    pub const fn rpc(&self) -> &RpcClient {
        &self.rpc
    }

    /// Mutable reference to the underlying [`RpcClient`].
    #[inline]
    pub fn rpc_mut(&mut self) -> &mut RpcClient {
        &mut self.rpc
    }

    /// Enumerates discovered USB interfaces matching `class_filter` (`USB_CLASS_ANY = 0xFF`
    /// for all classes allowed by this client's ACL) into `out`, returning the count decoded.
    pub fn enum_interfaces(
        &mut self,
        sys: &mut SystemRing,
        class_filter: u8,
        out: &mut [UsbInterfaceInfo],
    ) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        let max_bytes = (out.len() * USB_INTERFACE_INFO_SIZE)
            .min(self.rpc.slab().slot_size() as usize) as u32;
        if max_bytes < USB_INTERFACE_INFO_SIZE as u32 {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            usb_op::ENUM_INTERFACES,
            ud,
            USB_IO_SLOT_IDX,
            0,
            max_bytes,
            [class_filter as u64, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, USB_IO_SLOT_IDX)?;

        let byte_len = (cqe.result as usize).min(max_bytes as usize);
        let Some(src) = self.rpc.slab().slot_slice(USB_IO_SLOT_IDX, 0, byte_len as u32) else {
            return Err(errno::ERR_INVAL);
        };
        Ok(decode_interface_list(src, out))
    }

    /// Claims exclusive access to `(slot_id, iface_num)`, returning an opaque scoped `claim_token`.
    pub fn claim_interface(
        &mut self,
        sys: &mut SystemRing,
        slot_id: u8,
        iface_num: u8,
    ) -> Result<u64, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: usb_op::CLAIM_INTERFACE,
                user_data: ud,
                args: [slot_id as u64, iface_num as u64, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        if cqe.aux64 == 0 {
            return Err(errno::ERR_INVAL);
        }
        Ok(cqe.aux64)
    }

    /// Releases a previously claimed interface token.
    pub fn release_interface(&mut self, sys: &mut SystemRing, claim_token: u64) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: usb_op::RELEASE_INTERFACE,
                user_data: ud,
                args: [claim_token, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(())
    }

    /// Executes an EP0 Control transfer scoped to `claim_token`.
    ///
    /// - When `is_in == true`, up to `data.len()` received bytes are written into `data`.
    /// - When `is_in == false`, `data` is transmitted during the Control OUT data stage.
    /// - When `data.is_empty()`, executes a zero-data Control transfer (Setup + Status IN).
    pub fn control_xfer(
        &mut self,
        sys: &mut SystemRing,
        claim_token: u64,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        data: &mut [u8],
        is_in: bool,
    ) -> Result<usize, i64> {
        let max_slot = self.rpc.slab().slot_size() as usize;
        if data.len() > max_slot || data.len() > u16::MAX as usize {
            return Err(errno::ERR_INVAL);
        }
        let w_length = data.len() as u16;
        let setup_lo = pack_setup_lo(bm_request_type, b_request, w_value);
        let setup_hi = pack_setup_hi(w_index, w_length);
        let dir_flag = u64::from(is_in);

        if !is_in && !data.is_empty() && !self.rpc.slab_mut().write_from(USB_IO_SLOT_IDX, 0, data) {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = if data.is_empty() {
            Sqe {
                opcode: usb_op::CONTROL_XFER,
                user_data: ud,
                args: [claim_token, setup_lo, setup_hi, dir_flag],
                ..Sqe::default()
            }
        } else {
            self.rpc.slab_sqe(
                usb_op::CONTROL_XFER,
                ud,
                USB_IO_SLOT_IDX,
                0,
                data.len() as u32,
                [claim_token, setup_lo, setup_hi, dir_flag],
            )
        };

        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        if !data.is_empty() {
            self.rpc.verify_slab_cqe(&cqe, USB_IO_SLOT_IDX)?;
        }

        let xferred = (cqe.result as usize).min(data.len());
        if is_in && xferred > 0 {
            if !self
                .rpc
                .slab()
                .read_into(USB_IO_SLOT_IDX, 0, &mut data[..xferred])
            {
                return Err(errno::ERR_INVAL);
            }
        }
        Ok(xferred)
    }

    /// Non-blocking drain of the next completed Interrupt IN report for `(claim_token, ep_addr)`.
    ///
    /// Returns `Ok(0)` if no report is currently ready, `Ok(n)` with `n` bytes copied into `out`,
    /// or `Err(errno::ERR_REVOKED)` if the USB device was disconnected.
    pub fn intr_recv(
        &mut self,
        sys: &mut SystemRing,
        claim_token: u64,
        ep_addr: u8,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        let req_len = out.len().min(self.rpc.slab().slot_size() as usize) as u32;
        if req_len == 0 {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            usb_op::INTR_RECV,
            ud,
            USB_INTR_SLOT_IDX,
            0,
            req_len,
            [claim_token, ep_addr as u64, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, USB_INTR_SLOT_IDX)?;

        let n = (cqe.result as usize).min(req_len as usize);
        if n > 0
            && !self
                .rpc
                .slab()
                .read_into(USB_INTR_SLOT_IDX, 0, &mut out[..n])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(n)
    }

    /// Executes a synchronous Bulk IN/OUT transfer on `(claim_token, ep_addr)`.
    pub fn bulk_xfer(
        &mut self,
        sys: &mut SystemRing,
        claim_token: u64,
        ep_addr: u8,
        timeout_ms: u32,
        data: &mut [u8],
    ) -> Result<usize, i64> {
        if data.is_empty() {
            return Ok(0);
        }
        let max_slot = self.rpc.slab().slot_size() as usize;
        if data.len() > max_slot {
            return Err(errno::ERR_INVAL);
        }
        let is_in = (ep_addr & 0x80) != 0;
        if !is_in && !self.rpc.slab_mut().write_from(USB_IO_SLOT_IDX, 0, data) {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            usb_op::BULK_XFER,
            ud,
            USB_IO_SLOT_IDX,
            0,
            data.len() as u32,
            [claim_token, ep_addr as u64, timeout_ms as u64, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, USB_IO_SLOT_IDX)?;

        let n = (cqe.result as usize).min(data.len());
        if is_in
            && n > 0
            && !self
                .rpc
                .slab()
                .read_into(USB_IO_SLOT_IDX, 0, &mut data[..n])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(n)
    }

    /// Requests a root hub port reset & recovery for the device owning `claim_token`.
    pub fn reset_port(&mut self, sys: &mut SystemRing, claim_token: u64) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: usb_op::RESET_PORT,
                user_data: ud,
                args: [claim_token, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(())
    }

    /// Instructs `usb-svc` to cleanly halt xHCI, unmap IOMMU DMA pages, and shut down.
    pub fn shutdown(&mut self, sys: &mut SystemRing) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: usb_op::SHUTDOWN,
                user_data: ud,
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(())
    }

    /// Queries the universal `SVC_OP_DESCRIBE` (`0xFFFF`) self-description text.
    pub fn describe(&mut self, sys: &mut SystemRing, out: &mut [u8]) -> Result<usize, i64> {
        self.rpc.describe_slot(sys, USB_IO_SLOT_IDX, out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usb_interface_info_wire_roundtrip_and_list() {
        let kbd = UsbInterfaceInfo {
            slot_id: 1,
            port_id: 2,
            speed: 3,
            iface_num: 0,
            class: 0x03,
            subclass: 0x01,
            protocol: 0x01,
            claimed: 0,
            vid: 0x0627,
            pid: 0x0001,
            ep_in: 0x81,
            ep_in_interval: 10,
            ep_in_mps: 8,
            ep_out: 0,
            ep_out_interval: 0,
            ep_out_mps: 0,
            hid_report_len: 63,
            reserved: 0,
        };
        let tablet = UsbInterfaceInfo {
            slot_id: 2,
            port_id: 3,
            speed: 3,
            iface_num: 0,
            class: 0x03,
            subclass: 0x00,
            protocol: 0x00,
            claimed: 1,
            vid: 0x0627,
            pid: 0x0001,
            ep_in: 0x81,
            ep_in_interval: 8,
            ep_in_mps: 8,
            ep_out: 0,
            ep_out_interval: 0,
            ep_out_mps: 0,
            hid_report_len: 74,
            reserved: 0,
        };

        let raw = kbd.to_bytes();
        assert_eq!(raw.len(), USB_INTERFACE_INFO_SIZE);
        assert_eq!(UsbInterfaceInfo::from_bytes(&raw), Some(kbd));
        assert_eq!(UsbInterfaceInfo::from_bytes(&raw[..10]), None);

        let mut buf = [0u8; 64];
        let (cnt, bytes) = encode_interface_list(&[kbd, tablet], &mut buf);
        assert_eq!(cnt, 2);
        assert_eq!(bytes, 2 * USB_INTERFACE_INFO_SIZE);

        let mut decoded = [UsbInterfaceInfo::default(); 4];
        let n = decode_interface_list(&buf[..bytes], &mut decoded);
        assert_eq!(n, 2);
        assert_eq!(decoded[0], kbd);
        assert_eq!(decoded[1], tablet);

        // Setup packing roundtrip.
        let lo = pack_setup_lo(0x81, 0x06, 0x2200);
        let hi = pack_setup_hi(0, 74);
        assert_eq!(unpack_setup(lo, hi), (0x81, 0x06, 0x2200, 0, 74));
    }

    #[test]
    fn claim_table_enforces_class_acl_exclusivity_and_control_isolation() {
        let mut table = UsbClaimTable::new();
        let hid_client = UsbClientId::Direct(0);
        let msc_client = UsbClientId::Direct(1);

        // HID client cannot claim Mass Storage (class 0x08).
        assert_eq!(
            table.claim(hid_client, USB_CLASS_MASK_HID, 1, 0, 0x08),
            Err(errno::ERR_PERM)
        );

        // HID client can claim HID interface (class 0x03).
        let tok = table
            .claim(hid_client, USB_CLASS_MASK_HID, 1, 0, 0x03)
            .expect("claim hid");
        assert_ne!(tok, 0);
        assert!(table.is_claimed(1, 0));
        assert_eq!(table.active_count(), 1);

        // Double-claim by same client or another authorized client is rejected (ERR_BUSY).
        assert_eq!(
            table.claim(hid_client, USB_CLASS_MASK_HID, 1, 0, 0x03),
            Err(errno::ERR_BUSY)
        );
        assert_eq!(
            table.claim(UsbClientId::Supervisor, USB_CLASS_MASK_ALL, 1, 0, 0x03),
            Err(errno::ERR_BUSY)
        );

        // Non-owner cannot validate or release the token.
        assert_eq!(table.validate(msc_client, tok), Err(errno::ERR_PERM));
        assert_eq!(table.release(msc_client, tok), Err(errno::ERR_PERM));

        // Control request ACL checks on the claimed HID interface (iface_num = 0).
        let claim = table.validate(hid_client, tok).expect("owner validate");
        // Allowed: HID SET_PROTOCOL(0) on interface 0.
        assert_eq!(validate_control_request(&claim, 0x21, 0x0B, 0, 0), Ok(()));
        // Allowed: GET_DESCRIPTOR(HID Report) on interface 0.
        assert_eq!(validate_control_request(&claim, 0x81, 0x06, 0x2200, 0), Ok(()));
        // Blocked: cross-interface request targeting interface 1 on composite device.
        assert_eq!(
            validate_control_request(&claim, 0x21, 0x0B, 0, 1),
            Err(errno::ERR_PERM)
        );
        // Blocked: standard device-wide SET_CONFIGURATION / SET_ADDRESS.
        assert_eq!(
            validate_control_request(&claim, 0x00, 0x09, 1, 0),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            validate_control_request(&claim, 0x00, 0x05, 2, 0),
            Err(errno::ERR_PERM)
        );

        // Hot-plug disconnect revokes the claim token cleanly.
        assert_eq!(table.revoke_slot(1), 1);
        assert_eq!(table.validate(hid_client, tok), Err(errno::ERR_REVOKED));
        assert!(!table.is_claimed(1, 0));

        // Re-claiming produces a distinct generation-tagged token.
        let tok2 = table
            .claim(hid_client, USB_CLASS_MASK_HID, 1, 0, 0x03)
            .expect("re-claim");
        assert_ne!(tok, tok2);
        assert_eq!(table.release_owner(hid_client), 1);
        assert_eq!(table.active_count(), 0);
    }

    #[test]
    fn usb_service_client_spsc_loopback_and_acl() {
        use core::ptr::NonNull;
        use std::boxed::Box;
        use std::thread;
        use std::vec;

        use cairn_abi::{ConsumerControl, Cqe, ProducerControl, RingConsumer};

        const RING_LEN: u32 = 16;
        const SLAB_SLOT: u16 = 3;
        const SLAB_GEN: u16 = 2;
        const SLOT_SIZE: u32 = 4096;
        const SLOT_COUNT: u32 = 4;

        struct RingBuf {
            prod: *mut ProducerControl,
            cons: *mut ConsumerControl,
            sq: Box<[Sqe]>,
            cq: Box<[Cqe]>,
        }
        impl RingBuf {
            fn new() -> Self {
                Self {
                    prod: Box::into_raw(Box::new(ProducerControl::new())),
                    cons: Box::into_raw(Box::new(ConsumerControl::new())),
                    sq: vec![Sqe::default(); RING_LEN as usize].into_boxed_slice(),
                    cq: vec![Cqe::default(); RING_LEN as usize].into_boxed_slice(),
                }
            }
            fn split(&mut self) -> (RingProducer, RingConsumer) {
                unsafe {
                    (
                        RingProducer::new(
                            NonNull::new(self.prod).unwrap(),
                            NonNull::new(self.cons).unwrap(),
                            NonNull::new(self.sq.as_mut_ptr()).unwrap(),
                            RING_LEN,
                            NonNull::new(self.cq.as_mut_ptr()).unwrap(),
                            RING_LEN,
                        ),
                        RingConsumer::new(
                            NonNull::new(self.prod).unwrap(),
                            NonNull::new(self.cons).unwrap(),
                            NonNull::new(self.sq.as_mut_ptr()).unwrap(),
                            RING_LEN,
                            NonNull::new(self.cq.as_mut_ptr()).unwrap(),
                            RING_LEN,
                        ),
                    )
                }
            }
        }
        impl Drop for RingBuf {
            fn drop(&mut self) {
                unsafe {
                    drop(Box::from_raw(self.prod));
                    drop(Box::from_raw(self.cons));
                }
            }
        }

        let mut sys_buf = RingBuf::new();
        let (sys_prod, mut sys_cons) = sys_buf.split();
        let mut sys = SystemRing::new(sys_prod);

        let mut peer_buf = RingBuf::new();
        let (peer_prod, mut peer_cons) = peer_buf.split();

        let mut slab_mem = vec![0u8; (SLOT_SIZE * SLOT_COUNT) as usize].into_boxed_slice();
        let slab_base = slab_mem.as_mut_ptr() as usize;
        let client_slab =
            unsafe { SlabView::new(slab_base as *mut u8, SLAB_SLOT, SLAB_GEN, SLOT_SIZE, SLOT_COUNT) };

        let server_thread = thread::spawn(move || {
            let mut srv_slab = unsafe {
                SlabView::new(slab_base as *mut u8, SLAB_SLOT, SLAB_GEN, SLOT_SIZE, SLOT_COUNT)
            };
            let mut claims = UsbClaimTable::new();
            let hid_iface = UsbInterfaceInfo {
                slot_id: 1,
                port_id: 1,
                speed: 3,
                iface_num: 0,
                class: 0x03,
                subclass: 0x01,
                protocol: 0x01,
                claimed: 0,
                vid: 0x0627,
                pid: 0x0001,
                ep_in: 0x81,
                ep_in_interval: 10,
                ep_in_mps: 8,
                ep_out: 0,
                ep_out_interval: 0,
                ep_out_mps: 0,
                hid_report_len: 63,
                reserved: 0,
            };
            let msc_iface = UsbInterfaceInfo {
                slot_id: 2,
                port_id: 2,
                speed: 4,
                iface_num: 0,
                class: 0x08,
                subclass: 0x06,
                protocol: 0x50,
                claimed: 0,
                vid: 0x46F4,
                pid: 0x0001,
                ep_in: 0x81,
                ep_in_interval: 0,
                ep_in_mps: 512,
                ep_out: 0x02,
                ep_out_interval: 0,
                ep_out_mps: 512,
                hid_report_len: 0,
                reserved: 0,
            };
            let allowed_mask = USB_CLASS_MASK_HID;
            let caller = UsbClientId::Direct(0);
            let mut intr_sent = false;

            loop {
                while let Some(sys_sqe) = sys_cons.pop_sqe() {
                    let _ = sys_cons.push_cqe(Cqe::simple(sys_sqe.user_data, errno::OK, 0));
                    let _ = sys_cons.flush_cq();
                }
                let Some(sqe) = peer_cons.pop_sqe() else {
                    thread::yield_now();
                    continue;
                };
                let mut done = false;
                let reply = match sqe.opcode {
                    usb_op::ENUM_INTERFACES => {
                        let dst = srv_slab
                            .slot_slice_mut(sqe.slot_idx, sqe.slab_offset, sqe.len)
                            .unwrap();
                        let (_cnt, bytes) = encode_interface_list(&[hid_iface], dst);
                        Cqe::slab(
                            sqe.user_data,
                            bytes as i64,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    }
                    usb_op::CLAIM_INTERFACE => {
                        let slot_id = sqe.args[0] as u8;
                        let iface_num = sqe.args[1] as u8;
                        let class = if slot_id == 1 {
                            hid_iface.class
                        } else {
                            msc_iface.class
                        };
                        match claims.claim(caller, allowed_mask, slot_id, iface_num, class) {
                            Ok(tok) => Cqe {
                                user_data: sqe.user_data,
                                result: errno::OK,
                                flags: 0,
                                aux32: class as u32,
                                aux64: tok,
                            },
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        }
                    }
                    usb_op::CONTROL_XFER => {
                        let tok = sqe.args[0];
                        let (bm, br, wv, wi, _wl) = unpack_setup(sqe.args[1], sqe.args[2]);
                        let res = match claims.validate(caller, tok) {
                            Ok(c) => match validate_control_request(&c, bm, br, wv, wi) {
                                Ok(()) => 0,
                                Err(e) => e,
                            },
                            Err(e) => e,
                        };
                        Cqe::simple(sqe.user_data, res, 0)
                    }
                    usb_op::INTR_RECV => {
                        let tok = sqe.args[0];
                        let res = match claims.validate(caller, tok) {
                            Ok(_) if !intr_sent => {
                                intr_sent = true;
                                let dst = srv_slab
                                    .slot_slice_mut(sqe.slot_idx, sqe.slab_offset, 8)
                                    .unwrap();
                                dst.copy_from_slice(&[0x01, 0, 0x30, 0, 0, 0, 0, 0]);
                                8
                            }
                            Ok(_) => 0,
                            Err(e) => e,
                        };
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
                    usb_op::RELEASE_INTERFACE => {
                        let res = match claims.release(caller, sqe.args[0]) {
                            Ok(_) => errno::OK,
                            Err(e) => e,
                        };
                        Cqe::simple(sqe.user_data, res, 0)
                    }
                    usb_op::SHUTDOWN => {
                        done = true;
                        Cqe::simple(sqe.user_data, errno::OK, 0)
                    }
                    _ => Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0),
                };
                let _ = peer_cons.push_cqe(reply);
                let _ = peer_cons.flush_cq();
                if done {
                    break;
                }
            }
        });

        let mut client = UsbServiceClient::new(peer_prod, client_slab, CapId(9));

        // 1. Enumerate HID interfaces.
        let mut list = [UsbInterfaceInfo::default(); 4];
        let count = client
            .enum_interfaces(&mut sys, 0x03, &mut list)
            .expect("enum");
        assert_eq!(count, 1);
        assert_eq!(list[0].class, 0x03);
        assert_eq!(list[0].ep_in, 0x81);

        // 2. Unauthorized class claim (MSC slot 2) rejected with ERR_PERM.
        assert_eq!(client.claim_interface(&mut sys, 2, 0), Err(errno::ERR_PERM));

        // 3. Claim HID interface & reject double-claim.
        let token = client.claim_interface(&mut sys, 1, 0).expect("claim hid");
        assert_eq!(client.claim_interface(&mut sys, 1, 0), Err(errno::ERR_BUSY));

        // 4. Allowed HID SET_PROTOCOL vs blocked SET_CONFIGURATION.
        assert_eq!(
            client.control_xfer(&mut sys, token, 0x21, 0x0B, 0, 0, &mut [], false),
            Ok(0)
        );
        assert_eq!(
            client.control_xfer(&mut sys, token, 0x00, 0x09, 1, 0, &mut [], false),
            Err(errno::ERR_PERM)
        );

        // 5. Receive 8-byte boot keyboard Ctrl+] report via INTR_RECV.
        let mut rpt = [0u8; 8];
        assert_eq!(client.intr_recv(&mut sys, token, 0x81, &mut rpt), Ok(8));
        assert_eq!(rpt, [0x01, 0, 0x30, 0, 0, 0, 0, 0]);
        assert_eq!(client.intr_recv(&mut sys, token, 0x81, &mut rpt), Ok(0));

        // 6. Release & shutdown cleanly.
        assert_eq!(client.release_interface(&mut sys, token), Ok(()));
        assert_eq!(client.shutdown(&mut sys), Ok(()));
        server_thread.join().unwrap();
    }
}
