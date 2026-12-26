//! Zero-dependency `#![no_std]` + `alloc` RFC 2131 DHCPv4 client packet codec and
//! option parser.

use alloc::vec;
use alloc::vec::Vec;

use crate::proto::{Ipv4Addr, NetConfig};

/// Standard UDP port for DHCP servers (RFC 2131 §4.1).
pub const DHCP_SERVER_PORT: u16 = 67;
/// Standard UDP port for DHCP clients (RFC 2131 §4.1).
pub const DHCP_CLIENT_PORT: u16 = 68;

/// BOOTP op code: client request (`BOOTREQUEST`).
pub const DHCP_OP_BOOTREQUEST: u8 = 1;
/// BOOTP op code: server reply (`BOOTREPLY`).
pub const DHCP_OP_BOOTREPLY: u8 = 2;

/// Hardware address type for 10Mb Ethernet.
pub const DHCP_HTYPE_ETH: u8 = 1;
/// Hardware address length for Ethernet MAC addresses.
pub const DHCP_HLEN_ETH: u8 = 6;

/// BOOTP broadcast flag bit (`0x8000`) requesting broadcast replies before IP assignment.
pub const DHCP_FLAG_BROADCAST: u16 = 0x8000;

/// Fixed BOOTP header length in bytes (before the 4-byte DHCP magic cookie).
pub const DHCP_HEADER_LEN: usize = 236;
/// Minimum DHCPv4 message length in bytes (236-byte header + 4-byte magic cookie).
pub const DHCP_MIN_LEN: usize = 240;
/// Minimum padded BOOTP/DHCP payload size for broad relay/server compatibility.
const DHCP_MIN_WIRE_LEN: usize = 300;

/// RFC 2131 / RFC 2132 DHCP options magic cookie (`0x63825363`).
pub const DHCP_MAGIC_COOKIE: u32 = 0x6382_5363;
/// DHCP magic cookie in network byte order.
pub const DHCP_MAGIC_COOKIE_BYTES: [u8; 4] = DHCP_MAGIC_COOKIE.to_be_bytes();

/// DHCP Message Type (Option 53): Client broadcast to locate available servers.
pub const DHCP_DISCOVER: u8 = 1;
/// DHCP Message Type (Option 53): Server response to `DHCP_DISCOVER` with configuration offer.
pub const DHCP_OFFER: u8 = 2;
/// DHCP Message Type (Option 53): Client message requesting offered parameters.
pub const DHCP_REQUEST: u8 = 3;
/// DHCP Message Type (Option 53): Client indicating address is already in use.
pub const DHCP_DECLINE: u8 = 4;
/// DHCP Message Type (Option 53): Server acknowledgement committing lease parameters.
pub const DHCP_ACK: u8 = 5;
/// DHCP Message Type (Option 53): Server rejecting a client's request.
pub const DHCP_NAK: u8 = 6;
/// DHCP Message Type (Option 53): Client relinquishing network address.
pub const DHCP_RELEASE: u8 = 7;

/// DHCP Option 0: Pad (1 byte, no length field).
pub const DHCP_OPT_PAD: u8 = 0;
/// DHCP Option 1: Subnet Mask (4 bytes).
pub const DHCP_OPT_SUBNET_MASK: u8 = 1;
/// DHCP Option 3: Router / Default Gateway list (`4 * n` bytes).
pub const DHCP_OPT_ROUTER: u8 = 3;
/// DHCP Option 6: Domain Name Server list (`4 * n` bytes).
pub const DHCP_OPT_DNS: u8 = 6;
/// DHCP Option 50: Requested IP Address (4 bytes).
pub const DHCP_OPT_REQUESTED_IP: u8 = 50;
/// DHCP Option 51: IP Address Lease Time in seconds (4 bytes, big-endian `u32`).
pub const DHCP_OPT_LEASE_TIME: u8 = 51;
/// DHCP Option 53: DHCP Message Type (1 byte).
pub const DHCP_OPT_MSG_TYPE: u8 = 53;
/// DHCP Option 54: Server Identifier (4 bytes).
pub const DHCP_OPT_SERVER_ID: u8 = 54;
/// DHCP Option 55: Parameter Request List (variable length).
pub const DHCP_OPT_PARAM_REQ_LIST: u8 = 55;
/// DHCP Option 255: End of options (1 byte, no length field).
pub const DHCP_OPT_END: u8 = 255;

/// Default lease duration (1 hour) if a server omits Option 51.
const DEFAULT_LEASE_SECS: u32 = 3600;

/// Acquired DHCPv4 lease parameters returned by [`crate::NetStack::dhcp_acquire`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DhcpLease {
    pub ip: Ipv4Addr,
    pub netmask: Ipv4Addr,
    pub gateway: Ipv4Addr,
    pub dns: Option<Ipv4Addr>,
    pub server_ip: Ipv4Addr,
    pub lease_secs: u32,
}

impl DhcpLease {
    /// Converts this lease into a [`NetConfig`] suitable for [`crate::NetStack::set_config`].
    #[inline]
    pub const fn to_net_config(&self) -> NetConfig {
        NetConfig {
            ip: self.ip,
            mask: self.netmask,
            gateway: self.gateway,
        }
    }
}

/// Decoded DHCPv4 packet fields and parsed RFC 2132 options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DhcpMessage {
    pub op: u8,
    pub xid: u32,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub siaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub chaddr: [u8; 6],
    pub msg_type: u8,
    pub subnet_mask: Option<Ipv4Addr>,
    pub router: Option<Ipv4Addr>,
    pub dns: Option<Ipv4Addr>,
    pub requested_ip: Option<Ipv4Addr>,
    pub lease_secs: Option<u32>,
    pub server_id: Option<Ipv4Addr>,
}

impl DhcpMessage {
    /// Builds a [`DhcpLease`] from a server reply (`DHCP_OFFER` or `DHCP_ACK`), falling back
    /// to `fallback_offer` (for options present in `OFFER` but omitted in `ACK`) and
    /// `src_ip` (if neither Option 54 nor `siaddr` was set).
    pub fn to_lease(&self, fallback_offer: Option<&DhcpMessage>, src_ip: Ipv4Addr) -> Option<DhcpLease> {
        let ip = if self.yiaddr != Ipv4Addr::UNSPECIFIED {
            self.yiaddr
        } else {
            fallback_offer
                .map(|o| o.yiaddr)
                .filter(|&a| a != Ipv4Addr::UNSPECIFIED)?
        };

        let server_ip = self
            .server_id
            .or_else(|| (self.siaddr != Ipv4Addr::UNSPECIFIED).then_some(self.siaddr))
            .or_else(|| fallback_offer.and_then(|o| o.server_id))
            .or_else(|| {
                fallback_offer
                    .map(|o| o.siaddr)
                    .filter(|&a| a != Ipv4Addr::UNSPECIFIED)
            })
            .unwrap_or(src_ip);

        let netmask = self
            .subnet_mask
            .or_else(|| fallback_offer.and_then(|o| o.subnet_mask))
            .unwrap_or(Ipv4Addr::new(255, 255, 255, 0));

        let gateway = self
            .router
            .or_else(|| fallback_offer.and_then(|o| o.router))
            .unwrap_or(server_ip);

        let dns = self.dns.or_else(|| fallback_offer.and_then(|o| o.dns));

        let lease_secs = self
            .lease_secs
            .or_else(|| fallback_offer.and_then(|o| o.lease_secs))
            .unwrap_or(DEFAULT_LEASE_SECS);

        Some(DhcpLease {
            ip,
            netmask,
            gateway,
            dns,
            server_ip,
            lease_secs,
        })
    }
}

fn init_dhcp_packet(op: u8, xid: u32, flags: u16, mac: [u8; 6]) -> Vec<u8> {
    let mut pkt = vec![0u8; DHCP_MIN_LEN];
    pkt[0] = op;
    pkt[1] = DHCP_HTYPE_ETH;
    pkt[2] = DHCP_HLEN_ETH;
    pkt[3] = 0; // hops
    pkt[4..8].copy_from_slice(&xid.to_be_bytes());
    // secs = 0 (bytes 8..10)
    pkt[10..12].copy_from_slice(&flags.to_be_bytes());
    // ciaddr, yiaddr, siaddr, giaddr = 0.0.0.0 (bytes 12..28)
    pkt[28..34].copy_from_slice(&mac);
    // sname (64) + file (128) = zeroed (bytes 44..236)
    pkt[DHCP_HEADER_LEN..DHCP_MIN_LEN].copy_from_slice(&DHCP_MAGIC_COOKIE_BYTES);
    pkt
}

/// Encodes an RFC 2131 `DHCPDISCOVER` broadcast message for `mac` with transaction ID `xid`.
pub fn encode_dhcp_discover(xid: u32, mac: [u8; 6]) -> Vec<u8> {
    let mut pkt = init_dhcp_packet(DHCP_OP_BOOTREQUEST, xid, DHCP_FLAG_BROADCAST, mac);

    // Option 53: DHCP Message Type = DHCPDISCOVER
    pkt.extend_from_slice(&[DHCP_OPT_MSG_TYPE, 1, DHCP_DISCOVER]);
    // Option 55: Parameter Request List (Subnet Mask, Router, DNS, Lease Time)
    pkt.extend_from_slice(&[
        DHCP_OPT_PARAM_REQ_LIST,
        4,
        DHCP_OPT_SUBNET_MASK,
        DHCP_OPT_ROUTER,
        DHCP_OPT_DNS,
        DHCP_OPT_LEASE_TIME,
    ]);
    // Option 255: End
    pkt.push(DHCP_OPT_END);

    if pkt.len() < DHCP_MIN_WIRE_LEN {
        pkt.resize(DHCP_MIN_WIRE_LEN, 0);
    }
    pkt
}

/// Encodes an RFC 2131 `DHCPREQUEST` message selecting `requested_ip` from `server_ip`.
pub fn encode_dhcp_request(
    xid: u32,
    mac: [u8; 6],
    requested_ip: Ipv4Addr,
    server_ip: Ipv4Addr,
) -> Vec<u8> {
    let mut pkt = init_dhcp_packet(DHCP_OP_BOOTREQUEST, xid, DHCP_FLAG_BROADCAST, mac);

    // Option 53: DHCP Message Type = DHCPREQUEST
    pkt.extend_from_slice(&[DHCP_OPT_MSG_TYPE, 1, DHCP_REQUEST]);
    // Option 50: Requested IP Address
    pkt.extend_from_slice(&[DHCP_OPT_REQUESTED_IP, 4]);
    pkt.extend_from_slice(&requested_ip.0);
    // Option 54: Server Identifier
    pkt.extend_from_slice(&[DHCP_OPT_SERVER_ID, 4]);
    pkt.extend_from_slice(&server_ip.0);
    // Option 55: Parameter Request List (Subnet Mask, Router, DNS, Lease Time)
    pkt.extend_from_slice(&[
        DHCP_OPT_PARAM_REQ_LIST,
        4,
        DHCP_OPT_SUBNET_MASK,
        DHCP_OPT_ROUTER,
        DHCP_OPT_DNS,
        DHCP_OPT_LEASE_TIME,
    ]);
    // Option 255: End
    pkt.push(DHCP_OPT_END);

    if pkt.len() < DHCP_MIN_WIRE_LEN {
        pkt.resize(DHCP_MIN_WIRE_LEN, 0);
    }
    pkt
}

/// Encodes a DHCPv4 server reply (`DHCP_OFFER`, `DHCP_ACK`, or `DHCP_NAK`) for `lease`.
pub fn encode_dhcp_reply(xid: u32, mac: [u8; 6], msg_type: u8, lease: &DhcpLease) -> Vec<u8> {
    let mut pkt = init_dhcp_packet(DHCP_OP_BOOTREPLY, xid, DHCP_FLAG_BROADCAST, mac);
    pkt[16..20].copy_from_slice(&lease.ip.0); // yiaddr
    pkt[20..24].copy_from_slice(&lease.server_ip.0); // siaddr

    // Option 53: DHCP Message Type
    pkt.extend_from_slice(&[DHCP_OPT_MSG_TYPE, 1, msg_type]);
    // Option 54: Server Identifier
    pkt.extend_from_slice(&[DHCP_OPT_SERVER_ID, 4]);
    pkt.extend_from_slice(&lease.server_ip.0);
    // Option 51: IP Address Lease Time
    pkt.extend_from_slice(&[DHCP_OPT_LEASE_TIME, 4]);
    pkt.extend_from_slice(&lease.lease_secs.to_be_bytes());
    // Option 1: Subnet Mask
    pkt.extend_from_slice(&[DHCP_OPT_SUBNET_MASK, 4]);
    pkt.extend_from_slice(&lease.netmask.0);
    // Option 3: Router / Default Gateway
    pkt.extend_from_slice(&[DHCP_OPT_ROUTER, 4]);
    pkt.extend_from_slice(&lease.gateway.0);
    // Option 6: DNS Server (optional)
    if let Some(dns) = lease.dns {
        pkt.extend_from_slice(&[DHCP_OPT_DNS, 4]);
        pkt.extend_from_slice(&dns.0);
    }
    // Option 255: End
    pkt.push(DHCP_OPT_END);

    if pkt.len() < DHCP_MIN_WIRE_LEN {
        pkt.resize(DHCP_MIN_WIRE_LEN, 0);
    }
    pkt
}

/// Parses and validates an RFC 2131 DHCPv4 message, verifying the Ethernet hardware type,
/// `0x63825363` magic cookie, TLV option bounds, and mandatory Option 53 message type.
pub fn parse_dhcp_message(data: &[u8]) -> Option<DhcpMessage> {
    if data.len() < DHCP_MIN_LEN {
        return None;
    }
    if data[1] != DHCP_HTYPE_ETH || data[2] != DHCP_HLEN_ETH {
        return None;
    }
    if data[DHCP_HEADER_LEN..DHCP_MIN_LEN] != DHCP_MAGIC_COOKIE_BYTES {
        return None;
    }

    let op = data[0];
    let xid = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let flags = u16::from_be_bytes([data[10], data[11]]);
    let ciaddr = Ipv4Addr([data[12], data[13], data[14], data[15]]);
    let yiaddr = Ipv4Addr([data[16], data[17], data[18], data[19]]);
    let siaddr = Ipv4Addr([data[20], data[21], data[22], data[23]]);
    let giaddr = Ipv4Addr([data[24], data[25], data[26], data[27]]);
    let mut chaddr = [0u8; 6];
    chaddr.copy_from_slice(&data[28..34]);

    let mut msg_type: Option<u8> = None;
    let mut subnet_mask: Option<Ipv4Addr> = None;
    let mut router: Option<Ipv4Addr> = None;
    let mut dns: Option<Ipv4Addr> = None;
    let mut requested_ip: Option<Ipv4Addr> = None;
    let mut lease_secs: Option<u32> = None;
    let mut server_id: Option<Ipv4Addr> = None;

    let mut pos = DHCP_MIN_LEN;
    while pos < data.len() {
        let code = data[pos];
        if code == DHCP_OPT_PAD {
            pos += 1;
            continue;
        }
        if code == DHCP_OPT_END {
            break;
        }
        if pos + 1 >= data.len() {
            return None;
        }
        let len = data[pos + 1] as usize;
        let val_start = pos + 2;
        let val_end = val_start.checked_add(len)?;
        if val_end > data.len() {
            return None;
        }
        let val = &data[val_start..val_end];

        match code {
            DHCP_OPT_MSG_TYPE if len == 1 => {
                msg_type = Some(val[0]);
            }
            DHCP_OPT_SUBNET_MASK if len == 4 => {
                subnet_mask = Some(Ipv4Addr([val[0], val[1], val[2], val[3]]));
            }
            DHCP_OPT_ROUTER if len >= 4 && len % 4 == 0 => {
                router = Some(Ipv4Addr([val[0], val[1], val[2], val[3]]));
            }
            DHCP_OPT_DNS if len >= 4 && len % 4 == 0 => {
                dns = Some(Ipv4Addr([val[0], val[1], val[2], val[3]]));
            }
            DHCP_OPT_REQUESTED_IP if len == 4 => {
                requested_ip = Some(Ipv4Addr([val[0], val[1], val[2], val[3]]));
            }
            DHCP_OPT_LEASE_TIME if len == 4 => {
                lease_secs = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            DHCP_OPT_SERVER_ID if len == 4 => {
                server_id = Some(Ipv4Addr([val[0], val[1], val[2], val[3]]));
            }
            _ => {}
        }

        pos = val_end;
    }

    Some(DhcpMessage {
        op,
        xid,
        flags,
        ciaddr,
        yiaddr,
        siaddr,
        giaddr,
        chaddr,
        msg_type: msg_type?,
        subnet_mask,
        router,
        dns,
        requested_ip,
        lease_secs,
        server_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dhcp_discover_and_request_encode_and_parse_roundtrip() {
        let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        let xid = 0xCA1A_2131;

        let discover = encode_dhcp_discover(xid, mac);
        assert!(discover.len() >= DHCP_MIN_WIRE_LEN);
        assert_eq!(&discover[236..240], &DHCP_MAGIC_COOKIE_BYTES);
        let parsed_disc = parse_dhcp_message(&discover).expect("parse discover");
        assert_eq!(parsed_disc.op, DHCP_OP_BOOTREQUEST);
        assert_eq!(parsed_disc.xid, xid);
        assert_eq!(parsed_disc.flags, DHCP_FLAG_BROADCAST);
        assert_eq!(parsed_disc.chaddr, mac);
        assert_eq!(parsed_disc.msg_type, DHCP_DISCOVER);

        let req_ip = Ipv4Addr::new(10, 0, 2, 15);
        let srv_ip = Ipv4Addr::new(10, 0, 2, 2);
        let request = encode_dhcp_request(xid, mac, req_ip, srv_ip);
        let parsed_req = parse_dhcp_message(&request).expect("parse request");
        assert_eq!(parsed_req.op, DHCP_OP_BOOTREQUEST);
        assert_eq!(parsed_req.xid, xid);
        assert_eq!(parsed_req.chaddr, mac);
        assert_eq!(parsed_req.msg_type, DHCP_REQUEST);
        assert_eq!(parsed_req.requested_ip, Some(req_ip));
        assert_eq!(parsed_req.server_id, Some(srv_ip));
    }

    #[test]
    fn dhcp_reply_options_and_malformed_packet_rejection() {
        let mac = [0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC];
        let lease = DhcpLease {
            ip: Ipv4Addr::new(192, 168, 10, 42),
            netmask: Ipv4Addr::new(255, 255, 255, 0),
            gateway: Ipv4Addr::new(192, 168, 10, 1),
            dns: Some(Ipv4Addr::new(1, 1, 1, 1)),
            server_ip: Ipv4Addr::new(192, 168, 10, 1),
            lease_secs: 86_400,
        };

        let ack_pkt = encode_dhcp_reply(0x0102_0304, mac, DHCP_ACK, &lease);
        let msg = parse_dhcp_message(&ack_pkt).expect("parse ack");
        assert_eq!(msg.op, DHCP_OP_BOOTREPLY);
        assert_eq!(msg.msg_type, DHCP_ACK);
        assert_eq!(msg.yiaddr, lease.ip);
        assert_eq!(msg.subnet_mask, Some(lease.netmask));
        assert_eq!(msg.router, Some(lease.gateway));
        assert_eq!(msg.dns, lease.dns);
        assert_eq!(msg.server_id, Some(lease.server_ip));
        assert_eq!(msg.lease_secs, Some(86_400));
        assert_eq!(msg.to_lease(None, Ipv4Addr::UNSPECIFIED), Some(lease));

        // Corrupt magic cookie -> rejected.
        let mut bad_cookie = ack_pkt.clone();
        bad_cookie[236] ^= 0xFF;
        assert!(parse_dhcp_message(&bad_cookie).is_none());

        // Truncated below 240 bytes -> rejected.
        assert!(parse_dhcp_message(&ack_pkt[..239]).is_none());

        // Truncated option TLV -> rejected.
        let mut trunc_opt = ack_pkt[..240].to_vec();
        trunc_opt.extend_from_slice(&[DHCP_OPT_MSG_TYPE, 1, DHCP_OFFER, DHCP_OPT_SUBNET_MASK, 4, 255, 255]);
        assert!(parse_dhcp_message(&trunc_opt).is_none());

        // Missing Option 53 (Message Type) -> rejected.
        let mut no_type = ack_pkt[..240].to_vec();
        no_type.push(DHCP_OPT_END);
        assert!(parse_dhcp_message(&no_type).is_none());
    }
}
