//! `ProcClient` methods for child process spawning, domain management, and networking.

use cairn_abi::{CapId, Sqe, errno};
use cairn_rt::SystemRing;

use super::client::ProcClient;
use super::codec::{ProcDomainRecord, encode_proc_spawn_req, proc_op};
use super::launch::{PROC_DATA_SLOT_IDX, PROC_REQ_SLOT_IDX};
use super::lifecycle::LifecycleEvent;

impl ProcClient {
    /// Spawns a child program `name` with `args` and `env`, capturing stdout into `stdout_out`
    /// and returning `(exit_code, stdout_bytes_written)`.
    pub fn proc_spawn(
        &mut self,
        sys: &mut SystemRing,
        name: &str,
        args: &[&str],
        env: &[(&str, &str)],
        stdout_out: &mut [u8],
    ) -> Result<(i32, usize), i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let dst_max = stdout_out.len().min(slot_size) as u32;
        if self
            .rpc
            .slab()
            .validate_range(PROC_DATA_SLOT_IDX, 0, dst_max)
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let req_len = {
            let Some(dst) =
                self.rpc
                    .slab_mut()
                    .slot_slice_mut(PROC_REQ_SLOT_IDX, 0, slot_size as u32)
            else {
                return Err(errno::ERR_INVAL);
            };
            let Some(n) = encode_proc_spawn_req(dst, name, args, env) else {
                return Err(errno::ERR_INVAL);
            };
            n as u32
        };

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::PROC_SPAWN,
            ud,
            PROC_REQ_SLOT_IDX,
            0,
            req_len,
            [PROC_DATA_SLOT_IDX as u64, dst_max as u64, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, PROC_DATA_SLOT_IDX)?;

        let exit_code = ((cqe.aux64 >> 32) as u32) as i32;
        let count = (cqe.result as usize).min(dst_max as usize);
        if count > 0
            && !self
                .rpc
                .slab()
                .read_into(PROC_DATA_SLOT_IDX, 0, &mut stdout_out[..count])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok((exit_code, count))
    }

    /// Queries the supervisor's tracked domain list into `out`, returning record count.
    pub fn list_domains(
        &mut self,
        sys: &mut SystemRing,
        out: &mut [ProcDomainRecord],
    ) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        let slot_size = self.rpc.slab().slot_size() as usize;
        let max_bytes = (out.len().saturating_mul(ProcDomainRecord::SIZE)).min(slot_size);
        let max_bytes = max_bytes - (max_bytes % ProcDomainRecord::SIZE);
        if max_bytes == 0 {
            return Ok(0);
        }
        if self
            .rpc
            .slab()
            .validate_range(PROC_DATA_SLOT_IDX, 0, max_bytes as u32)
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }

        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::LIST_DOMAINS,
            ud,
            PROC_DATA_SLOT_IDX,
            0,
            0,
            [PROC_DATA_SLOT_IDX as u64, max_bytes as u64, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, PROC_DATA_SLOT_IDX)?;

        let byte_len = (cqe.result as usize).min(max_bytes);
        let count = byte_len / ProcDomainRecord::SIZE;
        let mut raw = [0u8; ProcDomainRecord::SIZE];
        for (i, slot) in out.iter_mut().take(count).enumerate() {
            let off = (i * ProcDomainRecord::SIZE) as u32;
            if !self.rpc.slab().read_into(PROC_DATA_SLOT_IDX, off, &mut raw) {
                return Err(errno::ERR_INVAL);
            }
            *slot = ProcDomainRecord::from_bytes(&raw).ok_or(errno::ERR_INVAL)?;
        }
        Ok(count)
    }

    /// Requests the supervisor to revoke a tracked domain capability by slot ID.
    /// Returns the number of CDT nodes torn down on success.
    pub fn revoke_domain(&mut self, sys: &mut SystemRing, cap_id: CapId) -> Result<u64, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: proc_op::REVOKE_DOMAIN,
                user_data: ud,
                args: [cap_id.raw() as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as u64)
        }
    }

    /// Requests the supervisor to post a [`LifecycleEvent`] to a tracked domain capability
    /// (`TrustTier::System` callers only), returning the assigned mailbox sequence number.
    pub fn post_lifecycle_event(
        &mut self,
        sys: &mut SystemRing,
        cap_id: CapId,
        event: LifecycleEvent,
    ) -> Result<u32, i64> {
        let (bit, grace_ms, arg) = event.to_parts();
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: proc_op::LIFECYCLE_POST,
                user_data: ud,
                args: [cap_id.raw() as u64, bit as u64, grace_ms as u64, arg],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as u32)
        }
    }

    /// Resolves `hostname` to an IPv4 address via the supervisor's DNS/network service.
    pub fn net_dns_resolve(
        &mut self,
        sys: &mut SystemRing,
        hostname: &str,
    ) -> Result<[u8; 4], i64> {
        let bytes = hostname.as_bytes();
        let slot_size = self.rpc.slab().slot_size() as usize;
        if bytes.is_empty() || bytes.len() > slot_size {
            return Err(errno::ERR_INVAL);
        }
        if !self.rpc.slab_mut().write_from(PROC_REQ_SLOT_IDX, 0, bytes) {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::NET_DNS_RESOLVE,
            ud,
            PROC_REQ_SLOT_IDX,
            0,
            bytes.len() as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.aux32.to_be_bytes())
        }
    }

    /// Opens an outbound TCP connection to `dst_ip:dst_port`, returning a `conn_id`.
    pub fn net_tcp_connect(
        &mut self,
        sys: &mut SystemRing,
        dst_ip: [u8; 4],
        dst_port: u16,
    ) -> Result<u32, i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: proc_op::NET_TCP_CONNECT,
                user_data: ud,
                args: [u32::from_be_bytes(dst_ip) as u64, dst_port as u64, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as u32)
        }
    }

    /// Binds a TCP listener on `port`.
    pub fn net_tcp_listen(&mut self, sys: &mut SystemRing, port: u16) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: proc_op::NET_TCP_LISTEN,
                user_data: ud,
                args: [port as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Accepts one incoming TCP connection on `port`, returning `(conn_id, peer_ip, peer_port)`.
    pub fn net_tcp_accept(
        &mut self,
        sys: &mut SystemRing,
        port: u16,
        max_polls: u32,
    ) -> Result<(u32, [u8; 4], u16), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: proc_op::NET_TCP_ACCEPT,
                user_data: ud,
                args: [port as u64, max_polls as u64, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok((cqe.result as u32, cqe.aux32.to_be_bytes(), cqe.aux64 as u16))
        }
    }

    /// Sends bytes on an established TCP connection `conn_id`.
    pub fn net_tcp_send(
        &mut self,
        sys: &mut SystemRing,
        conn_id: u32,
        data: &[u8],
    ) -> Result<usize, i64> {
        if data.is_empty() {
            return Ok(0);
        }
        let chunk_len = data.len().min(self.rpc.slab().slot_size() as usize);
        if !self
            .rpc
            .slab_mut()
            .write_from(PROC_REQ_SLOT_IDX, 0, &data[..chunk_len])
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::NET_TCP_SEND,
            ud,
            PROC_REQ_SLOT_IDX,
            0,
            chunk_len as u32,
            [conn_id as u64, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as usize)
        }
    }

    /// Receives bytes from TCP connection `conn_id` into `out` (`Ok(0)` on EOF).
    pub fn net_tcp_recv(
        &mut self,
        sys: &mut SystemRing,
        conn_id: u32,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        let dst_max = (out.len() as u32).min(self.rpc.slab().slot_size());
        if self
            .rpc
            .slab()
            .validate_range(PROC_DATA_SLOT_IDX, 0, dst_max)
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::NET_TCP_RECV,
            ud,
            PROC_DATA_SLOT_IDX,
            0,
            0,
            [PROC_DATA_SLOT_IDX as u64, dst_max as u64, conn_id as u64, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        let count = (cqe.result as usize).min(dst_max as usize);
        if count > 0
            && !self
                .rpc
                .slab()
                .read_into(PROC_DATA_SLOT_IDX, 0, &mut out[..count])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok(count)
    }

    /// Closes TCP connection `conn_id`.
    pub fn net_tcp_close(&mut self, sys: &mut SystemRing, conn_id: u32) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: proc_op::NET_TCP_CLOSE,
                user_data: ud,
                args: [conn_id as u64, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }

    /// Requests the supervisor to attach a fresh direct 32 KiB `net-svc` SPSC ring + slab
    /// mapped at `target_va` in the caller's `VSpace` (for lock-free multi-VCore networking).
    ///
    /// Returns `(doorbell_cap, slab_slot, slab_gen, slot_size, ring_len)`.
    pub fn net_open_channel(
        &mut self,
        sys: &mut SystemRing,
        target_va: u64,
    ) -> Result<(CapId, u16, u16, u32, u32), i64> {
        let ud = self.rpc.next_user_data();
        let cqe = self.rpc.submit_sqe(
            sys,
            Sqe {
                opcode: proc_op::NET_OPEN_CHANNEL,
                user_data: ud,
                args: [target_va, 0, 0, 0],
                ..Sqe::default()
            },
        )?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        let db_cap = CapId(cqe.result as u32);
        let slab_slot = (cqe.aux32 & 0xFFFF) as u16;
        let slab_gen = (cqe.aux32 >> 16) as u16;
        let slot_size = (cqe.aux64 >> 32) as u32;
        let ring_len = (cqe.aux64 & 0xFFFF_FFFF) as u32;
        Ok((db_cap, slab_slot, slab_gen, slot_size, ring_len))
    }

    /// Sends a UDP datagram to `dst_ip:dst_port` from `src_port`.
    pub fn net_udp_send(
        &mut self,
        sys: &mut SystemRing,
        dst_ip: [u8; 4],
        dst_port: u16,
        src_port: u16,
        data: &[u8],
    ) -> Result<usize, i64> {
        let chunk_len = data.len().min(self.rpc.slab().slot_size() as usize);
        if chunk_len > 0
            && !self
                .rpc
                .slab_mut()
                .write_from(PROC_REQ_SLOT_IDX, 0, &data[..chunk_len])
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::NET_UDP_SEND,
            ud,
            PROC_REQ_SLOT_IDX,
            0,
            chunk_len as u32,
            [
                u32::from_be_bytes(dst_ip) as u64,
                dst_port as u64,
                src_port as u64,
                0,
            ],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(cqe.result as usize)
        }
    }

    /// Receives a UDP datagram on `local_port`, returning `(len, src_ip, src_port)`.
    pub fn net_udp_recv(
        &mut self,
        sys: &mut SystemRing,
        local_port: u16,
        out: &mut [u8],
    ) -> Result<(usize, [u8; 4], u16), i64> {
        if out.is_empty() {
            return Err(errno::ERR_INVAL);
        }
        let dst_max = (out.len() as u32).min(self.rpc.slab().slot_size());
        if self
            .rpc
            .slab()
            .validate_range(PROC_DATA_SLOT_IDX, 0, dst_max)
            .is_none()
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            proc_op::NET_UDP_RECV,
            ud,
            PROC_DATA_SLOT_IDX,
            0,
            0,
            [PROC_DATA_SLOT_IDX as u64, dst_max as u64, local_port as u64, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        let count = (cqe.result as usize).min(dst_max as usize);
        if count > 0
            && !self
                .rpc
                .slab()
                .read_into(PROC_DATA_SLOT_IDX, 0, &mut out[..count])
        {
            return Err(errno::ERR_INVAL);
        }
        Ok((count, cqe.aux32.to_be_bytes(), cqe.aux64 as u16))
    }
}
