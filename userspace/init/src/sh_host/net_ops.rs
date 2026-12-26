//! Networking, DNS, HTTP/HTTPS, and SNTP operations for `InitShellHost`.

use alloc::format;
use alloc::vec::Vec;

use cairn_net::{
    Ipv4Addr, NTP_UNIX_EPOCH_DELTA, SNTP_PORT, encode_sntp_request, parse_sntp_response,
};
use cairn_sh::{ShellHost, ShellNetInfo};
use cairn_test::{enter_flags, errno, ring_enter};

use super::InitShellHost;

/// Maximum response payload length fetched via `net-svc` chunked `http_get_with_opts` (2 MiB).
const NET_SVC_HTTP_MAX_BYTES: usize = 2 * 1024 * 1024;

impl InitShellHost {
    pub(super) fn net_info_impl(&mut self) -> Result<ShellNetInfo, i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let info = svc.info(sys)?;
            return Ok(ShellNetInfo {
                mac: info.mac,
                ip: info.ip,
                mask: info.mask,
                gateway: info.gateway,
                iommu_kind: info.iommu_kind,
            });
        }
        self.ensure_net()?;
        let stack = self.net.as_ref().ok_or(errno::ERR_INVAL)?;
        let cfg = stack.config();
        Ok(ShellNetInfo {
            mac: stack.mac(),
            ip: cfg.ip.octets(),
            mask: cfg.mask.octets(),
            gateway: cfg.gateway.octets(),
            iommu_kind: stack.device().iommu_kind(),
        })
    }

    pub(super) fn net_ping_impl(&mut self, dst_ip: [u8; 4], seq: u16) -> Result<u64, i64> {
        if self.net_svc.is_some() {
            let t0 = self.monotonic_ns();
            {
                let (svc, _, _) = self.net_svc.as_mut().expect("net_svc missing");
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let _ = svc.ping(sys, dst_ip, seq, 200_000)?;
            }
            let t1 = self.monotonic_ns();
            return Ok(t1.saturating_sub(t0) / 1_000);
        }
        self.ensure_net()?;
        let t0 = self.monotonic_ns();
        {
            let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
            let _ = stack.ping(Ipv4Addr(dst_ip), seq, 200_000, || {
                let _ = ring_enter(enter_flags::YIELD, 0, 0);
            })?;
        }
        let t1 = self.monotonic_ns();
        Ok(t1.saturating_sub(t0) / 1_000)
    }

    pub(super) fn net_http_get_impl(
        &mut self,
        dst_ip: [u8; 4],
        port: u16,
        host_hdr: &str,
        path: &str,
    ) -> Result<Vec<u8>, i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            let url = format!("http://{host_hdr}:{port}{path}");
            let sys = self.sys.as_mut().expect("SystemRing missing");
            return svc.http_get_with_opts(
                sys,
                &url,
                Some(dst_ip),
                false,
                false,
                NET_SVC_HTTP_MAX_BYTES,
            );
        }
        self.ensure_net()?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        stack.http_get(Ipv4Addr(dst_ip), port, host_hdr, path, 500_000, || {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        })
    }

    pub(super) fn net_dns_resolve_impl(&mut self, hostname: &str) -> Result<[u8; 4], i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            return svc.dns_resolve(sys, hostname, None);
        }
        self.ensure_net()?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        let ip = stack.dns_resolve(Ipv4Addr::QEMU_DNS, hostname, 250_000, || {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        })?;
        Ok(ip.octets())
    }

    fn fill_tls_entropy(&mut self) -> [u8; 64] {
        let mut entropy = [0u8; 64];
        if self.ensure_rng().is_ok()
            && let Some(rng) = self.rng.as_mut()
            && rng.fill_bytes(&mut entropy).is_ok()
        {
            // Hardware entropy from virtio-rng-pci.
        } else {
            // Deterministic fallback mixing monotonic clock if RNG device isn't attached.
            let mut seed = self.monotonic_ns() ^ 0x9E37_79B9_7F4A_7C15;
            for chunk in entropy.chunks_exact_mut(8) {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                chunk.copy_from_slice(&seed.to_le_bytes());
            }
        }
        entropy
    }

    pub(super) fn net_https_get_with_opts_impl(
        &mut self,
        dst_ip: [u8; 4],
        port: u16,
        host_hdr: &str,
        path: &str,
        insecure: bool,
    ) -> Result<Vec<u8>, i64> {
        if let Some((svc, _, _)) = self.net_svc.as_mut() {
            let url = format!("https://{host_hdr}:{port}{path}");
            let sys = self.sys.as_mut().expect("SystemRing missing");
            return svc.http_get_with_opts(
                sys,
                &url,
                Some(dst_ip),
                true,
                insecure,
                NET_SVC_HTTP_MAX_BYTES,
            );
        }
        let entropy = self.fill_tls_entropy();
        let now_unix_secs = self.wall_clock_unix_secs().unwrap_or(0);
        self.ensure_net()?;
        let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
        if insecure {
            stack.https_get_insecure(
                Ipv4Addr(dst_ip),
                port,
                host_hdr,
                path,
                entropy,
                1_000_000,
                || {
                    let _ = ring_enter(enter_flags::YIELD, 0, 0);
                },
            )
        } else {
            stack.https_get_default_strict(
                Ipv4Addr(dst_ip),
                port,
                host_hdr,
                path,
                entropy,
                now_unix_secs,
                1_000_000,
                || {
                    let _ = ring_enter(enter_flags::YIELD, 0, 0);
                },
            )
        }
    }

    pub(super) fn net_sntp_sync_impl(&mut self, server_ip: [u8; 4]) -> Result<u64, i64> {
        let mono_ns = self.monotonic_ns();
        let local_port = 49_152u16.wrapping_add(((mono_ns >> 16) as u16) & 0x3FFF);
        let tx_ntp_secs = self
            .wall_clock_unix_secs()
            .map(|u| u.saturating_add(NTP_UNIX_EPOCH_DELTA))
            .unwrap_or(0);
        let req = encode_sntp_request(tx_ntp_secs);
        let dst = Ipv4Addr(server_ip);

        if self.net_svc.is_some() {
            let synced_unix = {
                let (svc, _, _) = self.net_svc.as_mut().expect("net_svc missing");
                let sys = self.sys.as_mut().expect("SystemRing missing");
                let mut found: Option<u64> = None;
                let mut resp_buf = [0u8; 64];
                for _retry in 0..4 {
                    svc.udp_send(sys, server_ip, SNTP_PORT, local_port, &req)?;
                    if let Ok(Some((src_ip, src_port, n))) =
                        svc.udp_recv(sys, local_port, 60_000, &mut resp_buf)
                        && src_ip == server_ip
                        && src_port == SNTP_PORT
                        && let Some(ts) = parse_sntp_response(&resp_buf[..n])
                    {
                        found = Some(ts.unix_secs);
                        break;
                    }
                }
                found.ok_or(errno::ERR_TIMEOUT)?
            };
            let anchor_mono = self.monotonic_ns();
            self.sntp_sync_anchor = Some((synced_unix, anchor_mono));
            return Ok(synced_unix);
        }

        self.ensure_net()?;
        let mut yield_fn = || {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        };
        let synced_unix = {
            let stack = self.net.as_mut().ok_or(errno::ERR_INVAL)?;
            stack.udp_send(dst, SNTP_PORT, local_port, &req, &mut yield_fn)?;

            const MAX_POLLS: usize = 250_000;
            const RETRY_INTERVAL: usize = MAX_POLLS / 4;
            let mut found: Option<u64> = None;
            for attempt in 0..MAX_POLLS {
                let _ = stack.poll_once()?;
                while let Some((src_ip, src_port, payload)) = stack.udp_recv(local_port) {
                    if src_ip == dst
                        && src_port == SNTP_PORT
                        && let Some(ts) = parse_sntp_response(&payload)
                    {
                        found = Some(ts.unix_secs);
                        break;
                    }
                }
                if found.is_some() {
                    break;
                }
                if attempt > 0 && attempt % RETRY_INTERVAL == 0 {
                    let _ = stack.udp_send(dst, SNTP_PORT, local_port, &req, &mut yield_fn);
                }
                yield_fn();
            }
            found.ok_or(errno::ERR_TIMEOUT)?
        };

        let anchor_mono = self.monotonic_ns();
        self.sntp_sync_anchor = Some((synced_unix, anchor_mono));
        Ok(synced_unix)
    }
}
