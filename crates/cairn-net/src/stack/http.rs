//! HTTP and HTTPS (TLS 1.3) client GET helpers over [`NetStack`] TCP connections.

use alloc::format;
use alloc::vec::Vec;

use cairn_abi::errno;

use crate::proto::Ipv4Addr;
use crate::virtio_net::NetDevice;

use super::NetStack;

impl<D: NetDevice> NetStack<D> {
    /// Convenience HTTP/1.0 GET client helper over TCP.
    pub fn http_get(
        &mut self,
        dst_ip: Ipv4Addr,
        port: u16,
        host: &str,
        path: &str,
        max_polls: usize,
        mut yield_fn: impl FnMut(),
    ) -> Result<Vec<u8>, i64> {
        let conn_id = self.tcp_connect(dst_ip, port, max_polls, &mut yield_fn)?;
        let req = format!(
            "GET {path} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: CairnOS/0.1\r\n\r\n"
        );
        self.tcp_send(conn_id, req.as_bytes())?;

        let mut response = Vec::new();
        loop {
            match self.tcp_recv(conn_id, max_polls, &mut yield_fn) {
                Ok(chunk) if chunk.is_empty() => break,
                Ok(chunk) => response.extend_from_slice(&chunk),
                Err(errno::ERR_TIMEOUT) if !response.is_empty() => break,
                Err(err) => {
                    let _ = self.tcp_close(conn_id);
                    return Err(err);
                }
            }
        }

        let _ = self.tcp_close(conn_id);
        Ok(response)
    }

    /// Authenticated HTTPS (TLS 1.3 `TLS_CHACHA20_POLY1305_SHA256` / `TLS_AES_128_GCM_SHA256`
    /// + `x25519`) GET client helper over TCP using explicit [`crate::tls::TlsVerifyMode`].
    ///
    /// `entropy[0..32]` seeds TLS `ClientHello.random`, and `entropy[32..64]` seeds the
    /// client's ephemeral X25519 secret scalar.
    #[allow(clippy::too_many_arguments)]
    pub fn https_get_verified(
        &mut self,
        dst_ip: Ipv4Addr,
        port: u16,
        host: &str,
        path: &str,
        entropy: [u8; 64],
        verify: crate::tls::TlsVerifyMode<'_>,
        max_polls: usize,
        mut yield_fn: impl FnMut(),
    ) -> Result<Vec<u8>, i64> {
        let mut client_random = [0u8; 32];
        let mut ephemeral_secret = [0u8; 32];
        client_random.copy_from_slice(&entropy[0..32]);
        ephemeral_secret.copy_from_slice(&entropy[32..64]);
        self.mix_isn_entropy(&entropy);

        let conn_id = self.tcp_connect(dst_ip, port, max_polls, &mut yield_fn)?;
        let mut tls =
            crate::tls::Tls13Client::new_with_mode(host, client_random, ephemeral_secret, verify);

        let ch = tls.build_client_hello();
        if let Err(e) = self.tcp_send(conn_id, &ch) {
            let _ = self.tcp_close(conn_id);
            return Err(e);
        }

        while !tls.is_established() {
            let chunk = match self.tcp_recv(conn_id, max_polls, &mut yield_fn) {
                Ok(c) if !c.is_empty() => c,
                Ok(_) => {
                    let _ = self.tcp_close(conn_id);
                    return Err(errno::ERR_INVAL);
                }
                Err(e) => {
                    let _ = self.tcp_close(conn_id);
                    return Err(e);
                }
            };
            match tls.process_server_bytes(&chunk) {
                Ok(Some(client_fin)) => {
                    if let Err(e) = self.tcp_send(conn_id, &client_fin) {
                        let _ = self.tcp_close(conn_id);
                        return Err(e);
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    let _ = self.tcp_close(conn_id);
                    return Err(e);
                }
            }
        }

        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: CairnOS/0.1\r\n\r\n"
        );
        let enc_req = match tls.encrypt_app_data(req.as_bytes()) {
            Ok(r) => r,
            Err(e) => {
                let _ = self.tcp_close(conn_id);
                return Err(e);
            }
        };
        if let Err(e) = self.tcp_send(conn_id, &enc_req) {
            let _ = self.tcp_close(conn_id);
            return Err(e);
        }

        let mut response = Vec::new();
        // Flush any app-data bytes that arrived coalesced with the final handshake flight.
        if let Ok((app, closed)) = tls.process_app_bytes(&[]) {
            let pending = tls.take_pending_tx();
            if !pending.is_empty() {
                if let Err(e) = self.tcp_send(conn_id, &pending) {
                    let _ = self.tcp_close(conn_id);
                    return Err(e);
                }
            }
            response.extend_from_slice(&app);
            if closed {
                if let Ok(cn) = tls.build_close_notify() {
                    let _ = self.tcp_send(conn_id, &cn);
                }
                let _ = self.tcp_close(conn_id);
                return Ok(response);
            }
        }

        loop {
            match self.tcp_recv(conn_id, max_polls, &mut yield_fn) {
                Ok(chunk) if chunk.is_empty() => break,
                Ok(chunk) => match tls.process_app_bytes(&chunk) {
                    Ok((app, closed)) => {
                        let pending = tls.take_pending_tx();
                        if !pending.is_empty() {
                            if let Err(e) = self.tcp_send(conn_id, &pending) {
                                let _ = self.tcp_close(conn_id);
                                return Err(e);
                            }
                        }
                        response.extend_from_slice(&app);
                        if closed {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = self.tcp_close(conn_id);
                        return Err(e);
                    }
                },
                Err(errno::ERR_TIMEOUT) if !response.is_empty() => break,
                Err(e) => {
                    let _ = self.tcp_close(conn_id);
                    return Err(e);
                }
            }
        }

        if tls.is_established() {
            if let Ok(cn) = tls.build_close_notify() {
                let _ = self.tcp_send(conn_id, &cn);
            }
        }
        let _ = self.tcp_close(conn_id);
        Ok(response)
    }

    /// Authenticated HTTPS GET using Cairn's bundled ECDSA P-256 WebPKI root CA store
    /// ([`cairn_crypto::DEFAULT_ROOT_CAS`]) in [`crate::tls::TlsVerifyMode::Strict`] mode.
    ///
    /// Requires a wall-clock Unix timestamp (`now_unix_secs`, e.g. from SNTP or RTC) to
    /// enforce certificate validity windows. For explicit opt-out against self-signed or
    /// development servers, use [`Self::https_get_insecure`].
    #[allow(clippy::too_many_arguments)]
    pub fn https_get_default_strict(
        &mut self,
        dst_ip: Ipv4Addr,
        port: u16,
        host: &str,
        path: &str,
        entropy: [u8; 64],
        now_unix_secs: u64,
        max_polls: usize,
        yield_fn: impl FnMut(),
    ) -> Result<Vec<u8>, i64> {
        let root_cas = cairn_crypto::default_root_ca_ders();
        self.https_get_verified(
            dst_ip,
            port,
            host,
            path,
            entropy,
            crate::tls::TlsVerifyMode::Strict {
                root_cas_der: &root_cas,
                now_unix_secs,
            },
            max_polls,
            yield_fn,
        )
    }

    /// Explicit opt-out HTTPS GET helper using [`crate::tls::TlsVerifyMode::InsecureNoVerify`].
    ///
    /// Skips X.509 certificate chain and hostname verification; intended only for local
    /// loopback tests or explicit `--insecure` user requests. Prefer
    /// [`Self::https_get_default_strict`] or [`Self::https_get_verified`].
    #[allow(clippy::too_many_arguments)]
    pub fn https_get_insecure(
        &mut self,
        dst_ip: Ipv4Addr,
        port: u16,
        host: &str,
        path: &str,
        entropy: [u8; 64],
        max_polls: usize,
        yield_fn: impl FnMut(),
    ) -> Result<Vec<u8>, i64> {
        self.https_get_verified(
            dst_ip,
            port,
            host,
            path,
            entropy,
            crate::tls::TlsVerifyMode::InsecureNoVerify,
            max_polls,
            yield_fn,
        )
    }

    /// Strict-by-default HTTPS GET helper delegating to [`Self::https_get_default_strict`]
    /// using the stack's bundled WebPKI root CA store and configured wall-clock timestamp
    /// ([`Self::set_wall_clock_unix_secs`]).
    ///
    /// For explicit opt-out against self-signed or local development servers (`--insecure`/`-k`),
    /// call [`Self::https_get_insecure`] explicitly.
    #[allow(clippy::too_many_arguments)]
    pub fn https_get(
        &mut self,
        dst_ip: Ipv4Addr,
        port: u16,
        host: &str,
        path: &str,
        entropy: [u8; 64],
        max_polls: usize,
        yield_fn: impl FnMut(),
    ) -> Result<Vec<u8>, i64> {
        let now_unix_secs = self.wall_clock_unix_secs;
        self.https_get_default_strict(
            dst_ip,
            port,
            host,
            path,
            entropy,
            now_unix_secs,
            max_polls,
            yield_fn,
        )
    }
}
