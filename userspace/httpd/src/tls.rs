//! Async TLS 1.3 server stream wrapper (`AsyncTlsServerStream`) and unified
//! `AsyncHttpStream` (`Plain` | `Tls`) transport for `httpd --tls`.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use cairn::abi::errno;
use cairn::prelude::*;
use cairn::std::{random, store, time};
use cairn::task::AsyncTcpStream;
use cairn_crypto::x509::{SubjectPublicKey, X509Certificate};
use cairn_net::tls::{
    Ed25519Signer, SelfSignedCertParams, Tls13Server, ed25519_public_key,
    generate_self_signed_ed25519_cert,
};

pub(crate) const DEFAULT_TLS_CERT_OBJ: &str = "httpd.tls_cert";
pub(crate) const DEFAULT_TLS_KEY_OBJ: &str = "httpd.tls_key";

/// Fallback certificate validity window (`2025-01-01` to `2035-01-01` UTC) used when
/// platform wall-clock RTC is uninitialized (`0`).
const FALLBACK_NOT_BEFORE_UNIX: u64 = 1_735_689_600;
const FALLBACK_NOT_AFTER_UNIX: u64 = 2_051_222_400;
/// Minimum plausible RTC epoch (`2023-11-14` UTC) to trust hardware wall clock.
const MIN_VALID_RTC_UNIX: u64 = 1_700_000_000;
/// Default read chunk size for [`HttpBufReader`] and TLS wire reads.
const READ_CHUNK_BYTES: usize = 4096;

/// Shared immutable TLS 1.3 server identity (DER certificate + Ed25519 signer)
/// cloned cheaply across worker tasks via `Arc`.
pub(crate) struct TlsServerConfig {
    cert_der: Vec<u8>,
    signer: Arc<Ed25519Signer>,
}

fn validate_cert_and_seed(cert_der: &[u8], key_bytes: &[u8]) -> Option<[u8; 32]> {
    if key_bytes.len() != 32 {
        return None;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(key_bytes);
    let cert = X509Certificate::parse_der(cert_der).ok()?;
    let expected_pk = ed25519_public_key(&seed);
    match cert.spki {
        SubjectPublicKey::Ed25519(pk) if pk == expected_pk => Some(seed),
        _ => None,
    }
}

impl TlsServerConfig {
    /// Loads a DER X.509 certificate and 32-byte Ed25519 seed from `cairn-store` when
    /// explicitly configured via `--cert`/`--key` or already cached under
    /// `httpd.tls_cert`/`httpd.tls_key`; otherwise generates a fresh self-signed Ed25519
    /// X.509 v3 certificate via `OP_RANDOM` + `cert_gen` and caches it best-effort in
    /// `cairn-store`.
    pub(crate) fn load_or_generate(
        cert_obj: Option<&str>,
        key_obj: Option<&str>,
    ) -> cairn::Result<(Self, &'static str)> {
        if cert_obj.is_some() || key_obj.is_some() {
            let c_name = cert_obj.unwrap_or(DEFAULT_TLS_CERT_OBJ);
            let k_name = key_obj.unwrap_or(DEFAULT_TLS_KEY_OBJ);
            let cert_der = store::get(c_name).map_err(|e| {
                Error::exit_with(1, format!("httpd: failed to load --cert '{c_name}': {e}"))
            })?;
            let key_bytes = store::get(k_name).map_err(|e| {
                Error::exit_with(1, format!("httpd: failed to load --key '{k_name}': {e}"))
            })?;
            let seed = validate_cert_and_seed(&cert_der, &key_bytes).ok_or_else(|| {
                Error::exit_with(
                    1,
                    format!(
                        "httpd: invalid TLS certificate/key pair ('{c_name}' / '{k_name}'; expected DER Ed25519 cert + 32-byte seed)"
                    ),
                )
            })?;
            return Ok((
                Self {
                    cert_der,
                    signer: Arc::new(Ed25519Signer::new(seed)),
                },
                "cairn-store",
            ));
        }

        // Try cached default self-signed identity in cairn-store.
        if let (Ok(cert_der), Ok(key_bytes)) = (
            store::get(DEFAULT_TLS_CERT_OBJ),
            store::get(DEFAULT_TLS_KEY_OBJ),
        ) && let Some(seed) = validate_cert_and_seed(&cert_der, &key_bytes)
        {
            return Ok((
                Self {
                    cert_der,
                    signer: Arc::new(Ed25519Signer::new(seed)),
                },
                "self-signed",
            ));
        }

        // Generate a fresh Ed25519 key + self-signed X.509 v3 certificate.
        let mut seed = [0u8; 32];
        random::fill_bytes(&mut seed);
        let mut serial = [0u8; 8];
        random::fill_bytes(&mut serial);

        let now = time::wall_clock_unix_secs();
        let (not_before, not_after) = if now >= MIN_VALID_RTC_UNIX {
            (now.saturating_sub(3_600), now.saturating_add(365 * 86_400))
        } else {
            (FALLBACK_NOT_BEFORE_UNIX, FALLBACK_NOT_AFTER_UNIX)
        };

        let params = SelfSignedCertParams::for_server("cairn.local", &serial, not_before, not_after);
        let cert_der = generate_self_signed_ed25519_cert(&seed, &params);

        // Best-effort cache in cairn-store (proceed in-memory if store-svc is unavailable).
        let _ = store::put(DEFAULT_TLS_CERT_OBJ, &cert_der);
        let _ = store::put(DEFAULT_TLS_KEY_OBJ, &seed);

        Ok((
            Self {
                cert_der,
                signer: Arc::new(Ed25519Signer::new(seed)),
            },
            "self-signed",
        ))
    }
}

/// Async TLS 1.3 server stream wrapping an [`AsyncTcpStream`] and [`Tls13Server`].
pub(crate) struct AsyncTlsServerStream {
    tcp: AsyncTcpStream,
    tls: Tls13Server<Arc<Ed25519Signer>>,
    rx_plain: Vec<u8>,
    rx_pos: usize,
    rx_wire_scratch: Vec<u8>,
    eof: bool,
}

impl AsyncTlsServerStream {
    /// Performs the server-side TLS 1.3 handshake over `tcp` up to `deadline_ns`.
    pub(crate) async fn accept(
        mut tcp: AsyncTcpStream,
        cfg: &TlsServerConfig,
        deadline_ns: Option<u64>,
    ) -> cairn::Result<Self> {
        let mut entropy = [0u8; 64];
        random::fill_bytes(&mut entropy);
        let mut server_random = [0u8; 32];
        let mut ephemeral_secret = [0u8; 32];
        server_random.copy_from_slice(&entropy[..32]);
        ephemeral_secret.copy_from_slice(&entropy[32..64]);

        let mut tls = Tls13Server::new(
            cfg.signer.clone(),
            vec![cfg.cert_der.clone()],
            server_random,
            ephemeral_secret,
        );
        let mut rx_plain = Vec::new();
        let mut rx_wire_scratch = vec![0u8; READ_CHUNK_BYTES];
        let mut eof = false;

        while !tls.is_established() {
            let n = tcp.read_until(&mut rx_wire_scratch, deadline_ns).await?;
            if n == 0 {
                return Err(Error::Errno(errno::ERR_INVAL));
            }
            let step = tls
                .process_client_bytes(&rx_wire_scratch[..n])
                .map_err(Error::Errno)?;
            if !step.tx_records.is_empty() {
                tcp.write_all(&step.tx_records).await?;
            }
            if !step.app_data.is_empty() {
                rx_plain.extend_from_slice(&step.app_data);
            }
            if step.closed {
                eof = true;
                break;
            }
        }

        if !tls.is_established() {
            return Err(Error::Errno(errno::ERR_INVAL));
        }

        Ok(Self {
            tcp,
            tls,
            rx_plain,
            rx_pos: 0,
            rx_wire_scratch,
            eof,
        })
    }

    #[allow(dead_code)]
    pub(crate) async fn read(&mut self, buf: &mut [u8]) -> cairn::Result<usize> {
        self.read_until(buf, None).await
    }

    pub(crate) async fn read_until(
        &mut self,
        buf: &mut [u8],
        deadline_ns: Option<u64>,
    ) -> cairn::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        loop {
            if self.rx_pos < self.rx_plain.len() {
                let avail = &self.rx_plain[self.rx_pos..];
                let take = avail.len().min(buf.len());
                buf[..take].copy_from_slice(&avail[..take]);
                self.rx_pos += take;
                if self.rx_pos == self.rx_plain.len() {
                    self.rx_plain.clear();
                    self.rx_pos = 0;
                }
                return Ok(take);
            }

            if self.eof {
                return Ok(0);
            }

            let n = self
                .tcp
                .read_until(&mut self.rx_wire_scratch, deadline_ns)
                .await?;
            if n == 0 {
                self.eof = true;
                return Ok(0);
            }

            let step = self
                .tls
                .process_client_bytes(&self.rx_wire_scratch[..n])
                .map_err(Error::Errno)?;
            if !step.tx_records.is_empty() {
                self.tcp.write_all(&step.tx_records).await?;
            }
            if !step.app_data.is_empty() {
                self.rx_plain.extend_from_slice(&step.app_data);
            }
            if step.closed {
                self.eof = true;
            }
        }
    }

    pub(crate) async fn write_all(&mut self, buf: &[u8]) -> cairn::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let enc = self.tls.encrypt_app_data(buf).map_err(Error::Errno)?;
        self.tcp.write_all(&enc).await
    }

    pub(crate) async fn close(mut self) -> cairn::Result<()> {
        if self.tls.is_established()
            && let Ok(cn) = self.tls.build_close_notify()
        {
            let _ = self.tcp.write_all(&cn).await;
        }
        self.tcp.close()
    }
}

/// Unified HTTP/HTTPS connection stream (`Plain` adds zero overhead when `--tls` is off).
pub(crate) enum AsyncHttpStream {
    Plain(AsyncTcpStream),
    Tls(AsyncTlsServerStream),
}

impl AsyncHttpStream {
    #[allow(dead_code)]
    pub(crate) async fn read(&mut self, buf: &mut [u8]) -> cairn::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf).await,
            Self::Tls(s) => s.read(buf).await,
        }
    }

    pub(crate) async fn read_until(
        &mut self,
        buf: &mut [u8],
        deadline_ns: Option<u64>,
    ) -> cairn::Result<usize> {
        match self {
            Self::Plain(s) => s.read_until(buf, deadline_ns).await,
            Self::Tls(s) => s.read_until(buf, deadline_ns).await,
        }
    }

    pub(crate) async fn write_all(&mut self, buf: &[u8]) -> cairn::Result<()> {
        match self {
            Self::Plain(s) => s.write_all(buf).await,
            Self::Tls(s) => s.write_all(buf).await,
        }
    }

    pub(crate) async fn close(self) -> cairn::Result<()> {
        match self {
            Self::Plain(s) => s.close(),
            Self::Tls(s) => s.close().await,
        }
    }
}

/// Zero-copy buffered reader over [`AsyncHttpStream`] (mirrors `cairn::task::AsyncBufReader`).
pub(crate) struct HttpBufReader {
    buf: Vec<u8>,
    pos: usize,
}

impl HttpBufReader {
    pub(crate) fn new() -> Self {
        Self {
            buf: Vec::with_capacity(READ_CHUNK_BYTES),
            pos: 0,
        }
    }

    #[inline]
    pub(crate) fn available(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    #[inline]
    pub(crate) fn consume(&mut self, n: usize) {
        self.pos = (self.pos + n).min(self.buf.len());
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= READ_CHUNK_BYTES && self.pos * 2 >= self.buf.len() {
            let rem = self.buf.len() - self.pos;
            self.buf.copy_within(self.pos.., 0);
            self.buf.truncate(rem);
            self.pos = 0;
        }
    }

    pub(crate) async fn read_more(
        &mut self,
        stream: &mut AsyncHttpStream,
        deadline_ns: Option<u64>,
    ) -> cairn::Result<usize> {
        let old_len = self.buf.len();
        self.buf.resize(old_len + READ_CHUNK_BYTES, 0);
        match stream.read_until(&mut self.buf[old_len..], deadline_ns).await {
            Ok(n) => {
                self.buf.truncate(old_len + n);
                Ok(n)
            }
            Err(e) => {
                self.buf.truncate(old_len);
                Err(e)
            }
        }
    }
}
