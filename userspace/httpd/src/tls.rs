//! Async TLS 1.3 server stream wrapper (`AsyncTlsServerStream`), `vault-svc` live
//! Ed25519 signing oracle (`VaultTlsSigner` / `VaultSignerBackend` / `VaultRpcBackend`),
//! and unified `AsyncHttpStream` (`Plain` | `Tls`) transport for `httpd --tls`.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::ptr::NonNull;

use cairn::abi::{
    CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingProducer, Sqe, errno, opcode,
};
use cairn::lowlevel::SlabView;
use cairn::prelude::*;
use cairn::rt::{OnDemandSysRing, with_vcore_sys};
use cairn::std::{env, random, store, sync::Mutex, time};
use cairn::svc::vault::{VaultClient, VaultKeyKind};
use cairn::task::AsyncTcpStream;
use cairn_crypto::x509::{SubjectPublicKey, X509Certificate};
use cairn_net::tls::{
    Ed25519Signer, SIG_SCHEME_ED25519, SelfSignedCertParams, Tls13Server, TlsSigner,
    ed25519_public_key, generate_self_signed_ed25519_cert,
};

pub(crate) const DEFAULT_TLS_CERT_OBJ: &str = "tls-cert";
pub(crate) const DEFAULT_TLS_KEY_OBJ: &str = "tls-key";

/// Dedicated virtual address window for attaching an optional `vault-svc` (`cairn.vault.v1`)
/// SPSC channel when granted as a `CapEndpoint` (`VAULT_ENDPOINT_CAP` / `VAULT_EP_CAP`).
const VAULT_CLIENT_RING_VA: u64 = 0x0000_0000_0C80_0000;

/// Fallback certificate validity window (`2025-01-01` to `2035-01-01` UTC) used when
/// platform wall-clock RTC is uninitialized (`0`).
const FALLBACK_NOT_BEFORE_UNIX: u64 = 1_735_689_600;
const FALLBACK_NOT_AFTER_UNIX: u64 = 2_051_222_400;
/// Minimum plausible RTC epoch (`2023-11-14` UTC) to trust hardware wall clock.
const MIN_VALID_RTC_UNIX: u64 = 1_700_000_000;
/// Default read chunk size for [`HttpBufReader`] and TLS wire reads.
const READ_CHUNK_BYTES: usize = 4096;

/// Parses a `--vault-key <selector>` argument into `(key_id, key_name)`:
/// positive integer strings select by numeric `key_id`, otherwise by vault key `name`.
fn parse_vault_key_selector(selector: &str) -> (u64, String) {
    if let Ok(id) = selector.parse::<u64>()
        && id > 0
    {
        (id, String::new())
    } else {
        (0, String::from(selector))
    }
}

/// Pluggable backend for [`VaultTlsSigner`], decoupling TLS 1.3 `CertificateVerify`
/// signing from raw SPSC transport so `httpd --tls --vault-key <id>` delegates all
/// Ed25519 signatures to an isolated `vault-svc` domain.
pub(crate) trait VaultSignerBackend: Send + Sync {
    /// Fetches the 32-byte Ed25519 public key for `(key_id, key_name)` from `vault-svc`.
    fn ed25519_public_key(
        &self,
        key_id: u64,
        key_name: &str,
    ) -> core::result::Result<[u8; 32], i64>;

    /// Invokes `vault-svc`'s Ed25519 signing oracle (`vault_op::SIGN_ED25519`) so the
    /// private key NEVER enters `httpd` RAM.
    fn ed25519_sign(
        &self,
        key_id: u64,
        key_name: &str,
        message: &[u8],
    ) -> core::result::Result<[u8; 64], i64>;
}

/// Wrapper marking a mutex-serialized [`VaultClient`] as `Send` across `httpd` worker VCores.
struct SendVaultClient(VaultClient);

// SAFETY: `VaultClient` is strictly guarded by `Mutex<SendVaultClient>` inside `VaultRpcBackend`,
// ensuring exclusive single-producer access to its underlying SPSC ring and shared slab.
#[allow(unsafe_code)]
unsafe impl Send for SendVaultClient {}

/// Concrete [`VaultSignerBackend`] speaking `cairn.vault.v1` over a direct SPSC ring to `vault-svc`.
pub(crate) struct VaultRpcBackend {
    client: Mutex<SendVaultClient>,
}

impl VaultRpcBackend {
    /// Discovers a `vault-svc` SPSC channel from pre-mapped `LaunchBlock` properties
    /// (`VAULT_PROD_VA`..) or a granted `CapEndpoint` (`VAULT_ENDPOINT_CAP` / `VAULT_EP_CAP`).
    #[allow(unsafe_code)]
    pub(crate) fn connect_from_env() -> Option<Self> {
        if let Some(client) = Self::connect_pre_mapped_env() {
            return Some(Self {
                client: Mutex::new(SendVaultClient(client)),
            });
        }
        let ep_cap = env::var::<CapId>("VAULT_ENDPOINT_CAP")
            .or_else(|| env::var::<CapId>("VAULT_EP_CAP"))?;
        let client = Self::attach_endpoint_cap(ep_cap)?;
        Some(Self {
            client: Mutex::new(SendVaultClient(client)),
        })
    }

    #[allow(unsafe_code)]
    fn connect_pre_mapped_env() -> Option<VaultClient> {
        let prod_va = env::var::<u64>("VAULT_PROD_VA")?;
        let cons_va = env::var::<u64>("VAULT_CONS_VA")?;
        let sq_va = env::var::<u64>("VAULT_SQ_VA")?;
        let cq_va = env::var::<u64>("VAULT_CQ_VA")?;
        let ring_len = env::var::<u64>("VAULT_RING_LEN")? as u32;
        let slab_va = env::var::<u64>("VAULT_SLAB_VA")?;
        let slab_slot = env::var::<u64>("VAULT_SLAB_SLOT")? as u16;
        let slab_gen = env::var::<u64>("VAULT_SLAB_GEN")? as u16;
        let slab_slot_size = env::var::<u64>("VAULT_SLAB_SLOT_SIZE")? as u32;
        let slab_slot_count = env::var::<u64>("VAULT_SLAB_SLOT_COUNT")? as u32;
        let doorbell = env::var::<CapId>("VAULT_DOORBELL_CAP").unwrap_or(CapId::INVALID);

        if prod_va == 0
            || cons_va == 0
            || sq_va == 0
            || cq_va == 0
            || ring_len < 2
            || !ring_len.is_power_of_two()
            || slab_va == 0
            || slab_slot_size == 0
            || slab_slot_count < 2
        {
            return None;
        }

        // SAFETY: LaunchBlock properties are populated by the trusted supervisor with
        // valid mapped SPSC producer ring and BufferSlab virtual addresses.
        let ring = unsafe {
            RingProducer::new(
                NonNull::new(prod_va as usize as *mut ProducerControl)?,
                NonNull::new(cons_va as usize as *mut ConsumerControl)?,
                NonNull::new(sq_va as usize as *mut Sqe)?,
                ring_len,
                NonNull::new(cq_va as usize as *mut Cqe)?,
                ring_len,
            )
        };
        let slab = unsafe {
            SlabView::new(
                slab_va as usize as *mut u8,
                slab_slot,
                slab_gen,
                slab_slot_size,
                slab_slot_count,
            )
        };
        Some(VaultClient::new(ring, slab, doorbell))
    }

    #[allow(unsafe_code)]
    fn attach_endpoint_cap(ep_cap: CapId) -> Option<VaultClient> {
        if ep_cap == CapId::INVALID {
            return None;
        }
        let cqe = with_vcore_sys(|sys, vc| {
            let ud = vc.alloc_ud();
            sys.submit_sync(Sqe {
                opcode: opcode::OP_RING_CREATE,
                flags: 0,
                cap_or_grant: ep_cap.raw(),
                user_data: ud,
                // role = 1 (PRODUCER): maps producer page RW, consumer page RO, slab RW.
                args: [VAULT_CLIENT_RING_VA, 1, 0, 0],
                ..Sqe::default()
            })
            .ok()
        })??;
        if cqe.result < 0 {
            return None;
        }
        let db_cap = CapId(cqe.result as u32);
        let slab_slot = (cqe.aux32 & 0xFFFF) as u16;
        let slab_gen = (cqe.aux32 >> 16) as u16;
        let ring_len = (cqe.aux64 & 0xFFFF_FFFF) as u32;
        let slot_size = (cqe.aux64 >> 32) as u32;
        if ring_len < 2 || !ring_len.is_power_of_two() || slot_size < PAGE_SIZE as u32 {
            return None;
        }
        let slot_count = if slot_size <= PAGE_SIZE as u32 { 16 } else { 8 };
        if slot_count < 2 {
            return None;
        }
        let base = VAULT_CLIENT_RING_VA as usize;
        // SAFETY: `OP_RING_CREATE` just mapped the producer ring and shared slab at `base`.
        let ring = unsafe {
            RingProducer::new(
                NonNull::new(base as *mut ProducerControl)?,
                NonNull::new((base + PAGE_SIZE) as *mut ConsumerControl)?,
                NonNull::new((base + 64) as *mut Sqe)?,
                ring_len,
                NonNull::new((base + PAGE_SIZE + 64) as *mut Cqe)?,
                ring_len,
            )
        };
        let slab = unsafe {
            SlabView::new(
                (base + 2 * PAGE_SIZE) as *mut u8,
                slab_slot,
                slab_gen,
                slot_size,
                slot_count,
            )
        };
        Some(VaultClient::new(ring, slab, db_cap))
    }
}

impl VaultSignerBackend for VaultRpcBackend {
    fn ed25519_public_key(
        &self,
        key_id: u64,
        key_name: &str,
    ) -> core::result::Result<[u8; 32], i64> {
        let mut guard = self.client.lock();
        let mut sys = OnDemandSysRing;
        let pk = guard.0.public_key(&mut sys, key_id, key_name)?;
        if pk.kind != VaultKeyKind::Ed25519 || pk.public_key_len != 32 {
            return Err(errno::ERR_INVAL);
        }
        Ok(pk.public_key)
    }

    fn ed25519_sign(
        &self,
        key_id: u64,
        key_name: &str,
        message: &[u8],
    ) -> core::result::Result<[u8; 64], i64> {
        let mut guard = self.client.lock();
        let mut sys = OnDemandSysRing;
        guard.0.sign_ed25519(&mut sys, key_id, key_name, message)
    }
}

/// Hardware-isolated TLS 1.3 [`TlsSigner`] delegating every Ed25519 `CertificateVerify`
/// signature to `vault-svc` via [`VaultSignerBackend`] so private keys never enter `httpd` RAM.
pub(crate) struct VaultTlsSigner {
    backend: Arc<dyn VaultSignerBackend>,
    key_id: u64,
    key_name: String,
    public_key: [u8; 32],
}

impl VaultTlsSigner {
    pub(crate) fn new(
        backend: Arc<dyn VaultSignerBackend>,
        selector: &str,
    ) -> core::result::Result<Self, i64> {
        let (key_id, key_name) = parse_vault_key_selector(selector);
        let public_key = backend.ed25519_public_key(key_id, &key_name)?;
        Ok(Self {
            backend,
            key_id,
            key_name,
            public_key,
        })
    }

    #[inline]
    pub(crate) fn public_key(&self) -> [u8; 32] {
        self.public_key
    }
}

impl TlsSigner for VaultTlsSigner {
    #[inline]
    fn algorithm(&self) -> u16 {
        SIG_SCHEME_ED25519
    }

    fn sign(&self, transcript_input: &[u8]) -> core::result::Result<Vec<u8>, i64> {
        self.backend
            .ed25519_sign(self.key_id, &self.key_name, transcript_input)
            .map(|sig| sig.to_vec())
    }
}

/// Shared immutable TLS 1.3 server identity (DER certificate + pluggable Ed25519 signer)
/// cloned cheaply across worker tasks via `Arc`.
///
/// Supports both local `Ed25519Signer` (self-signed / `--key`) and remote `VaultTlsSigner`
/// (`--vault-key <key_id>`) transparently via `Arc<dyn TlsSigner + Send + Sync>`.
pub(crate) struct TlsServerConfig {
    cert_der: Vec<u8>,
    signer: Arc<dyn TlsSigner + Send + Sync>,
}

fn validate_cert_matches_pubkey(cert_der: &[u8], expected_pk: &[u8; 32]) -> bool {
    let Ok(cert) = X509Certificate::parse_der(cert_der) else {
        return false;
    };
    matches!(cert.spki, SubjectPublicKey::Ed25519(pk) if pk == *expected_pk)
}

fn validate_cert_and_seed(cert_der: &[u8], key_bytes: &[u8]) -> Option<[u8; 32]> {
    if key_bytes.len() != 32 {
        return None;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(key_bytes);
    let expected_pk = ed25519_public_key(&seed);
    if validate_cert_matches_pubkey(cert_der, &expected_pk) {
        Some(seed)
    } else {
        None
    }
}

impl TlsServerConfig {
    /// Builds a [`TlsServerConfig`] backed by an already-verified [`VaultTlsSigner`] and
    /// DER X.509 certificate, confirming that the certificate SPKI matches the vault public key.
    pub(crate) fn from_vault_signer(
        cert_der: Vec<u8>,
        signer: VaultTlsSigner,
        cert_label: &str,
        vault_key: &str,
    ) -> cairn::Result<Self> {
        let pk = signer.public_key();
        if !validate_cert_matches_pubkey(&cert_der, &pk) {
            return Err(Error::exit_with(
                1,
                format!(
                    "httpd: DER certificate '{cert_label}' SPKI does not match vault-svc Ed25519 key '{vault_key}'"
                ),
            ));
        }
        Ok(Self {
            cert_der,
            signer: Arc::new(signer),
        })
    }

    /// Loads TLS identity either from:
    /// 1. `vault-svc` live Ed25519 signing oracle (`--vault-key <key_id>`, private key never
    ///    leaves `vault-svc` RAM) paired with DER certificate `--cert <store_obj>` (default
    ///    `tls-cert`),
    /// 2. Explicit `--cert`/`--key` objects from `cairn-store`, or
    /// 3. Cached / freshly generated self-signed Ed25519 X.509 v3 certificate.
    pub(crate) fn load_or_generate(
        cert_obj: Option<&str>,
        key_obj: Option<&str>,
        vault_key: Option<&str>,
    ) -> cairn::Result<(Self, &'static str)> {
        if let Some(vk) = vault_key {
            let backend = VaultRpcBackend::connect_from_env().ok_or_else(|| {
                Error::exit_with(
                    1,
                    format!(
                        "httpd: --vault-key '{vk}' requires a vault-svc (cairn.vault.v1) endpoint capability (VAULT_PROD_VA / VAULT_ENDPOINT_CAP)"
                    ),
                )
            })?;
            let signer = VaultTlsSigner::new(Arc::new(backend), vk).map_err(|e| {
                Error::exit_with(
                    1,
                    format!(
                        "httpd: vault-svc failed to resolve Ed25519 key '{vk}': {}",
                        errno_name(e)
                    ),
                )
            })?;
            let c_name = cert_obj.unwrap_or(DEFAULT_TLS_CERT_OBJ);
            let cert_der = store::get(c_name).map_err(|e| {
                Error::exit_with(1, format!("httpd: failed to load --cert '{c_name}': {e}"))
            })?;
            let cfg = Self::from_vault_signer(cert_der, signer, c_name, vk)?;
            return Ok((cfg, "vault-svc oracle"));
        }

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
    tls: Tls13Server<Arc<dyn TlsSigner + Send + Sync>>,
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

    pub(crate) async fn write_all_pair(&mut self, head: &[u8], tail: &[u8]) -> cairn::Result<()> {
        match self {
            Self::Plain(s) => s.write_all_pair(head, tail).await,
            Self::Tls(s) => {
                if !head.is_empty() {
                    s.write_all(head).await?;
                }
                if !tail.is_empty() {
                    s.write_all(tail).await?;
                }
                Ok(())
            }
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
    filled: usize,
}

impl HttpBufReader {
    pub(crate) fn new() -> Self {
        Self {
            buf: alloc::vec![0u8; READ_CHUNK_BYTES],
            pos: 0,
            filled: 0,
        }
    }

    #[inline]
    pub(crate) fn available(&self) -> &[u8] {
        &self.buf[self.pos..self.filled]
    }

    #[inline]
    pub(crate) fn consume(&mut self, n: usize) {
        self.pos = (self.pos + n).min(self.filled);
        if self.pos == self.filled {
            self.pos = 0;
            self.filled = 0;
        } else if self.pos >= READ_CHUNK_BYTES && self.pos * 2 >= self.filled {
            let rem = self.filled - self.pos;
            self.buf.copy_within(self.pos..self.filled, 0);
            self.filled = rem;
            self.pos = 0;
        }
    }

    pub(crate) async fn read_more(
        &mut self,
        stream: &mut AsyncHttpStream,
        deadline_ns: Option<u64>,
    ) -> cairn::Result<usize> {
        let need = self.filled + READ_CHUNK_BYTES;
        if self.buf.len() < need {
            self.buf.resize(need, 0);
        }
        let end = self.filled + READ_CHUNK_BYTES;
        let n = stream
            .read_until(&mut self.buf[self.filled..end], deadline_ns)
            .await?;
        self.filled += n;
        Ok(n)
    }
}
