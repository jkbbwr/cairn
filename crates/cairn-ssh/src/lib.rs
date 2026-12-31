#![no_std]
#![forbid(unsafe_code)]

//! `#![no_std]` SSH-2 protocol server library (`cairn-ssh`).
//!
//! Zero `std` dependency; built exclusively on `core`, `alloc`, and `cairn-crypto`:
//! - **Wire codec (`wire`)**: RFC 4251 §5 big-endian primitives, `mpint`, `name-list`,
//!   RFC 4253 §4.2 version banner exchange, RFC 8709 Ed25519 blobs, and base64.
//! - **Key exchange (`kex`)**: RFC 8731 `curve25519-sha256` (+ `curve25519-sha256@libssh.org`),
//!   `ssh-ed25519` host key signatures, and RFC 4253 §7.2 multi-block key derivation.
//! - **AEAD Transport (`transport`)**: RFC 4253 binary packet framing with both
//!   `chacha20-poly1305@openssh.com` (OpenSSH default) and `aes256-gcm@openssh.com` (RFC 5647).
//! - **User Authentication (`auth`)**: RFC 4252 `publickey` (`ssh-ed25519`) query + signed
//!   verification and OpenSSH `authorized_keys` parsing (rejects `none`/`password`).
//! - **Connection Protocol (`channel`)**: RFC 4254 `session` channels, window flow control,
//!   `pty-req`, `window-change`, `shell`, `exec`, `env`, `signal`, `exit-status`, EOF/CLOSE.

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod auth;
pub mod channel;
pub mod client;
pub mod kex;
pub mod transport;
pub mod wire;

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use cairn_crypto::{Sha256, zeroize_bytes};

pub use auth::{AuthorizedKey, AuthorizedKeys, parse_authorized_key_line};
pub use channel::{CHANNEL_MAX_PACKET_SIZE, ChannelEvent, ChannelState, INITIAL_WINDOW_SIZE};
pub use client::{ClientAuth, HostKeyPolicy, SshClient, SshClientConfig, SshClientEvent};
pub use kex::{CipherAlgorithm, HostKey};
pub use transport::{CipherState, PacketCodec};
pub use wire::{
    SSH_EXTENDED_DATA_STDERR, SSH_VERSION_STRING, SshError, SshReader, SshWriter, base64_decode,
    base64_encode, decode_ed25519_pubkey_blob, decode_ed25519_sig_blob, ed25519_fingerprint_sha256,
    encode_ed25519_pubkey_blob, encode_ed25519_sig_blob,
};

use auth::{
    AuthOutcome, encode_userauth_failure, encode_userauth_pk_ok, encode_userauth_success,
    handle_userauth_request,
};
use channel::ChannelTable;
use kex::{
    KexInit, NegotiatedAlgorithms, build_initial_server_kexinit, build_server_kexinit,
    compute_exchange_hash, curve25519_key_agreement, derive_cipher_states, negotiate_algorithms,
};
use wire::{disconnect, msg, parse_version_banner};

/// Maximum failed `ssh-userauth` attempts before disconnecting.
const MAX_AUTH_FAILURES: u32 = 10;

/// Maximum buffered unread input bytes per connection (512 KiB).
const MAX_RX_BUFFER: usize = 512 * 1024;

/// High-level events emitted by [`SshServer`] for the application/session layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SshEvent {
    /// Client completed `ssh-ed25519` publickey authentication as `user`.
    Authenticated { user: String },
    /// Client opened a `session` channel.
    ChannelOpen { channel_id: u32 },
    /// Client requested a PTY on `channel_id`.
    PtyRequest {
        channel_id: u32,
        term: String,
        cols: u32,
        rows: u32,
    },
    /// Client notified terminal resize on `channel_id`.
    WindowChange {
        channel_id: u32,
        cols: u32,
        rows: u32,
    },
    /// Client requested an environment variable on `channel_id`.
    Env {
        channel_id: u32,
        name: String,
        value: String,
    },
    /// Client requested an interactive shell on `channel_id`.
    Shell { channel_id: u32 },
    /// Client requested execution of `command` on `channel_id`.
    Exec { channel_id: u32, command: String },
    /// Client delivered a POSIX signal name (e.g. `"INT"`, `"TERM"`) to `channel_id`.
    Signal { channel_id: u32, signal: String },
    /// Client sent stdin bytes on `channel_id`.
    ChannelData { channel_id: u32, data: Vec<u8> },
    /// Client sent extended data bytes on `channel_id`.
    ChannelExtendedData {
        channel_id: u32,
        data_type: u32,
        data: Vec<u8>,
    },
    /// Client sent `SSH_MSG_CHANNEL_EOF` on `channel_id`.
    ChannelEof { channel_id: u32 },
    /// Client closed `channel_id`.
    ChannelClose { channel_id: u32 },
    /// Peer sent `SSH_MSG_DISCONNECT`.
    Disconnected {
        reason_code: u32,
        description: String,
    },
}

enum KexPhase {
    /// Waiting for client's `SSH-2.0-...` version banner.
    AwaitBanner,
    /// Waiting for client's `SSH_MSG_KEXINIT` (server KEXINIT already sent on startup).
    AwaitClientKexInit,
    /// Waiting for client's `SSH_MSG_KEX_ECDH_INIT`.
    AwaitEcdhInit {
        client_kexinit: Vec<u8>,
        server_kexinit: Vec<u8>,
        negotiated: NegotiatedAlgorithms,
        skip_next_kex_pkt: bool,
    },
    /// Server sent `SSH_MSG_KEX_ECDH_REPLY` + `SSH_MSG_NEWKEYS`; waiting for client's `NEWKEYS`.
    AwaitClientNewKeys {
        pending_rx_cipher: CipherState,
        negotiated: NegotiatedAlgorithms,
    },
    /// Encrypted transport active (ready for service/auth/channels or future rekey).
    Active,
}

enum AuthPhase {
    AwaitServiceRequest,
    AwaitUserAuth,
    Authenticated { user: String },
}

/// Pure `#![no_std]` sans-I/O SSH-2 server connection state machine.
///
/// Feed incoming TCP bytes via [`Self::feed`], drain high-level events via [`Self::poll_event`],
/// write outbound encrypted bytes via [`Self::take_outbound`], and send responses with
/// [`Self::send_channel_data`], [`Self::send_exit_status`], [`Self::send_channel_eof`],
/// and [`Self::send_channel_close`].
pub struct SshServer {
    host_key: Arc<HostKey>,
    authorized_keys: AuthorizedKeys,
    codec: PacketCodec,
    entropy_seed: [u8; 32],
    kex_counter: u64,

    client_version: String,
    session_id: Option<[u8; 32]>,
    negotiated_ciphers: Option<(CipherAlgorithm, CipherAlgorithm)>,
    saved_server_kexinit: Option<Vec<u8>>,
    pending_rekey_kexinit: Option<Vec<u8>>,
    initial_kex_complete: bool,

    kex_phase: KexPhase,
    auth_phase: AuthPhase,
    auth_failures: u32,
    closed: bool,

    channels: ChannelTable,

    rx_buf: Vec<u8>,
    rx_pos: usize,
    tx_buf: Vec<u8>,
    deferred_tx: Vec<Vec<u8>>,
    events: VecDeque<SshEvent>,
}

impl Drop for SshServer {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.entropy_seed);
    }
}

impl SshServer {
    /// Creates a new SSH-2 server session, immediately queuing the `SSH-2.0-CairnSSH_0.1\r\n`
    /// banner and initial `SSH_MSG_KEXINIT` packet into the outbound buffer.
    ///
    /// `entropy` MUST be 64 fresh cryptographically strong random bytes per connection.
    pub fn new(host_key: HostKey, authorized_keys: AuthorizedKeys, entropy: [u8; 64]) -> Self {
        Self::with_shared_host_key(Arc::new(host_key), authorized_keys, entropy)
    }

    /// Creates a new SSH-2 server session sharing an immutable [`HostKey`] via [`Arc`]
    /// so the private seed is never cloned per TCP connection.
    pub fn with_shared_host_key(
        host_key: Arc<HostKey>,
        authorized_keys: AuthorizedKeys,
        mut entropy: [u8; 64],
    ) -> Self {
        let mut entropy_seed = [0u8; 32];
        entropy_seed.copy_from_slice(&entropy[..32]);

        let mut cookie = [0u8; 16];
        cookie.copy_from_slice(&entropy[32..48]);

        let pad_seed = u64::from_le_bytes([
            entropy[48],
            entropy[49],
            entropy[50],
            entropy[51],
            entropy[52],
            entropy[53],
            entropy[54],
            entropy[55],
        ]);
        zeroize_bytes(&mut entropy);

        let mut tx_buf = Vec::with_capacity(512);
        // Send version banner immediately (RFC 4253 §4.2).
        tx_buf.extend_from_slice(SSH_VERSION_STRING.as_bytes());
        tx_buf.extend_from_slice(b"\r\n");

        let mut codec = PacketCodec::new(pad_seed);
        let server_kexinit = build_initial_server_kexinit(cookie);
        let _ = codec.encode_packet(&server_kexinit, &mut tx_buf);

        Self {
            host_key,
            authorized_keys,
            codec,
            entropy_seed,
            kex_counter: 0,
            client_version: String::new(),
            session_id: None,
            negotiated_ciphers: None,
            saved_server_kexinit: Some(server_kexinit),
            pending_rekey_kexinit: None,
            initial_kex_complete: false,
            kex_phase: KexPhase::AwaitBanner,
            auth_phase: AuthPhase::AwaitServiceRequest,
            auth_failures: 0,
            closed: false,
            channels: ChannelTable::new(),
            rx_buf: Vec::with_capacity(4096),
            rx_pos: 0,
            tx_buf,
            deferred_tx: Vec::new(),
            events: VecDeque::new(),
        }
    }

    /// Updates the authorized keys set used for subsequent authentication requests.
    pub fn update_authorized_keys(&mut self, keys: AuthorizedKeys) {
        self.authorized_keys = keys;
    }

    /// Returns `true` if the session has been closed or disconnected.
    #[inline]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// Returns the authenticated username once `ssh-userauth` succeeds.
    pub fn authenticated_user(&self) -> Option<&str> {
        match &self.auth_phase {
            AuthPhase::Authenticated { user } => Some(user.as_str()),
            _ => None,
        }
    }

    /// Returns the client's SSH protocol version banner (available after banner exchange).
    #[inline]
    pub fn client_version(&self) -> &str {
        &self.client_version
    }

    /// Returns the active negotiated `(client->server, server->client)` ciphers after KEX.
    #[inline]
    pub const fn negotiated_ciphers(&self) -> Option<(CipherAlgorithm, CipherAlgorithm)> {
        self.negotiated_ciphers
    }

    /// Returns `true` when there are encrypted/plaintext bytes ready to transmit to the peer.
    #[inline]
    pub fn has_outbound(&self) -> bool {
        !self.tx_buf.is_empty()
    }

    /// Takes all queued outbound bytes to be written to the underlying TCP stream.
    pub fn take_outbound(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.tx_buf)
    }

    /// Pops the next high-level [`SshEvent`] produced by [`Self::feed`].
    #[inline]
    pub fn poll_event(&mut self) -> Option<SshEvent> {
        self.events.pop_front()
    }

    /// Returns `true` if no channels remain open.
    #[inline]
    pub fn has_open_channels(&self) -> bool {
        !self.channels.is_empty()
    }

    /// Feeds newly received bytes from the peer into the SSH-2 state machine.
    pub fn feed(&mut self, data: &[u8]) -> Result<(), SshError> {
        if self.closed {
            return Err(SshError::Disconnected);
        }
        if data.is_empty() {
            return Ok(());
        }
        let unread = self.rx_buf.len() - self.rx_pos;
        if unread.saturating_add(data.len()) > MAX_RX_BUFFER {
            self.send_disconnect(disconnect::PROTOCOL_ERROR, "receive buffer overflow");
            return Err(SshError::InvalidPacket);
        }
        if self.rx_pos > 0 && (self.rx_pos >= 4096 || self.rx_pos == self.rx_buf.len()) {
            self.rx_buf.drain(..self.rx_pos);
            self.rx_pos = 0;
        }
        self.rx_buf.extend_from_slice(data);

        // Phase 1: parse client's SSH-2.0-... version banner line.
        if matches!(self.kex_phase, KexPhase::AwaitBanner) {
            match parse_version_banner(&self.rx_buf[self.rx_pos..]) {
                Ok(None) => return Ok(()),
                Ok(Some((version, consumed))) => {
                    self.client_version = version;
                    self.rx_pos += consumed;
                    self.kex_phase = KexPhase::AwaitClientKexInit;
                }
                Err(e) => {
                    self.send_disconnect(
                        disconnect::PROTOCOL_VERSION_NOT_SUPPORTED,
                        "unsupported SSH protocol version",
                    );
                    return Err(e);
                }
            }
        }

        // Phase 2: decode and dispatch all complete binary packets.
        while !self.closed {
            let pkt = match self.codec.try_decode_packet(&self.rx_buf[self.rx_pos..]) {
                Ok(None) => break,
                Ok(Some((payload, consumed))) => {
                    self.rx_pos += consumed;
                    payload
                }
                Err(SshError::BadMac) => {
                    self.send_disconnect(disconnect::MAC_ERROR, "MAC verification failed");
                    return Err(SshError::BadMac);
                }
                Err(e) => {
                    self.send_disconnect(disconnect::PROTOCOL_ERROR, "invalid binary packet");
                    return Err(e);
                }
            };

            if let Err(e) = self.dispatch_packet(&pkt) {
                if !self.closed {
                    let code = match e {
                        SshError::NoCommonAlgorithm(_) | SshError::CryptoError(_) => {
                            disconnect::KEY_EXCHANGE_FAILED
                        }
                        SshError::BadMac => disconnect::MAC_ERROR,
                        _ => disconnect::PROTOCOL_ERROR,
                    };
                    self.send_disconnect(code, "protocol error");
                }
                return Err(e);
            }
        }

        if self.rx_pos == self.rx_buf.len() {
            self.rx_buf.clear();
            self.rx_pos = 0;
        }
        Ok(())
    }

    /// Sends stdout data on an open session channel (respecting peer flow-control window).
    pub fn send_channel_data(&mut self, channel_id: u32, data: &[u8]) -> Result<(), SshError> {
        let pkts = self.channels.queue_data(channel_id, data)?;
        for pkt in pkts {
            self.send_packet(&pkt)?;
        }
        self.maybe_initiate_rekey()?;
        Ok(())
    }

    /// Sends extended data (e.g. `SSH_EXTENDED_DATA_STDERR`) on an open session channel.
    pub fn send_channel_extended_data(
        &mut self,
        channel_id: u32,
        data_type: u32,
        data: &[u8],
    ) -> Result<(), SshError> {
        let pkts = self
            .channels
            .queue_extended_data(channel_id, data_type, data)?;
        for pkt in pkts {
            self.send_packet(&pkt)?;
        }
        self.maybe_initiate_rekey()?;
        Ok(())
    }

    /// Sends the RFC 4254 `exit-status` channel request on `channel_id`.
    pub fn send_exit_status(&mut self, channel_id: u32, exit_code: u32) -> Result<(), SshError> {
        let pkts = self.channels.queue_exit_status(channel_id, exit_code)?;
        for pkt in pkts {
            self.send_packet(&pkt)?;
        }
        Ok(())
    }

    /// Sends `SSH_MSG_CHANNEL_EOF` on `channel_id`.
    pub fn send_channel_eof(&mut self, channel_id: u32) -> Result<(), SshError> {
        let pkts = self.channels.queue_eof(channel_id)?;
        for pkt in pkts {
            self.send_packet(&pkt)?;
        }
        Ok(())
    }

    /// Sends `SSH_MSG_CHANNEL_CLOSE` on `channel_id`.
    pub fn send_channel_close(&mut self, channel_id: u32) -> Result<(), SshError> {
        let pkts = self.channels.queue_close(channel_id)?;
        for pkt in pkts {
            self.send_packet(&pkt)?;
        }
        Ok(())
    }

    /// Sends `SSH_MSG_DISCONNECT` and marks the session closed.
    pub fn disconnect(&mut self, reason_code: u32, description: &str) {
        self.send_disconnect(reason_code, description);
    }

    fn send_packet(&mut self, payload: &[u8]) -> Result<(), SshError> {
        let msg_type = payload.first().copied().unwrap_or(0);
        // RFC 4253 §7.1: after sending SSH_MSG_KEXINIT for a rekey and before sending
        // SSH_MSG_NEWKEYS, only transport-control (1..=4) and KEX (20..=49) packets may
        // be transmitted on the wire; defer connection/userauth packets until NEWKEYS.
        let in_tx_rekey = self.initial_kex_complete
            && (self.pending_rekey_kexinit.is_some()
                || matches!(self.kex_phase, KexPhase::AwaitEcdhInit { .. }));
        if in_tx_rekey && !matches!(msg_type, 1..=4 | 20..=49) {
            self.deferred_tx.push(payload.to_vec());
            return Ok(());
        }
        if let Err(e) = self.codec.encode_packet(payload, &mut self.tx_buf) {
            self.closed = true;
            return Err(e);
        }
        Ok(())
    }

    fn flush_deferred_tx(&mut self) -> Result<(), SshError> {
        if self.deferred_tx.is_empty() {
            return Ok(());
        }
        let queued = core::mem::take(&mut self.deferred_tx);
        for pkt in queued {
            self.send_packet(&pkt)?;
        }
        Ok(())
    }

    fn maybe_initiate_rekey(&mut self) -> Result<(), SshError> {
        if self.initial_kex_complete
            && !self.closed
            && matches!(self.kex_phase, KexPhase::Active)
            && self.pending_rekey_kexinit.is_none()
            && self.codec.needs_rekey()
        {
            let cookie_hash = self.derive_kex_entropy(b"cairn-ssh-rekey-cookie");
            let mut cookie = [0u8; 16];
            cookie.copy_from_slice(&cookie_hash[..16]);
            let server_kexinit = build_server_kexinit(cookie);
            self.send_packet(&server_kexinit)?;
            self.pending_rekey_kexinit = Some(server_kexinit);
        }
        Ok(())
    }

    fn send_disconnect(&mut self, reason_code: u32, description: &str) {
        if self.closed {
            return;
        }
        let mut w = SshWriter::with_capacity(16 + description.len());
        w.write_u8(msg::DISCONNECT);
        w.write_u32(reason_code);
        w.write_str(description);
        w.write_str("");
        let _ = self.codec.encode_packet(w.as_slice(), &mut self.tx_buf);
        self.closed = true;
    }

    fn derive_kex_entropy(&mut self, domain: &[u8]) -> [u8; 32] {
        let counter = self.kex_counter;
        self.kex_counter = self.kex_counter.wrapping_add(1);
        let mut h = Sha256::new();
        h.update(domain);
        h.update(&self.entropy_seed);
        h.update(&counter.to_le_bytes());
        h.finalize()
    }

    fn dispatch_packet(&mut self, payload: &[u8]) -> Result<(), SshError> {
        let &msg_type = payload.first().ok_or(SshError::InvalidPacket)?;
        let rx_seq_of_pkt = self.codec.rx_seq().wrapping_sub(1);

        // DISCONNECT is valid in any state; IGNORE/DEBUG/UNIMPLEMENTED are forbidden
        // during initial plaintext KEX prior to NEWKEYS (CVE-2023-48795 / strict KEX).
        match msg_type {
            msg::DISCONNECT => {
                let mut r = SshReader::new(&payload[1..]);
                let reason_code = r.read_u32().unwrap_or(disconnect::BY_APPLICATION);
                let description = r.read_str().map(String::from).unwrap_or_default();
                self.closed = true;
                self.events.push_back(SshEvent::Disconnected {
                    reason_code,
                    description,
                });
                return Ok(());
            }
            msg::IGNORE | msg::DEBUG | msg::UNIMPLEMENTED if self.initial_kex_complete => {
                return Ok(());
            }
            _ => {}
        }

        // Handle KEX / rekey state machine first.
        match &mut self.kex_phase {
            KexPhase::AwaitBanner => {
                return Err(SshError::ProtocolError("packet before version banner"));
            }
            KexPhase::AwaitClientKexInit => {
                if msg_type != msg::KEXINIT {
                    return Err(SshError::ProtocolError("expected SSH_MSG_KEXINIT"));
                }
                if !self.initial_kex_complete && rx_seq_of_pkt != 0 {
                    return Err(SshError::ProtocolError(
                        "initial KEXINIT must be sequence 0",
                    ));
                }
                let client_ki = KexInit::decode(payload)?;
                let negotiated = negotiate_algorithms(&client_ki)?;
                let server_kexinit = self
                    .saved_server_kexinit
                    .take()
                    .ok_or(SshError::ProtocolError("missing server KEXINIT"))?;
                self.kex_phase = KexPhase::AwaitEcdhInit {
                    client_kexinit: payload.to_vec(),
                    server_kexinit,
                    negotiated,
                    skip_next_kex_pkt: negotiated.discard_first_kex_packet,
                };
                return Ok(());
            }
            KexPhase::AwaitEcdhInit {
                skip_next_kex_pkt, ..
            } => {
                if *skip_next_kex_pkt {
                    *skip_next_kex_pkt = false;
                    return Ok(());
                }
                if msg_type != msg::KEX_ECDH_INIT {
                    return Err(SshError::ProtocolError("expected SSH_MSG_KEX_ECDH_INIT"));
                }
                return self.handle_ecdh_init(payload);
            }
            KexPhase::AwaitClientNewKeys { .. } => {
                if msg_type != msg::NEWKEYS {
                    return Err(SshError::ProtocolError("expected SSH_MSG_NEWKEYS"));
                }
                let prev = core::mem::replace(&mut self.kex_phase, KexPhase::Active);
                if let KexPhase::AwaitClientNewKeys {
                    pending_rx_cipher,
                    negotiated,
                } = prev
                {
                    self.codec.set_rx_cipher(pending_rx_cipher);
                    if !self.initial_kex_complete && negotiated.strict_kex {
                        self.codec.reset_rx_seq();
                    }
                    self.initial_kex_complete = true;
                    self.negotiated_ciphers =
                        Some((negotiated.cipher_c2s, negotiated.cipher_s2c));
                }
                return Ok(());
            }
            KexPhase::Active => {
                // Support client-initiated or simultaneous rekeying cleanly (RFC 4253 §9).
                if msg_type == msg::KEXINIT {
                    let client_ki = KexInit::decode(payload)?;
                    let negotiated = negotiate_algorithms(&client_ki)?;
                    let server_kexinit = match self.pending_rekey_kexinit.take() {
                        Some(ki) => ki,
                        None => {
                            let cookie_hash = self.derive_kex_entropy(b"cairn-ssh-rekey-cookie");
                            let mut cookie = [0u8; 16];
                            cookie.copy_from_slice(&cookie_hash[..16]);
                            let ki = build_server_kexinit(cookie);
                            self.send_packet(&ki)?;
                            ki
                        }
                    };
                    self.kex_phase = KexPhase::AwaitEcdhInit {
                        client_kexinit: payload.to_vec(),
                        server_kexinit,
                        negotiated,
                        skip_next_kex_pkt: negotiated.discard_first_kex_packet,
                    };
                    return Ok(());
                }
            }
        }

        // Transport is encrypted and active: dispatch service/auth/connection messages.
        match &self.auth_phase {
            AuthPhase::AwaitServiceRequest => {
                if msg_type != msg::SERVICE_REQUEST {
                    return Err(SshError::ProtocolError(
                        "expected SSH_MSG_SERVICE_REQUEST",
                    ));
                }
                let mut r = SshReader::new(&payload[1..]);
                let service = r.read_str()?;
                if service != "ssh-userauth" {
                    self.send_disconnect(
                        disconnect::SERVICE_NOT_AVAILABLE,
                        "only ssh-userauth service is supported",
                    );
                    return Err(SshError::ProtocolError("unsupported service"));
                }
                let mut w = SshWriter::with_capacity(1 + 4 + service.len());
                w.write_u8(msg::SERVICE_ACCEPT);
                w.write_str("ssh-userauth");
                self.send_packet(w.as_slice())?;
                self.auth_phase = AuthPhase::AwaitUserAuth;
                Ok(())
            }
            AuthPhase::AwaitUserAuth => {
                if msg_type == msg::SERVICE_REQUEST {
                    // Allow idempotent ssh-userauth request.
                    let mut r = SshReader::new(&payload[1..]);
                    if r.read_str()? == "ssh-userauth" {
                        let mut w = SshWriter::with_capacity(20);
                        w.write_u8(msg::SERVICE_ACCEPT);
                        w.write_str("ssh-userauth");
                        self.send_packet(w.as_slice())?;
                        return Ok(());
                    }
                }
                if msg_type != msg::USERAUTH_REQUEST {
                    return Err(SshError::ProtocolError(
                        "expected SSH_MSG_USERAUTH_REQUEST",
                    ));
                }
                let session_id = self
                    .session_id
                    .ok_or(SshError::ProtocolError("missing session_id"))?;
                match handle_userauth_request(payload, &session_id, &self.authorized_keys)? {
                    AuthOutcome::PkOk {
                        pubkey_alg,
                        pubkey_blob,
                    } => {
                        let pkt = encode_userauth_pk_ok(&pubkey_alg, &pubkey_blob);
                        self.send_packet(&pkt)?;
                    }
                    AuthOutcome::Success { user } => {
                        self.send_packet(&encode_userauth_success())?;
                        self.auth_phase = AuthPhase::Authenticated { user: user.clone() };
                        self.events.push_back(SshEvent::Authenticated { user });
                    }
                    AuthOutcome::Failure => {
                        self.auth_failures += 1;
                        self.send_packet(&encode_userauth_failure())?;
                        if self.auth_failures >= MAX_AUTH_FAILURES {
                            self.send_disconnect(
                                disconnect::NO_MORE_AUTH_METHODS_AVAILABLE,
                                "too many authentication failures",
                            );
                        }
                    }
                }
                Ok(())
            }
            AuthPhase::Authenticated { .. } => {
                self.dispatch_connection_msg(msg_type, payload, rx_seq_of_pkt)?;
                self.maybe_initiate_rekey()
            }
        }
    }

    fn handle_ecdh_init(&mut self, payload: &[u8]) -> Result<(), SshError> {
        let mut r = SshReader::new(&payload[1..]);
        let q_c_slice = r.read_bytes()?;
        if q_c_slice.len() != 32 {
            return Err(SshError::CryptoError("invalid client X25519 key length"));
        }
        let mut q_c = [0u8; 32];
        q_c.copy_from_slice(q_c_slice);

        let mut eph_secret = self.derive_kex_entropy(b"cairn-ssh-x25519-ephemeral");
        let kex_res = curve25519_key_agreement(eph_secret, &q_c);
        zeroize_bytes(&mut eph_secret);
        let (q_s, mut shared_secret) = kex_res?;

        let prev = core::mem::replace(&mut self.kex_phase, KexPhase::Active);
        let KexPhase::AwaitEcdhInit {
            client_kexinit,
            server_kexinit,
            negotiated,
            ..
        } = prev
        else {
            zeroize_bytes(&mut shared_secret);
            return Err(SshError::ProtocolError("invalid KEX phase"));
        };

        let host_key_blob = self.host_key.public_key_blob();
        let exchange_hash = compute_exchange_hash(
            self.client_version.as_bytes(),
            SSH_VERSION_STRING.as_bytes(),
            &client_kexinit,
            &server_kexinit,
            &host_key_blob,
            &q_c,
            &q_s,
            &shared_secret,
        );

        let session_id = match self.session_id {
            Some(id) => id,
            None => {
                self.session_id = Some(exchange_hash);
                exchange_hash
            }
        };

        let sig_blob = self.host_key.sign_blob(&exchange_hash);

        // Derive new directional ciphers before scrubbing `shared_secret`.
        let (c2s_cipher, s2c_cipher) = derive_cipher_states(
            &shared_secret,
            &exchange_hash,
            &session_id,
            negotiated.cipher_c2s,
            negotiated.cipher_s2c,
        );
        zeroize_bytes(&mut shared_secret);

        // Send SSH_MSG_KEX_ECDH_REPLY (31).
        let mut reply = SshWriter::with_capacity(1 + 4 + host_key_blob.len() + 36 + 4 + sig_blob.len());
        reply.write_u8(msg::KEX_ECDH_REPLY);
        reply.write_bytes(&host_key_blob);
        reply.write_bytes(&q_s);
        reply.write_bytes(&sig_blob);
        self.send_packet(reply.as_slice())?;

        // Send SSH_MSG_NEWKEYS (21) and activate new server->client cipher immediately after.
        self.send_packet(&[msg::NEWKEYS])?;
        self.codec.set_tx_cipher(s2c_cipher);
        if !self.initial_kex_complete && negotiated.strict_kex {
            self.codec.reset_tx_seq();
        }

        self.kex_phase = KexPhase::AwaitClientNewKeys {
            pending_rx_cipher: c2s_cipher,
            negotiated,
        };
        // TX rekey is now complete (NEWKEYS sent + new cipher installed): flush any
        // connection-layer packets deferred during rekeying per RFC 4253 §7.1.
        self.flush_deferred_tx()?;
        Ok(())
    }

    fn dispatch_connection_msg(
        &mut self,
        msg_type: u8,
        payload: &[u8],
        rx_seq: u32,
    ) -> Result<(), SshError> {
        match msg_type {
            msg::GLOBAL_REQUEST => {
                let mut r = SshReader::new(&payload[1..]);
                let req_name = r.read_str()?;
                let want_reply = r.read_bool()?;
                if want_reply {
                    if req_name == "keepalive@openssh.com" {
                        self.send_packet(&[msg::REQUEST_SUCCESS])?;
                    } else {
                        self.send_packet(&[msg::REQUEST_FAILURE])?;
                    }
                }
                Ok(())
            }
            msg::CHANNEL_OPEN..=msg::CHANNEL_FAILURE => {
                let (replies, maybe_ev) = self.channels.handle_message(payload)?;
                for reply in replies {
                    self.send_packet(&reply)?;
                }
                if let Some(ev) = maybe_ev {
                    self.events.push_back(match ev {
                        ChannelEvent::Open { channel_id } => SshEvent::ChannelOpen { channel_id },
                        ChannelEvent::PtyRequest {
                            channel_id,
                            term,
                            cols,
                            rows,
                        } => SshEvent::PtyRequest {
                            channel_id,
                            term,
                            cols,
                            rows,
                        },
                        ChannelEvent::WindowChange {
                            channel_id,
                            cols,
                            rows,
                        } => SshEvent::WindowChange {
                            channel_id,
                            cols,
                            rows,
                        },
                        ChannelEvent::Env {
                            channel_id,
                            name,
                            value,
                        } => SshEvent::Env {
                            channel_id,
                            name,
                            value,
                        },
                        ChannelEvent::Shell { channel_id } => SshEvent::Shell { channel_id },
                        ChannelEvent::Exec {
                            channel_id,
                            command,
                        } => SshEvent::Exec {
                            channel_id,
                            command,
                        },
                        ChannelEvent::Signal { channel_id, signal } => {
                            SshEvent::Signal { channel_id, signal }
                        }
                        ChannelEvent::Data { channel_id, data } => {
                            SshEvent::ChannelData { channel_id, data }
                        }
                        ChannelEvent::ExtendedData {
                            channel_id,
                            data_type,
                            data,
                        } => SshEvent::ChannelExtendedData {
                            channel_id,
                            data_type,
                            data,
                        },
                        ChannelEvent::Eof { channel_id } => SshEvent::ChannelEof { channel_id },
                        ChannelEvent::Close { channel_id } => SshEvent::ChannelClose { channel_id },
                    });
                }
                Ok(())
            }
            _ => {
                let mut w = SshWriter::with_capacity(5);
                w.write_u8(msg::UNIMPLEMENTED);
                w.write_u32(rx_seq);
                self.send_packet(w.as_slice())?;
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::build_publickey_sign_payload;
    use crate::kex::{
        SUPPORTED_COMPRESSION, SUPPORTED_HOST_KEY_ALGS, SUPPORTED_KEX_ALGS, SUPPORTED_MACS,
    };
    use alloc::format;
    use alloc::vec;
    use cairn_crypto::{ed25519_public_key, ed25519_sign, ed25519_verify, x25519, x25519_public_key};

    #[test]
    fn wire_codec_and_mpint_edge_cases() {
        // RFC 4251 §5 mpint vectors:
        // 0 -> 00 00 00 00
        // 0x09a378f9... (MSB 0) -> no leading 0x00
        // 0x80 -> 00 00 00 02 00 80
        // Leading zeros stripped: [0x00, 0x00, 0x80] -> 00 00 00 02 00 80
        let mut w = SshWriter::new();
        w.write_mpint(&[]);
        w.write_mpint(&[0x00, 0x00, 0x00]);
        w.write_mpint(&[0x00, 0x00, 0x80]);
        w.write_mpint(&[0x00, 0x7f, 0x01]);
        w.write_mpint(&[0xff, 0x00]);
        w.write_name_list(&["curve25519-sha256", "ssh-ed25519"]);
        w.write_name_list(&[]);
        w.write_bool(true);
        w.write_bool(false);

        let mut r = SshReader::new(w.as_slice());
        assert_eq!(r.read_mpint_unsigned().unwrap(), &[] as &[u8]);
        assert_eq!(r.read_mpint_unsigned().unwrap(), &[] as &[u8]);
        assert_eq!(r.read_mpint_raw().unwrap(), &[0x00, 0x80]);
        assert_eq!(r.read_mpint_unsigned().unwrap(), &[0x7f, 0x01]);
        assert_eq!(r.read_mpint_raw().unwrap(), &[0x00, 0xff, 0x00]);
        assert_eq!(
            r.read_name_list().unwrap(),
            vec!["curve25519-sha256", "ssh-ed25519"]
        );
        assert!(r.read_name_list().unwrap().is_empty());
        assert!(r.read_bool().unwrap());
        assert!(!r.read_bool().unwrap());
        assert!(r.is_empty());

        // Reject non-minimal mpint encodings (unnecessary leading 0x00).
        let mut bad = SshWriter::new();
        bad.write_bytes(&[0x00, 0x01]);
        assert_eq!(
            SshReader::new(bad.as_slice()).read_mpint_raw(),
            Err(SshError::InvalidEncoding)
        );
    }

    #[test]
    fn base64_and_authorized_keys_parsing() {
        // RFC 4648 §10 test vectors.
        assert_eq!(base64_encode(b"", true), "");
        assert_eq!(base64_encode(b"f", true), "Zg==");
        assert_eq!(base64_encode(b"fo", true), "Zm8=");
        assert_eq!(base64_encode(b"foo", true), "Zm9v");
        assert_eq!(base64_encode(b"foobar", true), "Zm9vYmFy");
        assert_eq!(base64_decode("Zg==").unwrap(), b"f");
        assert_eq!(base64_decode("Zm8").unwrap(), b"fo");
        assert_eq!(base64_decode("Zm9vYmFy").unwrap(), b"foobar");
        assert!(base64_decode("!!!").is_err());

        let seed1 = [0x11u8; 32];
        let seed2 = [0x22u8; 32];
        let pk1 = ed25519_public_key(&seed1);
        let pk2 = ed25519_public_key(&seed2);
        let line1 = AuthorizedKey::new(pk1, "alice@cairn").to_authorized_key_line();
        let line2 = AuthorizedKey::new(pk2, "bob@workstation test").to_authorized_key_line();

        let file = format!(
            "\n# Cairn authorized_keys\n\n  {line1}  \nssh-rsa AAAAB3Nza ignored@rsa\n{line2}\n"
        );
        let parsed = AuthorizedKeys::parse(&file);
        assert_eq!(parsed.len(), 2);
        assert!(parsed.contains(&pk1));
        assert!(parsed.contains(&pk2));
        assert!(!parsed.contains(&[0x33u8; 32]));
        assert_eq!(parsed.iter().next().unwrap().comment, "alice@cairn");
        assert_eq!(
            parsed.iter().nth(1).unwrap().comment,
            "bob@workstation test"
        );
    }

    #[test]
    fn version_banner_parsing() {
        assert_eq!(parse_version_banner(b"SSH-2.0-OpenSSH_10.2").unwrap(), None);
        let (v, n) = parse_version_banner(b"SSH-2.0-OpenSSH_10.2\r\nextra")
            .unwrap()
            .unwrap();
        assert_eq!(v, "SSH-2.0-OpenSSH_10.2");
        assert_eq!(n, 22);
        assert_eq!(
            parse_version_banner(b"SSH-1.5-OldClient\r\n"),
            Err(SshError::UnsupportedVersion)
        );
    }

    /// Minimal RFC 4253/4252/4254/8731 in-memory SSH-2 client used to drive and verify
    /// `SshServer` across both AEAD cipher suites.
    struct TestSshClient {
        codec: PacketCodec,
        rx_buf: Vec<u8>,
        session_id: [u8; 32],
    }

    impl TestSshClient {
        fn handshake(
            server: &mut SshServer,
            cipher_name: &str,
            expected_host_pk: &[u8; 32],
        ) -> Self {
            let client_ver = "SSH-2.0-CairnTestClient_1.0";
            let mut client_codec = PacketCodec::new(0xCAFE_BABE_1234_5678);

            // 1. Read server banner + KEXINIT.
            let mut srv_out = server.take_outbound();
            let (srv_ver, banner_len) = parse_version_banner(&srv_out)
                .unwrap()
                .expect("server banner");
            assert_eq!(srv_ver, SSH_VERSION_STRING);
            srv_out.drain(..banner_len);

            let (srv_kexinit, consumed) = client_codec
                .try_decode_packet(&srv_out)
                .unwrap()
                .expect("server KEXINIT");
            srv_out.drain(..consumed);
            assert_eq!(srv_kexinit[0], msg::KEXINIT);

            // 2. Build & send client banner + client KEXINIT pinned to `cipher_name`.
            let mut c_kexinit = SshWriter::new();
            c_kexinit.write_u8(msg::KEXINIT);
            c_kexinit.write_raw(&[0x42u8; 16]);
            c_kexinit.write_name_list(SUPPORTED_KEX_ALGS);
            c_kexinit.write_name_list(SUPPORTED_HOST_KEY_ALGS);
            c_kexinit.write_name_list(&[cipher_name]);
            c_kexinit.write_name_list(&[cipher_name]);
            c_kexinit.write_name_list(SUPPORTED_MACS);
            c_kexinit.write_name_list(SUPPORTED_MACS);
            c_kexinit.write_name_list(SUPPORTED_COMPRESSION);
            c_kexinit.write_name_list(SUPPORTED_COMPRESSION);
            c_kexinit.write_name_list(&[]);
            c_kexinit.write_name_list(&[]);
            c_kexinit.write_bool(false);
            c_kexinit.write_u32(0);
            let client_kexinit_payload = c_kexinit.into_vec();

            let mut to_server = Vec::new();
            to_server.extend_from_slice(client_ver.as_bytes());
            to_server.extend_from_slice(b"\r\n");
            client_codec
                .encode_packet(&client_kexinit_payload, &mut to_server)
                .unwrap();

            // 3. Send SSH_MSG_KEX_ECDH_INIT with ephemeral X25519 key.
            let c_eph_sk = [0x5Au8; 32];
            let q_c = x25519_public_key(c_eph_sk);
            let mut ecdh_init = SshWriter::new();
            ecdh_init.write_u8(msg::KEX_ECDH_INIT);
            ecdh_init.write_bytes(&q_c);
            client_codec
                .encode_packet(ecdh_init.as_slice(), &mut to_server)
                .unwrap();

            server.feed(&to_server).expect("server accepts KEX");

            // 4. Receive SSH_MSG_KEX_ECDH_REPLY + SSH_MSG_NEWKEYS.
            srv_out.extend_from_slice(&server.take_outbound());
            let (ecdh_reply, n1) = client_codec
                .try_decode_packet(&srv_out)
                .unwrap()
                .expect("ECDH reply");
            srv_out.drain(..n1);
            assert_eq!(ecdh_reply[0], msg::KEX_ECDH_REPLY);

            let mut r = SshReader::new(&ecdh_reply[1..]);
            let k_s = r.read_bytes().unwrap();
            let q_s_slice = r.read_bytes().unwrap();
            let sig_blob = r.read_bytes().unwrap();
            assert_eq!(decode_ed25519_pubkey_blob(k_s).unwrap(), *expected_host_pk);
            let mut q_s = [0u8; 32];
            q_s.copy_from_slice(q_s_slice);

            let shared = x25519(c_eph_sk, q_s);
            let h = compute_exchange_hash(
                client_ver.as_bytes(),
                srv_ver.as_bytes(),
                &client_kexinit_payload,
                &srv_kexinit,
                k_s,
                &q_c,
                &q_s,
                &shared,
            );
            let sig = decode_ed25519_sig_blob(sig_blob).unwrap();
            assert!(
                ed25519_verify(expected_host_pk, &h, &sig),
                "host signature over exchange hash H must verify"
            );

            let (newkeys_pkt, n2) = client_codec
                .try_decode_packet(&srv_out)
                .unwrap()
                .expect("server NEWKEYS");
            srv_out.drain(..n2);
            assert_eq!(newkeys_pkt, vec![msg::NEWKEYS]);

            // 5. Activate keys on client and send client NEWKEYS.
            let alg = CipherAlgorithm::from_name(cipher_name).unwrap();
            let (c2s, s2c) = derive_cipher_states(&shared, &h, &h, alg, alg);
            let mut nk_wire = Vec::new();
            client_codec
                .encode_packet(&[msg::NEWKEYS], &mut nk_wire)
                .unwrap();
            client_codec.set_tx_cipher(c2s);
            client_codec.set_rx_cipher(s2c);
            server.feed(&nk_wire).expect("server accepts NEWKEYS");

            assert_eq!(server.negotiated_ciphers(), Some((alg, alg)));

            Self {
                codec: client_codec,
                rx_buf: srv_out,
                session_id: h,
            }
        }

        fn send(&mut self, server: &mut SshServer, payload: &[u8]) {
            let mut wire = Vec::new();
            self.codec.encode_packet(payload, &mut wire).unwrap();
            server.feed(&wire).expect("server processes encrypted pkt");
        }

        fn recv(&mut self, server: &mut SshServer) -> Vec<u8> {
            self.rx_buf.extend_from_slice(&server.take_outbound());
            let (pkt, n) = self
                .codec
                .try_decode_packet(&self.rx_buf)
                .expect("decrypt server packet")
                .expect("complete server packet");
            self.rx_buf.drain(..n);
            pkt
        }
    }

    fn run_full_encrypted_session_test(cipher_name: &str) {
        let host_key = HostKey::from_seed([0xA1u8; 32]);
        let client_seed = [0xB2u8; 32];
        let client_pk = ed25519_public_key(&client_seed);
        let wrong_seed = [0xC3u8; 32];
        let wrong_pk = ed25519_public_key(&wrong_seed);

        let auth_text = AuthorizedKey::new(client_pk, "tester@cairn").to_authorized_key_line();
        let authorized = AuthorizedKeys::parse(&auth_text);

        let mut entropy = [0u8; 64];
        for (i, b) in entropy.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(3);
        }

        let mut server = SshServer::new(host_key.clone(), authorized, entropy);
        let mut client = TestSshClient::handshake(&mut server, cipher_name, host_key.public_key());

        // 1. Request ssh-userauth service.
        let mut sr = SshWriter::new();
        sr.write_u8(msg::SERVICE_REQUEST);
        sr.write_str("ssh-userauth");
        client.send(&mut server, sr.as_slice());
        let accept = client.recv(&mut server);
        assert_eq!(accept[0], msg::SERVICE_ACCEPT);

        // 2. Reject `none` and `password` authentication methods.
        let mut none_req = SshWriter::new();
        none_req.write_u8(msg::USERAUTH_REQUEST);
        none_req.write_str("root");
        none_req.write_str("ssh-connection");
        none_req.write_str("none");
        client.send(&mut server, none_req.as_slice());
        let fail = client.recv(&mut server);
        assert_eq!(fail[0], msg::USERAUTH_FAILURE);

        let mut pw_req = SshWriter::new();
        pw_req.write_u8(msg::USERAUTH_REQUEST);
        pw_req.write_str("root");
        pw_req.write_str("ssh-connection");
        pw_req.write_str("password");
        pw_req.write_bool(false);
        pw_req.write_str("hunter2");
        client.send(&mut server, pw_req.as_slice());
        assert_eq!(client.recv(&mut server)[0], msg::USERAUTH_FAILURE);

        // 3. Reject unauthorized key probe.
        let wrong_blob = encode_ed25519_pubkey_blob(&wrong_pk);
        let mut bad_key_req = SshWriter::new();
        bad_key_req.write_u8(msg::USERAUTH_REQUEST);
        bad_key_req.write_str("cairn");
        bad_key_req.write_str("ssh-connection");
        bad_key_req.write_str("publickey");
        bad_key_req.write_bool(false);
        bad_key_req.write_str("ssh-ed25519");
        bad_key_req.write_bytes(&wrong_blob);
        client.send(&mut server, bad_key_req.as_slice());
        assert_eq!(client.recv(&mut server)[0], msg::USERAUTH_FAILURE);

        // 4. Valid key probe -> USERAUTH_PK_OK.
        let pub_blob = encode_ed25519_pubkey_blob(&client_pk);
        let mut probe = SshWriter::new();
        probe.write_u8(msg::USERAUTH_REQUEST);
        probe.write_str("cairn");
        probe.write_str("ssh-connection");
        probe.write_str("publickey");
        probe.write_bool(false);
        probe.write_str("ssh-ed25519");
        probe.write_bytes(&pub_blob);
        client.send(&mut server, probe.as_slice());
        assert_eq!(client.recv(&mut server)[0], msg::USERAUTH_PK_OK);

        // 5. Tampered signature -> USERAUTH_FAILURE.
        let sign_payload = build_publickey_sign_payload(
            &client.session_id,
            "cairn",
            "ssh-connection",
            "ssh-ed25519",
            &pub_blob,
        );
        let mut bad_sig = ed25519_sign(&client_seed, &sign_payload);
        bad_sig[0] ^= 0xFF;
        let mut bad_signed = SshWriter::new();
        bad_signed.write_u8(msg::USERAUTH_REQUEST);
        bad_signed.write_str("cairn");
        bad_signed.write_str("ssh-connection");
        bad_signed.write_str("publickey");
        bad_signed.write_bool(true);
        bad_signed.write_str("ssh-ed25519");
        bad_signed.write_bytes(&pub_blob);
        bad_signed.write_bytes(&encode_ed25519_sig_blob(&bad_sig));
        client.send(&mut server, bad_signed.as_slice());
        assert_eq!(client.recv(&mut server)[0], msg::USERAUTH_FAILURE);

        // 6. Valid signed publickey -> USERAUTH_SUCCESS.
        let good_sig = ed25519_sign(&client_seed, &sign_payload);
        let mut good_signed = SshWriter::new();
        good_signed.write_u8(msg::USERAUTH_REQUEST);
        good_signed.write_str("cairn");
        good_signed.write_str("ssh-connection");
        good_signed.write_str("publickey");
        good_signed.write_bool(true);
        good_signed.write_str("ssh-ed25519");
        good_signed.write_bytes(&pub_blob);
        good_signed.write_bytes(&encode_ed25519_sig_blob(&good_sig));
        client.send(&mut server, good_signed.as_slice());
        assert_eq!(client.recv(&mut server), vec![msg::USERAUTH_SUCCESS]);
        assert_eq!(
            server.poll_event(),
            Some(SshEvent::Authenticated {
                user: String::from("cairn")
            })
        );

        // 7. Open session channel + exec request + data + exit-status + EOF + CLOSE.
        let mut open = SshWriter::new();
        open.write_u8(msg::CHANNEL_OPEN);
        open.write_str("session");
        open.write_u32(7); // client channel id
        open.write_u32(65536);
        open.write_u32(32768);
        client.send(&mut server, open.as_slice());

        let confirm = client.recv(&mut server);
        assert_eq!(confirm[0], msg::CHANNEL_OPEN_CONFIRMATION);
        let mut cr = SshReader::new(&confirm[1..]);
        assert_eq!(cr.read_u32().unwrap(), 7);
        let srv_ch = cr.read_u32().unwrap();
        assert_eq!(
            server.poll_event(),
            Some(SshEvent::ChannelOpen { channel_id: srv_ch })
        );

        let mut exec_req = SshWriter::new();
        exec_req.write_u8(msg::CHANNEL_REQUEST);
        exec_req.write_u32(srv_ch);
        exec_req.write_str("exec");
        exec_req.write_bool(true);
        exec_req.write_str("uname -a");
        client.send(&mut server, exec_req.as_slice());
        assert_eq!(client.recv(&mut server)[0], msg::CHANNEL_SUCCESS);
        assert_eq!(
            server.poll_event(),
            Some(SshEvent::Exec {
                channel_id: srv_ch,
                command: String::from("uname -a"),
            })
        );

        server
            .send_channel_data(srv_ch, b"Cairn OS aarch64\n")
            .unwrap();
        server.send_exit_status(srv_ch, 0).unwrap();
        server.send_channel_eof(srv_ch).unwrap();
        server.send_channel_close(srv_ch).unwrap();

        let data_pkt = client.recv(&mut server);
        assert_eq!(data_pkt[0], msg::CHANNEL_DATA);
        let mut dr = SshReader::new(&data_pkt[1..]);
        assert_eq!(dr.read_u32().unwrap(), 7);
        assert_eq!(dr.read_bytes().unwrap(), b"Cairn OS aarch64\n");

        let exit_pkt = client.recv(&mut server);
        assert_eq!(exit_pkt[0], msg::CHANNEL_REQUEST);
        let mut er = SshReader::new(&exit_pkt[1..]);
        assert_eq!(er.read_u32().unwrap(), 7);
        assert_eq!(er.read_str().unwrap(), "exit-status");
        assert!(!er.read_bool().unwrap());
        assert_eq!(er.read_u32().unwrap(), 0);

        assert_eq!(client.recv(&mut server)[0], msg::CHANNEL_EOF);
        assert_eq!(client.recv(&mut server)[0], msg::CHANNEL_CLOSE);

        // 8. Second channel: PTY + interactive shell + bidirectional ChannelData.
        let mut open2 = SshWriter::new();
        open2.write_u8(msg::CHANNEL_OPEN);
        open2.write_str("session");
        open2.write_u32(8);
        open2.write_u32(65536);
        open2.write_u32(32768);
        client.send(&mut server, open2.as_slice());
        let confirm2 = client.recv(&mut server);
        let mut cr2 = SshReader::new(&confirm2[1..]);
        assert_eq!(cr2.read_u32().unwrap(), 8);
        let srv_ch2 = cr2.read_u32().unwrap();
        assert_eq!(
            server.poll_event(),
            Some(SshEvent::ChannelOpen {
                channel_id: srv_ch2
            })
        );

        let mut pty = SshWriter::new();
        pty.write_u8(msg::CHANNEL_REQUEST);
        pty.write_u32(srv_ch2);
        pty.write_str("pty-req");
        pty.write_bool(true);
        pty.write_str("xterm-256color");
        pty.write_u32(80);
        pty.write_u32(24);
        pty.write_u32(0);
        pty.write_u32(0);
        pty.write_bytes(&[]);
        client.send(&mut server, pty.as_slice());
        assert_eq!(client.recv(&mut server)[0], msg::CHANNEL_SUCCESS);
        assert_eq!(
            server.poll_event(),
            Some(SshEvent::PtyRequest {
                channel_id: srv_ch2,
                term: String::from("xterm-256color"),
                cols: 80,
                rows: 24,
            })
        );

        let mut sh = SshWriter::new();
        sh.write_u8(msg::CHANNEL_REQUEST);
        sh.write_u32(srv_ch2);
        sh.write_str("shell");
        sh.write_bool(true);
        client.send(&mut server, sh.as_slice());
        assert_eq!(client.recv(&mut server)[0], msg::CHANNEL_SUCCESS);
        assert_eq!(
            server.poll_event(),
            Some(SshEvent::Shell {
                channel_id: srv_ch2
            })
        );

        let mut stdin_pkt = SshWriter::new();
        stdin_pkt.write_u8(msg::CHANNEL_DATA);
        stdin_pkt.write_u32(srv_ch2);
        stdin_pkt.write_bytes(b"echo hi\r");
        client.send(&mut server, stdin_pkt.as_slice());
        assert_eq!(
            server.poll_event(),
            Some(SshEvent::ChannelData {
                channel_id: srv_ch2,
                data: b"echo hi\r".to_vec(),
            })
        );
    }

    #[test]
    fn full_ssh_session_chacha20_poly1305() {
        run_full_encrypted_session_test("chacha20-poly1305@openssh.com");
    }

    #[test]
    fn full_ssh_session_aes256_gcm() {
        run_full_encrypted_session_test("aes256-gcm@openssh.com");
    }

    #[test]
    fn aead_tampered_mac_rejected_both_ciphers() {
        for cipher_name in ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"] {
            let host_key = HostKey::from_seed([0xA1u8; 32]);
            let mut server = SshServer::new(host_key.clone(), AuthorizedKeys::new(), [0x55u8; 64]);
            let mut client =
                TestSshClient::handshake(&mut server, cipher_name, host_key.public_key());

            let mut sr = SshWriter::new();
            sr.write_u8(msg::SERVICE_REQUEST);
            sr.write_str("ssh-userauth");
            let mut wire = Vec::new();
            client.codec.encode_packet(sr.as_slice(), &mut wire).unwrap();

            // Tamper the final byte of the Poly1305 / GCM authentication tag.
            let last = wire.len() - 1;
            wire[last] ^= 0x01;
            assert_eq!(server.feed(&wire), Err(SshError::BadMac));
            assert!(server.is_closed());
        }
    }

    #[test]
    fn channel_window_flow_control_and_adjust() {
        let host_key = HostKey::from_seed([0xA1u8; 32]);
        let client_seed = [0xB2u8; 32];
        let client_pk = ed25519_public_key(&client_seed);
        let authorized = AuthorizedKeys::from_keys(vec![AuthorizedKey::new(client_pk, "win")]);

        let mut server = SshServer::new(host_key.clone(), authorized, [0x99u8; 64]);
        let mut client = TestSshClient::handshake(
            &mut server,
            "chacha20-poly1305@openssh.com",
            host_key.public_key(),
        );

        // Authenticate.
        let mut sr = SshWriter::new();
        sr.write_u8(msg::SERVICE_REQUEST);
        sr.write_str("ssh-userauth");
        client.send(&mut server, sr.as_slice());
        assert_eq!(client.recv(&mut server)[0], msg::SERVICE_ACCEPT);

        let pub_blob = encode_ed25519_pubkey_blob(&client_pk);
        let sign_payload = build_publickey_sign_payload(
            &client.session_id,
            "cairn",
            "ssh-connection",
            "ssh-ed25519",
            &pub_blob,
        );
        let sig = ed25519_sign(&client_seed, &sign_payload);
        let mut auth_req = SshWriter::new();
        auth_req.write_u8(msg::USERAUTH_REQUEST);
        auth_req.write_str("cairn");
        auth_req.write_str("ssh-connection");
        auth_req.write_str("publickey");
        auth_req.write_bool(true);
        auth_req.write_str("ssh-ed25519");
        auth_req.write_bytes(&pub_blob);
        auth_req.write_bytes(&encode_ed25519_sig_blob(&sig));
        client.send(&mut server, auth_req.as_slice());
        assert_eq!(client.recv(&mut server), vec![msg::USERAUTH_SUCCESS]);
        let _ = server.poll_event();

        // Open channel with a tiny 16-byte initial client window.
        let mut open = SshWriter::new();
        open.write_u8(msg::CHANNEL_OPEN);
        open.write_str("session");
        open.write_u32(3);
        open.write_u32(16);
        open.write_u32(32768);
        client.send(&mut server, open.as_slice());
        let confirm = client.recv(&mut server);
        let mut cr = SshReader::new(&confirm[1..]);
        assert_eq!(cr.read_u32().unwrap(), 3);
        let srv_ch = cr.read_u32().unwrap();

        // Queue 40 bytes + exit-status + EOF: only first 16 bytes can be emitted immediately.
        let payload = b"0123456789abcdefGHIJKLMNOPQRSTUVWXYZ0123";
        server.send_channel_data(srv_ch, payload).unwrap();
        server.send_exit_status(srv_ch, 0).unwrap();
        server.send_channel_eof(srv_ch).unwrap();

        let p1 = client.recv(&mut server);
        assert_eq!(p1[0], msg::CHANNEL_DATA);
        let mut dr1 = SshReader::new(&p1[1..]);
        assert_eq!(dr1.read_u32().unwrap(), 3);
        assert_eq!(dr1.read_bytes().unwrap(), &payload[..16]);
        assert!(!server.has_outbound());

        // Client enlarges window by 64 bytes -> remaining 24 bytes + exit-status + EOF flush.
        let mut adj = SshWriter::new();
        adj.write_u8(msg::CHANNEL_WINDOW_ADJUST);
        adj.write_u32(srv_ch);
        adj.write_u32(64);
        client.send(&mut server, adj.as_slice());

        let p2 = client.recv(&mut server);
        assert_eq!(p2[0], msg::CHANNEL_DATA);
        let mut dr2 = SshReader::new(&p2[1..]);
        assert_eq!(dr2.read_u32().unwrap(), 3);
        assert_eq!(dr2.read_bytes().unwrap(), &payload[16..]);
        assert_eq!(client.recv(&mut server)[0], msg::CHANNEL_REQUEST);
        assert_eq!(client.recv(&mut server)[0], msg::CHANNEL_EOF);
    }

    #[test]
    fn real_openssh_client_interop_both_ciphers() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::process::Command;

        // Skip gracefully if host does not have `ssh` or `ssh-keygen`.
        if Command::new("ssh").arg("-V").output().is_err()
            || Command::new("ssh-keygen").arg("-?").output().is_err()
        {
            return;
        }

        let tmp = std::env::temp_dir().join(format!(
            "cairn-ssh-interop-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let key_path = tmp.join("id_ed25519");

        let status = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key_path)
            .status()
            .expect("run ssh-keygen");
        assert!(status.success(), "ssh-keygen failed");

        let pub_path = key_path.with_extension("pub");
        let pub_text = std::fs::read_to_string(&pub_path).unwrap();
        let authorized = AuthorizedKeys::parse(&pub_text);
        assert_eq!(authorized.len(), 1);

        // Verify SHA256 fingerprint matches OpenSSH `ssh-keygen -lf` byte-for-byte.
        let fp_out = Command::new("ssh-keygen")
            .args(["-lf"])
            .arg(&pub_path)
            .output()
            .expect("ssh-keygen -lf");
        assert!(fp_out.status.success());
        let fp_stdout = String::from_utf8_lossy(&fp_out.stdout);
        let expected_fp = ed25519_fingerprint_sha256(&authorized.iter().next().unwrap().public_key);
        assert!(
            fp_stdout.contains(&expected_fp),
            "fingerprint mismatch: cairn={expected_fp}, ssh-keygen={fp_stdout}"
        );

        let host_key = HostKey::from_seed([0x77u8; 32]);

        for cipher in ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let hk = host_key.clone();
            let ak = authorized.clone();

            let srv_thread = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut entropy = [0x3Cu8; 64];
                entropy[0] = port as u8;
                let mut srv = SshServer::new(hk, ak, entropy);

                let out = srv.take_outbound();
                stream.write_all(&out).unwrap();
                let mut buf = [0u8; 4096];
                let mut exec_seen = false;

                while !srv.is_closed() {
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    srv.feed(&buf[..n]).expect("server feed");
                    while let Some(ev) = srv.poll_event() {
                        if let SshEvent::Exec {
                            channel_id,
                            command,
                        } = ev
                        {
                            exec_seen = true;
                            let reply = format!("cairn-ok:{command}\n");
                            srv.send_channel_data(channel_id, reply.as_bytes()).unwrap();
                            srv.send_exit_status(channel_id, 0).unwrap();
                            srv.send_channel_eof(channel_id).unwrap();
                            srv.send_channel_close(channel_id).unwrap();
                        }
                    }
                    let out = srv.take_outbound();
                    if !out.is_empty() {
                        stream.write_all(&out).unwrap();
                    }
                }
                exec_seen
            });

            let output = Command::new("ssh")
                .args([
                    "-o",
                    "StrictHostKeyChecking=no",
                    "-o",
                    "UserKnownHostsFile=/dev/null",
                    "-o",
                    "IdentitiesOnly=yes",
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "ConnectTimeout=5",
                    "-c",
                    cipher,
                    "-i",
                ])
                .arg(&key_path)
                .args(["-p", &format!("{port}"), "cairn@127.0.0.1", "hello world"])
                .output()
                .expect("run host ssh");

            let exec_seen = srv_thread.join().expect("server thread panicked");
            assert!(
                output.status.success(),
                "OpenSSH failed with cipher {cipher}: stderr={}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(exec_seen, "server did not receive exec request");
            assert_eq!(
                String::from_utf8_lossy(&output.stdout),
                "cairn-ok:hello world\n"
            );
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
