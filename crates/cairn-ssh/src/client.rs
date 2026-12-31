//! `#![no_std]` sans-I/O SSH-2 client state machine (RFC 4251–4254, RFC 8709, RFC 8731).
//!
//! Mirrors [`crate::SshServer`] symmetrically:
//! - Version banner exchange (`SSH-2.0-CairnSSH_0.1`, skipping optional RFC 4253 §4.2 pre-banner lines).
//! - `SSH_MSG_KEXINIT` algorithm negotiation (`curve25519-sha256` / `curve25519-sha256@libssh.org`,
//!   `ssh-ed25519`, `chacha20-poly1305@openssh.com` / `aes256-gcm@openssh.com`).
//! - Ephemeral X25519 `SSH_MSG_KEX_ECDH_INIT` / `SSH_MSG_KEX_ECDH_REPLY` with Ed25519 host key
//!   signature verification over exchange hash `H` and fail-closed [`HostKeyPolicy`] enforcement.
//! - `SSH_MSG_NEWKEYS` key activation (client transmits with `C2S` and receives with `S2C`).
//! - `ssh-userauth` (`publickey` with RFC 4252 §7 Ed25519 signature over `session_id`, or `none`).
//! - RFC 4254 `session` channels: `pty-req`, `window-change`, `env`, `shell`, `exec`, `signal`,
//!   bidirectional `CHANNEL_DATA` with window flow control, `exit-status` / `exit-signal`,
//!   `CHANNEL_EOF`, `CHANNEL_CLOSE`, and clean `SSH_MSG_DISCONNECT`.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use cairn_crypto::{Sha256, ct_eq, ed25519_verify, zeroize_bytes};

use crate::auth::build_publickey_sign_payload;
use crate::channel::{CHANNEL_MAX_PACKET_SIZE, INITIAL_WINDOW_SIZE};
use crate::kex::{
    CipherAlgorithm, HostKey, KexInit, NegotiatedAlgorithms, build_initial_client_kexinit,
    build_kexinit, compute_exchange_hash, curve25519_key_agreement, derive_cipher_states,
    negotiate_client_algorithms,
};
use crate::transport::{CipherState, PacketCodec};
use crate::wire::{
    SSH_VERSION_STRING, SshError, SshReader, SshWriter, decode_ed25519_pubkey_blob,
    decode_ed25519_sig_blob, disconnect, msg, parse_server_version_banner,
};

/// Maximum buffered unread input bytes per connection (512 KiB).
const MAX_RX_BUFFER: usize = 512 * 1024;

/// Threshold below which the client automatically refills the server's send window.
const WINDOW_REFILL_THRESHOLD: u32 = INITIAL_WINDOW_SIZE / 2;

/// Host key verification policy enforced before completing key exchange.
///
/// Always fails closed unless explicitly accepted by policy; cryptographically invalid
/// server Ed25519 signatures over exchange hash `H` are **always** rejected regardless of policy.
pub enum HostKeyPolicy {
    /// Accept only this exact 32-byte Ed25519 server host public key (constant-time comparison).
    Pinned([u8; 32]),
    /// Trust-on-first-use / known-hosts verification callback invoked with the server's
    /// 32-byte Ed25519 public key. Return `true` to accept or `false` to reject.
    TofuCallback(Box<dyn FnMut(&[u8; 32]) -> bool + Send>),
    /// Insecure opt-out (`ssh -k`): accept any server host key whose signature over `H` is valid.
    AcceptAnyInsecure,
}

impl fmt::Debug for HostKeyPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pinned(pk) => f.debug_tuple("Pinned").field(pk).finish(),
            Self::TofuCallback(_) => f.write_str("TofuCallback(<fn>)"),
            Self::AcceptAnyInsecure => f.write_str("AcceptAnyInsecure"),
        }
    }
}

/// Client authentication credentials for `ssh-userauth` (RFC 4252).
#[derive(Clone)]
pub enum ClientAuth {
    /// Authenticate via `"publickey"` (`ssh-ed25519`) signed over `session_id`.
    PublicKey(HostKey),
    /// Authenticate via `"none"` (no credentials).
    None,
}

impl ClientAuth {
    /// Creates a [`ClientAuth::PublicKey`] credential from a 32-byte Ed25519 secret seed.
    pub fn from_ed25519_seed(seed: [u8; 32]) -> Self {
        Self::PublicKey(HostKey::from_seed(seed))
    }
}

/// Configuration for an [`SshClient`] session.
pub struct SshClientConfig {
    pub username: String,
    pub auth: ClientAuth,
    pub host_key_policy: HostKeyPolicy,
    /// Ordered cipher preferences advertised in `SSH_MSG_KEXINIT`.
    /// Defaults to `[ChaCha20Poly1305, Aes256Gcm]`.
    pub preferred_ciphers: Vec<CipherAlgorithm>,
}

impl SshClientConfig {
    /// Creates a client config with default cipher preference (`chacha20-poly1305`, `aes256-gcm`).
    pub fn new(
        username: impl Into<String>,
        auth: ClientAuth,
        host_key_policy: HostKeyPolicy,
    ) -> Self {
        Self {
            username: username.into(),
            auth,
            host_key_policy,
            preferred_ciphers: vec![
                CipherAlgorithm::ChaCha20Poly1305,
                CipherAlgorithm::Aes256Gcm,
            ],
        }
    }

    /// Overrides the ordered cipher preference list advertised during `SSH_MSG_KEXINIT`.
    pub fn with_ciphers(mut self, ciphers: Vec<CipherAlgorithm>) -> Self {
        self.preferred_ciphers = ciphers;
        self
    }
}

/// High-level events emitted by [`SshClient::poll_event`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SshClientEvent {
    /// Key exchange completed and server host key satisfied [`HostKeyPolicy`].
    KexComplete {
        server_host_key: [u8; 32],
        cipher_c2s: CipherAlgorithm,
        cipher_s2c: CipherAlgorithm,
    },
    /// Optional server authentication banner (`SSH_MSG_USERAUTH_BANNER`).
    UserAuthBanner { message: String },
    /// Server accepted authentication (`SSH_MSG_USERAUTH_SUCCESS`).
    Authenticated,
    /// Server confirmed our `SSH_MSG_CHANNEL_OPEN("session")`.
    ChannelOpened { channel_id: u32 },
    /// Server rejected our `SSH_MSG_CHANNEL_OPEN`.
    ChannelOpenFailed {
        channel_id: u32,
        reason_code: u32,
        description: String,
    },
    /// Server replied `SSH_MSG_CHANNEL_SUCCESS` to a channel request.
    ChannelSuccess { channel_id: u32 },
    /// Server replied `SSH_MSG_CHANNEL_FAILURE` to a channel request.
    ChannelFailure { channel_id: u32 },
    /// Server sent stdout bytes on `channel_id`.
    ChannelData { channel_id: u32, data: Vec<u8> },
    /// Server sent extended data (e.g. `SSH_EXTENDED_DATA_STDERR`) on `channel_id`.
    ChannelExtendedData {
        channel_id: u32,
        data_type: u32,
        data: Vec<u8>,
    },
    /// Server delivered remote command `exit-status` on `channel_id`.
    ExitStatus { channel_id: u32, exit_code: u32 },
    /// Server delivered remote command `exit-signal` on `channel_id`.
    ExitSignal {
        channel_id: u32,
        signal: String,
        error_message: String,
    },
    /// Server sent `SSH_MSG_CHANNEL_EOF` on `channel_id`.
    ChannelEof { channel_id: u32 },
    /// Server sent `SSH_MSG_CHANNEL_CLOSE` on `channel_id`.
    ChannelClose { channel_id: u32 },
    /// Server sent `SSH_MSG_DISCONNECT`.
    Disconnected {
        reason_code: u32,
        description: String,
    },
}

struct ZeroizeKey32([u8; 32]);

impl Drop for ZeroizeKey32 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

enum ClientKexPhase {
    AwaitBanner,
    AwaitServerKexInit,
    AwaitEcdhReply {
        client_kexinit: Vec<u8>,
        server_kexinit: Vec<u8>,
        eph_secret: ZeroizeKey32,
        q_c: [u8; 32],
        negotiated: NegotiatedAlgorithms,
        skip_next_kex_pkt: bool,
    },
    AwaitServerNewKeys {
        pending_rx_cipher: CipherState,
        negotiated: NegotiatedAlgorithms,
        host_pk: [u8; 32],
    },
    Active,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClientAuthPhase {
    Idle,
    AwaitServiceAccept,
    AwaitAuthResult,
    Authenticated,
}

#[derive(Clone, Debug)]
struct PendingTxChunk {
    data: Vec<u8>,
    offset: usize,
}

#[derive(Clone, Debug)]
struct ClientChannel {
    remote_id: Option<u32>,
    local_window: u32,
    remote_window: u32,
    remote_max_packet: u32,
    eof_sent: bool,
    eof_received: bool,
    close_sent: bool,
    close_received: bool,
    pending_tx: VecDeque<PendingTxChunk>,
    pending_eof: bool,
    pending_close: bool,
}

/// Pure `#![no_std]` sans-I/O SSH-2 client connection state machine.
///
/// Mirror of [`crate::SshServer`]:
/// 1. Construct with [`SshClient::new`], then immediately send [`SshClient::take_outbound`] over TCP.
/// 2. Feed incoming TCP bytes into [`SshClient::feed`].
/// 3. Drain [`SshClientEvent`]s via [`SshClient::poll_event`] and transmit [`SshClient::take_outbound`].
/// 4. Once [`SshClientEvent::Authenticated`] arrives, open a session with [`SshClient::open_session`],
///    optionally call [`SshClient::request_pty`], then [`SshClient::request_exec`] or
///    [`SshClient::request_shell`], exchange data with [`SshClient::send_channel_data`], and
///    finish cleanly with [`SshClient::send_channel_eof`] / [`SshClient::send_channel_close`] /
///    [`SshClient::disconnect`].
pub struct SshClient {
    config: SshClientConfig,
    codec: PacketCodec,
    entropy_seed: [u8; 32],
    kex_counter: u64,

    server_version: String,
    server_host_key: Option<[u8; 32]>,
    session_id: Option<[u8; 32]>,
    negotiated_ciphers: Option<(CipherAlgorithm, CipherAlgorithm)>,
    saved_client_kexinit: Option<Vec<u8>>,
    pending_rekey_kexinit: Option<Vec<u8>>,
    initial_kex_complete: bool,

    kex_phase: ClientKexPhase,
    auth_phase: ClientAuthPhase,
    closed: bool,
    last_exit_status: Option<u32>,

    next_channel_id: u32,
    channels: BTreeMap<u32, ClientChannel>,

    rx_buf: Vec<u8>,
    rx_pos: usize,
    tx_buf: Vec<u8>,
    deferred_tx: Vec<Vec<u8>>,
    events: VecDeque<SshClientEvent>,
}

impl Drop for SshClient {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.entropy_seed);
    }
}

impl SshClient {
    /// Creates a new SSH-2 client session, immediately queuing the `SSH-2.0-CairnSSH_0.1\r\n`
    /// banner and initial `SSH_MSG_KEXINIT` packet into the outbound buffer.
    ///
    /// `entropy` MUST be 64 fresh cryptographically strong random bytes per connection.
    pub fn new(config: SshClientConfig, mut entropy: [u8; 64]) -> Self {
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
        tx_buf.extend_from_slice(SSH_VERSION_STRING.as_bytes());
        tx_buf.extend_from_slice(b"\r\n");

        let cipher_names = Self::cipher_names_for(&config.preferred_ciphers);
        let mut codec = PacketCodec::new(pad_seed);
        let client_kexinit = build_initial_client_kexinit(cookie, &cipher_names);
        let _ = codec.encode_packet(&client_kexinit, &mut tx_buf);

        Self {
            config,
            codec,
            entropy_seed,
            kex_counter: 0,
            server_version: String::new(),
            server_host_key: None,
            session_id: None,
            negotiated_ciphers: None,
            saved_client_kexinit: Some(client_kexinit),
            pending_rekey_kexinit: None,
            initial_kex_complete: false,
            kex_phase: ClientKexPhase::AwaitBanner,
            auth_phase: ClientAuthPhase::Idle,
            closed: false,
            last_exit_status: None,
            next_channel_id: 0,
            channels: BTreeMap::new(),
            rx_buf: Vec::with_capacity(4096),
            rx_pos: 0,
            tx_buf,
            deferred_tx: Vec::new(),
            events: VecDeque::new(),
        }
    }

    fn cipher_names_for(prefs: &[CipherAlgorithm]) -> Vec<&'static str> {
        prefs.iter().map(|c| c.as_str()).collect()
    }

    /// Returns `true` if the session has been closed or disconnected.
    #[inline]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// Returns `true` once `ssh-userauth` has succeeded.
    #[inline]
    pub fn is_authenticated(&self) -> bool {
        self.auth_phase == ClientAuthPhase::Authenticated
    }

    /// Returns the server's SSH protocol version banner (available after banner exchange).
    #[inline]
    pub fn server_version(&self) -> &str {
        &self.server_version
    }

    /// Returns the verified 32-byte Ed25519 host public key of the server after KEX.
    #[inline]
    pub const fn server_host_key(&self) -> Option<[u8; 32]> {
        self.server_host_key
    }

    /// Returns the active negotiated `(client->server, server->client)` ciphers after KEX.
    #[inline]
    pub const fn negotiated_ciphers(&self) -> Option<(CipherAlgorithm, CipherAlgorithm)> {
        self.negotiated_ciphers
    }

    /// Returns the last `exit-status` code received from the server, if any.
    #[inline]
    pub const fn last_exit_status(&self) -> Option<u32> {
        self.last_exit_status
    }

    /// Returns `true` when there are bytes queued to transmit to the server.
    #[inline]
    pub fn has_outbound(&self) -> bool {
        !self.tx_buf.is_empty()
    }

    /// Drains all queued outbound bytes to be written to the TCP stream.
    pub fn take_outbound(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.tx_buf)
    }

    /// Pops the next high-level [`SshClientEvent`] produced by [`Self::feed`].
    #[inline]
    pub fn poll_event(&mut self) -> Option<SshClientEvent> {
        self.events.pop_front()
    }

    /// Returns `true` if at least one session channel is still open or pending confirmation.
    #[inline]
    pub fn has_open_channels(&self) -> bool {
        !self.channels.is_empty()
    }

    /// Feeds newly received bytes from the SSH server into the client state machine.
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

        // Phase 1: parse server's SSH-2.0-... version banner (skipping optional pre-banner lines).
        if matches!(self.kex_phase, ClientKexPhase::AwaitBanner) {
            match parse_server_version_banner(&self.rx_buf[self.rx_pos..]) {
                Ok(None) => return Ok(()),
                Ok(Some((version, consumed))) => {
                    self.server_version = version;
                    self.rx_pos += consumed;
                    self.kex_phase = ClientKexPhase::AwaitServerKexInit;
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
                        SshError::HostKeyRejected => disconnect::HOST_KEY_NOT_VERIFIABLE,
                        SshError::AuthFailed => disconnect::NO_MORE_AUTH_METHODS_AVAILABLE,
                        SshError::NoCommonAlgorithm(_) | SshError::CryptoError(_) => {
                            disconnect::KEY_EXCHANGE_FAILED
                        }
                        SshError::BadMac => disconnect::MAC_ERROR,
                        _ => disconnect::PROTOCOL_ERROR,
                    };
                    self.send_disconnect(code, "client protocol error");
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

    /// Opens a new RFC 4254 `"session"` channel and returns its local channel ID.
    /// Wait for [`SshClientEvent::ChannelOpened`] before issuing channel requests or data.
    pub fn open_session(&mut self) -> Result<u32, SshError> {
        if self.closed {
            return Err(SshError::Disconnected);
        }
        if !self.is_authenticated() {
            return Err(SshError::ProtocolError(
                "cannot open channel before authentication",
            ));
        }
        let local_id = self.next_channel_id;
        self.next_channel_id = self.next_channel_id.wrapping_add(1);

        self.channels.insert(
            local_id,
            ClientChannel {
                remote_id: None,
                local_window: INITIAL_WINDOW_SIZE,
                remote_window: 0,
                remote_max_packet: CHANNEL_MAX_PACKET_SIZE,
                eof_sent: false,
                eof_received: false,
                close_sent: false,
                close_received: false,
                pending_tx: VecDeque::new(),
                pending_eof: false,
                pending_close: false,
            },
        );

        let mut w = SshWriter::with_capacity(32);
        w.write_u8(msg::CHANNEL_OPEN);
        w.write_str("session");
        w.write_u32(local_id);
        w.write_u32(INITIAL_WINDOW_SIZE);
        w.write_u32(CHANNEL_MAX_PACKET_SIZE);
        self.send_packet(w.as_slice())?;
        Ok(local_id)
    }

    /// Sends a `pty-req` channel request (`term`, `cols`, `rows`) on a confirmed channel.
    pub fn request_pty(
        &mut self,
        channel_id: u32,
        term: &str,
        cols: u32,
        rows: u32,
    ) -> Result<(), SshError> {
        let remote_id = self.confirmed_remote_id(channel_id)?;
        let mut w = SshWriter::with_capacity(48 + term.len());
        w.write_u8(msg::CHANNEL_REQUEST);
        w.write_u32(remote_id);
        w.write_str("pty-req");
        w.write_bool(true);
        w.write_str(term);
        w.write_u32(cols);
        w.write_u32(rows);
        w.write_u32(0); // pixel width
        w.write_u32(0); // pixel height
        w.write_bytes(&[0u8]); // TTY_OP_END (RFC 4254 §8)
        self.send_packet(w.as_slice())?;
        Ok(())
    }

    /// Sends a `window-change` channel request on a confirmed channel.
    pub fn request_window_change(
        &mut self,
        channel_id: u32,
        cols: u32,
        rows: u32,
    ) -> Result<(), SshError> {
        let remote_id = self.confirmed_remote_id(channel_id)?;
        let mut w = SshWriter::with_capacity(40);
        w.write_u8(msg::CHANNEL_REQUEST);
        w.write_u32(remote_id);
        w.write_str("window-change");
        w.write_bool(false);
        w.write_u32(cols);
        w.write_u32(rows);
        w.write_u32(0);
        w.write_u32(0);
        self.send_packet(w.as_slice())?;
        Ok(())
    }

    /// Sends an `env` channel request on a confirmed channel.
    pub fn request_env(
        &mut self,
        channel_id: u32,
        name: &str,
        value: &str,
    ) -> Result<(), SshError> {
        let remote_id = self.confirmed_remote_id(channel_id)?;
        let mut w = SshWriter::with_capacity(24 + name.len() + value.len());
        w.write_u8(msg::CHANNEL_REQUEST);
        w.write_u32(remote_id);
        w.write_str("env");
        w.write_bool(false);
        w.write_str(name);
        w.write_str(value);
        self.send_packet(w.as_slice())?;
        Ok(())
    }

    /// Requests an interactive `"shell"` on a confirmed session channel.
    pub fn request_shell(&mut self, channel_id: u32) -> Result<(), SshError> {
        let remote_id = self.confirmed_remote_id(channel_id)?;
        let mut w = SshWriter::with_capacity(20);
        w.write_u8(msg::CHANNEL_REQUEST);
        w.write_u32(remote_id);
        w.write_str("shell");
        w.write_bool(true);
        self.send_packet(w.as_slice())?;
        Ok(())
    }

    /// Requests remote command execution (`"exec"`) on a confirmed session channel.
    pub fn request_exec(&mut self, channel_id: u32, command: &str) -> Result<(), SshError> {
        let remote_id = self.confirmed_remote_id(channel_id)?;
        let mut w = SshWriter::with_capacity(24 + command.len());
        w.write_u8(msg::CHANNEL_REQUEST);
        w.write_u32(remote_id);
        w.write_str("exec");
        w.write_bool(true);
        w.write_str(command);
        self.send_packet(w.as_slice())?;
        Ok(())
    }

    /// Delivers a POSIX signal name (e.g. `"INT"`, `"TERM"`) to a confirmed channel.
    pub fn send_signal(&mut self, channel_id: u32, signal: &str) -> Result<(), SshError> {
        let remote_id = self.confirmed_remote_id(channel_id)?;
        let mut w = SshWriter::with_capacity(24 + signal.len());
        w.write_u8(msg::CHANNEL_REQUEST);
        w.write_u32(remote_id);
        w.write_str("signal");
        w.write_bool(false);
        w.write_str(signal);
        self.send_packet(w.as_slice())?;
        Ok(())
    }

    /// Sends stdin bytes on a confirmed channel, respecting peer flow-control window limits.
    pub fn send_channel_data(&mut self, channel_id: u32, data: &[u8]) -> Result<(), SshError> {
        let _ = self.confirmed_remote_id(channel_id)?;
        if data.is_empty() {
            return Ok(());
        }
        let packets = {
            let ch = self
                .channels
                .get_mut(&channel_id)
                .ok_or(SshError::UnknownChannel(channel_id))?;
            if ch.eof_sent || ch.close_sent {
                return Ok(());
            }
            ch.pending_tx.push_back(PendingTxChunk {
                data: data.to_vec(),
                offset: 0,
            });
            let mut pkts = Vec::new();
            Self::flush_channel(ch, &mut pkts);
            pkts
        };
        for pkt in packets {
            self.send_packet(&pkt)?;
        }
        self.maybe_initiate_rekey()?;
        Ok(())
    }

    /// Sends `SSH_MSG_CHANNEL_EOF` on a confirmed channel (after flushing queued data).
    pub fn send_channel_eof(&mut self, channel_id: u32) -> Result<(), SshError> {
        let _ = self.confirmed_remote_id(channel_id)?;
        let packets = {
            let ch = self
                .channels
                .get_mut(&channel_id)
                .ok_or(SshError::UnknownChannel(channel_id))?;
            if ch.eof_sent || ch.close_sent {
                return Ok(());
            }
            ch.pending_eof = true;
            let mut pkts = Vec::new();
            Self::flush_channel(ch, &mut pkts);
            pkts
        };
        for pkt in packets {
            self.send_packet(&pkt)?;
        }
        Ok(())
    }

    /// Sends `SSH_MSG_CHANNEL_CLOSE` on a confirmed channel (after flushing queued data/EOF).
    pub fn send_channel_close(&mut self, channel_id: u32) -> Result<(), SshError> {
        let _ = self.confirmed_remote_id(channel_id)?;
        let (packets, remove) = {
            let ch = self
                .channels
                .get_mut(&channel_id)
                .ok_or(SshError::UnknownChannel(channel_id))?;
            if ch.close_sent {
                return Ok(());
            }
            ch.pending_close = true;
            let mut pkts = Vec::new();
            Self::flush_channel(ch, &mut pkts);
            (pkts, ch.close_sent && ch.close_received)
        };
        if remove {
            self.channels.remove(&channel_id);
        }
        for pkt in packets {
            self.send_packet(&pkt)?;
        }
        Ok(())
    }

    /// Sends `SSH_MSG_DISCONNECT` and marks the client session closed.
    pub fn disconnect(&mut self, reason_code: u32, description: &str) {
        self.send_disconnect(reason_code, description);
    }

    fn confirmed_remote_id(&self, channel_id: u32) -> Result<u32, SshError> {
        if self.closed {
            return Err(SshError::Disconnected);
        }
        let ch = self
            .channels
            .get(&channel_id)
            .ok_or(SshError::UnknownChannel(channel_id))?;
        ch.remote_id
            .ok_or(SshError::ProtocolError("channel not yet confirmed"))
    }

    fn flush_channel(ch: &mut ClientChannel, packets: &mut Vec<Vec<u8>>) {
        let Some(remote_id) = ch.remote_id else {
            return;
        };
        while ch.remote_window > 0 {
            let Some(front) = ch.pending_tx.front_mut() else {
                break;
            };
            let rem = front.data.len() - front.offset;
            let chunk_len = rem
                .min(ch.remote_window as usize)
                .min(ch.remote_max_packet as usize);
            if chunk_len == 0 {
                break;
            }
            let slice = &front.data[front.offset..front.offset + chunk_len];
            let mut w = SshWriter::with_capacity(9 + chunk_len);
            w.write_u8(msg::CHANNEL_DATA);
            w.write_u32(remote_id);
            w.write_bytes(slice);
            packets.push(w.into_vec());

            front.offset += chunk_len;
            ch.remote_window = ch.remote_window.saturating_sub(chunk_len as u32);
            if front.offset >= front.data.len() {
                ch.pending_tx.pop_front();
            }
        }

        if !ch.pending_tx.is_empty() {
            return;
        }

        if ch.pending_eof && !ch.eof_sent {
            ch.pending_eof = false;
            ch.eof_sent = true;
            let mut w = SshWriter::with_capacity(5);
            w.write_u8(msg::CHANNEL_EOF);
            w.write_u32(remote_id);
            packets.push(w.into_vec());
        }

        if ch.pending_close && !ch.close_sent {
            ch.pending_close = false;
            ch.close_sent = true;
            let mut w = SshWriter::with_capacity(5);
            w.write_u8(msg::CHANNEL_CLOSE);
            w.write_u32(remote_id);
            packets.push(w.into_vec());
        }
    }

    fn send_packet(&mut self, payload: &[u8]) -> Result<(), SshError> {
        let msg_type = payload.first().copied().unwrap_or(0);
        // RFC 4253 §7.1: after sending SSH_MSG_KEXINIT for a rekey and before sending
        // SSH_MSG_NEWKEYS, defer all non-KEX/non-transport-control packets until NEWKEYS.
        let in_tx_rekey = self.initial_kex_complete
            && (self.pending_rekey_kexinit.is_some()
                || matches!(self.kex_phase, ClientKexPhase::AwaitEcdhReply { .. }));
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
            && matches!(self.kex_phase, ClientKexPhase::Active)
            && self.pending_rekey_kexinit.is_none()
            && self.codec.needs_rekey()
        {
            let cipher_names = Self::cipher_names_for(&self.config.preferred_ciphers);
            let cookie_hash = self.derive_kex_entropy(b"cairn-ssh-client-rekey-cookie");
            let mut cookie = [0u8; 16];
            cookie.copy_from_slice(&cookie_hash[..16]);
            let client_kexinit = build_kexinit(cookie, &cipher_names);
            self.send_packet(&client_kexinit)?;
            self.pending_rekey_kexinit = Some(client_kexinit);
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

        // DISCONNECT is valid in any state; IGNORE/DEBUG/UNIMPLEMENTED/EXT_INFO are forbidden
        // during initial plaintext KEX prior to NEWKEYS (CVE-2023-48795 / strict KEX).
        match msg_type {
            msg::DISCONNECT => {
                let mut r = SshReader::new(&payload[1..]);
                let reason_code = r.read_u32().unwrap_or(disconnect::BY_APPLICATION);
                let description = r.read_str().map(String::from).unwrap_or_default();
                self.closed = true;
                self.events.push_back(SshClientEvent::Disconnected {
                    reason_code,
                    description,
                });
                return Ok(());
            }
            msg::IGNORE | msg::DEBUG | msg::UNIMPLEMENTED | msg::EXT_INFO
                if self.initial_kex_complete =>
            {
                return Ok(());
            }
            _ => {}
        }

        // KEX / rekey state machine.
        match &mut self.kex_phase {
            ClientKexPhase::AwaitBanner => {
                return Err(SshError::ProtocolError("packet before server banner"));
            }
            ClientKexPhase::AwaitServerKexInit => {
                if msg_type != msg::KEXINIT {
                    return Err(SshError::ProtocolError("expected server SSH_MSG_KEXINIT"));
                }
                if !self.initial_kex_complete && rx_seq_of_pkt != 0 {
                    return Err(SshError::ProtocolError(
                        "initial server KEXINIT must be sequence 0",
                    ));
                }
                let server_ki = KexInit::decode(payload)?;
                let cipher_names = Self::cipher_names_for(&self.config.preferred_ciphers);
                let negotiated = negotiate_client_algorithms(&cipher_names, &server_ki)?;
                let client_kexinit = self
                    .saved_client_kexinit
                    .take()
                    .ok_or(SshError::ProtocolError("missing client KEXINIT"))?;
                self.start_ecdh(client_kexinit, payload.to_vec(), negotiated)?;
                return Ok(());
            }
            ClientKexPhase::AwaitEcdhReply {
                skip_next_kex_pkt, ..
            } => {
                if *skip_next_kex_pkt {
                    *skip_next_kex_pkt = false;
                    return Ok(());
                }
                if msg_type != msg::KEX_ECDH_REPLY {
                    return Err(SshError::ProtocolError("expected SSH_MSG_KEX_ECDH_REPLY"));
                }
                return self.handle_ecdh_reply(payload);
            }
            ClientKexPhase::AwaitServerNewKeys { .. } => {
                if msg_type != msg::NEWKEYS {
                    return Err(SshError::ProtocolError("expected server SSH_MSG_NEWKEYS"));
                }
                let prev = core::mem::replace(&mut self.kex_phase, ClientKexPhase::Active);
                if let ClientKexPhase::AwaitServerNewKeys {
                    pending_rx_cipher,
                    negotiated,
                    host_pk,
                } = prev
                {
                    self.codec.set_rx_cipher(pending_rx_cipher);
                    if !self.initial_kex_complete && negotiated.strict_kex {
                        self.codec.reset_rx_seq();
                    }
                    self.initial_kex_complete = true;
                    self.negotiated_ciphers =
                        Some((negotiated.cipher_c2s, negotiated.cipher_s2c));
                    self.events.push_back(SshClientEvent::KexComplete {
                        server_host_key: host_pk,
                        cipher_c2s: negotiated.cipher_c2s,
                        cipher_s2c: negotiated.cipher_s2c,
                    });

                    // Start user authentication immediately after initial KEX completes.
                    if self.auth_phase == ClientAuthPhase::Idle {
                        let mut sr = SshWriter::with_capacity(20);
                        sr.write_u8(msg::SERVICE_REQUEST);
                        sr.write_str("ssh-userauth");
                        self.send_packet(sr.as_slice())?;
                        self.auth_phase = ClientAuthPhase::AwaitServiceAccept;
                    }
                }
                return Ok(());
            }
            ClientKexPhase::Active => {
                // Support server-initiated or simultaneous rekeying cleanly (RFC 4253 §9).
                if msg_type == msg::KEXINIT {
                    let server_ki = KexInit::decode(payload)?;
                    let cipher_names = Self::cipher_names_for(&self.config.preferred_ciphers);
                    let negotiated = negotiate_client_algorithms(&cipher_names, &server_ki)?;
                    let client_kexinit = match self.pending_rekey_kexinit.take() {
                        Some(ki) => ki,
                        None => {
                            let cookie_hash =
                                self.derive_kex_entropy(b"cairn-ssh-client-rekey-cookie");
                            let mut cookie = [0u8; 16];
                            cookie.copy_from_slice(&cookie_hash[..16]);
                            let ki = build_kexinit(cookie, &cipher_names);
                            self.send_packet(&ki)?;
                            ki
                        }
                    };
                    self.start_ecdh(client_kexinit, payload.to_vec(), negotiated)?;
                    return Ok(());
                }
            }
        }

        // Encrypted transport active: dispatch userauth or connection messages.
        match self.auth_phase {
            ClientAuthPhase::Idle => {
                Err(SshError::ProtocolError("unexpected packet in idle auth state"))
            }
            ClientAuthPhase::AwaitServiceAccept => {
                if msg_type != msg::SERVICE_ACCEPT {
                    return Err(SshError::ProtocolError("expected SSH_MSG_SERVICE_ACCEPT"));
                }
                let mut r = SshReader::new(&payload[1..]);
                let svc = r.read_str()?;
                if svc != "ssh-userauth" {
                    return Err(SshError::ProtocolError("unexpected accepted service"));
                }
                self.send_userauth_request()?;
                self.auth_phase = ClientAuthPhase::AwaitAuthResult;
                Ok(())
            }
            ClientAuthPhase::AwaitAuthResult => match msg_type {
                msg::USERAUTH_BANNER => {
                    let mut r = SshReader::new(&payload[1..]);
                    let message = String::from(r.read_str()?);
                    let _lang = r.read_str().unwrap_or("");
                    self.events
                        .push_back(SshClientEvent::UserAuthBanner { message });
                    Ok(())
                }
                msg::USERAUTH_SUCCESS => {
                    self.auth_phase = ClientAuthPhase::Authenticated;
                    self.events.push_back(SshClientEvent::Authenticated);
                    Ok(())
                }
                msg::USERAUTH_PK_OK => {
                    // If server responds with PK_OK, send the signed publickey request.
                    self.send_userauth_request()
                }
                msg::USERAUTH_FAILURE => {
                    self.send_disconnect(
                        disconnect::NO_MORE_AUTH_METHODS_AVAILABLE,
                        "authentication rejected by server",
                    );
                    Err(SshError::AuthFailed)
                }
                _ => Err(SshError::ProtocolError("unexpected packet during userauth")),
            },
            ClientAuthPhase::Authenticated => {
                self.dispatch_connection_msg(msg_type, payload, rx_seq_of_pkt)?;
                self.maybe_initiate_rekey()
            }
        }
    }

    fn start_ecdh(
        &mut self,
        client_kexinit: Vec<u8>,
        server_kexinit: Vec<u8>,
        negotiated: NegotiatedAlgorithms,
    ) -> Result<(), SshError> {
        let mut eph_secret = self.derive_kex_entropy(b"cairn-ssh-client-x25519-ephemeral");
        let q_c = cairn_crypto::x25519_public_key(eph_secret);
        let eph_guard = ZeroizeKey32(eph_secret);
        zeroize_bytes(&mut eph_secret);

        let mut init = SshWriter::with_capacity(37);
        init.write_u8(msg::KEX_ECDH_INIT);
        init.write_bytes(&q_c);
        self.send_packet(init.as_slice())?;

        self.kex_phase = ClientKexPhase::AwaitEcdhReply {
            client_kexinit,
            server_kexinit,
            eph_secret: eph_guard,
            q_c,
            negotiated,
            skip_next_kex_pkt: negotiated.discard_first_kex_packet,
        };
        Ok(())
    }

    fn handle_ecdh_reply(&mut self, payload: &[u8]) -> Result<(), SshError> {
        let mut r = SshReader::new(&payload[1..]);
        let k_s = r.read_bytes()?;
        let q_s_slice = r.read_bytes()?;
        let sig_blob = r.read_bytes()?;

        let host_pk = decode_ed25519_pubkey_blob(k_s)?;
        if q_s_slice.len() != 32 {
            return Err(SshError::CryptoError("invalid server X25519 key length"));
        }
        let mut q_s = [0u8; 32];
        q_s.copy_from_slice(q_s_slice);
        let sig = decode_ed25519_sig_blob(sig_blob)?;

        let prev = core::mem::replace(&mut self.kex_phase, ClientKexPhase::Active);
        let ClientKexPhase::AwaitEcdhReply {
            client_kexinit,
            server_kexinit,
            eph_secret,
            q_c,
            negotiated,
            ..
        } = prev
        else {
            return Err(SshError::ProtocolError("invalid KEX phase"));
        };

        // RFC 8731 §3.1: compute shared secret and reject all-zero low-order outputs.
        let kex_res = curve25519_key_agreement(eph_secret.0, &q_s);
        drop(eph_secret);
        let (_q_c_check, mut shared_secret) = kex_res?;

        // Exchange hash H = SHA-256(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K).
        let exchange_hash = compute_exchange_hash(
            SSH_VERSION_STRING.as_bytes(),
            self.server_version.as_bytes(),
            &client_kexinit,
            &server_kexinit,
            k_s,
            &q_c,
            &q_s,
            &shared_secret,
        );

        // 1. Cryptographically verify server host key signature over exchange hash H.
        if !ed25519_verify(&host_pk, &exchange_hash, &sig) {
            zeroize_bytes(&mut shared_secret);
            self.send_disconnect(
                disconnect::KEY_EXCHANGE_FAILED,
                "invalid server host key signature",
            );
            return Err(SshError::CryptoError("invalid server host key signature"));
        }

        // 2. Enforce HostKeyPolicy (fail closed on mismatch / MITM swap).
        let host_ok = match &mut self.config.host_key_policy {
            HostKeyPolicy::Pinned(expected) => ct_eq(&host_pk, expected),
            HostKeyPolicy::TofuCallback(cb) => cb(&host_pk),
            HostKeyPolicy::AcceptAnyInsecure => true,
        };
        if !host_ok {
            zeroize_bytes(&mut shared_secret);
            self.send_disconnect(
                disconnect::HOST_KEY_NOT_VERIFIABLE,
                "server host key rejected by policy",
            );
            return Err(SshError::HostKeyRejected);
        }

        let session_id = match self.session_id {
            Some(id) => id,
            None => {
                self.session_id = Some(exchange_hash);
                exchange_hash
            }
        };
        self.server_host_key = Some(host_pk);

        // Derive directional ciphers: client sends with C2S, receives with S2C (exact mirror of SshServer).
        let (c2s_cipher, s2c_cipher) = derive_cipher_states(
            &shared_secret,
            &exchange_hash,
            &session_id,
            negotiated.cipher_c2s,
            negotiated.cipher_s2c,
        );
        zeroize_bytes(&mut shared_secret);

        // Send client NEWKEYS (21) and activate C2S tx cipher immediately after.
        self.send_packet(&[msg::NEWKEYS])?;
        self.codec.set_tx_cipher(c2s_cipher);
        if !self.initial_kex_complete && negotiated.strict_kex {
            self.codec.reset_tx_seq();
        }

        self.kex_phase = ClientKexPhase::AwaitServerNewKeys {
            pending_rx_cipher: s2c_cipher,
            negotiated,
            host_pk,
        };
        // TX rekey is now complete: flush any packets deferred during rekeying per RFC 4253 §7.1.
        self.flush_deferred_tx()?;
        Ok(())
    }

    fn send_userauth_request(&mut self) -> Result<(), SshError> {
        let session_id = self
            .session_id
            .ok_or(SshError::ProtocolError("missing session_id"))?;

        match &self.config.auth {
            ClientAuth::PublicKey(key) => {
                let pubkey_blob = key.public_key_blob();
                let sign_payload = build_publickey_sign_payload(
                    &session_id,
                    &self.config.username,
                    "ssh-connection",
                    "ssh-ed25519",
                    &pubkey_blob,
                );
                let sig_blob = key.sign_blob(&sign_payload);

                let mut w = SshWriter::with_capacity(
                    64 + self.config.username.len() + pubkey_blob.len() + sig_blob.len(),
                );
                w.write_u8(msg::USERAUTH_REQUEST);
                w.write_str(&self.config.username);
                w.write_str("ssh-connection");
                w.write_str("publickey");
                w.write_bool(true);
                w.write_str("ssh-ed25519");
                w.write_bytes(&pubkey_blob);
                w.write_bytes(&sig_blob);
                self.send_packet(w.as_slice())?;
            }
            ClientAuth::None => {
                let mut w = SshWriter::with_capacity(32 + self.config.username.len());
                w.write_u8(msg::USERAUTH_REQUEST);
                w.write_str(&self.config.username);
                w.write_str("ssh-connection");
                w.write_str("none");
                self.send_packet(w.as_slice())?;
            }
        }
        Ok(())
    }

    fn dispatch_connection_msg(
        &mut self,
        msg_type: u8,
        payload: &[u8],
        rx_seq: u32,
    ) -> Result<(), SshError> {
        let mut r = SshReader::new(&payload[1..]);
        match msg_type {
            msg::GLOBAL_REQUEST => {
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
            msg::CHANNEL_OPEN_CONFIRMATION => {
                let local_id = r.read_u32()?;
                let remote_id = r.read_u32()?;
                let remote_window = r.read_u32()?;
                let remote_max_packet = r.read_u32()?;

                let packets = {
                    let ch = self
                        .channels
                        .get_mut(&local_id)
                        .ok_or(SshError::UnknownChannel(local_id))?;
                    ch.remote_id = Some(remote_id);
                    ch.remote_window = remote_window;
                    ch.remote_max_packet = remote_max_packet.clamp(1024, CHANNEL_MAX_PACKET_SIZE);
                    let mut pkts = Vec::new();
                    Self::flush_channel(ch, &mut pkts);
                    pkts
                };
                for pkt in packets {
                    self.send_packet(&pkt)?;
                }
                self.events
                    .push_back(SshClientEvent::ChannelOpened { channel_id: local_id });
                Ok(())
            }
            msg::CHANNEL_OPEN_FAILURE => {
                let local_id = r.read_u32()?;
                let reason_code = r.read_u32()?;
                let description = r.read_str().map(String::from).unwrap_or_default();
                let _lang = r.read_str().unwrap_or("");
                self.channels.remove(&local_id);
                self.events.push_back(SshClientEvent::ChannelOpenFailed {
                    channel_id: local_id,
                    reason_code,
                    description,
                });
                Ok(())
            }
            msg::CHANNEL_WINDOW_ADJUST => {
                let local_id = r.read_u32()?;
                let bytes_to_add = r.read_u32()?;
                let (packets, remove) = if let Some(ch) = self.channels.get_mut(&local_id) {
                    ch.remote_window = ch.remote_window.saturating_add(bytes_to_add);
                    let mut pkts = Vec::new();
                    Self::flush_channel(ch, &mut pkts);
                    (pkts, ch.close_sent && ch.close_received)
                } else {
                    (Vec::new(), false)
                };
                if remove {
                    self.channels.remove(&local_id);
                }
                for pkt in packets {
                    self.send_packet(&pkt)?;
                }
                Ok(())
            }
            msg::CHANNEL_DATA => {
                let local_id = r.read_u32()?;
                let data = r.read_bytes()?.to_vec();
                let refill_pkt = self.account_rx_window(local_id, data.len())?;
                if let Some(pkt) = refill_pkt {
                    self.send_packet(&pkt)?;
                }
                self.events.push_back(SshClientEvent::ChannelData {
                    channel_id: local_id,
                    data,
                });
                Ok(())
            }
            msg::CHANNEL_EXTENDED_DATA => {
                let local_id = r.read_u32()?;
                let data_type = r.read_u32()?;
                let data = r.read_bytes()?.to_vec();
                let refill_pkt = self.account_rx_window(local_id, data.len())?;
                if let Some(pkt) = refill_pkt {
                    self.send_packet(&pkt)?;
                }
                self.events.push_back(SshClientEvent::ChannelExtendedData {
                    channel_id: local_id,
                    data_type,
                    data,
                });
                Ok(())
            }
            msg::CHANNEL_EOF => {
                let local_id = r.read_u32()?;
                if let Some(ch) = self.channels.get_mut(&local_id) {
                    ch.eof_received = true;
                    self.events
                        .push_back(SshClientEvent::ChannelEof { channel_id: local_id });
                }
                Ok(())
            }
            msg::CHANNEL_CLOSE => {
                let local_id = r.read_u32()?;
                let close_reply = if let Some(ch) = self.channels.get_mut(&local_id) {
                    ch.close_received = true;
                    let reply = if !ch.close_sent {
                        ch.close_sent = true;
                        ch.remote_id.map(|remote_id| {
                            let mut w = SshWriter::with_capacity(5);
                            w.write_u8(msg::CHANNEL_CLOSE);
                            w.write_u32(remote_id);
                            w.into_vec()
                        })
                    } else {
                        None
                    };
                    self.channels.remove(&local_id);
                    self.events
                        .push_back(SshClientEvent::ChannelClose { channel_id: local_id });
                    reply
                } else {
                    None
                };
                if let Some(pkt) = close_reply {
                    self.send_packet(&pkt)?;
                }
                Ok(())
            }
            msg::CHANNEL_REQUEST => {
                let local_id = r.read_u32()?;
                let req_type = r.read_str()?;
                let want_reply = r.read_bool()?;
                let remote_id = self
                    .channels
                    .get(&local_id)
                    .and_then(|ch| ch.remote_id)
                    .ok_or(SshError::UnknownChannel(local_id))?;

                let handled = match req_type {
                    "exit-status" => {
                        let exit_code = r.read_u32()?;
                        self.last_exit_status = Some(exit_code);
                        self.events.push_back(SshClientEvent::ExitStatus {
                            channel_id: local_id,
                            exit_code,
                        });
                        true
                    }
                    "exit-signal" => {
                        let signal = String::from(r.read_str()?);
                        let _core_dumped = r.read_bool()?;
                        let error_message = String::from(r.read_str()?);
                        let _lang = r.read_str().unwrap_or("");
                        self.events.push_back(SshClientEvent::ExitSignal {
                            channel_id: local_id,
                            signal,
                            error_message,
                        });
                        true
                    }
                    _ => false,
                };

                if want_reply {
                    let mut w = SshWriter::with_capacity(5);
                    w.write_u8(if handled {
                        msg::CHANNEL_SUCCESS
                    } else {
                        msg::CHANNEL_FAILURE
                    });
                    w.write_u32(remote_id);
                    self.send_packet(w.as_slice())?;
                }
                Ok(())
            }
            msg::CHANNEL_SUCCESS => {
                let local_id = r.read_u32()?;
                self.events
                    .push_back(SshClientEvent::ChannelSuccess { channel_id: local_id });
                Ok(())
            }
            msg::CHANNEL_FAILURE => {
                let local_id = r.read_u32()?;
                self.events
                    .push_back(SshClientEvent::ChannelFailure { channel_id: local_id });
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

    fn account_rx_window(
        &mut self,
        local_id: u32,
        len: usize,
    ) -> Result<Option<Vec<u8>>, SshError> {
        let ch = self
            .channels
            .get_mut(&local_id)
            .ok_or(SshError::UnknownChannel(local_id))?;
        ch.local_window = ch.local_window.saturating_sub(len as u32);
        if ch.local_window < WINDOW_REFILL_THRESHOLD
            && let Some(remote_id) = ch.remote_id
        {
            let add = INITIAL_WINDOW_SIZE.saturating_sub(ch.local_window);
            ch.local_window = ch.local_window.saturating_add(add);
            let mut w = SshWriter::with_capacity(9);
            w.write_u8(msg::CHANNEL_WINDOW_ADJUST);
            w.write_u32(remote_id);
            w.write_u32(add);
            return Ok(Some(w.into_vec()));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AuthorizedKey, AuthorizedKeys, SshEvent, SshServer};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, Ordering};

    fn test_entropy(seed: u8) -> [u8; 64] {
        let mut out = [0u8; 64];
        for (i, b) in out.iter_mut().enumerate() {
            *b = seed.wrapping_add((i as u8).wrapping_mul(31));
        }
        out
    }

    /// Pumps outbound bytes between `SshClient` and `SshServer` until quiescent.
    fn pump_loopback(
        client: &mut SshClient,
        server: &mut SshServer,
    ) -> Result<(Vec<SshClientEvent>, Vec<SshEvent>), SshError> {
        let mut c_events = Vec::new();
        let mut s_events = Vec::new();

        for _ in 0..64 {
            let mut progressed = false;

            if client.has_outbound() && !server.is_closed() {
                let wire = client.take_outbound();
                progressed = true;
                let _ = server.feed(&wire);
                while let Some(ev) = server.poll_event() {
                    s_events.push(ev);
                }
            }

            if server.has_outbound() && !client.is_closed() {
                let wire = server.take_outbound();
                progressed = true;
                client.feed(&wire)?;
                while let Some(ev) = client.poll_event() {
                    c_events.push(ev);
                }
            }

            if !progressed {
                break;
            }
        }
        Ok((c_events, s_events))
    }

    fn run_client_vs_server_e2e(cipher: CipherAlgorithm) {
        let host_key = HostKey::from_seed([0xA1u8; 32]);
        let client_key = HostKey::from_seed([0xB2u8; 32]);
        let authorized = AuthorizedKeys::from_keys(vec![AuthorizedKey::new(
            *client_key.public_key(),
            "cairn-client",
        )]);

        let mut server = SshServer::new(host_key.clone(), authorized, test_entropy(0x11));
        let config = SshClientConfig::new(
            "cairn",
            ClientAuth::PublicKey(client_key),
            HostKeyPolicy::Pinned(*host_key.public_key()),
        )
        .with_ciphers(vec![cipher]);
        let mut client = SshClient::new(config, test_entropy(0x22));

        // 1. Complete KEX + Pinned host key verification + Ed25519 pubkey auth.
        let (c_evs, s_evs) = pump_loopback(&mut client, &mut server).expect("handshake + auth");
        assert!(client.is_authenticated());
        assert_eq!(server.authenticated_user(), Some("cairn"));
        assert_eq!(client.negotiated_ciphers(), Some((cipher, cipher)));
        assert_eq!(server.negotiated_ciphers(), Some((cipher, cipher)));
        assert_eq!(client.server_host_key(), Some(*host_key.public_key()));
        assert!(c_evs.contains(&SshClientEvent::KexComplete {
            server_host_key: *host_key.public_key(),
            cipher_c2s: cipher,
            cipher_s2c: cipher,
        }));
        assert!(c_evs.contains(&SshClientEvent::Authenticated));
        assert!(s_evs.contains(&SshEvent::Authenticated {
            user: String::from("cairn"),
        }));

        // 2. Remote "exec" command + stdout + stderr + exit-status + EOF + CLOSE.
        let exec_ch = client.open_session().expect("open exec channel");
        let (c_evs, s_evs) = pump_loopback(&mut client, &mut server).expect("confirm exec ch");
        assert!(c_evs.contains(&SshClientEvent::ChannelOpened {
            channel_id: exec_ch,
        }));
        let srv_exec_ch = s_evs
            .iter()
            .find_map(|e| match e {
                SshEvent::ChannelOpen { channel_id } => Some(*channel_id),
                _ => None,
            })
            .expect("server opened exec channel");

        client
            .request_exec(exec_ch, "uname -a")
            .expect("send exec request");
        let (c_evs, s_evs) = pump_loopback(&mut client, &mut server).expect("exec accepted");
        assert!(c_evs.contains(&SshClientEvent::ChannelSuccess {
            channel_id: exec_ch,
        }));
        assert!(s_evs.contains(&SshEvent::Exec {
            channel_id: srv_exec_ch,
            command: String::from("uname -a"),
        }));

        server
            .send_channel_data(srv_exec_ch, b"Cairn OS 0.1\n")
            .unwrap();
        server
            .send_channel_extended_data(srv_exec_ch, crate::SSH_EXTENDED_DATA_STDERR, b"warn\n")
            .unwrap();
        server.send_exit_status(srv_exec_ch, 42).unwrap();
        server.send_channel_eof(srv_exec_ch).unwrap();
        server.send_channel_close(srv_exec_ch).unwrap();

        let (c_evs, s_evs) = pump_loopback(&mut client, &mut server).expect("exec output");
        assert!(c_evs.contains(&SshClientEvent::ChannelData {
            channel_id: exec_ch,
            data: b"Cairn OS 0.1\n".to_vec(),
        }));
        assert!(c_evs.contains(&SshClientEvent::ChannelExtendedData {
            channel_id: exec_ch,
            data_type: crate::SSH_EXTENDED_DATA_STDERR,
            data: b"warn\n".to_vec(),
        }));
        assert!(c_evs.contains(&SshClientEvent::ExitStatus {
            channel_id: exec_ch,
            exit_code: 42,
        }));
        assert_eq!(client.last_exit_status(), Some(42));
        assert!(c_evs.contains(&SshClientEvent::ChannelEof {
            channel_id: exec_ch,
        }));
        assert!(c_evs.contains(&SshClientEvent::ChannelClose {
            channel_id: exec_ch,
        }));
        assert!(s_evs.contains(&SshEvent::ChannelClose {
            channel_id: srv_exec_ch,
        }));
        assert!(!client.has_open_channels());
        assert!(!server.has_open_channels());

        // 3. Interactive PTY shell + window-change + bidirectional ChannelData + clean close.
        let sh_ch = client.open_session().expect("open shell channel");
        let (c_evs, s_evs) = pump_loopback(&mut client, &mut server).expect("confirm shell ch");
        assert!(c_evs.contains(&SshClientEvent::ChannelOpened { channel_id: sh_ch }));
        let srv_sh_ch = s_evs
            .iter()
            .find_map(|e| match e {
                SshEvent::ChannelOpen { channel_id } => Some(*channel_id),
                _ => None,
            })
            .expect("server opened shell channel");

        client
            .request_pty(sh_ch, "xterm-256color", 100, 30)
            .expect("pty-req");
        client
            .request_window_change(sh_ch, 120, 40)
            .expect("window-change");
        client.request_shell(sh_ch).expect("shell");
        let (c_evs, s_evs) = pump_loopback(&mut client, &mut server).expect("pty+shell");
        assert_eq!(
            c_evs
                .iter()
                .filter(|e| **e == SshClientEvent::ChannelSuccess { channel_id: sh_ch })
                .count(),
            2
        );
        assert!(s_evs.contains(&SshEvent::PtyRequest {
            channel_id: srv_sh_ch,
            term: String::from("xterm-256color"),
            cols: 100,
            rows: 30,
        }));
        assert!(s_evs.contains(&SshEvent::WindowChange {
            channel_id: srv_sh_ch,
            cols: 120,
            rows: 40,
        }));
        assert!(s_evs.contains(&SshEvent::Shell {
            channel_id: srv_sh_ch,
        }));

        client
            .send_channel_data(sh_ch, b"echo hello\r")
            .expect("send stdin");
        let (_, s_evs) = pump_loopback(&mut client, &mut server).expect("deliver stdin");
        assert!(s_evs.contains(&SshEvent::ChannelData {
            channel_id: srv_sh_ch,
            data: b"echo hello\r".to_vec(),
        }));

        server.send_channel_data(srv_sh_ch, b"hello\r\n").unwrap();
        let (c_evs, _) = pump_loopback(&mut client, &mut server).expect("deliver stdout");
        assert!(c_evs.contains(&SshClientEvent::ChannelData {
            channel_id: sh_ch,
            data: b"hello\r\n".to_vec(),
        }));

        client.send_channel_eof(sh_ch).unwrap();
        client.send_channel_close(sh_ch).unwrap();
        let (c_evs, s_evs) = pump_loopback(&mut client, &mut server).expect("close shell");
        assert!(s_evs.contains(&SshEvent::ChannelEof {
            channel_id: srv_sh_ch,
        }));
        assert!(s_evs.contains(&SshEvent::ChannelClose {
            channel_id: srv_sh_ch,
        }));
        assert!(c_evs.contains(&SshClientEvent::ChannelClose { channel_id: sh_ch }));

        // 4. Clean disconnect.
        client.disconnect(disconnect::BY_APPLICATION, "bye");
        let (_, s_evs) = pump_loopback(&mut client, &mut server).expect("disconnect");
        assert!(client.is_closed());
        assert!(server.is_closed());
        assert!(s_evs.contains(&SshEvent::Disconnected {
            reason_code: disconnect::BY_APPLICATION,
            description: String::from("bye"),
        }));
    }

    #[test]
    fn client_vs_server_e2e_chacha20_poly1305() {
        run_client_vs_server_e2e(CipherAlgorithm::ChaCha20Poly1305);
    }

    #[test]
    fn client_vs_server_e2e_aes256_gcm() {
        run_client_vs_server_e2e(CipherAlgorithm::Aes256Gcm);
    }

    #[test]
    fn client_rejects_wrong_pinned_host_key_mitm() {
        let real_host_key = HostKey::from_seed([0xA1u8; 32]);
        let mitm_host_key = HostKey::from_seed([0xEEu8; 32]);
        let client_key = HostKey::from_seed([0xB2u8; 32]);
        let authorized = AuthorizedKeys::from_keys(vec![AuthorizedKey::new(
            *client_key.public_key(),
            "user",
        )]);

        // Server presents `mitm_host_key`, while client pinned `real_host_key`.
        let mut server = SshServer::new(mitm_host_key, authorized, test_entropy(0x33));
        let config = SshClientConfig::new(
            "cairn",
            ClientAuth::PublicKey(client_key),
            HostKeyPolicy::Pinned(*real_host_key.public_key()),
        );
        let mut client = SshClient::new(config, test_entropy(0x44));

        let err = pump_loopback(&mut client, &mut server).unwrap_err();
        assert_eq!(err, SshError::HostKeyRejected);
        assert!(client.is_closed());
        assert!(!client.is_authenticated());
        assert!(client.has_outbound()); // SSH_MSG_DISCONNECT queued
    }

    #[test]
    fn client_tofu_callback_accepts_and_rejects() {
        let host_key = HostKey::from_seed([0xA1u8; 32]);
        let client_key = HostKey::from_seed([0xB2u8; 32]);
        let authorized = AuthorizedKeys::from_keys(vec![AuthorizedKey::new(
            *client_key.public_key(),
            "user",
        )]);

        // 1. Callback returns false -> fails closed with HostKeyRejected.
        let mut server = SshServer::new(host_key.clone(), authorized.clone(), test_entropy(0x55));
        let seen = Arc::new(AtomicBool::new(false));
        let seen_clone = seen.clone();
        let expected_pk = *host_key.public_key();
        let config = SshClientConfig::new(
            "cairn",
            ClientAuth::PublicKey(client_key.clone()),
            HostKeyPolicy::TofuCallback(Box::new(move |pk| {
                if *pk == expected_pk {
                    seen_clone.store(true, Ordering::SeqCst);
                }
                false
            })),
        );
        let mut client = SshClient::new(config, test_entropy(0x66));
        assert_eq!(
            pump_loopback(&mut client, &mut server).unwrap_err(),
            SshError::HostKeyRejected
        );
        assert!(seen.load(Ordering::SeqCst));

        // 2. Callback returns true -> handshake & auth succeed.
        let mut server = SshServer::new(host_key.clone(), authorized, test_entropy(0x77));
        let config = SshClientConfig::new(
            "cairn",
            ClientAuth::PublicKey(client_key),
            HostKeyPolicy::TofuCallback(Box::new(move |pk| *pk == expected_pk)),
        );
        let mut client = SshClient::new(config, test_entropy(0x88));
        pump_loopback(&mut client, &mut server).expect("TOFU accept");
        assert!(client.is_authenticated());
    }

    #[test]
    fn client_rejects_unauthorized_user_key_and_none_auth() {
        let host_key = HostKey::from_seed([0xA1u8; 32]);
        let authorized_key = HostKey::from_seed([0xB2u8; 32]);
        let wrong_user_key = HostKey::from_seed([0xC3u8; 32]);
        let authorized = AuthorizedKeys::from_keys(vec![AuthorizedKey::new(
            *authorized_key.public_key(),
            "alice",
        )]);

        // Wrong Ed25519 user key -> AuthFailed.
        let mut server = SshServer::new(host_key.clone(), authorized.clone(), test_entropy(0x91));
        let config = SshClientConfig::new(
            "alice",
            ClientAuth::PublicKey(wrong_user_key),
            HostKeyPolicy::Pinned(*host_key.public_key()),
        );
        let mut client = SshClient::new(config, test_entropy(0x92));
        let err = pump_loopback(&mut client, &mut server).unwrap_err();
        assert_eq!(err, SshError::AuthFailed);
        assert!(client.is_closed());
        assert!(!client.is_authenticated());

        // "none" auth against publickey-only server -> AuthFailed.
        let mut server = SshServer::new(host_key.clone(), authorized, test_entropy(0x93));
        let config = SshClientConfig::new(
            "alice",
            ClientAuth::None,
            HostKeyPolicy::AcceptAnyInsecure,
        );
        let mut client = SshClient::new(config, test_entropy(0x94));
        let err = pump_loopback(&mut client, &mut server).unwrap_err();
        assert_eq!(err, SshError::AuthFailed);
        assert!(client.is_closed());
        assert!(!client.is_authenticated());
    }

    #[test]
    fn client_skips_pre_banner_lines_and_rejects_bad_host_signature() {
        let host_key = HostKey::from_seed([0xA1u8; 32]);
        let client_key = HostKey::from_seed([0xB2u8; 32]);
        let authorized = AuthorizedKeys::from_keys(vec![AuthorizedKey::new(
            *client_key.public_key(),
            "bob",
        )]);

        let mut server = SshServer::new(host_key.clone(), authorized, test_entropy(0xA5));
        let config = SshClientConfig::new(
            "bob",
            ClientAuth::PublicKey(client_key.clone()),
            HostKeyPolicy::Pinned(*host_key.public_key()),
        );
        let mut client = SshClient::new(config, test_entropy(0xA6));

        // Prepend RFC 4253 §4.2 pre-banner lines before server's banner + KEXINIT.
        let mut srv_wire = b"Welcome line 1\r\nWelcome line 2\r\n".to_vec();
        srv_wire.extend_from_slice(&server.take_outbound());
        client.feed(&srv_wire).expect("skip pre-banner lines");
        pump_loopback(&mut client, &mut server).expect("complete handshake after pre-banner");
        assert!(client.is_authenticated());

        // Tampered host key signature must fail closed even under AcceptAnyInsecure.
        let mut server2 = SshServer::new(host_key, AuthorizedKeys::new(), test_entropy(0xA7));
        let config2 = SshClientConfig::new(
            "bob",
            ClientAuth::PublicKey(client_key),
            HostKeyPolicy::AcceptAnyInsecure,
        );
        let mut client2 = SshClient::new(config2, test_entropy(0xA8));

        // Exchange banner + KEXINIT + ECDH_INIT.
        let c_init = client2.take_outbound();
        let s_init = server2.take_outbound();
        client2.feed(&s_init).unwrap();
        server2.feed(&c_init).unwrap();
        let c_ecdh = client2.take_outbound();
        server2.feed(&c_ecdh).unwrap();

        // Corrupt a signature byte inside server's plaintext KEX_ECDH_REPLY packet.
        let mut s_reply = server2.take_outbound();
        let reply_pkt_len =
            u32::from_be_bytes([s_reply[0], s_reply[1], s_reply[2], s_reply[3]]) as usize;
        let pad_len = s_reply[4] as usize;
        let sig_last_byte = 4 + reply_pkt_len - pad_len - 1;
        s_reply[sig_last_byte] ^= 0xFF;

        let err = client2.feed(&s_reply).unwrap_err();
        assert_eq!(err, SshError::CryptoError("invalid server host key signature"));
        assert!(client2.is_closed());
    }
}
