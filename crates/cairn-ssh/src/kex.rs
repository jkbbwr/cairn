//! SSH-2 key exchange (`curve25519-sha256` / RFC 8731), algorithm negotiation (RFC 4253 §7.1),
//! RFC 4253 §7.2 key derivation, and `ssh-ed25519` host keys (RFC 8709).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use cairn_crypto::{
    Sha256, ed25519_public_key, ed25519_sign, x25519, x25519_public_key, zeroize_bytes,
};

use crate::transport::CipherState;
use crate::wire::{
    SshError, SshReader, SshWriter, base64_encode, ed25519_fingerprint_sha256,
    encode_ed25519_pubkey_blob, encode_ed25519_sig_blob, msg,
};

/// Supported key exchange algorithms (in server preference order).
pub const SUPPORTED_KEX_ALGS: &[&str] = &["curve25519-sha256", "curve25519-sha256@libssh.org"];

/// OpenSSH strict KEX pseudo-algorithm advertised by clients in initial `KEXINIT`.
pub const KEX_STRICT_CLIENT_EXT: &str = "kex-strict-c-v00@openssh.com";
/// OpenSSH strict KEX pseudo-algorithm advertised by servers in initial `KEXINIT`.
pub const KEX_STRICT_SERVER_EXT: &str = "kex-strict-s-v00@openssh.com";

/// Supported host key algorithms.
pub const SUPPORTED_HOST_KEY_ALGS: &[&str] = &["ssh-ed25519"];

/// Supported AEAD ciphers (OpenSSH default ChaCha20-Poly1305 + AES-256-GCM).
pub const SUPPORTED_CIPHERS: &[&str] = &["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"];

/// Advertised MAC list for RFC 4253 KEXINIT compatibility (ignored for AEAD ciphers per
/// RFC 5647 / OpenSSH `PROTOCOL.chacha20poly1305`).
pub const SUPPORTED_MACS: &[&str] = &["hmac-sha2-256-etm@openssh.com", "hmac-sha2-256", "none"];

/// Supported compression algorithms (`none` only).
pub const SUPPORTED_COMPRESSION: &[&str] = &["none"];

/// Negotiated AEAD cipher algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CipherAlgorithm {
    /// `chacha20-poly1305@openssh.com` (64-byte key = K_2 || K_1, sequence-number nonce).
    ChaCha20Poly1305,
    /// `aes256-gcm@openssh.com` (32-byte key, 12-byte incrementing IV, 4-byte length AAD).
    Aes256Gcm,
}

impl CipherAlgorithm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChaCha20Poly1305 => "chacha20-poly1305@openssh.com",
            Self::Aes256Gcm => "aes256-gcm@openssh.com",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "chacha20-poly1305@openssh.com" => Some(Self::ChaCha20Poly1305),
            "aes256-gcm@openssh.com" => Some(Self::Aes256Gcm),
            _ => None,
        }
    }

    pub const fn key_len(self) -> usize {
        match self {
            Self::ChaCha20Poly1305 => 64,
            Self::Aes256Gcm => 32,
        }
    }

    pub const fn iv_len(self) -> usize {
        match self {
            Self::ChaCha20Poly1305 => 0,
            Self::Aes256Gcm => 12,
        }
    }
}

/// Ed25519 SSH host keypair (`ssh-ed25519`, RFC 8709).
#[derive(Clone)]
pub struct HostKey {
    seed: [u8; 32],
    public_key: [u8; 32],
}

impl Drop for HostKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.seed);
    }
}

impl HostKey {
    /// Creates an Ed25519 host keypair from a 32-byte secret seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let public_key = ed25519_public_key(&seed);
        Self { seed, public_key }
    }

    /// Returns the 32-byte secret seed.
    #[inline]
    pub const fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    /// Returns the 32-byte compressed Ed25519 public key.
    #[inline]
    pub const fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    /// Encodes the SSH wire public key blob (`string("ssh-ed25519") || string(pk)`).
    pub fn public_key_blob(&self) -> Vec<u8> {
        encode_ed25519_pubkey_blob(&self.public_key)
    }

    /// Signs `message` and returns the SSH wire signature blob (`string("ssh-ed25519") || string(sig)`).
    pub fn sign_blob(&self, message: &[u8]) -> Vec<u8> {
        let sig = ed25519_sign(&self.seed, message);
        encode_ed25519_sig_blob(&sig)
    }

    /// Returns the OpenSSH `SHA256:<base64>` fingerprint string.
    pub fn fingerprint_sha256(&self) -> String {
        ed25519_fingerprint_sha256(&self.public_key)
    }

    /// Formats the public key in OpenSSH `authorized_keys` / `.pub` format.
    pub fn to_openssh_pub(&self, comment: &str) -> String {
        let blob = self.public_key_blob();
        let b64 = base64_encode(&blob, true);
        if comment.is_empty() {
            format!("ssh-ed25519 {b64}")
        } else {
            format!("ssh-ed25519 {b64} {comment}")
        }
    }
}

/// Parsed `SSH_MSG_KEXINIT` packet (RFC 4253 §7.1).
#[derive(Clone, Debug)]
pub struct KexInit {
    pub cookie: [u8; 16],
    pub kex_algorithms: Vec<String>,
    pub server_host_key_algorithms: Vec<String>,
    pub enc_c2s: Vec<String>,
    pub enc_s2c: Vec<String>,
    pub mac_c2s: Vec<String>,
    pub mac_s2c: Vec<String>,
    pub comp_c2s: Vec<String>,
    pub comp_s2c: Vec<String>,
    pub first_kex_packet_follows: bool,
}

impl KexInit {
    /// Decodes a `SSH_MSG_KEXINIT` payload (beginning with message type byte `20`).
    pub fn decode(payload: &[u8]) -> Result<Self, SshError> {
        let mut r = SshReader::new(payload);
        let msg_type = r.read_u8()?;
        if msg_type != msg::KEXINIT {
            return Err(SshError::ProtocolError("expected SSH_MSG_KEXINIT"));
        }
        let cookie = r.read_fixed::<16>()?;
        let kex_algorithms = r.read_name_list()?.into_iter().map(String::from).collect();
        let server_host_key_algorithms =
            r.read_name_list()?.into_iter().map(String::from).collect();
        let enc_c2s = r.read_name_list()?.into_iter().map(String::from).collect();
        let enc_s2c = r.read_name_list()?.into_iter().map(String::from).collect();
        let mac_c2s = r.read_name_list()?.into_iter().map(String::from).collect();
        let mac_s2c = r.read_name_list()?.into_iter().map(String::from).collect();
        let comp_c2s = r.read_name_list()?.into_iter().map(String::from).collect();
        let comp_s2c = r.read_name_list()?.into_iter().map(String::from).collect();
        let _lang_c2s = r.read_name_list()?;
        let _lang_s2c = r.read_name_list()?;
        let first_kex_packet_follows = r.read_bool()?;
        let _reserved = r.read_u32()?;
        Ok(Self {
            cookie,
            kex_algorithms,
            server_host_key_algorithms,
            enc_c2s,
            enc_s2c,
            mac_c2s,
            mac_s2c,
            comp_c2s,
            comp_s2c,
            first_kex_packet_follows,
        })
    }
}

fn build_kexinit_inner(
    cookie: [u8; 16],
    ciphers: &[&str],
    strict_ext: Option<&str>,
) -> Vec<u8> {
    let cipher_list = if ciphers.is_empty() {
        SUPPORTED_CIPHERS
    } else {
        ciphers
    };
    let mut kex_list: Vec<&str> = SUPPORTED_KEX_ALGS.to_vec();
    if let Some(ext) = strict_ext {
        kex_list.push(ext);
    }
    let mut w = SshWriter::with_capacity(256);
    w.write_u8(msg::KEXINIT);
    w.write_raw(&cookie);
    w.write_name_list(&kex_list);
    w.write_name_list(SUPPORTED_HOST_KEY_ALGS);
    w.write_name_list(cipher_list);
    w.write_name_list(cipher_list);
    w.write_name_list(SUPPORTED_MACS);
    w.write_name_list(SUPPORTED_MACS);
    w.write_name_list(SUPPORTED_COMPRESSION);
    w.write_name_list(SUPPORTED_COMPRESSION);
    w.write_name_list(&[]); // languages_client_to_server
    w.write_name_list(&[]); // languages_server_to_client
    w.write_bool(false); // first_kex_packet_follows
    w.write_u32(0); // reserved
    w.into_vec()
}

/// Builds an `SSH_MSG_KEXINIT` payload (including the leading byte `20`) advertising `ciphers`.
pub fn build_kexinit(cookie: [u8; 16], ciphers: &[&str]) -> Vec<u8> {
    build_kexinit_inner(cookie, ciphers, None)
}

/// Builds the client's initial `SSH_MSG_KEXINIT` payload advertising strict KEX support.
pub fn build_initial_client_kexinit(cookie: [u8; 16], ciphers: &[&str]) -> Vec<u8> {
    build_kexinit_inner(cookie, ciphers, Some(KEX_STRICT_CLIENT_EXT))
}

/// Builds the server's `SSH_MSG_KEXINIT` payload (including the leading byte `20`).
pub fn build_server_kexinit(cookie: [u8; 16]) -> Vec<u8> {
    build_kexinit_inner(cookie, SUPPORTED_CIPHERS, None)
}

/// Builds the server's initial `SSH_MSG_KEXINIT` payload advertising strict KEX support.
pub fn build_initial_server_kexinit(cookie: [u8; 16]) -> Vec<u8> {
    build_kexinit_inner(cookie, SUPPORTED_CIPHERS, Some(KEX_STRICT_SERVER_EXT))
}

/// Outcome of RFC 4253 §7.1 algorithm negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NegotiatedAlgorithms {
    pub cipher_c2s: CipherAlgorithm,
    pub cipher_s2c: CipherAlgorithm,
    /// True if client set `first_kex_packet_follows` with a wrong initial guess so the next
    /// KEX packet must be discarded per RFC 4253 §7.1.
    pub discard_first_kex_packet: bool,
    /// True if peer advertised OpenSSH strict KEX (`kex-strict-*-v00@openssh.com`).
    pub strict_kex: bool,
}

fn first_match<'a>(client: &'a [String], server: &[&str]) -> Option<&'a str> {
    for c in client {
        if server.contains(&c.as_str()) {
            return Some(c.as_str());
        }
    }
    None
}

/// Negotiates KEX, host key, cipher, and compression algorithms per RFC 4253 §7.1
/// (first algorithm on client's list also supported by server).
pub fn negotiate_algorithms(client: &KexInit) -> Result<NegotiatedAlgorithms, SshError> {
    let _kex = first_match(&client.kex_algorithms, SUPPORTED_KEX_ALGS)
        .ok_or(SshError::NoCommonAlgorithm("kex"))?;
    let _host_key = first_match(&client.server_host_key_algorithms, SUPPORTED_HOST_KEY_ALGS)
        .ok_or(SshError::NoCommonAlgorithm("host key"))?;
    let enc_c2s_name = first_match(&client.enc_c2s, SUPPORTED_CIPHERS)
        .ok_or(SshError::NoCommonAlgorithm("encryption (c2s)"))?;
    let enc_s2c_name = first_match(&client.enc_s2c, SUPPORTED_CIPHERS)
        .ok_or(SshError::NoCommonAlgorithm("encryption (s2c)"))?;
    let _comp_c2s = first_match(&client.comp_c2s, SUPPORTED_COMPRESSION)
        .ok_or(SshError::NoCommonAlgorithm("compression (c2s)"))?;
    let _comp_s2c = first_match(&client.comp_s2c, SUPPORTED_COMPRESSION)
        .ok_or(SshError::NoCommonAlgorithm("compression (s2c)"))?;

    let cipher_c2s = CipherAlgorithm::from_name(enc_c2s_name)
        .ok_or(SshError::NoCommonAlgorithm("encryption (c2s)"))?;
    let cipher_s2c = CipherAlgorithm::from_name(enc_s2c_name)
        .ok_or(SshError::NoCommonAlgorithm("encryption (s2c)"))?;

    let guess_ok = client.kex_algorithms.first().map(String::as_str)
        == SUPPORTED_KEX_ALGS.first().copied()
        && client
            .server_host_key_algorithms
            .first()
            .map(String::as_str)
            == SUPPORTED_HOST_KEY_ALGS.first().copied();
    let strict_kex = client
        .kex_algorithms
        .iter()
        .any(|a| a == KEX_STRICT_CLIENT_EXT);

    Ok(NegotiatedAlgorithms {
        cipher_c2s,
        cipher_s2c,
        discard_first_kex_packet: client.first_kex_packet_follows && !guess_ok,
        strict_kex,
    })
}

fn first_client_match<'a>(client: &[&'a str], server: &[String]) -> Option<&'a str> {
    for &c in client {
        if server.iter().any(|s| s.as_str() == c) {
            return Some(c);
        }
    }
    None
}

/// Negotiates KEX, host key, cipher, and compression algorithms from the client's perspective
/// per RFC 4253 §7.1 (first algorithm on client's preference list also supported by server).
pub fn negotiate_client_algorithms(
    client_ciphers: &[&str],
    server: &KexInit,
) -> Result<NegotiatedAlgorithms, SshError> {
    let ciphers = if client_ciphers.is_empty() {
        SUPPORTED_CIPHERS
    } else {
        client_ciphers
    };
    let _kex = first_client_match(SUPPORTED_KEX_ALGS, &server.kex_algorithms)
        .ok_or(SshError::NoCommonAlgorithm("kex"))?;
    let _host_key = first_client_match(SUPPORTED_HOST_KEY_ALGS, &server.server_host_key_algorithms)
        .ok_or(SshError::NoCommonAlgorithm("host key"))?;
    let enc_c2s_name = first_client_match(ciphers, &server.enc_c2s)
        .ok_or(SshError::NoCommonAlgorithm("encryption (c2s)"))?;
    let enc_s2c_name = first_client_match(ciphers, &server.enc_s2c)
        .ok_or(SshError::NoCommonAlgorithm("encryption (s2c)"))?;
    let _comp_c2s = first_client_match(SUPPORTED_COMPRESSION, &server.comp_c2s)
        .ok_or(SshError::NoCommonAlgorithm("compression (c2s)"))?;
    let _comp_s2c = first_client_match(SUPPORTED_COMPRESSION, &server.comp_s2c)
        .ok_or(SshError::NoCommonAlgorithm("compression (s2c)"))?;

    let cipher_c2s = CipherAlgorithm::from_name(enc_c2s_name)
        .ok_or(SshError::NoCommonAlgorithm("encryption (c2s)"))?;
    let cipher_s2c = CipherAlgorithm::from_name(enc_s2c_name)
        .ok_or(SshError::NoCommonAlgorithm("encryption (s2c)"))?;

    let guess_ok = server.kex_algorithms.first().map(String::as_str)
        == SUPPORTED_KEX_ALGS.first().copied()
        && server
            .server_host_key_algorithms
            .first()
            .map(String::as_str)
            == SUPPORTED_HOST_KEY_ALGS.first().copied();
    let strict_kex = server
        .kex_algorithms
        .iter()
        .any(|a| a == KEX_STRICT_SERVER_EXT);

    Ok(NegotiatedAlgorithms {
        cipher_c2s,
        cipher_s2c,
        discard_first_kex_packet: server.first_kex_packet_follows && !guess_ok,
        strict_kex,
    })
}

/// Computes the RFC 8731 §3.1 `curve25519-sha256` shared secret and server ephemeral public key.
///
/// Rejects all-zero shared secrets (low-order Curve25519 points) per RFC 8731 §3.1.
pub fn curve25519_key_agreement(
    mut server_secret: [u8; 32],
    client_public: &[u8],
) -> Result<([u8; 32], [u8; 32]), SshError> {
    if client_public.len() != 32 {
        zeroize_bytes(&mut server_secret);
        return Err(SshError::CryptoError("invalid X25519 public key length"));
    }
    let mut q_c = [0u8; 32];
    q_c.copy_from_slice(client_public);

    let q_s = x25519_public_key(server_secret);
    let mut shared = x25519(server_secret, q_c);
    zeroize_bytes(&mut server_secret);

    // Constant-time all-zero check (RFC 7748 §6.1 / RFC 8731 §3.1).
    let mut or_acc = 0u8;
    for b in shared {
        or_acc |= b;
    }
    if or_acc == 0 {
        zeroize_bytes(&mut shared);
        return Err(SshError::CryptoError("all-zero X25519 shared secret"));
    }
    Ok((q_s, shared))
}

/// Computes the RFC 8731 / RFC 5656 `curve25519-sha256` exchange hash `H = SHA-256(...)`.
#[allow(clippy::too_many_arguments)]
pub fn compute_exchange_hash(
    v_c: &[u8],
    v_s: &[u8],
    i_c: &[u8],
    i_s: &[u8],
    k_s: &[u8],
    q_c: &[u8; 32],
    q_s: &[u8; 32],
    shared_secret: &[u8; 32],
) -> [u8; 32] {
    let mut w = SshWriter::with_capacity(
        v_c.len() + v_s.len() + i_c.len() + i_s.len() + k_s.len() + 160,
    );
    w.write_bytes(v_c);
    w.write_bytes(v_s);
    w.write_bytes(i_c);
    w.write_bytes(i_s);
    w.write_bytes(k_s);
    w.write_bytes(q_c);
    w.write_bytes(q_s);
    w.write_mpint(shared_secret);

    let mut buf = w.into_vec();
    let mut h = Sha256::new();
    h.update(&buf);
    zeroize_bytes(&mut buf);
    h.finalize()
}

/// Derives `needed` bytes of key material per RFC 4253 §7.2:
///
/// `K1 = HASH(K || H || letter || session_id)`
/// `K2 = HASH(K || H || K1)`
/// `K3 = HASH(K || H || K1 || K2)` ...
pub fn derive_key(
    shared_secret: &[u8; 32],
    exchange_hash: &[u8; 32],
    letter: u8,
    session_id: &[u8; 32],
    needed: usize,
) -> Vec<u8> {
    if needed == 0 {
        return Vec::new();
    }
    let mut k_mpint = SshWriter::with_capacity(40);
    k_mpint.write_mpint(shared_secret);
    let mut k_encoded = k_mpint.into_vec();

    let mut out = Vec::with_capacity(needed.div_ceil(32) * 32);

    // K1 = HASH(K || H || X || session_id)
    let mut h = Sha256::new();
    h.update(&k_encoded);
    h.update(exchange_hash);
    h.update(&[letter]);
    h.update(session_id);
    out.extend_from_slice(&h.finalize());

    // Subsequent blocks: Kn = HASH(K || H || K1 || ... || K_{n-1})
    while out.len() < needed {
        let mut h = Sha256::new();
        h.update(&k_encoded);
        h.update(exchange_hash);
        h.update(&out);
        out.extend_from_slice(&h.finalize());
    }
    zeroize_bytes(&mut k_encoded);
    out.truncate(needed);
    out
}

/// Derives client-to-server (`rx` on server) and server-to-client (`tx` on server) cipher states
/// from the completed `curve25519-sha256` key exchange.
pub fn derive_cipher_states(
    shared_secret: &[u8; 32],
    exchange_hash: &[u8; 32],
    session_id: &[u8; 32],
    cipher_c2s: CipherAlgorithm,
    cipher_s2c: CipherAlgorithm,
) -> (CipherState, CipherState) {
    let c2s = derive_one_cipher(
        shared_secret,
        exchange_hash,
        session_id,
        b'A',
        b'C',
        cipher_c2s,
    );
    let s2c = derive_one_cipher(
        shared_secret,
        exchange_hash,
        session_id,
        b'B',
        b'D',
        cipher_s2c,
    );
    (c2s, s2c)
}

fn derive_one_cipher(
    shared_secret: &[u8; 32],
    exchange_hash: &[u8; 32],
    session_id: &[u8; 32],
    iv_letter: u8,
    key_letter: u8,
    alg: CipherAlgorithm,
) -> CipherState {
    let mut key_bytes = derive_key(
        shared_secret,
        exchange_hash,
        key_letter,
        session_id,
        alg.key_len(),
    );
    let state = match alg {
        CipherAlgorithm::ChaCha20Poly1305 => {
            // OpenSSH PROTOCOL.chacha20poly1305:
            // first 32 bytes = K_2 (main_ctx: payload + Poly1305 OTK)
            // second 32 bytes = K_1 (header_ctx: 4-byte packet length)
            let mut main_key = [0u8; 32];
            let mut header_key = [0u8; 32];
            main_key.copy_from_slice(&key_bytes[0..32]);
            header_key.copy_from_slice(&key_bytes[32..64]);
            CipherState::ChaCha20Poly1305 {
                main_key,
                header_key,
            }
        }
        CipherAlgorithm::Aes256Gcm => {
            let mut iv_bytes = derive_key(
                shared_secret,
                exchange_hash,
                iv_letter,
                session_id,
                alg.iv_len(),
            );
            let mut key = [0u8; 32];
            key.copy_from_slice(&key_bytes[0..32]);
            let mut iv_fixed = [0u8; 4];
            iv_fixed.copy_from_slice(&iv_bytes[0..4]);
            let iv_counter = u64::from_be_bytes([
                iv_bytes[4],
                iv_bytes[5],
                iv_bytes[6],
                iv_bytes[7],
                iv_bytes[8],
                iv_bytes[9],
                iv_bytes[10],
                iv_bytes[11],
            ]);
            zeroize_bytes(&mut iv_bytes);
            CipherState::Aes256Gcm {
                key,
                iv_fixed,
                iv_counter,
            }
        }
    };
    zeroize_bytes(&mut key_bytes);
    state
}
