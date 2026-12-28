//! SSH-2 binary packet framing (RFC 4253 §6) and AEAD transport encryption:
//! - `chacha20-poly1305@openssh.com` (OpenSSH `PROTOCOL.chacha20poly1305`)
//! - `aes256-gcm@openssh.com` (RFC 5647 / OpenSSH AES-256-GCM)

use alloc::vec::Vec;

use cairn_crypto::{
    AEAD_TAG_LEN, aes256_gcm_open, aes256_gcm_seal, chacha20_block, chacha20_xor, ct_eq,
    poly1305_mac, zeroize_bytes,
};

use crate::wire::SshError;

/// Maximum accepted decrypted SSH packet length (256 KiB).
pub const MAX_PACKET_LEN: usize = 256 * 1024;

/// Hard per-key packet limit before refusing further encryption/decryption without rekey
/// (strictly below 2^32 to prevent 32-bit sequence nonce wraparound and AEAD limits).
pub const MAX_PACKETS_PER_KEY: u64 = 1u64 << 31;
/// Hard per-key encrypted byte limit (1 GiB, RFC 4253 §9).
pub const MAX_BYTES_PER_KEY: u64 = 1u64 << 30;
/// Soft per-key packet threshold for initiating RFC 4253 §9 key re-exchange.
pub const REKEY_PACKETS_THRESHOLD: u64 = 1u64 << 30;
/// Soft per-key byte threshold for initiating RFC 4253 §9 key re-exchange (512 MiB).
pub const REKEY_BYTES_THRESHOLD: u64 = 512 * 1024 * 1024;

/// Minimum RFC 4253 §6 padding length.
const MIN_PADDING_LEN: usize = 4;

/// Active cipher state for one direction (client->server or server->client).
#[derive(Clone)]
pub enum CipherState {
    /// Unencrypted binary packet framing used prior to `SSH_MSG_NEWKEYS`.
    None,
    /// OpenSSH `chacha20-poly1305@openssh.com`:
    /// - `main_key` (`K_2`, first 32B): Poly1305 OTK (block 0) + payload stream (block 1..).
    /// - `header_key` (`K_1`, second 32B): 4-byte packet length encryption (block 0).
    ChaCha20Poly1305 {
        main_key: [u8; 32],
        header_key: [u8; 32],
    },
    /// OpenSSH / RFC 5647 `aes256-gcm@openssh.com`:
    /// - 4-byte unencrypted packet length as AAD.
    /// - 12-byte IV = `iv_fixed (4B) || iv_counter (8B big-endian)`, incrementing per packet.
    Aes256Gcm {
        key: [u8; 32],
        iv_fixed: [u8; 4],
        iv_counter: u64,
    },
}

impl Drop for CipherState {
    fn drop(&mut self) {
        match self {
            Self::None => {}
            Self::ChaCha20Poly1305 {
                main_key,
                header_key,
            } => {
                zeroize_bytes(main_key);
                zeroize_bytes(header_key);
            }
            Self::Aes256Gcm {
                key,
                iv_fixed,
                iv_counter,
            } => {
                zeroize_bytes(key);
                zeroize_bytes(iv_fixed);
                *iv_counter = 0;
            }
        }
    }
}

/// Computes the 12-byte RFC 8439 nonce equivalent to OpenSSH's 64-bit counter + 64-bit
/// big-endian sequence-number nonce (`counter_hi = 0`, `iv = (seq as u64).to_be_bytes()`).
#[inline]
fn openssh_chacha_nonce(seq: u32) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&(seq as u64).to_be_bytes());
    nonce
}

/// Bidirectional SSH-2 binary packet encoder/decoder with independent rx/tx cipher states
/// and sequence numbers.
pub struct PacketCodec {
    rx_cipher: CipherState,
    tx_cipher: CipherState,
    rx_seq: u32,
    tx_seq: u32,
    rx_packets: u64,
    tx_packets: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    pad_state: u64,
}

impl PacketCodec {
    /// Creates a fresh plaintext packet codec seeded with 8 bytes of random padding entropy.
    pub fn new(pad_seed: u64) -> Self {
        Self {
            rx_cipher: CipherState::None,
            tx_cipher: CipherState::None,
            rx_seq: 0,
            tx_seq: 0,
            rx_packets: 0,
            tx_packets: 0,
            rx_bytes: 0,
            tx_bytes: 0,
            pad_state: pad_seed ^ 0x9E37_79B9_7F4A_7C15,
        }
    }

    /// Replaces the receive cipher (activated immediately after receiving `SSH_MSG_NEWKEYS`).
    #[inline]
    pub fn set_rx_cipher(&mut self, cipher: CipherState) {
        self.rx_cipher = cipher;
        self.rx_packets = 0;
        self.rx_bytes = 0;
    }

    /// Replaces the transmit cipher (activated immediately after sending `SSH_MSG_NEWKEYS`).
    #[inline]
    pub fn set_tx_cipher(&mut self, cipher: CipherState) {
        self.tx_cipher = cipher;
        self.tx_packets = 0;
        self.tx_bytes = 0;
    }

    /// Resets the receive packet sequence number to 0 (OpenSSH strict KEX initial `NEWKEYS`).
    #[inline]
    pub fn reset_rx_seq(&mut self) {
        self.rx_seq = 0;
    }

    /// Resets the transmit packet sequence number to 0 (OpenSSH strict KEX initial `NEWKEYS`).
    #[inline]
    pub fn reset_tx_seq(&mut self) {
        self.tx_seq = 0;
    }

    /// Returns `true` when either active encrypted direction has reached the RFC 4253 §9
    /// soft rekey threshold and should initiate key re-exchange.
    #[inline]
    pub fn needs_rekey(&self) -> bool {
        let tx_enc = !matches!(self.tx_cipher, CipherState::None);
        let rx_enc = !matches!(self.rx_cipher, CipherState::None);
        (tx_enc
            && (self.tx_packets >= REKEY_PACKETS_THRESHOLD
                || self.tx_bytes >= REKEY_BYTES_THRESHOLD))
            || (rx_enc
                && (self.rx_packets >= REKEY_PACKETS_THRESHOLD
                    || self.rx_bytes >= REKEY_BYTES_THRESHOLD))
    }

    #[inline]
    pub const fn rx_seq(&self) -> u32 {
        self.rx_seq
    }

    #[inline]
    pub const fn tx_seq(&self) -> u32 {
        self.tx_seq
    }

    /// Fast xorshift64* PRNG for non-zero RFC 4253 packet padding bytes.
    #[inline]
    fn fill_padding(&mut self, dst: &mut [u8]) {
        for b in dst {
            let mut x = self.pad_state;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.pad_state = x;
            *b = (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
        }
    }

    /// Encodes and (if encrypted) seals a single SSH-2 binary packet into `out`.
    ///
    /// Fails closed if the active encrypted key has reached [`MAX_PACKETS_PER_KEY`] or
    /// [`MAX_BYTES_PER_KEY`] without rekeying, preventing 32-bit nonce wraparound.
    pub fn encode_packet(&mut self, payload: &[u8], out: &mut Vec<u8>) -> Result<(), SshError> {
        let is_encrypted = !matches!(self.tx_cipher, CipherState::None);
        if is_encrypted
            && (self.tx_packets >= MAX_PACKETS_PER_KEY
                || self.tx_bytes.saturating_add(payload.len() as u64) > MAX_BYTES_PER_KEY)
        {
            return Err(SshError::CryptoError("AEAD rekey limit exceeded"));
        }

        let seq = self.tx_seq;
        self.tx_seq = self.tx_seq.wrapping_add(1);
        if is_encrypted {
            self.tx_packets += 1;
            self.tx_bytes = self.tx_bytes.saturating_add(payload.len() as u64);
        }

        match &mut self.tx_cipher {
            CipherState::None => {
                // RFC 4253 §6: (4 + 1 + payload_len + pad_len) % 8 == 0, pad_len >= 4.
                let unpadded = 4 + 1 + payload.len();
                let mut pad_len = (8 - (unpadded % 8)) % 8;
                if pad_len < MIN_PADDING_LEN {
                    pad_len += 8;
                }
                let pkt_len = (1 + payload.len() + pad_len) as u32;
                out.reserve(4 + pkt_len as usize);
                out.extend_from_slice(&pkt_len.to_be_bytes());
                out.push(pad_len as u8);
                out.extend_from_slice(payload);
                let pad_start = out.len();
                out.resize(pad_start + pad_len, 0);
                self.fill_padding(&mut out[pad_start..]);
            }
            CipherState::ChaCha20Poly1305 {
                main_key,
                header_key,
            } => {
                // OpenSSH PROTOCOL.chacha20poly1305:
                // aadlen = 4 is excluded from block-size alignment; (1 + payload + pad) % 8 == 0.
                let mut main_key = *main_key;
                let mut header_key = *header_key;
                let unpadded = 1 + payload.len();
                let mut pad_len = (8 - (unpadded % 8)) % 8;
                if pad_len < MIN_PADDING_LEN {
                    pad_len += 8;
                }
                let pkt_len = (1 + payload.len() + pad_len) as u32;
                let nonce = openssh_chacha_nonce(seq);

                // 1. Encrypt 4-byte packet length with K_1 (header_key), counter = 0.
                let mut hdr_ks = chacha20_block(&header_key, 0, &nonce);
                let mut enc_len = pkt_len.to_be_bytes();
                for i in 0..4 {
                    enc_len[i] ^= hdr_ks[i];
                }
                zeroize_bytes(&mut hdr_ks);

                // 2. Generate Poly1305 one-time key with K_2 (main_key), counter = 0.
                let mut otk_block = chacha20_block(&main_key, 0, &nonce);
                let mut otk = [0u8; 32];
                otk.copy_from_slice(&otk_block[..32]);
                zeroize_bytes(&mut otk_block);

                // 3. Build plaintext body and encrypt with K_2, counter = 1.
                let mut body = Vec::with_capacity(pkt_len as usize);
                body.push(pad_len as u8);
                body.extend_from_slice(payload);
                let pad_start = body.len();
                body.resize(pad_start + pad_len, 0);
                self.fill_padding(&mut body[pad_start..]);
                chacha20_xor(&main_key, 1, &nonce, &mut body);

                // 4. Poly1305 MAC over (enc_len || enc_body).
                let start = out.len();
                out.reserve(4 + body.len() + AEAD_TAG_LEN);
                out.extend_from_slice(&enc_len);
                out.extend_from_slice(&body);
                let tag = poly1305_mac(&otk, &out[start..]);
                out.extend_from_slice(&tag);

                zeroize_bytes(&mut otk);
                zeroize_bytes(&mut main_key);
                zeroize_bytes(&mut header_key);
            }
            CipherState::Aes256Gcm {
                key,
                iv_fixed,
                iv_counter,
            } => {
                // RFC 5647 / OpenSSH aes256-gcm@openssh.com:
                // aadlen = 4 (unencrypted length); (1 + payload + pad) % 16 == 0, pad >= 4.
                let mut key = *key;
                let mut iv = [0u8; 12];
                iv[..4].copy_from_slice(iv_fixed);
                iv[4..12].copy_from_slice(&iv_counter.to_be_bytes());
                *iv_counter = iv_counter.wrapping_add(1);

                let unpadded = 1 + payload.len();
                let mut pad_len = (16 - (unpadded % 16)) % 16;
                if pad_len < MIN_PADDING_LEN {
                    pad_len += 16;
                }
                let pkt_len = (1 + payload.len() + pad_len) as u32;
                let len_bytes = pkt_len.to_be_bytes();

                let mut body = Vec::with_capacity(pkt_len as usize);
                body.push(pad_len as u8);
                body.extend_from_slice(payload);
                let pad_start = body.len();
                body.resize(pad_start + pad_len, 0);
                self.fill_padding(&mut body[pad_start..]);

                let (ciphertext, tag) = aes256_gcm_seal(&key, &iv, &len_bytes, &body);
                zeroize_bytes(&mut body);
                zeroize_bytes(&mut key);
                zeroize_bytes(&mut iv);
                out.reserve(4 + ciphertext.len() + AEAD_TAG_LEN);
                out.extend_from_slice(&len_bytes);
                out.extend_from_slice(&ciphertext);
                out.extend_from_slice(&tag);
            }
        }
        Ok(())
    }

    /// Attempts to decode one complete SSH-2 binary packet from `input`.
    ///
    /// Returns:
    /// - `Ok(None)` if more bytes are needed.
    /// - `Ok(Some((payload, consumed_bytes)))` on success (advancing `rx_seq` and any IV counter).
    /// - `Err(_)` if length/padding is invalid, AEAD MAC authentication fails, or rekey limit is exceeded.
    pub fn try_decode_packet(&mut self, input: &[u8]) -> Result<Option<(Vec<u8>, usize)>, SshError> {
        if input.len() < 4 {
            return Ok(None);
        }

        if !matches!(self.rx_cipher, CipherState::None)
            && (self.rx_packets >= MAX_PACKETS_PER_KEY || self.rx_bytes >= MAX_BYTES_PER_KEY)
        {
            return Err(SshError::CryptoError("peer exceeded AEAD rekey limit"));
        }

        let seq = self.rx_seq;

        match &mut self.rx_cipher {
            CipherState::None => {
                let pkt_len = u32::from_be_bytes([input[0], input[1], input[2], input[3]]) as usize;
                if !(MIN_PADDING_LEN + 2..=MAX_PACKET_LEN).contains(&pkt_len) {
                    return Err(SshError::InvalidPacket);
                }
                let total = 4 + pkt_len;
                if input.len() < total {
                    return Ok(None);
                }
                let pad_len = input[4] as usize;
                if pad_len < MIN_PADDING_LEN || 1 + pad_len > pkt_len {
                    return Err(SshError::InvalidPacket);
                }
                let payload_len = pkt_len - 1 - pad_len;
                let payload = input[5..5 + payload_len].to_vec();
                self.rx_seq = self.rx_seq.wrapping_add(1);
                Ok(Some((payload, total)))
            }
            CipherState::ChaCha20Poly1305 {
                main_key,
                header_key,
            } => {
                let nonce = openssh_chacha_nonce(seq);
                let mut hdr_ks = chacha20_block(header_key, 0, &nonce);
                let dec_len = [
                    input[0] ^ hdr_ks[0],
                    input[1] ^ hdr_ks[1],
                    input[2] ^ hdr_ks[2],
                    input[3] ^ hdr_ks[3],
                ];
                zeroize_bytes(&mut hdr_ks);
                let pkt_len = u32::from_be_bytes(dec_len) as usize;
                if !(MIN_PADDING_LEN + 2..=MAX_PACKET_LEN).contains(&pkt_len) {
                    return Err(SshError::InvalidPacket);
                }
                let total = 4 + pkt_len + AEAD_TAG_LEN;
                if input.len() < total {
                    return Ok(None);
                }

                // Verify Poly1305 MAC over (enc_len || enc_body) BEFORE decrypting payload.
                let mut otk_block = chacha20_block(main_key, 0, &nonce);
                let mut otk = [0u8; 32];
                otk.copy_from_slice(&otk_block[..32]);
                zeroize_bytes(&mut otk_block);
                let expected_tag = poly1305_mac(&otk, &input[..4 + pkt_len]);
                zeroize_bytes(&mut otk);
                let wire_tag = &input[4 + pkt_len..total];
                if !ct_eq(&expected_tag, wire_tag) {
                    return Err(SshError::BadMac);
                }

                let mut body = input[4..4 + pkt_len].to_vec();
                chacha20_xor(main_key, 1, &nonce, &mut body);

                let pad_len = body[0] as usize;
                if pad_len < MIN_PADDING_LEN || 1 + pad_len > pkt_len {
                    zeroize_bytes(&mut body);
                    return Err(SshError::InvalidPacket);
                }
                let payload_len = pkt_len - 1 - pad_len;
                let payload = body[1..1 + payload_len].to_vec();
                zeroize_bytes(&mut body);
                self.rx_seq = self.rx_seq.wrapping_add(1);
                self.rx_packets += 1;
                self.rx_bytes = self.rx_bytes.saturating_add(payload_len as u64);
                Ok(Some((payload, total)))
            }
            CipherState::Aes256Gcm {
                key,
                iv_fixed,
                iv_counter,
            } => {
                let len_bytes = [input[0], input[1], input[2], input[3]];
                let pkt_len = u32::from_be_bytes(len_bytes) as usize;
                if !(MIN_PADDING_LEN + 2..=MAX_PACKET_LEN).contains(&pkt_len) {
                    return Err(SshError::InvalidPacket);
                }
                let total = 4 + pkt_len + AEAD_TAG_LEN;
                if input.len() < total {
                    return Ok(None);
                }

                let mut iv = [0u8; 12];
                iv[..4].copy_from_slice(iv_fixed);
                iv[4..12].copy_from_slice(&iv_counter.to_be_bytes());

                let mut tag = [0u8; AEAD_TAG_LEN];
                tag.copy_from_slice(&input[4 + pkt_len..total]);

                let dec_res =
                    aes256_gcm_open(key, &iv, &len_bytes, &input[4..4 + pkt_len], &tag);
                zeroize_bytes(&mut iv);
                let mut body = dec_res.map_err(|_| SshError::BadMac)?;

                *iv_counter = iv_counter.wrapping_add(1);
                self.rx_seq = self.rx_seq.wrapping_add(1);

                let pad_len = body[0] as usize;
                if pad_len < MIN_PADDING_LEN || 1 + pad_len > pkt_len {
                    zeroize_bytes(&mut body);
                    return Err(SshError::InvalidPacket);
                }
                let payload_len = pkt_len - 1 - pad_len;
                let payload = body[1..1 + payload_len].to_vec();
                zeroize_bytes(&mut body);
                self.rx_packets += 1;
                self.rx_bytes = self.rx_bytes.saturating_add(payload_len as u64);
                Ok(Some((payload, total)))
            }
        }
    }
}
