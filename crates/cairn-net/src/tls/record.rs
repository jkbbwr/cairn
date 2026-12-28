//! TLS 1.3 traffic keys, record layer encryption/decryption, and application-data transport.

use alloc::format;
use alloc::vec::Vec;

use cairn_abi::errno;

use super::key_schedule::TlsSecret;
use super::{
    AEAD_TAG_LEN, CONTENT_ALERT, CONTENT_APPLICATION_DATA, CONTENT_CHANGE_CIPHER_SPEC,
    CONTENT_HANDSHAKE, MAX_CIPHERTEXT_RECORD, MAX_PLAINTEXT_FRAG, TLS_AES_128_GCM_SHA256,
    TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, TLS_VERSION_1_2, Tls13Client, TlsError,
    TlsState, TlsVerifyMode, aes128_gcm_open, aes128_gcm_seal, aes256_gcm_open, aes256_gcm_seal,
    chacha20_poly1305_open, chacha20_poly1305_seal, zeroize_bytes,
};

#[derive(Clone)]
pub(super) struct TrafficKeys {
    cipher_suite: u16,
    key: [u8; 32],
    iv: [u8; 12],
    seq: u64,
}

impl Drop for TrafficKeys {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.key);
        zeroize_bytes(&mut self.iv);
        // SAFETY: `&mut self.seq` is a valid, aligned, exclusively borrowed `&mut u64`.
        unsafe {
            core::ptr::write_volatile(&mut self.seq, 0);
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

impl TrafficKeys {
    pub(super) fn from_traffic_secret(cipher_suite: u16, secret: &TlsSecret) -> Self {
        let mut key = [0u8; 32];
        let mut iv = [0u8; 12];
        let key_len = if cipher_suite == TLS_AES_128_GCM_SHA256 {
            16
        } else {
            32
        };
        secret.expand_label(b"key", &[], &mut key[..key_len]);
        secret.expand_label(b"iv", &[], &mut iv);
        Self {
            cipher_suite,
            key,
            iv,
            seq: 0,
        }
    }

    fn next_nonce(&mut self) -> Result<[u8; 12], i64> {
        if self.seq == u64::MAX {
            return Err(errno::ERR_OVERFLOW);
        }
        let mut nonce = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        self.seq += 1;
        Ok(nonce)
    }

    pub(super) fn encrypt_record(
        &mut self,
        inner_type: u8,
        payload: &[u8],
    ) -> Result<Vec<u8>, i64> {
        let mut inner = Vec::with_capacity(payload.len() + 1);
        inner.extend_from_slice(payload);
        inner.push(inner_type);

        let ct_len = inner.len() + AEAD_TAG_LEN;
        if ct_len > MAX_CIPHERTEXT_RECORD {
            return Err(errno::ERR_INVAL);
        }
        let header = [
            CONTENT_APPLICATION_DATA,
            (TLS_VERSION_1_2 >> 8) as u8,
            (TLS_VERSION_1_2 & 0xFF) as u8,
            (ct_len >> 8) as u8,
            (ct_len & 0xFF) as u8,
        ];
        let nonce = self.next_nonce()?;
        let (ct, tag) = match self.cipher_suite {
            TLS_CHACHA20_POLY1305_SHA256 => {
                chacha20_poly1305_seal(&self.key, &nonce, &header, &inner)
            }
            TLS_AES_128_GCM_SHA256 => {
                let mut k16 = [0u8; 16];
                k16.copy_from_slice(&self.key[..16]);
                let res = aes128_gcm_seal(&k16, &nonce, &header, &inner);
                zeroize_bytes(&mut k16);
                res
            }
            TLS_AES_256_GCM_SHA384 => aes256_gcm_seal(&self.key, &nonce, &header, &inner),
            _ => return Err(errno::ERR_INVAL),
        };

        let mut rec = Vec::with_capacity(5 + ct_len);
        rec.extend_from_slice(&header);
        rec.extend_from_slice(&ct);
        rec.extend_from_slice(&tag);
        Ok(rec)
    }

    pub(super) fn decrypt_record(&mut self, record: &[u8]) -> Result<(u8, Vec<u8>), i64> {
        if record.len() < 5 + 1 + AEAD_TAG_LEN {
            return Err(errno::ERR_INVAL);
        }
        if record[0] != CONTENT_APPLICATION_DATA {
            return Err(errno::ERR_INVAL);
        }
        let body_len = u16::from_be_bytes([record[3], record[4]]) as usize;
        if record.len() != 5 + body_len || body_len < 1 + AEAD_TAG_LEN {
            return Err(errno::ERR_INVAL);
        }

        let aad = &record[0..5];
        let ct = &record[5..record.len() - AEAD_TAG_LEN];
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&record[record.len() - AEAD_TAG_LEN..]);

        let nonce = self.next_nonce()?;
        let mut inner = match self.cipher_suite {
            TLS_CHACHA20_POLY1305_SHA256 => {
                chacha20_poly1305_open(&self.key, &nonce, aad, ct, &tag)?
            }
            TLS_AES_128_GCM_SHA256 => {
                let mut k16 = [0u8; 16];
                k16.copy_from_slice(&self.key[..16]);
                let res = aes128_gcm_open(&k16, &nonce, aad, ct, &tag);
                zeroize_bytes(&mut k16);
                res?
            }
            TLS_AES_256_GCM_SHA384 => aes256_gcm_open(&self.key, &nonce, aad, ct, &tag)?,
            _ => return Err(errno::ERR_INVAL),
        };

        // RFC 8446 §5.4: strip zero padding bytes to find trailing content type.
        while inner.last() == Some(&0) {
            inner.pop();
        }
        let content_type = inner.pop().ok_or(errno::ERR_INVAL)?;
        Ok((content_type, inner))
    }
}

pub(super) fn wrap_handshake_msg(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(msg_type);
    out.push(((len >> 16) & 0xFF) as u8);
    out.push(((len >> 8) & 0xFF) as u8);
    out.push((len & 0xFF) as u8);
    out.extend_from_slice(body);
    out
}

pub(super) fn wrap_plaintext_record(
    content_type: u8,
    legacy_version: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(content_type);
    out.extend_from_slice(&legacy_version.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

impl Tls13Client {
    /// Encrypts application `plaintext` into one or more TLS 1.3 `TLSCiphertext` records
    /// using the active client application traffic keys.
    ///
    /// Any queued post-handshake control records (such as a `KeyUpdate` response encrypted
    /// under the previous generation keys) are emitted first in wire order.
    pub fn encrypt_app_data(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, i64> {
        if self.state != TlsState::Established {
            return Err(errno::ERR_INVAL);
        }
        let mut out = self.take_pending_tx();
        let tx = self.tx_keys.as_mut().ok_or(errno::ERR_INVAL)?;
        if plaintext.is_empty() {
            let rec = tx.encrypt_record(CONTENT_APPLICATION_DATA, &[])?;
            out.extend_from_slice(&rec);
            return Ok(out);
        }
        out.reserve(plaintext.len() + 32);
        for chunk in plaintext.chunks(MAX_PLAINTEXT_FRAG) {
            let rec = tx.encrypt_record(CONTENT_APPLICATION_DATA, chunk)?;
            out.extend_from_slice(&rec);
        }
        Ok(out)
    }

    /// Decrypts a single complete TLS 1.3 ciphertext record using the active receive keys,
    /// returning `(inner_content_type, plaintext)`.
    pub fn decrypt_record(&mut self, record: &[u8]) -> Result<(u8, Vec<u8>), i64> {
        let rx = self.rx_keys.as_mut().ok_or(errno::ERR_INVAL)?;
        rx.decrypt_record(record)
    }

    /// Feeds encrypted bytes received after handshake establishment, decrypts complete
    /// TLS 1.3 records, ignores post-handshake tickets/CCS, and returns
    /// `(decrypted_app_data, received_close_notify)`.
    pub fn process_app_bytes(&mut self, data: &[u8]) -> Result<(Vec<u8>, bool), i64> {
        if self.state != TlsState::Established {
            return Err(errno::ERR_INVAL);
        }
        self.rx_wire_buf.extend_from_slice(data);

        let mut app_out = Vec::new();
        let mut closed = false;
        let mut pos = 0usize;

        while self.rx_wire_buf.len() - pos >= 5 {
            let rec_type = self.rx_wire_buf[pos];
            let rec_len = u16::from_be_bytes([
                self.rx_wire_buf[pos + 3],
                self.rx_wire_buf[pos + 4],
            ]) as usize;
            if rec_len > MAX_CIPHERTEXT_RECORD {
                if pos > 0 {
                    self.rx_wire_buf.drain(..pos);
                }
                return Err(errno::ERR_INVAL);
            }
            let total = 5 + rec_len;
            if self.rx_wire_buf.len() - pos < total {
                break;
            }
            let rec_start = pos;
            pos += total;

            match rec_type {
                CONTENT_CHANGE_CIPHER_SPEC => {}
                CONTENT_APPLICATION_DATA => {
                    let rx = self.rx_keys.as_mut().ok_or(errno::ERR_INVAL)?;
                    let dec_res = rx.decrypt_record(&self.rx_wire_buf[rec_start..pos]);
                    let (inner_type, plaintext) = match dec_res {
                        Ok(v) => v,
                        Err(e) => {
                            self.rx_wire_buf.drain(..pos);
                            return Err(e);
                        }
                    };
                    match inner_type {
                        CONTENT_APPLICATION_DATA => app_out.extend_from_slice(&plaintext),
                        CONTENT_HANDSHAKE => {
                            // Post-handshake messages: NewSessionTicket / KeyUpdate (RFC 8446 §4.6).
                            self.rx_hs_buf.extend_from_slice(&plaintext);
                            if let Err(err) = self.drain_post_handshake_messages() {
                                self.rx_wire_buf.drain(..pos);
                                self.last_error = Some(err);
                                return Err(err.to_errno());
                            }
                        }
                        CONTENT_ALERT => {
                            if plaintext.len() >= 2 && plaintext[1] == 0 {
                                // close_notify (desc = 0).
                                self.state = TlsState::Closed;
                                closed = true;
                                break;
                            }
                            self.rx_wire_buf.drain(..pos);
                            return Err(errno::ERR_INVAL);
                        }
                        _ => {
                            self.rx_wire_buf.drain(..pos);
                            return Err(errno::ERR_INVAL);
                        }
                    }
                }
                CONTENT_ALERT => {
                    // RFC 8446 §5.1 / §6.1: once application traffic keys are established,
                    // all alerts MUST be encrypted inside TLSCiphertext.
                    self.rx_wire_buf.drain(..pos);
                    self.last_error = Some(TlsError::UnexpectedMessage);
                    return Err(errno::ERR_INVAL);
                }
                _ => {
                    self.rx_wire_buf.drain(..pos);
                    return Err(errno::ERR_INVAL);
                }
            }
        }
        if pos == self.rx_wire_buf.len() {
            self.rx_wire_buf.clear();
        } else if pos > 0 {
            self.rx_wire_buf.drain(..pos);
        }

        Ok((app_out, closed))
    }

    /// Builds an encrypted TLS 1.3 `close_notify` alert record, prepending any
    /// queued post-handshake control records (such as `KeyUpdate`).
    pub fn build_close_notify(&mut self) -> Result<Vec<u8>, i64> {
        let mut out = self.take_pending_tx();
        let tx = self.tx_keys.as_mut().ok_or(errno::ERR_INVAL)?;
        self.state = TlsState::Closed;
        let rec = tx.encrypt_record(CONTENT_ALERT, &[1, 0])?;
        out.extend_from_slice(&rec);
        Ok(out)
    }

    /// Executes a complete TLS 1.3 handshake + encrypted HTTP/1.1 `GET` request over
    /// transport closures `(send, recv)` using explicit [`TlsVerifyMode`].
    #[allow(clippy::too_many_arguments)]
    pub fn https_get_over_verified<S, R>(
        hostname: &str,
        path: &str,
        client_random: [u8; 32],
        ephemeral_secret: [u8; 32],
        verify: TlsVerifyMode<'_>,
        send: &mut S,
        recv: &mut R,
    ) -> Result<Vec<u8>, i64>
    where
        S: FnMut(&[u8]) -> Result<(), i64>,
        R: FnMut() -> Result<Vec<u8>, i64>,
    {
        let mut client = Self::new_with_mode(hostname, client_random, ephemeral_secret, verify);
        client.handshake(send, recv)?;

        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\nUser-Agent: CairnOS/0.1\r\n\r\n"
        );
        let enc_req = client.encrypt_app_data(req.as_bytes())?;
        send(&enc_req)?;

        let mut response = Vec::new();
        // Process any application data bytes that arrived coalesced with the handshake flight.
        if !client.rx_wire_buf.is_empty() {
            let (app, closed) = client.process_app_bytes(&[])?;
            let pending = client.take_pending_tx();
            if !pending.is_empty() {
                send(&pending)?;
            }
            response.extend_from_slice(&app);
            if closed {
                if let Ok(cn) = client.build_close_notify() {
                    let _ = send(&cn);
                }
                return Ok(response);
            }
        }

        loop {
            match recv() {
                Ok(chunk) if chunk.is_empty() => break,
                Ok(chunk) => {
                    let (app, closed) = client.process_app_bytes(&chunk)?;
                    let pending = client.take_pending_tx();
                    if !pending.is_empty() {
                        send(&pending)?;
                    }
                    response.extend_from_slice(&app);
                    if closed {
                        break;
                    }
                }
                Err(errno::ERR_TIMEOUT) if !response.is_empty() => break,
                Err(e) => return Err(e),
            }
        }

        if client.state == TlsState::Established {
            if let Ok(cn) = client.build_close_notify() {
                let _ = send(&cn);
            }
        }

        Ok(response)
    }

    /// Backwards-compatible convenience helper using `TlsVerifyMode::InsecureNoVerify`.
    /// Prefer [`Self::https_get_over_verified`] with `TlsVerifyMode::Strict`.
    pub fn https_get_over<S, R>(
        hostname: &str,
        path: &str,
        client_random: [u8; 32],
        ephemeral_secret: [u8; 32],
        send: &mut S,
        recv: &mut R,
    ) -> Result<Vec<u8>, i64>
    where
        S: FnMut(&[u8]) -> Result<(), i64>,
        R: FnMut() -> Result<Vec<u8>, i64>,
    {
        Self::https_get_over_verified(
            hostname,
            path,
            client_random,
            ephemeral_secret,
            TlsVerifyMode::InsecureNoVerify,
            send,
            recv,
        )
    }
}
