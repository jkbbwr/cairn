//! SSH-2 Connection Protocol channels (RFC 4254):
//! `session` open/confirm, flow-control windows (`CHANNEL_WINDOW_ADJUST`),
//! `pty-req`, `window-change`, `shell`, `exec`, `env`, `signal`, `exit-status`,
//! `CHANNEL_DATA`, `CHANNEL_EXTENDED_DATA`, `CHANNEL_EOF`, and `CHANNEL_CLOSE`.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use crate::wire::{SshError, SshReader, SshWriter, msg, open_fail};

/// Initial local receive window advertised per channel (256 KiB).
pub const INITIAL_WINDOW_SIZE: u32 = 256 * 1024;

/// Threshold below which the server automatically sends `SSH_MSG_CHANNEL_WINDOW_ADJUST`.
const WINDOW_REFILL_THRESHOLD: u32 = INITIAL_WINDOW_SIZE / 2;

/// Maximum single channel data packet payload size advertised by the server (32 KiB).
pub const CHANNEL_MAX_PACKET_SIZE: u32 = 32 * 1024;

/// Queued outbound data chunk awaiting remote window capacity.
#[derive(Clone, Debug)]
struct PendingOutbound {
    /// `None` for normal `SSH_MSG_CHANNEL_DATA`, `Some(code)` for `SSH_MSG_CHANNEL_EXTENDED_DATA`.
    extended_type: Option<u32>,
    data: Vec<u8>,
    offset: usize,
}

/// Per-channel state tracked by the server.
#[derive(Clone, Debug)]
pub struct ChannelState {
    pub local_id: u32,
    pub remote_id: u32,
    pub local_window: u32,
    pub remote_window: u32,
    pub remote_max_packet: u32,
    pub eof_sent: bool,
    pub eof_received: bool,
    pub close_sent: bool,
    pub close_received: bool,
    pending_tx: VecDeque<PendingOutbound>,
    pending_exit_status: Option<u32>,
    pending_eof: bool,
    pending_close: bool,
}

/// High-level events produced by [`ChannelTable`] for the server/application layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChannelEvent {
    Open {
        channel_id: u32,
    },
    PtyRequest {
        channel_id: u32,
        term: String,
        cols: u32,
        rows: u32,
    },
    WindowChange {
        channel_id: u32,
        cols: u32,
        rows: u32,
    },
    Env {
        channel_id: u32,
        name: String,
        value: String,
    },
    Shell {
        channel_id: u32,
    },
    Exec {
        channel_id: u32,
        command: String,
    },
    Signal {
        channel_id: u32,
        signal: String,
    },
    Data {
        channel_id: u32,
        data: Vec<u8>,
    },
    ExtendedData {
        channel_id: u32,
        data_type: u32,
        data: Vec<u8>,
    },
    Eof {
        channel_id: u32,
    },
    Close {
        channel_id: u32,
    },
}

/// Manages all active RFC 4254 channels on a single SSH-2 connection.
#[derive(Default)]
pub struct ChannelTable {
    next_local_id: u32,
    channels: BTreeMap<u32, ChannelState>,
}

impl ChannelTable {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn get(&self, channel_id: u32) -> Option<&ChannelState> {
        self.channels.get(&channel_id)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.channels.is_empty()
    }

    /// Processes an incoming RFC 4254 channel message (`90..=100`).
    ///
    /// Returns any reply SSH packet payloads to transmit plus an optional [`ChannelEvent`].
    pub fn handle_message(
        &mut self,
        payload: &[u8],
    ) -> Result<(Vec<Vec<u8>>, Option<ChannelEvent>), SshError> {
        let mut r = SshReader::new(payload);
        let msg_type = r.read_u8()?;
        let mut replies = Vec::new();

        match msg_type {
            msg::CHANNEL_OPEN => {
                let channel_type = r.read_str()?;
                let sender_channel = r.read_u32()?;
                let initial_window = r.read_u32()?;
                let max_packet = r.read_u32()?;

                if channel_type != "session" {
                    let mut w = SshWriter::with_capacity(48);
                    w.write_u8(msg::CHANNEL_OPEN_FAILURE);
                    w.write_u32(sender_channel);
                    w.write_u32(open_fail::UNKNOWN_CHANNEL_TYPE);
                    w.write_str("unsupported channel type");
                    w.write_str("");
                    replies.push(w.into_vec());
                    return Ok((replies, None));
                }

                let local_id = self.next_local_id;
                self.next_local_id = self.next_local_id.wrapping_add(1);
                let state = ChannelState {
                    local_id,
                    remote_id: sender_channel,
                    local_window: INITIAL_WINDOW_SIZE,
                    remote_window: initial_window,
                    remote_max_packet: max_packet.clamp(1024, CHANNEL_MAX_PACKET_SIZE),
                    eof_sent: false,
                    eof_received: false,
                    close_sent: false,
                    close_received: false,
                    pending_tx: VecDeque::new(),
                    pending_exit_status: None,
                    pending_eof: false,
                    pending_close: false,
                };
                self.channels.insert(local_id, state);

                let mut w = SshWriter::with_capacity(17);
                w.write_u8(msg::CHANNEL_OPEN_CONFIRMATION);
                w.write_u32(sender_channel);
                w.write_u32(local_id);
                w.write_u32(INITIAL_WINDOW_SIZE);
                w.write_u32(CHANNEL_MAX_PACKET_SIZE);
                replies.push(w.into_vec());

                Ok((replies, Some(ChannelEvent::Open { channel_id: local_id })))
            }
            msg::CHANNEL_WINDOW_ADJUST => {
                let local_id = r.read_u32()?;
                let bytes_to_add = r.read_u32()?;
                if let Some(ch) = self.channels.get_mut(&local_id) {
                    ch.remote_window = ch.remote_window.saturating_add(bytes_to_add);
                    Self::flush_channel(ch, &mut replies);
                    if ch.close_sent && ch.close_received {
                        self.channels.remove(&local_id);
                    }
                }
                Ok((replies, None))
            }
            msg::CHANNEL_DATA => {
                let local_id = r.read_u32()?;
                let data = r.read_bytes()?;
                let ch = self
                    .channels
                    .get_mut(&local_id)
                    .ok_or(SshError::UnknownChannel(local_id))?;
                ch.local_window = ch.local_window.saturating_sub(data.len() as u32);
                if ch.local_window < WINDOW_REFILL_THRESHOLD {
                    let add = INITIAL_WINDOW_SIZE.saturating_sub(ch.local_window);
                    ch.local_window = ch.local_window.saturating_add(add);
                    let mut w = SshWriter::with_capacity(9);
                    w.write_u8(msg::CHANNEL_WINDOW_ADJUST);
                    w.write_u32(ch.remote_id);
                    w.write_u32(add);
                    replies.push(w.into_vec());
                }
                Ok((
                    replies,
                    Some(ChannelEvent::Data {
                        channel_id: local_id,
                        data: data.to_vec(),
                    }),
                ))
            }
            msg::CHANNEL_EXTENDED_DATA => {
                let local_id = r.read_u32()?;
                let data_type = r.read_u32()?;
                let data = r.read_bytes()?;
                let ch = self
                    .channels
                    .get_mut(&local_id)
                    .ok_or(SshError::UnknownChannel(local_id))?;
                ch.local_window = ch.local_window.saturating_sub(data.len() as u32);
                if ch.local_window < WINDOW_REFILL_THRESHOLD {
                    let add = INITIAL_WINDOW_SIZE.saturating_sub(ch.local_window);
                    ch.local_window = ch.local_window.saturating_add(add);
                    let mut w = SshWriter::with_capacity(9);
                    w.write_u8(msg::CHANNEL_WINDOW_ADJUST);
                    w.write_u32(ch.remote_id);
                    w.write_u32(add);
                    replies.push(w.into_vec());
                }
                Ok((
                    replies,
                    Some(ChannelEvent::ExtendedData {
                        channel_id: local_id,
                        data_type,
                        data: data.to_vec(),
                    }),
                ))
            }
            msg::CHANNEL_EOF => {
                let local_id = r.read_u32()?;
                if let Some(ch) = self.channels.get_mut(&local_id) {
                    ch.eof_received = true;
                    Ok((
                        replies,
                        Some(ChannelEvent::Eof {
                            channel_id: local_id,
                        }),
                    ))
                } else {
                    Ok((replies, None))
                }
            }
            msg::CHANNEL_CLOSE => {
                let local_id = r.read_u32()?;
                if let Some(ch) = self.channels.get_mut(&local_id) {
                    ch.close_received = true;
                    if !ch.close_sent {
                        ch.close_sent = true;
                        let mut w = SshWriter::with_capacity(5);
                        w.write_u8(msg::CHANNEL_CLOSE);
                        w.write_u32(ch.remote_id);
                        replies.push(w.into_vec());
                    }
                    self.channels.remove(&local_id);
                    Ok((
                        replies,
                        Some(ChannelEvent::Close {
                            channel_id: local_id,
                        }),
                    ))
                } else {
                    Ok((replies, None))
                }
            }
            msg::CHANNEL_REQUEST => {
                let local_id = r.read_u32()?;
                let req_type = r.read_str()?;
                let want_reply = r.read_bool()?;
                let remote_id = self
                    .channels
                    .get(&local_id)
                    .ok_or(SshError::UnknownChannel(local_id))?
                    .remote_id;

                let (supported, event) = match req_type {
                    "pty-req" => {
                        let term = String::from(r.read_str()?);
                        let cols = r.read_u32()?;
                        let rows = r.read_u32()?;
                        let _px_w = r.read_u32()?;
                        let _px_h = r.read_u32()?;
                        let _modes = r.read_bytes()?;
                        (
                            true,
                            Some(ChannelEvent::PtyRequest {
                                channel_id: local_id,
                                term,
                                cols,
                                rows,
                            }),
                        )
                    }
                    "window-change" => {
                        let cols = r.read_u32()?;
                        let rows = r.read_u32()?;
                        let _px_w = r.read_u32()?;
                        let _px_h = r.read_u32()?;
                        (
                            true,
                            Some(ChannelEvent::WindowChange {
                                channel_id: local_id,
                                cols,
                                rows,
                            }),
                        )
                    }
                    "env" => {
                        let name = String::from(r.read_str()?);
                        let value = String::from(r.read_str()?);
                        (
                            true,
                            Some(ChannelEvent::Env {
                                channel_id: local_id,
                                name,
                                value,
                            }),
                        )
                    }
                    "shell" => (true, Some(ChannelEvent::Shell { channel_id: local_id })),
                    "exec" => {
                        let command = String::from(r.read_str()?);
                        (
                            true,
                            Some(ChannelEvent::Exec {
                                channel_id: local_id,
                                command,
                            }),
                        )
                    }
                    "signal" => {
                        let signal = String::from(r.read_str()?);
                        (
                            true,
                            Some(ChannelEvent::Signal {
                                channel_id: local_id,
                                signal,
                            }),
                        )
                    }
                    _ => (false, None),
                };

                if want_reply {
                    let mut w = SshWriter::with_capacity(5);
                    w.write_u8(if supported {
                        msg::CHANNEL_SUCCESS
                    } else {
                        msg::CHANNEL_FAILURE
                    });
                    w.write_u32(remote_id);
                    replies.push(w.into_vec());
                }

                Ok((replies, event))
            }
            msg::CHANNEL_SUCCESS | msg::CHANNEL_FAILURE => Ok((replies, None)),
            _ => Err(SshError::ProtocolError("unexpected channel message")),
        }
    }

    /// Queues and immediately flushes (up to remote window) `SSH_MSG_CHANNEL_DATA`.
    pub fn queue_data(
        &mut self,
        channel_id: u32,
        data: &[u8],
    ) -> Result<Vec<Vec<u8>>, SshError> {
        self.queue_chunk(channel_id, None, data)
    }

    /// Queues and immediately flushes (up to remote window) `SSH_MSG_CHANNEL_EXTENDED_DATA`.
    pub fn queue_extended_data(
        &mut self,
        channel_id: u32,
        data_type: u32,
        data: &[u8],
    ) -> Result<Vec<Vec<u8>>, SshError> {
        self.queue_chunk(channel_id, Some(data_type), data)
    }

    fn queue_chunk(
        &mut self,
        channel_id: u32,
        extended_type: Option<u32>,
        data: &[u8],
    ) -> Result<Vec<Vec<u8>>, SshError> {
        let ch = self
            .channels
            .get_mut(&channel_id)
            .ok_or(SshError::UnknownChannel(channel_id))?;
        if data.is_empty() || ch.eof_sent || ch.close_sent {
            return Ok(Vec::new());
        }
        ch.pending_tx.push_back(PendingOutbound {
            extended_type,
            data: data.to_vec(),
            offset: 0,
        });
        let mut packets = Vec::new();
        Self::flush_channel(ch, &mut packets);
        Ok(packets)
    }

    /// Sends (or schedules after pending data) `exit-status` channel request.
    pub fn queue_exit_status(
        &mut self,
        channel_id: u32,
        code: u32,
    ) -> Result<Vec<Vec<u8>>, SshError> {
        let ch = self
            .channels
            .get_mut(&channel_id)
            .ok_or(SshError::UnknownChannel(channel_id))?;
        if ch.close_sent {
            return Ok(Vec::new());
        }
        ch.pending_exit_status = Some(code);
        let mut packets = Vec::new();
        Self::flush_channel(ch, &mut packets);
        Ok(packets)
    }

    /// Sends (or schedules after pending data) `SSH_MSG_CHANNEL_EOF`.
    pub fn queue_eof(&mut self, channel_id: u32) -> Result<Vec<Vec<u8>>, SshError> {
        let ch = self
            .channels
            .get_mut(&channel_id)
            .ok_or(SshError::UnknownChannel(channel_id))?;
        if ch.eof_sent || ch.close_sent {
            return Ok(Vec::new());
        }
        ch.pending_eof = true;
        let mut packets = Vec::new();
        Self::flush_channel(ch, &mut packets);
        Ok(packets)
    }

    /// Sends (or schedules after pending data/exit-status/EOF) `SSH_MSG_CHANNEL_CLOSE`.
    pub fn queue_close(&mut self, channel_id: u32) -> Result<Vec<Vec<u8>>, SshError> {
        let ch = self
            .channels
            .get_mut(&channel_id)
            .ok_or(SshError::UnknownChannel(channel_id))?;
        if ch.close_sent {
            return Ok(Vec::new());
        }
        ch.pending_close = true;
        let mut packets = Vec::new();
        Self::flush_channel(ch, &mut packets);
        if ch.close_sent && ch.close_received {
            self.channels.remove(&channel_id);
        }
        Ok(packets)
    }

    fn flush_channel(ch: &mut ChannelState, packets: &mut Vec<Vec<u8>>) {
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
            match front.extended_type {
                None => {
                    let mut w = SshWriter::with_capacity(9 + chunk_len);
                    w.write_u8(msg::CHANNEL_DATA);
                    w.write_u32(ch.remote_id);
                    w.write_bytes(slice);
                    packets.push(w.into_vec());
                }
                Some(data_type) => {
                    let mut w = SshWriter::with_capacity(13 + chunk_len);
                    w.write_u8(msg::CHANNEL_EXTENDED_DATA);
                    w.write_u32(ch.remote_id);
                    w.write_u32(data_type);
                    w.write_bytes(slice);
                    packets.push(w.into_vec());
                }
            }
            front.offset += chunk_len;
            ch.remote_window = ch.remote_window.saturating_sub(chunk_len as u32);
            if front.offset >= front.data.len() {
                ch.pending_tx.pop_front();
            }
        }

        // Only emit trailing exit-status / EOF / CLOSE once all buffered data has been sent.
        if !ch.pending_tx.is_empty() {
            return;
        }

        if let Some(code) = ch.pending_exit_status.take() {
            let mut w = SshWriter::with_capacity(26);
            w.write_u8(msg::CHANNEL_REQUEST);
            w.write_u32(ch.remote_id);
            w.write_str("exit-status");
            w.write_bool(false);
            w.write_u32(code);
            packets.push(w.into_vec());
        }

        if ch.pending_eof && !ch.eof_sent {
            ch.pending_eof = false;
            ch.eof_sent = true;
            let mut w = SshWriter::with_capacity(5);
            w.write_u8(msg::CHANNEL_EOF);
            w.write_u32(ch.remote_id);
            packets.push(w.into_vec());
        }

        if ch.pending_close && !ch.close_sent {
            ch.pending_close = false;
            ch.close_sent = true;
            let mut w = SshWriter::with_capacity(5);
            w.write_u8(msg::CHANNEL_CLOSE);
            w.write_u32(ch.remote_id);
            packets.push(w.into_vec());
        }
    }
}
