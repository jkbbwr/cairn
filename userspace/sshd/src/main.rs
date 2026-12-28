#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![cfg_attr(test, allow(dead_code, unused_imports))]
#![deny(unsafe_code)]

//! Cairn OS standalone capability-sandboxed async SSH-2 server (`sshd`).
//!
//! Built directly on `#[cairn::main]`, `cairn-ssh` (pure `#![no_std]` RFC 4251–4254 /
//! RFC 8731 `curve25519-sha256` + `ssh-ed25519` + `chacha20-poly1305@openssh.com` /
//! `aes256-gcm@openssh.com`), `cairn::svc::pty::PtyPair` (capability-scoped PTY line
//! discipline), `cairn::task::{AsyncTcpListener, AsyncTcpStream, select2}`, `cairn::lifecycle`,
//! `cairn::svc::vault::VaultClient` (`--vault-key <key_id>`), and
//! `cairn::std::{store, random, process::Command}`.
//!
//! Usage:
//!   `sshd [port] [--host-key <store_obj>] [--vault-key <key_id>] [--auth-keys <store_obj>] [--quiet|-q] [--once|-1] [--keygen]`

extern crate alloc;

mod pty_client;
mod session;

use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::sync::Arc;
use core::cell::RefCell;
use core::ptr::NonNull;
use core::sync::atomic::{Ordering, compiler_fence};

use cairn::abi::{
    CapId, ConsumerControl, Cqe, PAGE_SIZE, ProducerControl, RingProducer, Sqe, opcode,
};
use cairn::lifecycle;
use cairn::lowlevel::SlabView;
use cairn::prelude::*;
use cairn::println;
use cairn::rt::{OnDemandSysRing, with_vcore_sys};
use cairn::std::{env, io, net, random, store, sync::Mutex};
use cairn::svc::pty::PtyClient;
use cairn::svc::vault::{VaultClient, VaultKeyKind};
use cairn::task::{self, AsyncTcpListener, AsyncTcpStream, Either};
use cairn_ssh::{
    AuthorizedKeys, HostKey, SshEvent, SshServer, base64_encode, ed25519_fingerprint_sha256,
    encode_ed25519_pubkey_blob,
};

use crate::pty_client::connect_pty_from_env;
use crate::session::{SHELL_PROMPT, ShellSession, execute_command};

const USAGE: &str = "usage: sshd [port] [--host-key <store_obj>] [--vault-key <key_id>] [--auth-keys <store_obj>] [--quiet|-q] [--once|-1] [--keygen]";
const DEFAULT_PORT: u16 = 2222;
const HOST_KEY_STORE_OBJ: &str = "host-ed25519";
const AUTH_KEYS_STORE_OBJ: &str = "authorized-keys";

/// Dedicated virtual address window for attaching an optional `vault-svc` (`cairn.vault.v1`)
/// SPSC channel when granted as a `CapEndpoint` (`VAULT_ENDPOINT_CAP` / `VAULT_EP_CAP`).
const VAULT_CLIENT_RING_VA: u64 = 0x0000_0000_0C80_0000;

/// Maximum sealed ciphertext buffer size for a 32-byte Ed25519 host key envelope
/// (`12-byte nonce + 16-byte AES-256-GCM tag + 32-byte seed = 60 bytes`).
const MAX_SEALED_HOST_KEY_BYTES: usize = 128;

struct SshdState {
    host_key: Arc<HostKey>,
    authorized_keys: Mutex<AuthorizedKeys>,
    auth_keys_obj: String,
    pty_client: Option<Rc<RefCell<PtyClient>>>,
    quiet: bool,
    once: bool,
}

#[allow(unsafe_code)]
fn volatile_zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to a byte inside `buf`.
        unsafe {
            core::ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

fn parse_vault_key_selector(selector: &str) -> (u64, &str) {
    if let Ok(id) = selector.parse::<u64>()
        && id > 0
    {
        (id, "")
    } else {
        (0, selector)
    }
}

/// Discovers a `vault-svc` (`cairn.vault.v1`) SPSC channel from pre-mapped `LaunchBlock`
/// properties (`VAULT_PROD_VA`..) or a granted `CapEndpoint` (`VAULT_ENDPOINT_CAP` / `VAULT_EP_CAP`).
#[allow(unsafe_code)]
fn connect_vault_from_env() -> Option<VaultClient> {
    if let (
        Some(prod_va),
        Some(cons_va),
        Some(sq_va),
        Some(cq_va),
        Some(ring_len),
        Some(slab_va),
        Some(slab_slot),
        Some(slab_gen),
        Some(slot_size),
        Some(slot_count),
    ) = (
        env::var::<u64>("VAULT_PROD_VA"),
        env::var::<u64>("VAULT_CONS_VA"),
        env::var::<u64>("VAULT_SQ_VA"),
        env::var::<u64>("VAULT_CQ_VA"),
        env::var::<u64>("VAULT_RING_LEN"),
        env::var::<u64>("VAULT_SLAB_VA"),
        env::var::<u64>("VAULT_SLAB_SLOT"),
        env::var::<u64>("VAULT_SLAB_GEN"),
        env::var::<u64>("VAULT_SLAB_SLOT_SIZE"),
        env::var::<u64>("VAULT_SLAB_SLOT_COUNT"),
    ) {
        let ring_len = ring_len as u32;
        let slot_size = slot_size as u32;
        let slot_count = slot_count as u32;
        if prod_va != 0
            && cons_va != 0
            && sq_va != 0
            && cq_va != 0
            && ring_len >= 2
            && ring_len.is_power_of_two()
            && slab_va != 0
            && slot_size > 0
            && slot_count >= 2
        {
            let doorbell = env::var::<CapId>("VAULT_DOORBELL_CAP").unwrap_or(CapId::INVALID);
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
                    slab_slot as u16,
                    slab_gen as u16,
                    slot_size,
                    slot_count,
                )
            };
            return Some(VaultClient::new(ring, slab, doorbell));
        }
    }

    let ep_cap =
        env::var::<CapId>("VAULT_ENDPOINT_CAP").or_else(|| env::var::<CapId>("VAULT_EP_CAP"))?;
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
        let _ = with_vcore_sys(|sys, vc| {
            let _ = sys.submit_sync(Sqe {
                opcode: opcode::OP_CAP_CLOSE,
                cap_or_grant: db_cap.raw(),
                user_data: vc.alloc_ud(),
                ..Sqe::default()
            });
        });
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

enum VaultHostKeyOutcome {
    /// Unsealed a vault-protected Ed25519 host key envelope into a [`HostKey`] for
    /// `cairn-ssh::SshServer` (which currently takes a concrete `HostKey` value).
    UnsealedHostKey(HostKey, &'static str),
    /// Verified a hardware-isolated Ed25519 oracle key held strictly inside `vault-svc`
    /// (`vault_op::PUBLIC_KEY` + `vault_op::SIGN_ED25519`), printing its OpenSSH pubkey/fingerprint.
    OracleVerified { public_key: [u8; 32] },
}

/// Resolves `--vault-key <selector>` against `vault-svc` (`cairn.vault.v1`).
///
/// Architectural note: `cairn-ssh::SshServer::new` currently requires a concrete `HostKey`
/// value rather than a pluggable `SshHostSigner` trait (keeping `crates/cairn-ssh/` untouched).
/// Therefore `--vault-key <selector>` supports:
/// 1. Unsealing a vault-DEK-encrypted host key envelope stored in `cairn-store`
///    (`vault-host-key-<selector>` or `--host-key <obj>`) via `vault_op::UNSEAL_SECRET`
///    (and creating/sealing one via `vault_op::SEAL_SECRET` under `--keygen`) so the host
///    key is never stored in plaintext at rest.
/// 2. Querying & self-testing a hardware-isolated Ed25519 key managed directly inside
///    `vault-svc` via `vault_op::PUBLIC_KEY` + `vault_op::SIGN_ED25519`.
fn load_vault_host_key(
    vault_key: &str,
    explicit_host_key_obj: Option<&str>,
    keygen: bool,
) -> cairn::Result<VaultHostKeyOutcome> {
    let mut vault = connect_vault_from_env().ok_or_else(|| {
        Error::exit_with(
            1,
            format!(
                "sshd: --vault-key '{vault_key}' requires a vault-svc (cairn.vault.v1) endpoint capability (VAULT_PROD_VA / VAULT_ENDPOINT_CAP)"
            ),
        )
    })?;
    let mut sys = OnDemandSysRing;

    let sealed_obj = match explicit_host_key_obj {
        Some(obj) => String::from(obj),
        None => format!("vault-host-key-{vault_key}"),
    };
    let aad = format!("sshd:host_key:{vault_key}");

    // 1. If a vault-sealed host key envelope exists in cairn-store, unseal it via vault-svc.
    if let Ok(sealed_blob) = store::get(&sealed_obj) {
        let mut seed_buf = [0u8; 64];
        let n = vault
            .unseal_secret(&mut sys, aad.as_bytes(), &sealed_blob, &mut seed_buf)
            .map_err(|e| {
                volatile_zeroize(&mut seed_buf);
                Error::exit_with(
                    1,
                    format!(
                        "sshd: vault-svc failed to unseal host key '{sealed_obj}': {}",
                        errno_name(e)
                    ),
                )
            })?;
        if n != 32 {
            volatile_zeroize(&mut seed_buf);
            return Err(Error::exit_with(
                1,
                format!("sshd: unsealed vault host key '{sealed_obj}' has invalid length {n} (expected 32)"),
            ));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&seed_buf[..32]);
        volatile_zeroize(&mut seed_buf);
        let hk = HostKey::from_seed(seed);
        volatile_zeroize(&mut seed);
        return Ok(VaultHostKeyOutcome::UnsealedHostKey(
            hk,
            "unsealed via vault-svc",
        ));
    }

    // 2. Otherwise check if `vault-svc` holds an isolated Ed25519 oracle key under `vault_key`.
    let (key_id, key_name) = parse_vault_key_selector(vault_key);
    if let Ok(pk) = vault.public_key(&mut sys, key_id, key_name)
        && pk.kind == VaultKeyKind::Ed25519
        && pk.public_key_len == 32
    {
        // Confirm the vault is unlocked and the signing oracle responds to SIGN_ED25519.
        let _ = vault
            .sign_ed25519(&mut sys, key_id, key_name, b"cairn-sshd-kex-oracle-probe")
            .map_err(|e| {
                Error::exit_with(
                    1,
                    format!(
                        "sshd: vault-svc Ed25519 signing oracle rejected key '{vault_key}': {}",
                        errno_name(e)
                    ),
                )
            })?;
        return Ok(VaultHostKeyOutcome::OracleVerified {
            public_key: pk.public_key,
        });
    }

    // 3. Under `--keygen --vault-key <name>`, mint a fresh Ed25519 host key, seal it under
    //    `vault-svc`'s DEK (`SEAL_SECRET`), and persist only the authenticated ciphertext.
    if keygen {
        let mut seed = [0u8; 32];
        random::fill_bytes(&mut seed);
        let mut sealed = [0u8; MAX_SEALED_HOST_KEY_BYTES];
        let sealed_len = vault
            .seal_secret(&mut sys, aad.as_bytes(), &seed, &mut sealed)
            .map_err(|e| {
                volatile_zeroize(&mut seed);
                Error::exit_with(
                    1,
                    format!(
                        "sshd: vault-svc failed to seal new host key '{vault_key}': {}",
                        errno_name(e)
                    ),
                )
            })?;
        let hk = HostKey::from_seed(seed);
        volatile_zeroize(&mut seed);
        let source = match store::put(&sealed_obj, &sealed[..sealed_len]) {
            Ok(()) => {
                let _ = store::seal(&sealed_obj);
                "sealed via vault-svc in cairn-store"
            }
            Err(_) => "sealed via vault-svc (ephemeral; cairn-store unavailable)",
        };
        return Ok(VaultHostKeyOutcome::UnsealedHostKey(hk, source));
    }

    Err(Error::exit_with(
        1,
        format!(
            "sshd: vault key '{vault_key}' not found in vault-svc and sealed envelope '{sealed_obj}' not found in cairn-store (run `sshd --keygen --vault-key {vault_key}`)"
        ),
    ))
}

/// Loads the Ed25519 host key from `cairn-store` (`host_key_obj`, default `host-ed25519`),
/// or generates a fresh key using Ring-0's CSPRNG (`OP_RANDOM`), stores it, and seals it immutable.
fn load_or_generate_host_key(host_key_obj: &str, quiet: bool) -> (HostKey, &'static str) {
    if let Ok(bytes) = store::get(host_key_obj)
        && bytes.len() == 32
    {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes);
        let hk = HostKey::from_seed(seed);
        volatile_zeroize(&mut seed);
        return (hk, "loaded from cairn-store");
    }

    let mut seed = [0u8; 32];
    random::fill_bytes(&mut seed);
    let hk = HostKey::from_seed(seed);

    let source = match store::put(host_key_obj, &seed) {
        Ok(()) => {
            let _ = store::seal(host_key_obj);
            "generated & sealed in cairn-store"
        }
        Err(_) => "ephemeral in-memory (cairn-store unavailable)",
    };
    volatile_zeroize(&mut seed);

    if !quiet {
        println!(
            "sshd: host key ({source}): {}",
            hk.fingerprint_sha256()
        );
        io::flush();
    }
    (hk, source)
}

/// Loads authorized `ssh-ed25519` public keys strictly from `cairn-store`
/// (`authorized-keys` by default, or overridden via `--auth-keys <store_obj>`).
fn load_authorized_keys(store_obj: &str) -> (AuthorizedKeys, String) {
    if let Ok(text) = store::get_string(store_obj) {
        let keys = AuthorizedKeys::parse(&text);
        if !keys.is_empty() {
            return (keys, format!("store:{store_obj}"));
        }
    }
    (AuthorizedKeys::new(), format!("none (store:{store_obj})"))
}

async fn flush_outbound(stream: &mut AsyncTcpStream, srv: &mut SshServer) -> bool {
    if !srv.has_outbound() {
        return true;
    }
    let out = srv.take_outbound();
    stream.write_all(&out).await.is_ok()
}

/// Processes a single decoded slave-side input byte inside an active interactive SSH shell.
fn process_shell_byte(
    srv: &mut SshServer,
    channel_id: u32,
    ch: &mut ShellSession,
    user: &str,
    env_vars: &[(String, String)],
    b: u8,
) -> Option<u32> {
    let has_pty = ch.has_pty();
    match b {
        // Ctrl+D (EOF on empty line)
        0x04 => {
            if ch.line.is_empty() {
                let msg = ch.format_output(b"logout\n");
                let _ = srv.send_channel_data(channel_id, &msg);
                return Some(0);
            }
        }
        // Backspace / DEL
        0x7f | 0x08 => {
            if ch.line.pop().is_some() && has_pty {
                let _ = srv.send_channel_data(channel_id, b"\x08 \x08");
            }
        }
        // Newline (Enter)
        b'\n' => {
            if has_pty {
                let nl = ch.format_output(b"\n");
                let _ = srv.send_channel_data(channel_id, &nl);
            }
            let cmd = core::mem::take(&mut ch.line);
            let outcome = execute_command(&cmd, user, env_vars, ch.pty_info());
            if !outcome.output.is_empty() {
                let formatted = ch.format_output(&outcome.output);
                let _ = srv.send_channel_data(channel_id, &formatted);
            }
            if outcome.exit_shell {
                return Some(outcome.status);
            }
            let _ = srv.send_channel_data(channel_id, SHELL_PROMPT.as_bytes());
        }
        // Printable ASCII
        0x20..=0x7e => {
            if ch.line.len() < 1024 {
                ch.line.push(b as char);
                if has_pty {
                    let _ = srv.send_channel_data(channel_id, &[b]);
                }
            }
        }
        _ => {}
    }
    None
}

async fn handle_client(
    mut stream: AsyncTcpStream,
    peer_ip: net::Ipv4Addr,
    peer_port: u16,
    state: Rc<SshdState>,
) {
    let mut entropy = [0u8; 64];
    random::fill_bytes(&mut entropy);

    let auth_keys = state.authorized_keys.lock().clone();
    let mut srv = SshServer::with_shared_host_key(state.host_key.clone(), auth_keys, entropy);
    volatile_zeroize(&mut entropy);

    if !flush_outbound(&mut stream, &mut srv).await {
        return;
    }

    let mut channels: BTreeMap<u32, ShellSession> = BTreeMap::new();
    let mut env_vars: Vec<(String, String)> = Vec::new();
    let mut rx_buf = [0u8; 4096];

    while !srv.is_closed() {
        let n = match stream.read(&mut rx_buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };

        if let Err(e) = srv.feed(&rx_buf[..n]) {
            if !state.quiet {
                println!("sshd: {peer_ip}:{peer_port} protocol error: {e}");
                io::flush();
            }
            let _ = flush_outbound(&mut stream, &mut srv).await;
            break;
        }

        while let Some(ev) = srv.poll_event() {
            match ev {
                SshEvent::Authenticated { user } => {
                    if !state.quiet {
                        let cipher = srv
                            .negotiated_ciphers()
                            .map(|(c, _)| c.as_str())
                            .unwrap_or("unknown");
                        println!(
                            "sshd: {peer_ip}:{peer_port} authenticated user='{user}' cipher={cipher}"
                        );
                        io::flush();
                    }
                }
                SshEvent::ChannelOpen { channel_id } => {
                    channels.insert(channel_id, ShellSession::new());
                }
                SshEvent::PtyRequest {
                    channel_id,
                    term,
                    cols,
                    rows,
                } => {
                    if let Some(ch) = channels.get_mut(&channel_id) {
                        ch.attach_pty(state.pty_client.as_ref(), term, cols, rows);
                    }
                }
                SshEvent::WindowChange {
                    channel_id,
                    cols,
                    rows,
                } => {
                    if let Some(ch) = channels.get_mut(&channel_id) {
                        ch.resize_pty(cols, rows);
                    }
                }
                SshEvent::Env { name, value, .. } => {
                    if let Some((_, existing)) = env_vars.iter_mut().find(|(k, _)| k == &name) {
                        *existing = value;
                    } else if env_vars.len() < 32 {
                        env_vars.push((name, value));
                    }
                }
                SshEvent::Exec {
                    channel_id,
                    command,
                } => {
                    let user = srv.authenticated_user().unwrap_or("cairn");
                    if !state.quiet {
                        println!("sshd: {peer_ip}:{peer_port} exec ({user}): {command}");
                        io::flush();
                    }
                    let outcome = if let Some(ch) = channels.get(&channel_id) {
                        execute_command(&command, user, &env_vars, ch.pty_info())
                    } else {
                        execute_command(&command, user, &env_vars, None)
                    };
                    if !outcome.output.is_empty() {
                        let formatted = if let Some(ch) = channels.get_mut(&channel_id) {
                            ch.format_output(&outcome.output)
                        } else {
                            outcome.output
                        };
                        let _ = srv.send_channel_data(channel_id, &formatted);
                    }
                    let _ = srv.send_exit_status(channel_id, outcome.status);
                    let _ = srv.send_channel_eof(channel_id);
                    let _ = srv.send_channel_close(channel_id);
                    if let Some(mut ch) = channels.remove(&channel_id) {
                        ch.close_pty();
                    }
                }
                SshEvent::Shell { channel_id } => {
                    let user = srv.authenticated_user().unwrap_or("cairn");
                    if !state.quiet {
                        println!("sshd: {peer_ip}:{peer_port} shell ({user})");
                        io::flush();
                    }
                    let banner = format!(
                        "Welcome to Cairn OS SSH ({user}) — type 'help' or 'exit'\n{SHELL_PROMPT}"
                    );
                    let formatted = if let Some(ch) = channels.get_mut(&channel_id) {
                        ch.active = true;
                        ch.format_output(banner.as_bytes())
                    } else {
                        banner.into_bytes()
                    };
                    let _ = srv.send_channel_data(channel_id, &formatted);
                }
                SshEvent::ChannelData { channel_id, data } => {
                    let user = String::from(srv.authenticated_user().unwrap_or("cairn"));
                    let mut should_close: Option<u32> = None;

                    if let Some(ch) = channels.get_mut(&channel_id)
                        && ch.active
                    {
                        if ch.has_pty() {
                            for &b in &data {
                                // Forward Ctrl+C (0x03) directly to `pty_client.post_interrupt`
                                // (or local PtyPair) to bump `interrupt_epoch` out-of-band.
                                if b == 0x03 {
                                    ch.post_interrupt();
                                    ch.line.clear();
                                    let msg =
                                        ch.format_output(format!("^C\n{SHELL_PROMPT}").as_bytes());
                                    let _ = srv.send_channel_data(channel_id, &msg);
                                    continue;
                                }

                                // Route master input through the active PTY backend (`pty-svc`
                                // SPSC or local PtyPair fallback) for cooked line discipline.
                                if let Some(pty) = ch.pty.as_mut() {
                                    let _ = pty.master_write(&[b]);
                                }

                                let mut decoded = [0u8; 8];
                                loop {
                                    let n = match ch.pty.as_mut() {
                                        Some(pty) => match pty.slave_read(&mut decoded) {
                                            Ok(n) if n > 0 => n,
                                            _ => break,
                                        },
                                        None => break,
                                    };
                                    for &sb in &decoded[..n] {
                                        if let Some(code) = process_shell_byte(
                                            &mut srv,
                                            channel_id,
                                            ch,
                                            &user,
                                            &env_vars,
                                            sb,
                                        ) {
                                            should_close = Some(code);
                                            break;
                                        }
                                    }
                                    if should_close.is_some() {
                                        break;
                                    }
                                }
                                if should_close.is_some() {
                                    break;
                                }
                            }
                        } else {
                            // Non-PTY raw shell channel fallback (no ONLCR or echo).
                            for &b in &data {
                                if ch.skip_lf {
                                    ch.skip_lf = false;
                                    if b == b'\n' {
                                        continue;
                                    }
                                }
                                match b {
                                    0x03 => {
                                        ch.line.clear();
                                        let msg = format!("^C\n{SHELL_PROMPT}");
                                        let _ = srv.send_channel_data(channel_id, msg.as_bytes());
                                    }
                                    b'\r' => {
                                        ch.skip_lf = true;
                                        if let Some(code) = process_shell_byte(
                                            &mut srv,
                                            channel_id,
                                            ch,
                                            &user,
                                            &env_vars,
                                            b'\n',
                                        ) {
                                            should_close = Some(code);
                                            break;
                                        }
                                    }
                                    other => {
                                        if let Some(code) = process_shell_byte(
                                            &mut srv,
                                            channel_id,
                                            ch,
                                            &user,
                                            &env_vars,
                                            other,
                                        ) {
                                            should_close = Some(code);
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if let Some(code) = should_close {
                        let _ = srv.send_exit_status(channel_id, code);
                        let _ = srv.send_channel_eof(channel_id);
                        let _ = srv.send_channel_close(channel_id);
                        if let Some(mut ch) = channels.remove(&channel_id) {
                            ch.close_pty();
                        }
                    }
                }
                SshEvent::Signal { channel_id, signal } => match signal.as_str() {
                    "INT" => {
                        if let Some(ch) = channels.get_mut(&channel_id)
                            && ch.active
                        {
                            ch.post_interrupt();
                            ch.line.clear();
                            let msg = ch.format_output(format!("^C\n{SHELL_PROMPT}").as_bytes());
                            let _ = srv.send_channel_data(channel_id, &msg);
                        }
                    }
                    "TERM" | "KILL" | "HUP" => {
                        let _ = srv.send_exit_status(channel_id, 143);
                        let _ = srv.send_channel_eof(channel_id);
                        let _ = srv.send_channel_close(channel_id);
                        if let Some(mut ch) = channels.remove(&channel_id) {
                            ch.close_pty();
                        }
                    }
                    _ => {}
                },
                SshEvent::ChannelEof { channel_id } => {
                    if let Some(ch) = channels.get(&channel_id)
                        && ch.active
                    {
                        let _ = srv.send_exit_status(channel_id, 0);
                        let _ = srv.send_channel_eof(channel_id);
                        let _ = srv.send_channel_close(channel_id);
                        if let Some(mut ch) = channels.remove(&channel_id) {
                            ch.close_pty();
                        }
                    }
                }
                SshEvent::ChannelClose { channel_id } => {
                    if let Some(mut ch) = channels.remove(&channel_id) {
                        ch.close_pty();
                    }
                }
                SshEvent::ChannelExtendedData { .. } | SshEvent::Disconnected { .. } => {}
            }
        }

        if !flush_outbound(&mut stream, &mut srv).await {
            break;
        }
    }

    for (_, mut ch) in channels {
        ch.close_pty();
    }

    if !state.quiet {
        println!("sshd: {peer_ip}:{peer_port} disconnected");
        io::flush();
    }
}

async fn accept_loop(listener: AsyncTcpListener, state: Rc<SshdState>) {
    loop {
        match task::select2(listener.accept(), lifecycle::next()).await {
            Either::Left(Ok((stream, peer_ip, peer_port))) => {
                let handle = task::spawn(handle_client(stream, peer_ip, peer_port, state.clone()));
                if state.once {
                    handle.await;
                    return;
                }
            }
            Either::Left(Err(_)) => task::sleep_ms(1).await,
            Either::Right(ev) => match ev.event() {
                LifecycleEvent::Interrupt
                | LifecycleEvent::Stop { .. }
                | LifecycleEvent::Shutdown { .. } => {
                    ev.ack(LifecycleState::Draining);
                    return;
                }
                LifecycleEvent::Reload { generation } => {
                    let (keys, src) = load_authorized_keys(&state.auth_keys_obj);
                    let count = keys.len();
                    *state.authorized_keys.lock() = keys;
                    if !state.quiet {
                        println!(
                            "sshd: reload (generation {generation}, {count} authorized key(s) from {src})"
                        );
                        io::flush();
                    }
                    ev.ack(LifecycleState::Running);
                }
                LifecycleEvent::Upgrade { generation, .. } => {
                    let (keys, src) = load_authorized_keys(&state.auth_keys_obj);
                    let count = keys.len();
                    *state.authorized_keys.lock() = keys;
                    if !state.quiet {
                        println!(
                            "sshd: upgrade (generation {generation}, {count} authorized key(s) from {src})"
                        );
                        io::flush();
                    }
                    ev.ack(LifecycleState::Running);
                }
                LifecycleEvent::MemoryPressure { .. } => {
                    ev.ack(LifecycleState::Running);
                }
            },
        }
    }
}

#[cfg(not(test))]
#[cairn::main]
fn main() -> cairn::Result<()> {
    let mut port: u16 = env::var_or("SSH_PORT", DEFAULT_PORT as u32).clamp(1, 65535) as u16;
    let mut host_key_obj: Option<String> = None;
    let mut vault_key: Option<String> = None;
    let mut auth_keys_obj = String::from(AUTH_KEYS_STORE_OBJ);
    let mut quiet = false;
    let mut once = false;
    let mut keygen = false;

    let mut args_iter = env::args().into_iter();
    while let Some(arg) = args_iter.next() {
        match arg.as_str() {
            "--quiet" | "-q" => quiet = true,
            "--once" | "-1" => once = true,
            "--keygen" => keygen = true,
            "--host-key" => {
                let Some(obj) = args_iter.next() else {
                    return Err(Error::exit_with(
                        1,
                        format!("sshd: --host-key requires a cairn-store object name ({USAGE})"),
                    ));
                };
                if obj.is_empty() {
                    return Err(Error::exit_with(
                        1,
                        format!("sshd: --host-key object name cannot be empty ({USAGE})"),
                    ));
                }
                host_key_obj = Some(obj);
            }
            "--vault-key" => {
                let Some(id) = args_iter.next() else {
                    return Err(Error::exit_with(
                        1,
                        format!("sshd: --vault-key requires a vault key ID or name ({USAGE})"),
                    ));
                };
                if id.is_empty() {
                    return Err(Error::exit_with(
                        1,
                        format!("sshd: --vault-key selector cannot be empty ({USAGE})"),
                    ));
                }
                vault_key = Some(id);
            }
            "--auth-keys" => {
                let Some(obj) = args_iter.next() else {
                    return Err(Error::exit_with(
                        1,
                        format!("sshd: --auth-keys requires a cairn-store object name ({USAGE})"),
                    ));
                };
                if obj.is_empty() {
                    return Err(Error::exit_with(
                        1,
                        format!("sshd: --auth-keys object name cannot be empty ({USAGE})"),
                    ));
                }
                auth_keys_obj = obj;
            }
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            other => {
                if let Some(obj) = other.strip_prefix("--host-key=") {
                    if obj.is_empty() {
                        return Err(Error::exit_with(
                            1,
                            format!("sshd: --host-key object name cannot be empty ({USAGE})"),
                        ));
                    }
                    host_key_obj = Some(String::from(obj));
                } else if let Some(id) = other.strip_prefix("--vault-key=") {
                    if id.is_empty() {
                        return Err(Error::exit_with(
                            1,
                            format!("sshd: --vault-key selector cannot be empty ({USAGE})"),
                        ));
                    }
                    vault_key = Some(String::from(id));
                } else if let Some(obj) = other.strip_prefix("--auth-keys=") {
                    if obj.is_empty() {
                        return Err(Error::exit_with(
                            1,
                            format!("sshd: --auth-keys object name cannot be empty ({USAGE})"),
                        ));
                    }
                    auth_keys_obj = String::from(obj);
                } else if let Ok(p) = other.parse::<u16>()
                    && p > 0
                {
                    port = p;
                } else {
                    return Err(Error::exit_with(
                        1,
                        format!("sshd: unknown argument '{other}' ({USAGE})"),
                    ));
                }
            }
        }
    }

    let (host_key, key_source) = if let Some(ref vk) = vault_key {
        match load_vault_host_key(vk, host_key_obj.as_deref(), keygen)? {
            VaultHostKeyOutcome::UnsealedHostKey(hk, src) => (hk, src),
            VaultHostKeyOutcome::OracleVerified { public_key } => {
                let fp = ed25519_fingerprint_sha256(&public_key);
                let blob = encode_ed25519_pubkey_blob(&public_key);
                let pub_line = format!("ssh-ed25519 {} cairn@vault", base64_encode(&blob, true));
                if keygen {
                    println!("sshd: host key (vault-svc Ed25519 oracle '{vk}')");
                    println!("  fingerprint : {fp}");
                    println!("  public key  : {pub_line}");
                    io::flush();
                    return Ok(());
                }
                return Err(Error::exit_with(
                    1,
                    format!(
                        "sshd: verified vault-svc Ed25519 oracle key '{vk}' ({fp}), but cairn-ssh::SshServer currently requires a HostKey value; seal an envelope with `sshd --keygen --vault-key {vk}`"
                    ),
                ));
            }
        }
    } else {
        let obj = host_key_obj.as_deref().unwrap_or(HOST_KEY_STORE_OBJ);
        load_or_generate_host_key(obj, quiet || keygen)
    };
    if keygen {
        println!("sshd: host key ({key_source})");
        println!("  fingerprint : {}", host_key.fingerprint_sha256());
        println!("  public key  : {}", host_key.to_openssh_pub("cairn@sshd"));
        io::flush();
        return Ok(());
    }

    let (auth_keys, auth_src) = load_authorized_keys(&auth_keys_obj);
    let auth_count = auth_keys.len();
    let fp = host_key.fingerprint_sha256();
    let pty_client = connect_pty_from_env().map(|c| Rc::new(RefCell::new(c)));
    let pty_backend_label = if pty_client.is_some() {
        "pty-svc"
    } else {
        "local-pty"
    };

    let state = Rc::new(SshdState {
        host_key: Arc::new(host_key),
        authorized_keys: Mutex::new(auth_keys),
        auth_keys_obj,
        pty_client,
        quiet,
        once,
    });

    task::block_on(async move {
        let listener = AsyncTcpListener::bind(port)?;
        if !state.quiet {
            println!(
                "sshd: listening on 0.0.0.0:{port} (SSH-2.0, {fp}, {auth_count} authorized key(s) from {auth_src}, pty={pty_backend_label}; press Ctrl+C to stop)"
            );
            io::flush();
        }
        accept_loop(listener, state).await;
        Ok::<(), Error>(())
    })?;

    if !once {
        println!("sshd: stopped");
        io::flush();
    }
    Ok(())
}
