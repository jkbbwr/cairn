#![no_std]
#![no_main]
#![forbid(unsafe_code)]

//! Cairn OS standalone capability-sandboxed async SSH-2 server (`sshd`).
//!
//! Built directly on `#[cairn::main]`, `cairn-ssh` (pure `#![no_std]` RFC 4251–4254 /
//! RFC 8731 `curve25519-sha256` + `ssh-ed25519` + `chacha20-poly1305@openssh.com` /
//! `aes256-gcm@openssh.com`), `cairn::svc::pty::PtyPair` (capability-scoped PTY line
//! discipline), `cairn::task::{AsyncTcpListener, AsyncTcpStream, select2}`, `cairn::lifecycle`,
//! and `cairn::std::{store, random, process::Command}`.
//!
//! Usage:
//!   `sshd [port] [--auth-keys <store_obj>] [--quiet|-q] [--once|-1] [--keygen]`

extern crate alloc;

mod session;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;

use cairn::lifecycle;
use cairn::prelude::*;
use cairn::std::{env, io, net, random, store, sync::Mutex};
use cairn::task::{self, AsyncTcpListener, AsyncTcpStream, Either};
use cairn_ssh::{AuthorizedKeys, HostKey, SshEvent, SshServer};

use crate::session::{SHELL_PROMPT, ShellSession, execute_command};

const USAGE: &str =
    "usage: sshd [port] [--auth-keys <store_obj>] [--quiet|-q] [--once|-1] [--keygen]";
const DEFAULT_PORT: u16 = 2222;
const HOST_KEY_STORE_OBJ: &str = "ssh.host_ed25519";
const AUTH_KEYS_STORE_OBJ: &str = "ssh.authorized_keys";

struct SshdState {
    host_key: HostKey,
    authorized_keys: Mutex<AuthorizedKeys>,
    auth_keys_obj: String,
    quiet: bool,
    once: bool,
}

/// Loads the Ed25519 host key from `cairn-store` (`ssh.host_ed25519`), or generates a fresh
/// key using Ring-0's CSPRNG (`OP_RANDOM`), stores it, and seals it immutable.
fn load_or_generate_host_key(quiet: bool) -> (HostKey, &'static str) {
    if let Ok(bytes) = store::get(HOST_KEY_STORE_OBJ)
        && bytes.len() == 32
    {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes);
        return (HostKey::from_seed(seed), "loaded from cairn-store");
    }

    let mut seed = [0u8; 32];
    random::fill_bytes(&mut seed);
    let hk = HostKey::from_seed(seed);

    let source = match store::put(HOST_KEY_STORE_OBJ, &seed) {
        Ok(()) => {
            let _ = store::seal(HOST_KEY_STORE_OBJ);
            "generated & sealed in cairn-store"
        }
        Err(_) => "ephemeral in-memory (cairn-store unavailable)",
    };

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
/// (`ssh.authorized_keys` by default, or overridden via `--auth-keys <store_obj>`).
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
    state: Arc<SshdState>,
) {
    let mut entropy = [0u8; 64];
    random::fill_bytes(&mut entropy);

    let auth_keys = state.authorized_keys.lock().clone();
    let mut srv = SshServer::new(state.host_key.clone(), auth_keys, entropy);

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
                        ch.attach_pty(term, cols, rows);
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
                                // Route master input through Cairn's real PtyPair line discipline
                                // (`\r`/`\r\n` -> `\n` and `0x03` Ctrl+C -> `interrupt_epoch`).
                                let intr_triggered = if let Some(pty) = ch.pty.as_mut() {
                                    let _ = pty.master_write(&[b]);
                                    let epoch = pty.interrupt_epoch();
                                    if epoch != ch.seen_interrupt_epoch {
                                        ch.seen_interrupt_epoch = epoch;
                                        true
                                    } else {
                                        false
                                    }
                                } else {
                                    false
                                };

                                if intr_triggered {
                                    ch.line.clear();
                                    let msg =
                                        ch.format_output(format!("^C\n{SHELL_PROMPT}").as_bytes());
                                    let _ = srv.send_channel_data(channel_id, &msg);
                                    continue;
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

async fn accept_loop(listener: AsyncTcpListener, state: Arc<SshdState>) {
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

#[cairn::main]
fn main() -> cairn::Result<()> {
    let mut port: u16 = env::var_or("SSH_PORT", DEFAULT_PORT as u32).clamp(1, 65535) as u16;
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
                if let Some(obj) = other.strip_prefix("--auth-keys=") {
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

    let (host_key, key_source) = load_or_generate_host_key(quiet || keygen);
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

    let state = Arc::new(SshdState {
        host_key,
        authorized_keys: Mutex::new(auth_keys),
        auth_keys_obj,
        quiet,
        once,
    });

    task::block_on(async move {
        let listener = AsyncTcpListener::bind(port)?;
        if !state.quiet {
            println!(
                "sshd: listening on 0.0.0.0:{port} (SSH-2.0, {fp}, {auth_count} authorized key(s) from {auth_src}; press Ctrl+C to stop)"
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
