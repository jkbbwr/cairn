#![no_std]
#![no_main]
#![forbid(unsafe_code)]

//! Cairn OS standalone L0 native SSH-2 client (`ssh`).
//!
//! Built directly on `#[cairn::main]`, `cairn-ssh` (`SshClient` over `curve25519-sha256` +
//! `ssh-ed25519` + `chacha20-poly1305@openssh.com` / `aes256-gcm@openssh.com`),
//! `cairn::std::net::TcpStream`, `cairn::std::store` (client identity & known-hosts),
//! `cairn::std::random` (Ring-0 CSPRNG), and Cairn's cooperative async I/O runtime.
//!
//! Usage:
//!   `ssh [-p <port>] [-i <store_key_obj>] [-k] [-t] [user@]<host> [command...]`

extern crate alloc;

use cairn::lifecycle;
use cairn::prelude::*;
use cairn::std::{env, io, net, random, store};
use cairn::task::{self, AsyncTcpStream, Either};
use cairn_crypto::{ct_eq, zeroize_bytes};
use cairn_ssh::wire::disconnect;
use cairn_ssh::{
    ClientAuth, HostKey, HostKeyPolicy, SshClient, SshClientConfig, SshClientEvent, SshError,
    base64_decode, base64_encode, decode_ed25519_pubkey_blob, ed25519_fingerprint_sha256,
    encode_ed25519_pubkey_blob,
};

const USAGE: &str = "usage: ssh [-p <port>] [-i <store_key_obj>] [-k] [-t] [user@]<host> [command...]";
const DEFAULT_PORT: u16 = 22;
const DEFAULT_IDENTITY_OBJ: &str = "ssh.id_ed25519";

const KNOWN_HOSTS_OWNER: &str = "ssh";
const KNOWN_HOSTS_KIND: &str = "state";
const KNOWN_HOSTS_NAME: &str = "known-hosts";

struct CliOptions {
    port: u16,
    identity_obj: String,
    identity_explicit: bool,
    insecure_skip_host_key: bool,
    force_pty: bool,
    disable_pty: bool,
    username: String,
    host: String,
    command: Option<String>,
}

fn print_help() {
    println!("{USAGE}");
    println!();
    println!("Options:");
    println!("  -p <port>            Remote SSH TCP port (default: {DEFAULT_PORT})");
    println!("  -i <store_key_obj>   Ed25519 identity key object in cairn-store (default: {DEFAULT_IDENTITY_OBJ})");
    println!("  -k                   Skip host-key verification (insecure)");
    println!("  -t                   Force pseudo-terminal (PTY) allocation");
    println!("  -T                   Disable pseudo-terminal (PTY) allocation");
    println!("  -h, --help           Show this help message");
    io::flush();
}

fn parse_port(raw: &str) -> cairn::Result<u16> {
    match raw.parse::<u16>() {
        Ok(p) if p > 0 => Ok(p),
        _ => Err(Error::exit_with(
            2,
            format!("ssh: invalid port '{raw}' (expected 1..65535)"),
        )),
    }
}

fn parse_cli(args: &[String]) -> cairn::Result<Option<CliOptions>> {
    let mut port = DEFAULT_PORT;
    let mut identity_obj = String::from(DEFAULT_IDENTITY_OBJ);
    let mut identity_explicit = false;
    let mut insecure_skip_host_key = false;
    let mut force_pty = false;
    let mut disable_pty = false;
    let mut target: Option<String> = None;
    let mut cmd_parts: Vec<String> = Vec::new();

    let mut i = 0usize;
    let mut end_of_opts = false;
    while i < args.len() {
        let arg = &args[i];
        i += 1;

        if target.is_some() {
            cmd_parts.push(arg.clone());
            continue;
        }

        if !end_of_opts {
            match arg.as_str() {
                "-h" | "--help" => {
                    print_help();
                    return Ok(None);
                }
                "--" => {
                    end_of_opts = true;
                    continue;
                }
                "-k" => {
                    insecure_skip_host_key = true;
                    continue;
                }
                "-t" => {
                    force_pty = true;
                    disable_pty = false;
                    continue;
                }
                "-T" => {
                    disable_pty = true;
                    force_pty = false;
                    continue;
                }
                "-p" => {
                    let Some(val) = args.get(i) else {
                        return Err(Error::exit_with(
                            2,
                            format!("ssh: -p requires a port number\r\n{USAGE}"),
                        ));
                    };
                    i += 1;
                    port = parse_port(val)?;
                    continue;
                }
                "-i" => {
                    let Some(val) = args.get(i) else {
                        return Err(Error::exit_with(
                            2,
                            format!("ssh: -i requires a cairn-store key object name\r\n{USAGE}"),
                        ));
                    };
                    i += 1;
                    if val.is_empty() {
                        return Err(Error::exit_with(
                            2,
                            format!("ssh: -i object name cannot be empty\r\n{USAGE}"),
                        ));
                    }
                    identity_obj = val.clone();
                    identity_explicit = true;
                    continue;
                }
                other if other.starts_with("-p") && other.len() > 2 => {
                    port = parse_port(&other[2..])?;
                    continue;
                }
                other if other.starts_with("-i") && other.len() > 2 => {
                    identity_obj = String::from(&other[2..]);
                    identity_explicit = true;
                    continue;
                }
                other if other.starts_with('-') && other.len() > 1 => {
                    return Err(Error::exit_with(
                        2,
                        format!("ssh: unknown option '{other}'\r\n{USAGE}"),
                    ));
                }
                _ => {}
            }
        }

        target = Some(arg.clone());
    }

    let Some(target) = target else {
        return Err(Error::exit_with(
            2,
            format!("ssh: missing destination host\r\n{USAGE}"),
        ));
    };

    let default_user = env::var::<String>("USER").unwrap_or_else(|| String::from("cairn"));
    let (username, host) = match target.rsplit_once('@') {
        Some((u, h)) => {
            if u.is_empty() || h.is_empty() {
                return Err(Error::exit_with(
                    2,
                    format!("ssh: invalid destination '{target}'\r\n{USAGE}"),
                ));
            }
            (String::from(u), String::from(h))
        }
        None => {
            if target.is_empty() {
                return Err(Error::exit_with(
                    2,
                    format!("ssh: invalid destination host\r\n{USAGE}"),
                ));
            }
            (default_user, target)
        }
    };

    let command = if cmd_parts.is_empty() {
        None
    } else {
        Some(cmd_parts.join(" "))
    };

    Ok(Some(CliOptions {
        port,
        identity_obj,
        identity_explicit,
        insecure_skip_host_key,
        force_pty,
        disable_pty,
        username,
        host,
        command,
    }))
}

fn decode_hex_seed(bytes: &[u8]) -> Option<[u8; 32]> {
    let text = core::str::from_utf8(bytes).ok()?.trim();
    if text.len() != 64 {
        return None;
    }
    let hex = text.as_bytes();
    let mut seed = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(hex[i * 2])?;
        let lo = hex_nibble(hex[i * 2 + 1])?;
        seed[i] = (hi << 4) | lo;
    }
    Some(seed)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_identity_seed(raw: &[u8]) -> Option<[u8; 32]> {
    if raw.len() == 32 {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(raw);
        return Some(seed);
    }
    decode_hex_seed(raw)
}

/// Loads the client's Ed25519 identity key from `cairn-store`, or generates and persists a
/// fresh key into `ssh.id_ed25519` if no explicit `-i` object was requested.
fn load_identity_key(obj_name: &str, explicit: bool) -> cairn::Result<HostKey> {
    match store::get(obj_name) {
        Ok(mut bytes) => {
            let parsed = parse_identity_seed(&bytes);
            zeroize_bytes(&mut bytes);
            if let Some(mut seed) = parsed {
                let key = HostKey::from_seed(seed);
                zeroize_bytes(&mut seed);
                return Ok(key);
            }
            return Err(Error::exit_with(
                255,
                format!(
                    "ssh: identity object '{obj_name}' must contain a 32-byte raw or 64-hex Ed25519 seed"
                ),
            ));
        }
        Err(_) if explicit => {
            return Err(Error::exit_with(
                255,
                format!("ssh: identity key object '{obj_name}' not found in cairn-store"),
            ));
        }
        Err(_) => {}
    }

    let mut seed = [0u8; 32];
    random::fill_bytes(&mut seed);
    let key = HostKey::from_seed(seed);

    if store::put(obj_name, &seed).is_ok() {
        let _ = store::tag(obj_name, "owner", Some(KNOWN_HOSTS_OWNER));
        let _ = store::tag(obj_name, "kind", Some("secret"));
    }
    zeroize_bytes(&mut seed);
    eprintln!(
        "ssh: generated new Ed25519 identity '{obj_name}' ({})",
        key.fingerprint_sha256()
    );
    eprintln!("ssh: public key: {}", key.to_openssh_pub("cairn@ssh"));
    io::flush();
    Ok(key)
}

fn host_spec(host: &str, port: u16) -> String {
    if port == DEFAULT_PORT {
        String::from(host)
    } else {
        format!("[{host}]:{port}")
    }
}

/// Loads known host entries stored under `(owner:"ssh", kind:"state", name:"known-hosts")`.
fn load_known_hosts() -> String {
    if let Ok(objs) = store::Query::new()
        .tag("owner", KNOWN_HOSTS_OWNER)
        .tag("kind", KNOWN_HOSTS_KIND)
        .run()
        && let Some(obj) = objs.iter().find(|o| o.name == KNOWN_HOSTS_NAME)
        && let Ok(text) = store::get_string(&obj.name)
    {
        return text;
    }
    store::get_string(KNOWN_HOSTS_NAME).unwrap_or_default()
}

/// Persists known host entries under `(owner:"ssh", kind:"state", name:"known-hosts")`.
fn save_known_hosts(text: &str) {
    if store::put(KNOWN_HOSTS_NAME, text.as_bytes()).is_ok() {
        let _ = store::tag(KNOWN_HOSTS_NAME, "owner", Some(KNOWN_HOSTS_OWNER));
        let _ = store::tag(KNOWN_HOSTS_NAME, "kind", Some(KNOWN_HOSTS_KIND));
    }
}

fn find_known_hosts(known_hosts: &str, spec: &str) -> Vec<[u8; 32]> {
    let mut matches = Vec::new();
    for raw_line in known_hosts.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(hosts), Some(key_type), Some(b64)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if key_type != "ssh-ed25519" {
            continue;
        }
        if !hosts.split(',').any(|entry| entry == spec) {
            continue;
        }
        if let Ok(blob) = base64_decode(b64)
            && let Ok(pk) = decode_ed25519_pubkey_blob(&blob)
        {
            matches.push(pk);
        }
    }
    matches
}

fn build_host_key_policy(host: &str, port: u16, insecure_skip: bool) -> HostKeyPolicy {
    if insecure_skip {
        return HostKeyPolicy::AcceptAnyInsecure;
    }
    let spec = host_spec(host, port);
    HostKeyPolicy::TofuCallback(Box::new(move |server_pk: &[u8; 32]| {
        let known = load_known_hosts();
        let expected_keys = find_known_hosts(&known, &spec);
        if !expected_keys.is_empty() {
            if expected_keys.iter().any(|k| ct_eq(k, server_pk)) {
                return true;
            }
            eprintln!("@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@");
            eprintln!("@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @");
            eprintln!("@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@");
            eprintln!(
                "ssh: host key mismatch for '{spec}' (possible MITM attack)"
            );
            eprintln!(
                "  expected: {}",
                ed25519_fingerprint_sha256(&expected_keys[0])
            );
            eprintln!(
                "  received: {}",
                ed25519_fingerprint_sha256(server_pk)
            );
            io::flush();
            return false;
        }

        // First connection (TOFU): record key under (owner:"ssh", kind:"state", name:"known-hosts").
        let blob = encode_ed25519_pubkey_blob(server_pk);
        let b64 = base64_encode(&blob, true);
        let mut updated = known;
        if !updated.is_empty() && !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push_str(&format!("{spec} ssh-ed25519 {b64}\n"));
        save_known_hosts(&updated);

        eprintln!(
            "ssh: permanently added '{spec}' (ED25519 {}) to {KNOWN_HOSTS_NAME}",
            ed25519_fingerprint_sha256(server_pk)
        );
        io::flush();
        true
    }))
}

fn signal_exit_code(signal: &str) -> u32 {
    let num = match signal {
        "HUP" => 1,
        "INT" => 2,
        "QUIT" => 3,
        "KILL" => 9,
        "TERM" => 15,
        _ => 1,
    };
    128 + num
}

async fn flush_outbound(stream: &mut AsyncTcpStream, client: &mut SshClient) -> cairn::Result<()> {
    if !client.has_outbound() {
        return Ok(());
    }
    let out = client.take_outbound();
    stream
        .write_all(&out)
        .await
        .map_err(|e| Error::exit_with(255, format!("ssh: TCP write failed: {e}")))
}

async fn read_stdin_chunk(buf: &mut [u8]) -> usize {
    loop {
        if let Ok(n) = io::read_stdin(buf)
            && n > 0
        {
            return n;
        }
        task::sleep_ms(10).await;
    }
}

/// Tracks the OpenSSH `~.` local disconnect escape sequence at the start of a line.
struct EscapeTracker {
    at_line_start: bool,
    saw_tilde: bool,
}

impl EscapeTracker {
    const fn new() -> Self {
        Self {
            at_line_start: true,
            saw_tilde: false,
        }
    }

    /// Processes `input` bytes, returning `(bytes_to_forward, disconnect_requested)`.
    fn filter(&mut self, input: &[u8]) -> (Vec<u8>, bool) {
        let mut out = Vec::with_capacity(input.len());
        for &b in input {
            if self.saw_tilde {
                self.saw_tilde = false;
                if b == b'.' {
                    return (out, true);
                }
                if b == b'~' {
                    out.push(b'~');
                    self.at_line_start = false;
                    continue;
                }
                out.push(b'~');
                out.push(b);
                self.at_line_start = b == b'\r' || b == b'\n';
                continue;
            }
            if self.at_line_start && b == b'~' {
                self.saw_tilde = true;
                self.at_line_start = false;
                continue;
            }
            out.push(b);
            self.at_line_start = b == b'\r' || b == b'\n';
        }
        (out, false)
    }
}

async fn run_session(
    mut stream: AsyncTcpStream,
    mut client: SshClient,
    command: Option<String>,
    allocate_pty: bool,
    interactive_stdin: bool,
) -> cairn::Result<u32> {
    flush_outbound(&mut stream, &mut client).await?;

    let mut active_channel: Option<u32> = None;
    let mut channel_ready = false;
    let mut remote_exit_code: Option<u32> = None;
    let mut rx_buf = [0u8; 4096];
    let mut stdin_buf = [0u8; 256];
    let mut escape = EscapeTracker::new();

    while !client.is_closed() {
        let tcp_bytes: Option<usize> = if channel_ready && interactive_stdin {
            match task::select2(
                stream.read(&mut rx_buf),
                task::select2(read_stdin_chunk(&mut stdin_buf), lifecycle::next()),
            )
            .await
            {
                Either::Left(Ok(0)) => break,
                Either::Left(Ok(n)) => Some(n),
                Either::Left(Err(e)) => {
                    return Err(Error::exit_with(255, format!("ssh: TCP read failed: {e}")));
                }
                Either::Right(Either::Left(n)) => {
                    if let Some(ch) = active_channel {
                        let (forward, want_disconnect) = if allocate_pty {
                            escape.filter(&stdin_buf[..n])
                        } else {
                            (stdin_buf[..n].to_vec(), false)
                        };
                        if !forward.is_empty() {
                            let _ = client.send_channel_data(ch, &forward);
                        }
                        if want_disconnect {
                            client.disconnect(disconnect::BY_APPLICATION, "closed by escape");
                            let _ = flush_outbound(&mut stream, &mut client).await;
                            break;
                        }
                        flush_outbound(&mut stream, &mut client).await?;
                    }
                    None
                }
                Either::Right(Either::Right(ev)) => {
                    match ev.event() {
                        LifecycleEvent::Interrupt
                        | LifecycleEvent::Stop { .. }
                        | LifecycleEvent::Shutdown { .. } => {
                            ev.ack(LifecycleState::Draining);
                            client.disconnect(disconnect::BY_APPLICATION, "interrupted");
                            let _ = flush_outbound(&mut stream, &mut client).await;
                            return Ok(130);
                        }
                        _ => ev.ack(LifecycleState::Running),
                    }
                    None
                }
            }
        } else {
            match task::select2(stream.read(&mut rx_buf), lifecycle::next()).await {
                Either::Left(Ok(0)) => break,
                Either::Left(Ok(n)) => Some(n),
                Either::Left(Err(e)) => {
                    return Err(Error::exit_with(255, format!("ssh: TCP read failed: {e}")));
                }
                Either::Right(ev) => {
                    match ev.event() {
                        LifecycleEvent::Interrupt
                        | LifecycleEvent::Stop { .. }
                        | LifecycleEvent::Shutdown { .. } => {
                            ev.ack(LifecycleState::Draining);
                            client.disconnect(disconnect::BY_APPLICATION, "interrupted");
                            let _ = flush_outbound(&mut stream, &mut client).await;
                            return Ok(130);
                        }
                        _ => ev.ack(LifecycleState::Running),
                    }
                    None
                }
            }
        };

        if let Some(n) = tcp_bytes {
            if let Err(err) = client.feed(&rx_buf[..n]) {
                let _ = flush_outbound(&mut stream, &mut client).await;
                let msg = match err {
                    SshError::HostKeyRejected => {
                        String::from("ssh: host key verification failed")
                    }
                    SshError::AuthFailed => {
                        String::from("ssh: permission denied (publickey)")
                    }
                    other => format!("ssh: protocol error: {other}"),
                };
                return Err(Error::exit_with(255, msg));
            }
        }

        let mut should_exit = false;
        while let Some(ev) = client.poll_event() {
            match ev {
                SshClientEvent::KexComplete { .. } => {}
                SshClientEvent::UserAuthBanner { message } => {
                    if !message.is_empty() {
                        let _ = io::write_raw(message.as_bytes());
                    }
                }
                SshClientEvent::Authenticated => {
                    let ch = client
                        .open_session()
                        .map_err(|e| Error::exit_with(255, format!("ssh: open session failed: {e}")))?;
                    active_channel = Some(ch);
                }
                SshClientEvent::ChannelOpened { channel_id } => {
                    if allocate_pty {
                        let probe = io::probe_terminal_size();
                        client
                            .request_pty(
                                channel_id,
                                "xterm-256color",
                                probe.cols as u32,
                                probe.rows as u32,
                            )
                            .map_err(|e| Error::exit_with(255, format!("ssh: pty-req failed: {e}")))?;
                    }
                    if let Some(ref cmd) = command {
                        client
                            .request_exec(channel_id, cmd)
                            .map_err(|e| Error::exit_with(255, format!("ssh: exec failed: {e}")))?;
                    } else {
                        client
                            .request_shell(channel_id)
                            .map_err(|e| Error::exit_with(255, format!("ssh: shell failed: {e}")))?;
                    }
                    channel_ready = true;
                }
                SshClientEvent::ChannelOpenFailed { description, .. } => {
                    return Err(Error::exit_with(
                        255,
                        format!("ssh: server refused session channel: {description}"),
                    ));
                }
                SshClientEvent::ChannelFailure { .. } => {
                    return Err(Error::exit_with(
                        255,
                        "ssh: remote channel request failed",
                    ));
                }
                SshClientEvent::ChannelData { data, .. }
                | SshClientEvent::ChannelExtendedData { data, .. } => {
                    if !data.is_empty() {
                        let _ = io::write_raw(&data);
                    }
                }
                SshClientEvent::ExitStatus { exit_code, .. } => {
                    remote_exit_code = Some(exit_code);
                }
                SshClientEvent::ExitSignal { signal, .. } => {
                    if remote_exit_code.is_none() {
                        remote_exit_code = Some(signal_exit_code(&signal));
                    }
                }
                SshClientEvent::ChannelClose { .. } => {
                    client.disconnect(disconnect::BY_APPLICATION, "session closed");
                    should_exit = true;
                }
                SshClientEvent::Disconnected { description, .. } => {
                    if remote_exit_code.is_none() && !description.is_empty() {
                        eprintln!("ssh: disconnected by server: {description}");
                        io::flush();
                    }
                    should_exit = true;
                }
                SshClientEvent::ChannelSuccess { .. } | SshClientEvent::ChannelEof { .. } => {}
            }
        }

        flush_outbound(&mut stream, &mut client).await?;
        if should_exit {
            break;
        }
    }

    io::flush();
    Ok(remote_exit_code.unwrap_or(0))
}

#[cairn::main]
fn main() -> cairn::Result<()> {
    let args = env::args();
    let Some(opts) = parse_cli(&args)? else {
        return Ok(());
    };

    let identity = load_identity_key(&opts.identity_obj, opts.identity_explicit)?;
    let host_policy =
        build_host_key_policy(&opts.host, opts.port, opts.insecure_skip_host_key);

    let ip = net::resolve(&opts.host).map_err(|e| {
        Error::exit_with(255, format!("ssh: could not resolve '{}': {e}", opts.host))
    })?;
    let tcp = net::TcpStream::connect(ip, opts.port).map_err(|e| {
        Error::exit_with(
            255,
            format!("ssh: connect to {ip}:{} failed: {e}", opts.port),
        )
    })?;
    let stream = AsyncTcpStream::from_std(tcp);

    let mut entropy = [0u8; 64];
    random::fill_bytes(&mut entropy);

    let config = SshClientConfig::new(opts.username, ClientAuth::PublicKey(identity), host_policy);
    let client = SshClient::new(config, entropy);
    zeroize_bytes(&mut entropy);

    let allocate_pty = opts.force_pty || (opts.command.is_none() && !opts.disable_pty);
    let interactive_stdin = opts.command.is_none() || opts.force_pty || env::is_interactive();

    let exit_code = task::block_on(run_session(
        stream,
        client,
        opts.command,
        allocate_pty,
        interactive_stdin,
    ))?;

    if exit_code == 0 {
        Ok(())
    } else {
        Err(Error::exit_code(exit_code as i32))
    }
}
