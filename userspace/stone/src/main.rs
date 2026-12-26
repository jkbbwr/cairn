#![no_std]
#![no_main]

//! `stone` — Cairn OS capability-native, signed, content-addressed package manager.
//!
//! Uses zero `unsafe` code and operates strictly through capability-scoped `cairn::std`
//! APIs (`env`, `fs`, `store`, `sys`, `time`), pure `#![no_std]` cryptography (`cairn-crypto`),
//! and ELF ABI layer inspection (`cairn_std::elf::cairn_abi_layer`).

extern crate alloc;

#[forbid(unsafe_code)]
mod bundle;

use core::sync::atomic::{AtomicU64, Ordering};

use cairn::abi::errno;
use cairn::prelude::*;
use cairn::std::store::StoreObjectInfo;
use cairn::std::{env, fs, net, random, store, sys, time};
use cairn_crypto::{Sha256, ct_eq, ed25519_public_key, sha256};
use cairn_std::elf::cairn_abi_layer;

use bundle::{
    STONE_HEADER_LEN, STONE_MAGIC, StoneBundle, StoneManifest, abi_layer_to_u8, hex_decode_32,
    hex_encode, short_hex,
};

const RESET: &str = "\x1b[0m";
const BOLD_WHITE: &str = "\x1b[1;37m";
const BOLD_CYAN: &str = "\x1b[1;36m";
const BOLD_GREEN: &str = "\x1b[1;32m";
const BOLD_RED: &str = "\x1b[1;31m";
const YELLOW: &str = "\x1b[33m";
const DIM_GRAY: &str = "\x1b[90m";

const DEFAULT_KEY_NAME: &str = "local";
const KEY_PRIV_PREFIX: &str = "stone.key.";
const KEY_PUB_PREFIX: &str = "stone.pub.";
const KEY_REVOKED_PREFIX: &str = "stone.revoked.";
const BIN_PREFIX: &str = "bin.";
const META_PREFIX: &str = "stone.meta.";
const BLOB_PREFIX: &str = "stone.blob.";
const MAX_FETCH_BYTES: usize = 4 * 1024 * 1024;

static KEYGEN_SEQ: AtomicU64 = AtomicU64::new(1);

#[cairn::main]
fn main() -> Result<()> {
    run()
}

#[forbid(unsafe_code)]
fn run() -> Result<()> {
    let args = env::args();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_help();
        return Ok(());
    };

    let rest = &args[1..];
    match cmd {
        "help" | "--help" | "-h" => {
            print_help();
            Ok(())
        }
        "keygen" => cmd_keygen(rest),
        "key" => cmd_key(rest),
        "keys" => cmd_keys(rest),
        "fetch" => cmd_fetch(rest),
        "pack" => cmd_pack(rest),
        "add" | "install" => cmd_add(rest),
        "ls" | "list" => cmd_ls(rest),
        "info" => cmd_info(rest),
        "verify" => cmd_verify(rest),
        "rm" | "remove" => cmd_rm(rest),
        "snapshots" | "snaps" => cmd_snapshots(),
        "rollback" => cmd_rollback(rest),
        other => Err(Error::exit_with(
            1,
            format!("{BOLD_RED}stone:{RESET} unknown command '{other}' (run 'stone help')"),
        )),
    }
}

#[forbid(unsafe_code)]
fn print_help() {
    println!("{BOLD_CYAN}stone{RESET} — Cairn OS signed, content-addressed package manager");
    println!();
    println!("{BOLD_WHITE}USAGE:{RESET}");
    println!("  stone help");
    println!("  stone keygen [name]                     Generate Ed25519 keypair (default: local)");
    println!("  stone key import <name> <64-hex-pub>    Import a trusted external publisher key");
    println!("  stone key revoke <name>                 Revoke a trusted publisher key");
    println!("  stone keys                              List trusted publisher public keys");
    println!("  stone fetch <http|https://...> [name]   Download a .stone bundle into cairn-store");
    println!("  stone pack <name> <ver> <src> [out]     Pack & sign ELF/data into .stone bundle");
    println!("        [--key <k>] [--caps <c>] [--desc <d>] [--entry <e>] [--depends <a,b>]");
    println!("  stone add|install <bundle> [--seal]     Verify, snapshot, install (seals versioned blob)");
    println!("  stone ls|list [--all | --bundles]       List installed stones (or bundles)");
    println!("  stone info <name>                       Show metadata, tags, layer & signature");
    println!("  stone verify <bundle_or_name>           Verify SHA-256 + Ed25519 + sealed blob + trust");
    println!("  stone rm <name>                         Snapshot & uninstall an active stone");
    println!("  stone snapshots                         List cairn-store CoW snapshots");
    println!("  stone rollback [snapshot_label]         List snapshots or roll back atomically");
}

#[forbid(unsafe_code)]
fn current_arch() -> &'static str {
    #[cfg(target_arch = "aarch64")]
    {
        "aarch64"
    }
    #[cfg(target_arch = "x86_64")]
    {
        "x86_64"
    }
    #[cfg(target_arch = "riscv64")]
    {
        "riscv64"
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        target_arch = "riscv64"
    )))]
    {
        "unknown"
    }
}

#[forbid(unsafe_code)]
fn validate_ident(label: &str, value: &str) -> Result<()> {
    if value.is_empty()
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}stone:{RESET} invalid {label} '{value}' (use [A-Za-z0-9._-])"),
        ));
    }
    Ok(())
}

#[forbid(unsafe_code)]
fn format_human_size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    if bytes >= MIB {
        let whole = bytes / MIB;
        let tenths = ((bytes % MIB) * 10) / MIB;
        if tenths == 0 {
            format!("{whole}M")
        } else {
            format!("{whole}.{tenths}M")
        }
    } else if bytes >= KIB {
        let whole = bytes / KIB;
        let tenths = ((bytes % KIB) * 10) / KIB;
        if tenths == 0 {
            format!("{whole}K")
        } else {
            format!("{whole}.{tenths}K")
        }
    } else {
        format!("{bytes}B")
    }
}

#[forbid(unsafe_code)]
fn tag_val<'a>(obj: &'a StoreObjectInfo, key: &str) -> Option<&'a str> {
    obj.tags
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

#[forbid(unsafe_code)]
fn find_store_obj(name: &str) -> Result<Option<StoreObjectInfo>> {
    let objs = store::query(Some(name))?;
    Ok(objs.into_iter().find(|o| o.name == name))
}

#[forbid(unsafe_code)]
fn read_source(src: &str) -> Result<Vec<u8>> {
    if src.starts_with('/') {
        fs::read(src)
    } else {
        store::get(src)
    }
}

#[forbid(unsafe_code)]
fn set_tags(obj_name: &str, pairs: &[(&str, &str)], clear_existing: bool) -> Result<()> {
    for &(k, v) in pairs {
        if clear_existing {
            let _ = store::tag(obj_name, k, None);
        }
        store::tag(obj_name, k, Some(v))?;
    }
    Ok(())
}

#[forbid(unsafe_code)]
fn create_unique_snapshot(base_label: &str) -> Result<String> {
    match store::snap_create(base_label) {
        Ok(_) => Ok(String::from(base_label)),
        Err(Error::Errno(errno::ERR_DUP_SLOT)) => {
            for suffix in 2u32..=999 {
                let candidate = format!("{base_label}-{suffix}");
                match store::snap_create(&candidate) {
                    Ok(_) => return Ok(candidate),
                    Err(Error::Errno(errno::ERR_DUP_SLOT)) => continue,
                    Err(e) => return Err(e),
                }
            }
            Err(Error::msg("too many snapshots with identical prefix"))
        }
        Err(e) => Err(e),
    }
}

#[forbid(unsafe_code)]
fn blob_obj_name(pkg_name: &str, version: &str) -> String {
    format!("{BLOB_PREFIX}{pkg_name}@{version}")
}

#[forbid(unsafe_code)]
fn derive_seed(key_name: &str) -> [u8; 32] {
    let mut hw_entropy = [0u8; 32];
    random::fill_bytes(&mut hw_entropy);

    let seq = KEYGEN_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut h = Sha256::new();
    h.update(b"cairn-stone-keygen-v2\0");
    h.update(&hw_entropy);
    h.update(key_name.as_bytes());
    h.update(&seq.to_le_bytes());
    h.update(&time::now_ns().to_le_bytes());
    h.update(&time::wall_clock_unix_secs().to_le_bytes());
    if let Ok(telem) = sys::telemetry() {
        h.update(&telem.uptime_ns.to_le_bytes());
        h.update(&telem.free_frames.to_le_bytes());
        h.update(&telem.slab_frames.to_le_bytes());
        h.update(&telem.sqpoll_total_ops.to_le_bytes());
        h.update(&telem.trap_total_count.to_le_bytes());
        h.update(&telem.qsbr_epoch.to_le_bytes());
        for cpu in &telem.cpus {
            h.update(&cpu.user_ticks.to_le_bytes());
            h.update(&cpu.kernel_ticks.to_le_bytes());
            h.update(&cpu.idle_ticks.to_le_bytes());
        }
    }
    if let Ok(snaps) = store::snap_list() {
        h.update(&(snaps.len() as u64).to_le_bytes());
    }
    h.update(&time::now_ns().to_le_bytes());
    h.finalize()
}

struct TrustedKey {
    label: String,
    object: String,
    sealed: bool,
    pubkey: [u8; 32],
}

#[forbid(unsafe_code)]
fn load_revoked_keys() -> (Vec<String>, Vec<[u8; 32]>) {
    let mut names = Vec::new();
    let mut pubkeys = Vec::new();
    let Ok(objs) = store::query(Some("kind=stone-revoked")) else {
        return (names, pubkeys);
    };
    for obj in objs {
        if let Some(label) = tag_val(&obj, "key")
            .map(String::from)
            .or_else(|| obj.name.strip_prefix(KEY_REVOKED_PREFIX).map(String::from))
        {
            names.push(label);
        }
        if let Ok(raw) = store::get(&obj.name)
            && raw.len() == 32
        {
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&raw);
            pubkeys.push(pk);
        }
    }
    (names, pubkeys)
}

#[forbid(unsafe_code)]
fn load_trusted_keys() -> Result<Vec<TrustedKey>> {
    let (revoked_names, revoked_pubkeys) = load_revoked_keys();
    let objs = store::query(Some("kind=stone-key"))?;
    let mut keys = Vec::new();
    for obj in objs {
        if obj.name.starts_with(KEY_PRIV_PREFIX) || tag_val(&obj, "role") == Some("private") {
            continue;
        }
        let Ok(raw) = store::get(&obj.name) else {
            continue;
        };
        if raw.len() != 32 {
            continue;
        }
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(&raw);
        let label = tag_val(&obj, "key")
            .map(String::from)
            .or_else(|| obj.name.strip_prefix(KEY_PUB_PREFIX).map(String::from))
            .unwrap_or_else(|| obj.name.clone());
        if revoked_names.iter().any(|n| n == &label)
            || revoked_pubkeys.iter().any(|pk| ct_eq(pk, &pubkey))
        {
            continue;
        }
        keys.push(TrustedKey {
            label,
            object: obj.name,
            sealed: obj.sealed,
            pubkey,
        });
    }
    Ok(keys)
}

#[forbid(unsafe_code)]
fn find_trusted_key_name<'a>(trusted: &'a [TrustedKey], pubkey: &[u8; 32]) -> Option<&'a str> {
    trusted
        .iter()
        .find(|k| ct_eq(&k.pubkey, pubkey))
        .map(|k| k.label.as_str())
}

#[forbid(unsafe_code)]
fn generate_keypair(key_name: &str) -> Result<([u8; 32], [u8; 32])> {
    validate_ident("key name", key_name)?;
    let priv_obj = format!("{KEY_PRIV_PREFIX}{key_name}");
    let pub_obj = format!("{KEY_PUB_PREFIX}{key_name}");

    if store::get(&pub_obj).is_ok() || store::get(&priv_obj).is_ok() {
        return Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone keygen:{RESET} key '{key_name}' already exists ({pub_obj} is sealed immutable)"
            ),
        ));
    }

    let seed = derive_seed(key_name);
    let pubkey = ed25519_public_key(&seed);

    store::put(&priv_obj, &seed)?;
    set_tags(
        &priv_obj,
        &[
            ("kind", "stone-key"),
            ("role", "private"),
            ("key", key_name),
        ],
        false,
    )?;

    store::put(&pub_obj, &pubkey)?;
    set_tags(
        &pub_obj,
        &[
            ("kind", "stone-key"),
            ("role", "public"),
            ("key", key_name),
        ],
        false,
    )?;
    store::seal(&pub_obj)?;

    Ok((seed, pubkey))
}

// ============================================================================
// CLI Commands
// ============================================================================

#[forbid(unsafe_code)]
fn cmd_keygen(args: &[String]) -> Result<()> {
    if args.len() > 1 {
        return Err(Error::exit_with(1, "usage: stone keygen [name]"));
    }
    let name = args.first().map(String::as_str).unwrap_or(DEFAULT_KEY_NAME);
    let (_, pubkey) = generate_keypair(name)?;
    let pub_hex = hex_encode(&pubkey);

    println!("{BOLD_GREEN}stone keygen:{RESET} generated Ed25519 keypair '{BOLD_WHITE}{name}{RESET}'");
    println!("  private: {KEY_PRIV_PREFIX}{name} {DIM_GRAY}(32B seed){RESET}");
    println!("  public:  {KEY_PUB_PREFIX}{name} {BOLD_GREEN}[sealed]{RESET}");
    println!("  pubkey:  {BOLD_CYAN}{pub_hex}{RESET}");
    Ok(())
}

#[forbid(unsafe_code)]
fn cmd_key(args: &[String]) -> Result<()> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(Error::exit_with(
            1,
            "usage: stone key <import <name> <64-hex-pubkey> | revoke <name>>",
        ));
    };
    let rest = &args[1..];
    match sub {
        "import" => cmd_key_import(rest),
        "revoke" => cmd_key_revoke(rest),
        "list" | "ls" => cmd_keys(rest),
        "gen" | "generate" => cmd_keygen(rest),
        other => Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone key:{RESET} unknown subcommand '{other}' (expected import or revoke)"
            ),
        )),
    }
}

#[forbid(unsafe_code)]
fn cmd_key_import(args: &[String]) -> Result<()> {
    if args.len() != 2 {
        return Err(Error::exit_with(
            1,
            "usage: stone key import <name> <64-hex-pubkey>",
        ));
    }
    let name = args[0].as_str();
    let hex_key = args[1].as_str();
    validate_ident("key name", name)?;

    let pubkey = hex_decode_32(hex_key).map_err(|msg| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}stone key import:{RESET} invalid public key: {msg}"),
        )
    })?;

    let pub_obj = format!("{KEY_PUB_PREFIX}{name}");
    let rev_obj = format!("{KEY_REVOKED_PREFIX}{name}");

    if let Some(existing) = find_store_obj(&pub_obj)? {
        let is_revoked = find_store_obj(&rev_obj)?.is_some();
        if !is_revoked {
            return Err(Error::exit_with(
                1,
                format!(
                    "{BOLD_RED}stone key import:{RESET} key '{name}' already exists (run 'stone key revoke {name}' first)"
                ),
            ));
        }
        if existing.sealed {
            let existing_bytes = store::get(&pub_obj)?;
            if existing_bytes.len() != 32 || !ct_eq(&existing_bytes, &pubkey) {
                return Err(Error::exit_with(
                    1,
                    format!(
                        "{BOLD_RED}stone key import:{RESET} sealed key '{pub_obj}' already exists with a different pubkey; choose a new name"
                    ),
                ));
            }
            let _ = store::delete(&rev_obj);
            let pub_hex = hex_encode(&pubkey);
            println!(
                "{BOLD_GREEN}stone key import:{RESET} restored trusted key '{BOLD_WHITE}{name}{RESET}'"
            );
            println!("  public:  {pub_obj} {BOLD_GREEN}[sealed]{RESET}");
            println!("  pubkey:  {BOLD_CYAN}{pub_hex}{RESET}");
            return Ok(());
        }
    }

    if find_store_obj(&rev_obj)?.is_some() {
        let _ = store::delete(&rev_obj);
    }

    store::put(&pub_obj, &pubkey)?;
    set_tags(
        &pub_obj,
        &[
            ("kind", "stone-key"),
            ("role", "public"),
            ("key", name),
            ("source", "imported"),
        ],
        false,
    )?;

    let pub_hex = hex_encode(&pubkey);
    println!(
        "{BOLD_GREEN}stone key import:{RESET} imported trusted publisher key '{BOLD_WHITE}{name}{RESET}'"
    );
    println!("  public:  {pub_obj}");
    println!("  pubkey:  {BOLD_CYAN}{pub_hex}{RESET}");
    Ok(())
}

#[forbid(unsafe_code)]
fn cmd_key_revoke(args: &[String]) -> Result<()> {
    if args.len() != 1 {
        return Err(Error::exit_with(1, "usage: stone key revoke <name>"));
    }
    let name = args[0].as_str();
    validate_ident("key name", name)?;

    let pub_obj = format!("{KEY_PUB_PREFIX}{name}");
    let rev_obj = format!("{KEY_REVOKED_PREFIX}{name}");

    let Some(existing) = find_store_obj(&pub_obj)? else {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}stone key revoke:{RESET} trusted key '{name}' not found"),
        ));
    };

    if find_store_obj(&rev_obj)?.is_some() {
        return Err(Error::exit_with(
            1,
            format!("{YELLOW}stone key revoke:{RESET} key '{name}' is already revoked"),
        ));
    }

    let snap_note = match create_unique_snapshot(&format!("pre-stone-key-revoke-{name}")) {
        Ok(s) => format!(" (snapshot: '{s}')"),
        Err(_) => String::new(),
    };

    if !existing.sealed {
        store::delete(&pub_obj).map_err(|e| {
            Error::exit_with(
                1,
                format!("{BOLD_RED}stone key revoke:{RESET} failed to delete '{pub_obj}' ({e})"),
            )
        })?;
        println!(
            "{BOLD_GREEN}stone key revoke:{RESET} removed trusted key '{BOLD_WHITE}{name}{RESET}'{snap_note}"
        );
        return Ok(());
    }

    // Sealed public keys cannot be deleted directly in cairn-store; record a revocation
    // tombstone so `load_trusted_keys()` excludes both the label and its 32-byte pubkey.
    let raw_pub = store::get(&pub_obj).unwrap_or_default();
    store::put(&rev_obj, &raw_pub)?;
    set_tags(
        &rev_obj,
        &[("kind", "stone-revoked"), ("key", name)],
        false,
    )?;
    println!(
        "{BOLD_GREEN}stone key revoke:{RESET} revoked sealed key '{BOLD_WHITE}{name}{RESET}' via '{rev_obj}'{snap_note}"
    );
    Ok(())
}

struct ParsedUrl<'a> {
    https: bool,
    host: &'a str,
    port: u16,
    path: &'a str,
}

#[forbid(unsafe_code)]
fn parse_fetch_url(raw: &str) -> core::result::Result<ParsedUrl<'_>, &'static str> {
    let (https, rest, default_port) = if let Some(r) = raw.strip_prefix("https://") {
        (true, r, 443u16)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (false, r, 80u16)
    } else {
        return Err("URL must start with http:// or https://");
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err("URL missing host");
    }

    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p_str)) if !p_str.is_empty() => {
            let p = p_str.parse::<u16>().map_err(|_| "invalid port in URL")?;
            if p == 0 {
                return Err("port must be non-zero");
            }
            (h, p)
        }
        _ => (authority, default_port),
    };
    if host.is_empty() {
        return Err("URL missing host");
    }

    Ok(ParsedUrl {
        https,
        host,
        port,
        path,
    })
}

#[forbid(unsafe_code)]
fn default_fetch_name(url_path: &str) -> String {
    let clean = url_path.split('?').next().unwrap_or(url_path);
    let last = clean
        .rsplit('/')
        .find(|seg| !seg.is_empty())
        .unwrap_or("fetched.stone");
    let mut sanitized = String::with_capacity(last.len());
    for b in last.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            sanitized.push(b as char);
        } else {
            sanitized.push('_');
        }
    }
    if sanitized.is_empty() {
        String::from("fetched.stone")
    } else {
        sanitized
    }
}

#[forbid(unsafe_code)]
fn read_all_http(mut read_fn: impl FnMut(&mut [u8]) -> Result<usize>) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    let mut idle_retries = 0u32;
    loop {
        match read_fn(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                idle_retries = 0;
                if out.len().saturating_add(n) > MAX_FETCH_BYTES {
                    return Err(Error::msg("remote response exceeds 4 MiB limit"));
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(Error::Errno(e)) if e == errno::ERR_AGAIN || e == errno::ERR_TIMEOUT => {
                idle_retries += 1;
                if idle_retries > 5_000 {
                    return Err(Error::Errno(errno::ERR_TIMEOUT));
                }
                time::sleep_ms(2);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

#[forbid(unsafe_code)]
fn split_http_response(raw: &[u8]) -> core::result::Result<(u16, String, Option<usize>, &[u8]), &'static str> {
    let (hdr_end, sep_len) = if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        (pos, 4)
    } else if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        (pos, 2)
    } else {
        return Err("malformed HTTP response (missing header terminator)");
    };

    let hdr_text =
        core::str::from_utf8(&raw[..hdr_end]).map_err(|_| "non-UTF-8 HTTP response headers")?;
    let mut lines = hdr_text.lines();
    let status_line = lines.next().ok_or("empty HTTP response")?;
    let mut parts = status_line.split_whitespace();
    let _proto = parts.next().ok_or("malformed HTTP status line")?;
    let code_str = parts.next().ok_or("missing HTTP status code")?;
    let status_code = code_str
        .parse::<u16>()
        .map_err(|_| "invalid HTTP status code")?;

    let mut content_length = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
            && let Ok(len) = v.trim().parse::<usize>()
        {
            content_length = Some(len);
        }
    }

    Ok((
        status_code,
        String::from(status_line.trim()),
        content_length,
        &raw[hdr_end + sep_len..],
    ))
}

#[forbid(unsafe_code)]
fn cmd_fetch(args: &[String]) -> Result<()> {
    let mut insecure = false;
    let mut positional: Vec<&str> = Vec::new();

    for arg in args {
        match arg.as_str() {
            "--insecure" | "-k" => insecure = true,
            other if other.starts_with("--") => {
                return Err(Error::exit_with(
                    1,
                    format!("{BOLD_RED}stone fetch:{RESET} unknown option '{other}'"),
                ));
            }
            other => positional.push(other),
        }
    }

    if positional.is_empty() || positional.len() > 2 {
        return Err(Error::exit_with(
            1,
            "usage: stone fetch [--insecure] <http://...|https://...> [name]",
        ));
    }

    let raw_url = positional[0];
    let url = parse_fetch_url(raw_url).map_err(|msg| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}stone fetch:{RESET} invalid URL '{raw_url}': {msg}"),
        )
    })?;

    let out_name = match positional.get(1) {
        Some(name) => {
            validate_ident("bundle name", name)?;
            String::from(*name)
        }
        None => {
            let derived = default_fetch_name(url.path);
            validate_ident("bundle name", &derived)?;
            derived
        }
    };

    let default_port = if url.https { 443 } else { 80 };
    let host_header = if url.port == default_port {
        String::from(url.host)
    } else {
        format!("{}:{}", url.host, url.port)
    };
    let req = format!(
        "GET {} HTTP/1.0\r\nHost: {host_header}\r\nUser-Agent: cairn-stone/0.1\r\nConnection: close\r\n\r\n",
        url.path
    );

    let raw_resp = if url.https {
        let mut tls = if insecure {
            net::TlsStream::connect_insecure(url.host, url.port)
        } else {
            net::TlsStream::connect(url.host, url.port)
        }
        .map_err(|e| {
            Error::exit_with(
                1,
                format!(
                    "{BOLD_RED}stone fetch:{RESET} TLS connect to {}:{} failed ({e})",
                    url.host, url.port
                ),
            )
        })?;
        tls.write_all(req.as_bytes()).map_err(|e| {
            Error::exit_with(
                1,
                format!("{BOLD_RED}stone fetch:{RESET} HTTPS request send failed ({e})"),
            )
        })?;
        let resp = read_all_http(|buf| tls.read(buf)).map_err(|e| {
            Error::exit_with(
                1,
                format!("{BOLD_RED}stone fetch:{RESET} HTTPS read failed ({e})"),
            )
        })?;
        let _ = tls.close();
        resp
    } else {
        let ip = net::resolve(url.host).map_err(|e| {
            Error::exit_with(
                1,
                format!(
                    "{BOLD_RED}stone fetch:{RESET} DNS resolve '{}' failed ({e})",
                    url.host
                ),
            )
        })?;
        let mut stream = net::TcpStream::connect(ip, url.port).map_err(|e| {
            Error::exit_with(
                1,
                format!(
                    "{BOLD_RED}stone fetch:{RESET} TCP connect to {ip}:{} failed ({e})",
                    url.port
                ),
            )
        })?;
        stream.write_all(req.as_bytes()).map_err(|e| {
            Error::exit_with(
                1,
                format!("{BOLD_RED}stone fetch:{RESET} HTTP request send failed ({e})"),
            )
        })?;
        let resp = read_all_http(|buf| stream.read(buf)).map_err(|e| {
            Error::exit_with(
                1,
                format!("{BOLD_RED}stone fetch:{RESET} HTTP read failed ({e})"),
            )
        })?;
        let _ = stream.close();
        resp
    };

    let (status_code, status_line, content_len, body) =
        split_http_response(&raw_resp).map_err(|msg| {
            Error::exit_with(1, format!("{BOLD_RED}stone fetch:{RESET} {msg}"))
        })?;

    if status_code != 200 {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}stone fetch:{RESET} remote returned '{status_line}'"),
        ));
    }

    if let Some(expected) = content_len
        && body.len() < expected
    {
        return Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone fetch:{RESET} truncated response (got {} of {expected} bytes)",
                body.len()
            ),
        ));
    }

    let existed = find_store_obj(&out_name)?.is_some();
    store::put(&out_name, body).map_err(|e| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}stone fetch:{RESET} failed to save '{out_name}' ({e})"),
        )
    })?;

    if let Ok(parsed) = StoneBundle::parse(body) {
        let digest_hex = hex_encode(&parsed.sha256_digest);
        let pubkey_hex = hex_encode(&parsed.publisher_pubkey);
        set_tags(
            &out_name,
            &[
                ("kind", "stone-bundle"),
                ("pkg", &parsed.manifest.name),
                ("version", &parsed.manifest.version),
                ("layer", parsed.layer_str()),
                ("sha256", &digest_hex),
                ("signed_by", &pubkey_hex),
            ],
            existed,
        )?;
        println!(
            "{BOLD_GREEN}stone fetch:{RESET} saved '{BOLD_WHITE}{out_name}{RESET}' ({}, {} bytes)",
            format_human_size(body.len() as u64),
            body.len()
        );
        println!(
            "  bundle:    {} v{} ({})",
            parsed.manifest.name,
            parsed.manifest.version,
            parsed.layer_str()
        );
        println!("  next:      run 'stone add {out_name}' to verify and install");
    } else {
        set_tags(&out_name, &[("kind", "stone-bundle")], existed)?;
        println!(
            "{BOLD_GREEN}stone fetch:{RESET} saved '{BOLD_WHITE}{out_name}{RESET}' ({}, {} bytes)",
            format_human_size(body.len() as u64),
            body.len()
        );
        println!("  {YELLOW}note:{RESET} payload did not parse as an STN1 bundle");
        println!("  next:      run 'stone add {out_name}' to verify and install");
    }

    Ok(())
}

#[forbid(unsafe_code)]
fn cmd_keys(args: &[String]) -> Result<()> {
    if !args.is_empty() {
        return Err(Error::exit_with(1, "usage: stone keys"));
    }
    let keys = load_trusted_keys()?;
    println!(
        "{BOLD_WHITE}{:<14} {:<22} {:<7} {}{RESET}",
        "NAME", "OBJECT", "SEALED", "PUBKEY (ED25519)"
    );
    if keys.is_empty() {
        println!("  {DIM_GRAY}(no trusted publisher keys — run 'stone keygen'){RESET}");
        return Ok(());
    }
    for k in &keys {
        let sealed = if k.sealed { "yes" } else { "no" };
        let sealed_color = if k.sealed { BOLD_GREEN } else { YELLOW };
        let pub_hex = hex_encode(&k.pubkey);
        println!(
            "{BOLD_CYAN}{:<14}{RESET} {:<22} {sealed_color}{:<7}{RESET} {}",
            k.label, k.object, sealed, pub_hex
        );
    }
    Ok(())
}

#[forbid(unsafe_code)]
fn cmd_pack(args: &[String]) -> Result<()> {
    let mut positional: Vec<&str> = Vec::new();
    let mut key_name = DEFAULT_KEY_NAME;
    let mut caps = "stdio,store";
    let mut description = "Cairn OS stone package";
    let mut entry_override: Option<&str> = None;
    let mut depends: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--key" => {
                i += 1;
                key_name = args
                    .get(i)
                    .map(String::as_str)
                    .ok_or_else(|| Error::exit_with(1, "stone pack: --key requires a name"))?;
            }
            "--caps" => {
                i += 1;
                caps = args
                    .get(i)
                    .map(String::as_str)
                    .ok_or_else(|| Error::exit_with(1, "stone pack: --caps requires a value"))?;
            }
            "--desc" | "--description" => {
                i += 1;
                description = args
                    .get(i)
                    .map(String::as_str)
                    .ok_or_else(|| Error::exit_with(1, "stone pack: --desc requires a value"))?;
            }
            "--entry" => {
                i += 1;
                entry_override = Some(
                    args.get(i)
                        .map(String::as_str)
                        .ok_or_else(|| Error::exit_with(1, "stone pack: --entry requires a value"))?,
                );
            }
            "--depends" | "--deps" => {
                i += 1;
                let dep_spec = args
                    .get(i)
                    .map(String::as_str)
                    .ok_or_else(|| Error::exit_with(1, "stone pack: --depends requires a comma-separated list"))?;
                for part in dep_spec.split(',') {
                    let dep = part.trim();
                    if !dep.is_empty() {
                        validate_ident("dependency name", dep)?;
                        depends.push(String::from(dep));
                    }
                }
            }
            other if other.starts_with("--") => {
                return Err(Error::exit_with(
                    1,
                    format!("{BOLD_RED}stone pack:{RESET} unknown option '{other}'"),
                ));
            }
            other => positional.push(other),
        }
        i += 1;
    }

    if positional.len() < 3 || positional.len() > 4 {
        return Err(Error::exit_with(
            1,
            "usage: stone pack <name> <version> <src_store_or_ext4_path> [out_name] [--key <k>] [--caps <c>] [--desc <d>] [--entry <e>] [--depends <a,b>]",
        ));
    }

    let pkg_name = positional[0];
    let version = positional[1];
    let src = positional[2];
    validate_ident("package name", pkg_name)?;
    validate_ident("version", version)?;
    validate_ident("key name", key_name)?;

    let out_name = match positional.get(3) {
        Some(custom) => {
            validate_ident("output object name", custom)?;
            String::from(*custom)
        }
        None => format!("pkg.{pkg_name}.{version}.stone"),
    };

    let payload = read_source(src).map_err(|e| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}stone pack:{RESET} failed to read '{src}' ({e})"),
        )
    })?;

    let detected_layer = cairn_abi_layer(&payload);
    let layer_u8 = abi_layer_to_u8(detected_layer);
    let layer_str = detected_layer.as_str();

    // Load signing seed; auto-generate default `local` keypair if absent.
    let priv_obj = format!("{KEY_PRIV_PREFIX}{key_name}");
    let seed: [u8; 32] = match store::get(&priv_obj) {
        Ok(bytes) => {
            if bytes.len() != 32 {
                return Err(Error::exit_with(
                    1,
                    format!(
                        "{BOLD_RED}stone pack:{RESET} invalid private key '{priv_obj}' (expected 32 bytes, got {})",
                        bytes.len()
                    ),
                ));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            arr
        }
        Err(_) if key_name == DEFAULT_KEY_NAME => {
            let (new_seed, new_pub) = generate_keypair(DEFAULT_KEY_NAME)?;
            println!(
                "{YELLOW}stone pack:{RESET} auto-generated default keypair '{DEFAULT_KEY_NAME}' ({})",
                short_hex(&hex_encode(&new_pub), 16)
            );
            new_seed
        }
        Err(e) => {
            return Err(Error::exit_with(
                1,
                format!(
                    "{BOLD_RED}stone pack:{RESET} signing key '{priv_obj}' not found ({e}); run 'stone keygen {key_name}'"
                ),
            ));
        }
    };

    let entry = entry_override
        .map(String::from)
        .unwrap_or_else(|| format!("{BIN_PREFIX}{pkg_name}"));

    let manifest = StoneManifest {
        name: String::from(pkg_name),
        version: String::from(version),
        arch: String::from(current_arch()),
        layer: String::from(layer_str),
        caps: String::from(caps),
        description: String::from(description),
        entry,
        depends,
    };

    let bundle_bytes = StoneBundle::pack(&manifest, layer_u8, 0, &payload, &seed)
        .map_err(|msg| Error::exit_with(1, format!("{BOLD_RED}stone pack:{RESET} {msg}")))?;

    let parsed = StoneBundle::parse(&bundle_bytes)
        .map_err(|msg| Error::exit_with(1, format!("{BOLD_RED}stone pack:{RESET} {msg}")))?;
    let digest_hex = hex_encode(&parsed.sha256_digest);
    let pubkey_hex = hex_encode(&parsed.publisher_pubkey);

    let existed = find_store_obj(&out_name)?.is_some();
    store::put(&out_name, &bundle_bytes).map_err(|e| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}stone pack:{RESET} failed to write '{out_name}' ({e})"),
        )
    })?;
    set_tags(
        &out_name,
        &[
            ("kind", "stone-bundle"),
            ("pkg", pkg_name),
            ("version", version),
            ("layer", layer_str),
            ("sha256", &digest_hex),
            ("signed_by", &pubkey_hex),
        ],
        existed,
    )?;

    println!(
        "{BOLD_GREEN}stone pack:{RESET} wrote '{BOLD_WHITE}{out_name}{RESET}' ({}, payload {})",
        format_human_size(bundle_bytes.len() as u64),
        format_human_size(payload.len() as u64)
    );
    println!("  pkg:       {pkg_name} v{version} ({}, {layer_str})", current_arch());
    println!("  sha256:    {digest_hex}");
    println!("  signed_by: {BOLD_CYAN}{pubkey_hex}{RESET} (key '{key_name}')");
    Ok(())
}

#[forbid(unsafe_code)]
fn install_verified_bundle(
    raw_bundle: &[u8],
    bundle: &StoneBundle<'_>,
    blob_obj: &str,
    bin_obj: &str,
    meta_obj: &str,
    digest_hex: &str,
    pubkey_hex: &str,
    seal_active: bool,
) -> Result<()> {
    // 1. Store and permanently seal the immutable versioned content blob (`stone.blob.<pkg>@<version>`).
    if let Some(existing_blob) = find_store_obj(blob_obj)? {
        let existing_bytes = store::get(blob_obj)?;
        let existing_hash = sha256(&existing_bytes);
        let payload_hash = sha256(bundle.payload);
        if !ct_eq(&existing_hash, &payload_hash) {
            return Err(Error::msg(
                "sealed content blob already exists for this version with different payload",
            ));
        }
        if !existing_blob.sealed {
            store::seal(blob_obj)?;
        }
    } else {
        store::put(blob_obj, bundle.payload)?;
        set_tags(
            blob_obj,
            &[
                ("kind", "stone-blob"),
                ("pkg", &bundle.manifest.name),
                ("version", &bundle.manifest.version),
                ("layer", bundle.layer_str()),
                ("sha256", digest_hex),
                ("signed_by", pubkey_hex),
            ],
            false,
        )?;
        store::seal(blob_obj)?;
    }

    // 2. Write the active binary `bin.<pkg>` (unsealed by default so upgrades and `stone rm` work cleanly).
    let bin_existed = find_store_obj(bin_obj)?.is_some();
    store::put(bin_obj, bundle.payload)?;
    set_tags(
        bin_obj,
        &[
            ("kind", "bin"),
            ("pkg", &bundle.manifest.name),
            ("version", &bundle.manifest.version),
            ("layer", bundle.layer_str()),
            ("blob", blob_obj),
            ("sha256", digest_hex),
            ("signed_by", pubkey_hex),
        ],
        bin_existed,
    )?;

    // 3. Write the active signed metadata receipt `stone.meta.<pkg>`.
    let prefix_len = STONE_HEADER_LEN + (bundle.manifest_len as usize);
    let meta_existed = find_store_obj(meta_obj)?.is_some();
    store::put(meta_obj, &raw_bundle[..prefix_len])?;
    set_tags(
        meta_obj,
        &[
            ("kind", "stone-meta"),
            ("stone", &bundle.manifest.name),
            ("version", &bundle.manifest.version),
            ("blob", blob_obj),
        ],
        meta_existed,
    )?;

    // 4. Only seal the active pointer/binary + metadata if `--seal` was explicitly requested.
    if seal_active {
        store::seal(meta_obj)?;
        store::seal(bin_obj)?;
    }

    Ok(())
}

#[forbid(unsafe_code)]
fn cmd_add(args: &[String]) -> Result<()> {
    let mut bundle_arg: Option<&str> = None;
    let mut seal_active = false;

    for arg in args {
        match arg.as_str() {
            "--seal" => seal_active = true,
            "--no-seal" => seal_active = false,
            other if other.starts_with("--") => {
                return Err(Error::exit_with(
                    1,
                    format!("{BOLD_RED}stone add:{RESET} unknown option '{other}'"),
                ));
            }
            other => {
                if bundle_arg.is_some() {
                    return Err(Error::exit_with(
                        1,
                        "usage: stone add <bundle_name> [--seal]",
                    ));
                }
                bundle_arg = Some(other);
            }
        }
    }

    let Some(bundle_name) = bundle_arg else {
        return Err(Error::exit_with(
            1,
            "usage: stone add <bundle_name> [--seal]",
        ));
    };

    let raw = read_source(bundle_name).map_err(|e| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}stone add:{RESET} failed to read bundle '{bundle_name}' ({e})"),
        )
    })?;

    let bundle = StoneBundle::parse(&raw).map_err(|msg| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}stone add:{RESET} invalid bundle '{bundle_name}': {msg}"),
        )
    })?;

    validate_ident("package name", &bundle.manifest.name)?;
    validate_ident("version", &bundle.manifest.version)?;

    let trusted = load_trusted_keys()?;
    if trusted.is_empty() {
        return Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone add:{RESET} no trusted keys in cairn-store; run 'stone keygen' first"
            ),
        ));
    }
    let trusted_pubkeys: Vec<[u8; 32]> = trusted.iter().map(|k| k.pubkey).collect();

    if let Err(msg) = bundle.verify(&trusted_pubkeys) {
        return Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone add:{RESET} cryptographic verification FAILED for '{bundle_name}': {msg}"
            ),
        ));
    }

    let signer_label = find_trusted_key_name(&trusted, &bundle.publisher_pubkey).unwrap_or("trusted");
    let pkg_name = &bundle.manifest.name;

    // Check optional `depends=foo,bar` prerequisites before taking snapshots or mutating store.
    if !bundle.manifest.depends.is_empty() {
        let mut missing: Vec<&str> = Vec::new();
        for dep in &bundle.manifest.depends {
            let dep_pkg = dep.strip_prefix(BIN_PREFIX).unwrap_or(dep.as_str());
            let dep_bin = format!("{BIN_PREFIX}{dep_pkg}");
            if find_store_obj(&dep_bin)?.is_none() {
                missing.push(dep.as_str());
            }
        }
        if !missing.is_empty() {
            return Err(Error::exit_with(
                1,
                format!(
                    "{BOLD_RED}stone add:{RESET} missing required dependencies for '{pkg_name}': {} (install them first)",
                    missing.join(", ")
                ),
            ));
        }
    }

    let blob_obj = blob_obj_name(pkg_name, &bundle.manifest.version);
    let bin_obj = format!("{BIN_PREFIX}{pkg_name}");
    let meta_obj = format!("{META_PREFIX}{pkg_name}");
    let digest_hex = hex_encode(&bundle.sha256_digest);
    let pubkey_hex = hex_encode(&bundle.publisher_pubkey);

    let snap_label = create_unique_snapshot(&format!("pre-stone-{pkg_name}")).map_err(|e| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}stone add:{RESET} failed to create pre-install snapshot ({e})"),
        )
    })?;

    if let Err(err) = install_verified_bundle(
        &raw,
        &bundle,
        &blob_obj,
        &bin_obj,
        &meta_obj,
        &digest_hex,
        &pubkey_hex,
        seal_active,
    ) {
        let rb_note = match store::rollback(&snap_label) {
            Ok(()) => format!("rolled back cairn-store to '{snap_label}'"),
            Err(rb_err) => format!("rollback to '{snap_label}' failed ({rb_err})"),
        };
        let hint = if err.errno() == Some(errno::ERR_PERM) {
            " (target object is sealed immutable)"
        } else {
            ""
        };
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}stone add:{RESET} install failed ({err}){hint}; {rb_note}"),
        ));
    }

    let active_badge = if seal_active {
        format!("{BOLD_GREEN}[sealed]{RESET}")
    } else {
        format!("{YELLOW}[active]{RESET}")
    };
    println!(
        "{BOLD_GREEN}stone add:{RESET} installed {BOLD_WHITE}{pkg_name}{RESET} v{} -> {bin_obj} {active_badge}",
        bundle.manifest.version
    );
    println!(
        "  blob:      {blob_obj} {BOLD_GREEN}[sealed]{RESET}"
    );
    println!(
        "  layer:     {} | size: {} | snapshot: {snap_label}",
        bundle.layer_str(),
        format_human_size(bundle.payload.len() as u64)
    );
    println!("  sha256:    {digest_hex}");
    if !bundle.manifest.depends.is_empty() {
        println!(
            "  depends:   {} {BOLD_GREEN}(satisfied){RESET}",
            bundle.manifest.depends.join(", ")
        );
    }
    println!("  verified:  Ed25519 OK (trusted key '{signer_label}')");
    Ok(())
}

#[forbid(unsafe_code)]
fn cmd_ls(args: &[String]) -> Result<()> {
    let mut show_bundles = false;
    let mut show_all = false;
    for arg in args {
        match arg.as_str() {
            "--bundles" | "-b" => show_bundles = true,
            "--all" | "-a" => show_all = true,
            other => {
                return Err(Error::exit_with(
                    1,
                    format!("{BOLD_RED}stone ls:{RESET} unknown option '{other}' (use --all or --bundles)"),
                ));
            }
        }
    }

    let filter = if show_all {
        "pkg"
    } else if show_bundles {
        "kind=stone-bundle"
    } else {
        "kind=bin"
    };

    let objs = store::query(Some(filter))?;

    println!(
        "{BOLD_WHITE}{:<18} {:<10} {:<10} {:<7} {:>8}  {}{RESET}",
        "NAME", "VERSION", "LAYER", "SEALED", "SIZE", "SHA256"
    );

    if objs.is_empty() {
        if show_bundles {
            println!("  {DIM_GRAY}(no .stone bundles in cairn-store){RESET}");
        } else if show_all {
            println!("  {DIM_GRAY}(no stones or bundles in cairn-store){RESET}");
        } else {
            println!("  {DIM_GRAY}(no installed stones — use 'stone add <bundle>'){RESET}");
            if let Ok(bundles) = store::query(Some("kind=stone-bundle"))
                && !bundles.is_empty()
            {
                println!(
                    "  {DIM_GRAY}({} staged bundle(s) available — run 'stone ls --bundles'){RESET}",
                    bundles.len()
                );
            }
        }
        return Ok(());
    }

    for obj in &objs {
        let name = if show_bundles || show_all {
            obj.name.as_str()
        } else {
            tag_val(obj, "pkg")
                .or_else(|| obj.name.strip_prefix(BIN_PREFIX))
                .unwrap_or(obj.name.as_str())
        };
        let version = tag_val(obj, "version").unwrap_or("-");
        let layer = tag_val(obj, "layer").unwrap_or("native");
        let sealed = if obj.sealed { "yes" } else { "no" };
        let sealed_color = if obj.sealed { BOLD_GREEN } else { YELLOW };
        let layer_color = if layer == "native" { BOLD_GREEN } else { YELLOW };
        let sha = tag_val(obj, "sha256")
            .map(|h| short_hex(h, 16))
            .unwrap_or("-");
        println!(
            "{BOLD_CYAN}{:<18}{RESET} {:<10} {layer_color}{:<10}{RESET} {sealed_color}{:<7}{RESET} {:>8}  {DIM_GRAY}{}{RESET}",
            name,
            version,
            layer,
            sealed,
            format_human_size(obj.size),
            sha
        );
    }

    Ok(())
}

/// Reconstruct an installed stone's signed bundle bytes from `stone.meta.<pkg>` + payload
/// (preferring the immutable sealed `stone.blob.<pkg>@<version>` when present, and returning
/// the sealed blob object name alongside the reconstructed bytes).
#[forbid(unsafe_code)]
fn reconstruct_installed_bundle(pkg_name: &str) -> Option<(Vec<u8>, Option<String>)> {
    let meta_obj = format!("{META_PREFIX}{pkg_name}");
    let bin_obj = format!("{BIN_PREFIX}{pkg_name}");
    let prefix = store::get(&meta_obj).ok()?;

    // Locate the versioned sealed content blob recorded in metadata tags (or manifest version).
    let blob_name = find_store_obj(&meta_obj)
        .ok()
        .flatten()
        .and_then(|m| {
            tag_val(&m, "blob")
                .map(String::from)
                .or_else(|| tag_val(&m, "version").map(|v| blob_obj_name(pkg_name, v)))
        });

    let (payload, verified_blob) = if let Some(ref bname) = blob_name
        && let Ok(blob_bytes) = store::get(bname)
    {
        (blob_bytes, Some(bname.clone()))
    } else {
        (store::get(&bin_obj).ok()?, None)
    };

    let mut combined = Vec::with_capacity(prefix.len() + payload.len());
    combined.extend_from_slice(&prefix);
    combined.extend_from_slice(&payload);
    Some((combined, verified_blob))
}

#[forbid(unsafe_code)]
fn format_sig_status(bundle: &StoneBundle<'_>, trusted: &[TrustedKey]) -> String {
    match bundle.verify_integrity() {
        Err(msg) => format!("{BOLD_RED}INVALID{RESET} ({msg})"),
        Ok(()) => {
            if let Some(key_name) = find_trusted_key_name(trusted, &bundle.publisher_pubkey) {
                format!("{BOLD_GREEN}VERIFIED{RESET} (SHA-256 + Ed25519 OK, trusted key '{key_name}')")
            } else {
                format!("{YELLOW}UNTRUSTED{RESET} (SHA-256 + Ed25519 valid, publisher key not in trust store)")
            }
        }
    }
}

#[forbid(unsafe_code)]
fn cmd_info(args: &[String]) -> Result<()> {
    if args.len() != 1 {
        return Err(Error::exit_with(1, "usage: stone info <name>"));
    }
    let query = args[0].as_str();
    let trusted = load_trusted_keys().unwrap_or_default();

    // Case 1: Filesystem `.stone` bundle (`/ext4/...`).
    if query.starts_with('/') {
        let raw = fs::read(query).map_err(|e| {
            Error::exit_with(1, format!("{BOLD_RED}stone info:{RESET} failed to read '{query}' ({e})"))
        })?;
        let bundle = StoneBundle::parse(&raw).map_err(|msg| {
            Error::exit_with(1, format!("{BOLD_RED}stone info:{RESET} {msg}"))
        })?;
        print_bundle_info(query, None, &bundle, &trusted);
        return Ok(());
    }

    // Case 2: Installed stone (`bin.<name>` or explicit `bin.*`).
    let pkg_candidate = query.strip_prefix(BIN_PREFIX).unwrap_or(query);
    let bin_name = format!("{BIN_PREFIX}{pkg_candidate}");
    if let Some(obj) = find_store_obj(&bin_name)? {
        if let Some((reconstructed, _)) = reconstruct_installed_bundle(pkg_candidate)
            && let Ok(bundle) = StoneBundle::parse(&reconstructed)
        {
            print_bundle_info(&obj.name, Some(&obj), &bundle, &trusted);
            return Ok(());
        }
        print_store_obj_info(&obj);
        return Ok(());
    }

    // Case 3: Exact `cairn-store` object (such as a `.stone` bundle).
    if let Some(obj) = find_store_obj(query)? {
        if let Ok(raw) = store::get(query)
            && raw.starts_with(&STONE_MAGIC)
            && let Ok(bundle) = StoneBundle::parse(&raw)
        {
            print_bundle_info(&obj.name, Some(&obj), &bundle, &trusted);
            return Ok(());
        }
        print_store_obj_info(&obj);
        return Ok(());
    }

    Err(Error::exit_with(
        1,
        format!("{BOLD_RED}stone info:{RESET} stone or bundle '{query}' not found"),
    ))
}

#[forbid(unsafe_code)]
fn print_bundle_info(
    source_name: &str,
    store_obj: Option<&StoreObjectInfo>,
    bundle: &StoneBundle<'_>,
    trusted: &[TrustedKey],
) {
    let detected = cairn_abi_layer(bundle.payload).as_str();
    let sealed_str = match store_obj {
        Some(o) if o.sealed => format!("{BOLD_GREEN}yes (immutable){RESET}"),
        Some(_) => format!("{YELLOW}no{RESET}"),
        None => format!("{DIM_GRAY}n/a (file){RESET}"),
    };

    println!("{BOLD_WHITE}Stone:{RESET}       {BOLD_CYAN}{}{RESET} v{}", bundle.manifest.name, bundle.manifest.version);
    println!("{BOLD_WHITE}Object:{RESET}      {source_name}");
    println!("{BOLD_WHITE}Arch:{RESET}        {}", if bundle.manifest.arch.is_empty() { "-" } else { &bundle.manifest.arch });
    println!("{BOLD_WHITE}ABI Layer:{RESET}   {} {DIM_GRAY}(ELF probe: {detected}){RESET}", bundle.layer_str());
    println!("{BOLD_WHITE}Entry:{RESET}       {}", if bundle.manifest.entry.is_empty() { "-" } else { &bundle.manifest.entry });
    println!("{BOLD_WHITE}Caps:{RESET}        {}", if bundle.manifest.caps.is_empty() { "-" } else { &bundle.manifest.caps });
    if !bundle.manifest.depends.is_empty() {
        println!("{BOLD_WHITE}Depends:{RESET}     {}", bundle.manifest.depends.join(", "));
    }
    println!("{BOLD_WHITE}Description:{RESET} {}", if bundle.manifest.description.is_empty() { "-" } else { &bundle.manifest.description });
    println!("{BOLD_WHITE}Sealed:{RESET}      {sealed_str}");
    println!(
        "{BOLD_WHITE}Size:{RESET}        payload {} ({} bytes), manifest {} bytes",
        format_human_size(bundle.payload.len() as u64),
        bundle.payload.len(),
        bundle.manifest_len
    );
    println!("{BOLD_WHITE}SHA-256:{RESET}     {}", hex_encode(&bundle.sha256_digest));
    println!("{BOLD_WHITE}Publisher:{RESET}   {}", hex_encode(&bundle.publisher_pubkey));
    println!("{BOLD_WHITE}Signature:{RESET}   {}", format_sig_status(bundle, trusted));

    if let Some(obj) = store_obj {
        print_tags_line(&obj.tags);
    }
}

#[forbid(unsafe_code)]
fn print_store_obj_info(obj: &StoreObjectInfo) {
    let sealed_str = if obj.sealed {
        format!("{BOLD_GREEN}yes (immutable){RESET}")
    } else {
        format!("{YELLOW}no{RESET}")
    };
    let layer = tag_val(obj, "layer").unwrap_or("native");
    let version = tag_val(obj, "version").unwrap_or("-");

    println!("{BOLD_WHITE}Object:{RESET}      {BOLD_CYAN}{}{RESET}", obj.name);
    println!("{BOLD_WHITE}Version:{RESET}     {version}");
    println!("{BOLD_WHITE}ABI Layer:{RESET}   {layer}");
    println!("{BOLD_WHITE}Sealed:{RESET}      {sealed_str}");
    println!(
        "{BOLD_WHITE}Size:{RESET}        {} ({} bytes)",
        format_human_size(obj.size),
        obj.size
    );
    if let Some(h) = tag_val(obj, "sha256") {
        println!("{BOLD_WHITE}SHA-256:{RESET}     {h}");
    }
    if let Some(pk) = tag_val(obj, "signed_by") {
        println!("{BOLD_WHITE}Publisher:{RESET}   {pk}");
    }
    println!("{BOLD_WHITE}Signature:{RESET}   {YELLOW}metadata receipt absent (unsigned or external object){RESET}");
    print_tags_line(&obj.tags);
}

#[forbid(unsafe_code)]
fn print_tags_line(tags: &[(String, String)]) {
    let mut pairs = Vec::new();
    for (k, v) in tags {
        if k == "name" {
            continue;
        }
        let val = if (k == "sha256" || k == "signed_by") && v.len() > 16 {
            format!("{}..", short_hex(v, 16))
        } else {
            v.clone()
        };
        pairs.push(format!("{k}={val}"));
    }
    println!(
        "{BOLD_WHITE}Tags:{RESET}        {}",
        if pairs.is_empty() {
            String::from("(none)")
        } else {
            pairs.join(", ")
        }
    );
}

#[forbid(unsafe_code)]
fn cmd_verify(args: &[String]) -> Result<()> {
    if args.len() != 1 {
        return Err(Error::exit_with(1, "usage: stone verify <bundle_or_name>"));
    }
    let target = args[0].as_str();
    let trusted = load_trusted_keys()?;
    let trusted_pubkeys: Vec<[u8; 32]> = trusted.iter().map(|k| k.pubkey).collect();

    let (source_desc, bundle_bytes, installed_pkg_and_blob) = if target.starts_with('/') {
        let bytes = fs::read(target).map_err(|e| {
            Error::exit_with(
                1,
                format!("{BOLD_RED}stone verify:{RESET} failed to read '{target}' ({e})"),
            )
        })?;
        (String::from(target), bytes, None)
    } else if let Ok(raw) = store::get(target)
        && raw.starts_with(&STONE_MAGIC)
    {
        (format!("bundle '{target}'"), raw, None)
    } else {
        let pkg_name = target.strip_prefix(BIN_PREFIX).unwrap_or(target);
        if let Some((reconstructed, blob_opt)) = reconstruct_installed_bundle(pkg_name) {
            (
                format!("installed stone '{pkg_name}'"),
                reconstructed,
                Some((String::from(pkg_name), blob_opt)),
            )
        } else if let Some(obj) = find_store_obj(&format!("{BIN_PREFIX}{pkg_name}"))? {
            // Legacy/unreceipted installed binary: verify raw payload SHA-256 tag if present.
            let payload = store::get(&obj.name)?;
            let actual = hex_encode(&sha256(&payload));
            let expected = tag_val(&obj, "sha256").unwrap_or("");
            if expected.is_empty() {
                return Err(Error::exit_with(
                    1,
                    format!(
                        "{BOLD_RED}stone verify:{RESET} '{}' has no signed receipt or sha256 tag",
                        obj.name
                    ),
                ));
            }
            if actual != expected {
                return Err(Error::exit_with(
                    1,
                    format!(
                        "{BOLD_RED}stone verify:{RESET} SHA-256 mismatch for '{}' (expected {expected}, got {actual})",
                        obj.name
                    ),
                ));
            }
            return Err(Error::exit_with(
                1,
                format!(
                    "{YELLOW}stone verify:{RESET} '{}' payload SHA-256 matches, but signed Ed25519 receipt '{META_PREFIX}{pkg_name}' is missing",
                    obj.name
                ),
            ));
        } else {
            return Err(Error::exit_with(
                1,
                format!("{BOLD_RED}stone verify:{RESET} '{target}' not found"),
            ));
        }
    };

    let bundle = StoneBundle::parse(&bundle_bytes).map_err(|msg| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}stone verify:{RESET} malformed {source_desc}: {msg}"),
        )
    })?;

    if let Err(msg) = bundle.verify_integrity() {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}stone verify:{RESET} FAIL for {source_desc}: {msg}"),
        ));
    }

    // For installed packages, verify the active `bin.<pkg>` matches the sealed content blob
    // (`stone.blob.<pkg>@<version>`) and that the blob is sealed immutable.
    let mut verified_blob_label: Option<String> = None;
    if let Some((ref pkg_name, ref blob_opt)) = installed_pkg_and_blob {
        let expected_blob = blob_opt
            .clone()
            .unwrap_or_else(|| blob_obj_name(pkg_name, &bundle.manifest.version));
        if let Some(blob_info) = find_store_obj(&expected_blob)? {
            if !blob_info.sealed {
                return Err(Error::exit_with(
                    1,
                    format!(
                        "{BOLD_RED}stone verify:{RESET} content blob '{expected_blob}' is NOT sealed immutable"
                    ),
                ));
            }
            let blob_bytes = store::get(&expected_blob)?;
            let blob_hash = sha256(&blob_bytes);
            let bundle_payload_hash = sha256(bundle.payload);
            if !ct_eq(&blob_hash, &bundle_payload_hash) {
                return Err(Error::exit_with(
                    1,
                    format!(
                        "{BOLD_RED}stone verify:{RESET} sealed blob '{expected_blob}' payload SHA-256 mismatch"
                    ),
                ));
            }
            let bin_name = format!("{BIN_PREFIX}{pkg_name}");
            let active_bin = store::get(&bin_name).map_err(|e| {
                Error::exit_with(
                    1,
                    format!("{BOLD_RED}stone verify:{RESET} active binary '{bin_name}' missing ({e})"),
                )
            })?;
            let active_hash = sha256(&active_bin);
            if !ct_eq(&active_hash, &blob_hash) {
                return Err(Error::exit_with(
                    1,
                    format!(
                        "{BOLD_RED}stone verify:{RESET} active binary '{bin_name}' diverges from sealed blob '{expected_blob}'"
                    ),
                ));
            }
            verified_blob_label = Some(expected_blob);
        }
    }

    let pub_hex = hex_encode(&bundle.publisher_pubkey);
    let dig_hex = hex_encode(&bundle.sha256_digest);

    if let Err(msg) = bundle.verify(&trusted_pubkeys) {
        println!("{YELLOW}stone verify:{RESET} {source_desc}");
        println!("  sha256:    {BOLD_GREEN}OK{RESET} ({dig_hex})");
        println!("  ed25519:   {BOLD_GREEN}OK{RESET} (publisher {pub_hex})");
        println!("  trust:     {BOLD_RED}FAIL{RESET} ({msg})");
        return Err(Error::exit_code(1));
    }

    let key_name = find_trusted_key_name(&trusted, &bundle.publisher_pubkey).unwrap_or("trusted");
    println!(
        "{BOLD_GREEN}stone verify: OK{RESET} — {source_desc} ({} v{}, {})",
        bundle.manifest.name,
        bundle.manifest.version,
        bundle.layer_str()
    );
    if let Some(blob_name) = verified_blob_label {
        println!("  blob:      {BOLD_GREEN}OK{RESET} ({blob_name}, sealed)");
    }
    println!("  sha256:    {BOLD_GREEN}OK{RESET} ({dig_hex})");
    println!("  ed25519:   {BOLD_GREEN}OK{RESET} (valid RFC 8032 signature)");
    println!("  trust:     {BOLD_GREEN}OK{RESET} (trusted key '{key_name}', {pub_hex})");
    Ok(())
}

#[forbid(unsafe_code)]
fn cmd_rm(args: &[String]) -> Result<()> {
    if args.len() != 1 {
        return Err(Error::exit_with(1, "usage: stone rm <name>"));
    }
    let name = args[0].as_str();
    let pkg_name = name.strip_prefix(BIN_PREFIX).unwrap_or(name);
    let bin_name = format!("{BIN_PREFIX}{pkg_name}");

    let (target_obj, is_installed_bin) = if let Some(obj) = find_store_obj(&bin_name)? {
        (obj, true)
    } else if let Some(obj) = find_store_obj(name)? {
        (obj, false)
    } else {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}stone rm:{RESET} '{name}' not found in cairn-store"),
        ));
    };

    if target_obj.sealed {
        return Err(Error::exit_with(
            1,
            format!(
                "{YELLOW}stone rm:{RESET} '{}' is sealed immutable in cairn-store and cannot be deleted directly; use 'stone rollback pre-stone-{pkg_name}' (or 'stone snapshots') to revert",
                target_obj.name
            ),
        ));
    }

    let snap_label = create_unique_snapshot(&format!("pre-stone-rm-{pkg_name}")).map_err(|e| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}stone rm:{RESET} failed to create pre-removal snapshot ({e})"),
        )
    })?;

    if let Err(err) = store::delete(&target_obj.name) {
        if err.errno() == Some(errno::ERR_PERM) {
            return Err(Error::exit_with(
                1,
                format!(
                    "{YELLOW}stone rm:{RESET} '{}' is sealed immutable and cannot be deleted; use 'stone rollback'",
                    target_obj.name
                ),
            ));
        }
        return Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone rm:{RESET} failed to delete '{}' ({err})",
                target_obj.name
            ),
        ));
    }

    if is_installed_bin {
        let meta_name = format!("{META_PREFIX}{pkg_name}");
        if let Ok(Some(meta)) = find_store_obj(&meta_name)
            && !meta.sealed
        {
            let _ = store::delete(&meta_name);
        }
    }

    println!(
        "{BOLD_GREEN}stone rm:{RESET} removed '{}' (pre-removal snapshot: '{snap_label}')",
        target_obj.name
    );
    Ok(())
}

#[forbid(unsafe_code)]
fn cmd_snapshots() -> Result<()> {
    let snaps = store::snap_list()?;
    println!("{BOLD_WHITE}{:<6} {:<30} {:>8}{RESET}", "TXG", "SNAPSHOT", "OBJECTS");
    if snaps.is_empty() {
        println!("  {DIM_GRAY}(no cairn-store snapshots recorded){RESET}");
        return Ok(());
    }
    for s in &snaps {
        println!(
            "{DIM_GRAY}{:<6}{RESET} {BOLD_CYAN}{:<30}{RESET} {:>8}",
            s.id, s.name, s.object_count
        );
    }
    Ok(())
}

#[forbid(unsafe_code)]
fn cmd_rollback(args: &[String]) -> Result<()> {
    if args.is_empty() {
        return cmd_snapshots();
    }
    if args.len() != 1 {
        return Err(Error::exit_with(1, "usage: stone rollback [snapshot_label]"));
    }
    let label = args[0].as_str();
    store::rollback(label).map_err(|e| {
        Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone rollback:{RESET} failed to roll back to '{label}' ({e}; run 'stone snapshots' to list)"
            ),
        )
    })?;
    println!("{BOLD_GREEN}stone rollback:{RESET} atomically restored cairn-store to snapshot '{BOLD_WHITE}{label}{RESET}'");
    Ok(())
}
