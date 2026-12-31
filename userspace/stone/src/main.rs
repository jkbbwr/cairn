#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![cfg_attr(test, allow(dead_code, unused_imports))]

//! `stone` — Cairn OS capability-native, signed, content-addressed package manager.
//!
//! Uses zero `unsafe` code and operates strictly through capability-scoped `cairn::std`
//! APIs (`env`, `fs`, `process`, `store`, `sys`, `time`), pure `#![no_std]` cryptography
//! (`cairn-crypto`), and ELF ABI layer inspection (`cairn_std::elf::cairn_abi_layer`).

extern crate alloc;

#[forbid(unsafe_code)]
mod bundle;
#[forbid(unsafe_code)]
mod repo;
#[forbid(unsafe_code)]
mod stonebuild;

use alloc::collections::{BTreeMap, BTreeSet};
use core::cmp::Ordering as CmpOrdering;
use core::sync::atomic::{AtomicU64, Ordering};

use cairn::abi::errno;
use cairn::prelude::*;
use cairn::{print, println};
use cairn::std::store::StoreObjectInfo;
use cairn::std::{env, fs, io, net, process, random, store, sys, time};
use cairn_crypto::{Sha256, ct_eq, ed25519_public_key, sha256};
use cairn_std::elf::cairn_abi_layer;

use bundle::{
    MultiEntryKind, PackageKind, STONE_FLAG_MULTI_OBJECT, STONE_HEADER_LEN, STONE_MAGIC,
    StoneBundle, StoneManifest, StoneMetaReceipt, abi_layer_to_u8, extract_multi_layout,
    hex_decode_32, hex_encode, short_hex,
};
use repo::{
    InstalledPkg, LoadedRepoIndex, PlannedInstall, REPO_INDEX_SCHEMA, REPOS_CONFIG_OBJ,
    REPOS_CONFIG_SCHEMA, RepoConfig, StoneRepoIndex, best_candidates, candidate_needs_upgrade,
    compare_versions, contains_ignore_case, encode_repo_configs, is_safe_rel_filename,
    parse_repo_configs, repo_index_obj_name, resolve_install_plan, resolve_makedepends_plan,
};
use stonebuild::{StoneBuild, split_shell_words};

const RESET: &str = "\x1b[0m";
const BOLD_WHITE: &str = "\x1b[1;37m";
const BOLD_CYAN: &str = "\x1b[1;36m";
const BOLD_GREEN: &str = "\x1b[1;32m";
const BOLD_RED: &str = "\x1b[1;31m";
const YELLOW: &str = "\x1b[33m";
const DIM_GRAY: &str = "\x1b[90m";

const DEFAULT_KEY_NAME: &str = "local";
const KEY_PRIV_SUFFIX: &str = "-priv";
const KEY_PUB_SUFFIX: &str = "-pub";
const KEY_REVOKED_SUFFIX: &str = "-revoked";
const META_SUFFIX: &str = "-meta";
const MAX_FETCH_BYTES: usize = 256 * 1024 * 1024;
const SDK_INSTALL_ROOT: &str = "/ext4/sdk";
const SDK_STAGING_ROOT: &str = "/ext4/sdk.staging";
const SRC_WORK_ROOT: &str = "/ext4/src";
const TCC_MAX_DIRECT_ARGS: usize = 14;

static KEYGEN_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(not(test))]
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
        "repo" => cmd_repo(rest),
        "update" => cmd_update(rest),
        "search" => cmd_search(rest),
        "fetch" => cmd_fetch(rest),
        "build" => cmd_build(rest),
        "pack" => cmd_pack(rest),
        "add" | "install" => cmd_install(rest),
        "upgrade" => cmd_upgrade(rest),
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
    println!("  stone key import <name> <hex|file.pub>  Import a trusted external publisher key");
    println!("  stone key revoke <name>                 Revoke a trusted publisher key");
    println!("  stone keys                              List trusted publisher public keys");
    println!("  stone repo add <name> <url|path> [--pub|--key <key|file.pub>]");
    println!("                                          Add HTTP(S) or /host|/ext4 package repo");
    println!("  stone repo rm <name>                    Remove a configured repository");
    println!("  stone repo list                         List configured repositories & cache state");
    println!("  stone update [repo] [--insecure]        Sync & Ed25519-verify repo index.stone");
    println!("  stone search [query]                    Search cached verified repo indexes");
    println!("  stone install <pkg|file.stone> [--yes] [--reinstall] [--seal] [--insecure] [--no-build] [--no-wait]");
    println!("                                          Install binary, SDK, or build -src from source");
    println!("  stone build <dir> [--yes] [--seal] [--insecure]");
    println!("                                          Compile & install a directory with STONEBUILD");
    println!("  stone upgrade [pkg] [--yes] [--reinstall] [--seal] [--insecure]");
    println!("                                          Atomically upgrade (incl. rebuilt hashes) stones");
    println!("  stone fetch <url | pkg-src> [name]      Download .stone bundle or unpack -src tree");
    println!("  stone pack <name> <ver> <src> [out]     Pack & sign ELF/data into .stone bundle");
    println!("        [--key <k>] [--caps <c>] [--desc <d>] [--entry <e>] [--depends <a,b>]");
    println!("  stone add <bundle> [--seal]             Verify, snapshot, install a .stone bundle");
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
        || value == "."
        || value == ".."
        || value.contains("..")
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
fn read_fs_streaming(path: &str) -> Result<Vec<u8>> {
    let mut file = fs::File::open(path)?;
    let chunk_size = fs::max_transfer_size().max(4096);
    let mut chunk = vec![0u8; chunk_size];
    let mut out = Vec::new();
    loop {
        let n = file.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > MAX_FETCH_BYTES {
            return Err(Error::msg("file exceeds maximum 256 MiB bundle limit"));
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

#[forbid(unsafe_code)]
fn ensure_dir_all(path: &str) -> Result<()> {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return Ok(());
    }
    let mut cur = String::new();
    for part in trimmed.split('/') {
        if part.is_empty() {
            continue;
        }
        cur.push('/');
        cur.push_str(part);
        if cur == "/ext4" || cur == "/host" || cur == "/boot" || cur == "/tmp" {
            continue;
        }
        if !fs::exists(&cur) {
            let _ = fs::create_dir(&cur);
        }
    }
    Ok(())
}

#[forbid(unsafe_code)]
fn read_source(src: &str) -> Result<Vec<u8>> {
    if src.starts_with('/') {
        read_fs_streaming(src)
    } else {
        store::get(src)
    }
}

#[forbid(unsafe_code)]
fn is_sys_managed_tag(key: &str) -> bool {
    matches!(key, "owner" | "kind" | "sha256")
}

#[forbid(unsafe_code)]
fn set_tags(obj_name: &str, pairs: &[(&str, &str)], clear_existing: bool) -> Result<()> {
    for &(k, v) in pairs {
        if clear_existing {
            let _ = store::tag(obj_name, k, None);
        }
        match store::tag(obj_name, k, Some(v)) {
            Ok(()) => {}
            Err(Error::Errno(errno::ERR_PERM)) if is_sys_managed_tag(k) => {}
            Err(e) => return Err(e),
        }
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
fn key_priv_obj_name(key_name: &str) -> String {
    format!("{key_name}{KEY_PRIV_SUFFIX}")
}

#[forbid(unsafe_code)]
fn key_pub_obj_name(key_name: &str) -> String {
    format!("{key_name}{KEY_PUB_SUFFIX}")
}

#[forbid(unsafe_code)]
fn key_revoked_obj_name(key_name: &str) -> String {
    format!("{key_name}{KEY_REVOKED_SUFFIX}")
}

#[forbid(unsafe_code)]
fn meta_obj_name(pkg_name: &str) -> String {
    format!("{pkg_name}{META_SUFFIX}")
}

#[forbid(unsafe_code)]
fn blob_obj_name(pkg_name: &str, version: &str) -> String {
    format!("{pkg_name}@{version}")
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
    let Ok(objs) = store::query(Some("role=stone-revoked")) else {
        return (names, pubkeys);
    };
    for obj in objs {
        if let Some(label) = tag_val(&obj, "key")
            .map(String::from)
            .or_else(|| obj.name.strip_suffix(KEY_REVOKED_SUFFIX).map(String::from))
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
    let objs = store::query(Some("role=stone-pub"))?;
    let mut keys = Vec::new();
    for obj in objs {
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
            .or_else(|| obj.name.strip_suffix(KEY_PUB_SUFFIX).map(String::from))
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
    let priv_obj = key_priv_obj_name(key_name);
    let pub_obj = key_pub_obj_name(key_name);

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
            ("owner", "stone"),
            ("kind", "secret"),
            ("role", "stone-priv"),
            ("key", key_name),
        ],
        false,
    )?;

    store::put(&pub_obj, &pubkey)?;
    set_tags(
        &pub_obj,
        &[
            ("owner", "stone"),
            ("kind", "key"),
            ("role", "stone-pub"),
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
    let priv_obj = key_priv_obj_name(name);
    let pub_obj = key_pub_obj_name(name);

    println!("{BOLD_GREEN}stone keygen:{RESET} generated Ed25519 keypair '{BOLD_WHITE}{name}{RESET}'");
    println!("  private: {priv_obj} {DIM_GRAY}(32B seed){RESET}");
    println!("  public:  {pub_obj} {BOLD_GREEN}[sealed]{RESET}");
    println!("  pubkey:  {BOLD_CYAN}{pub_hex}{RESET}");
    Ok(())
}

#[forbid(unsafe_code)]
fn cmd_key(args: &[String]) -> Result<()> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(Error::exit_with(
            1,
            "usage: stone key <import <name> <hex|file.pub> | revoke <name>>",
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

/// Resolves a public key argument as either an inline 64-hex Ed25519 key or the contents
/// of a readable filesystem path (e.g. `/host/repo.pub`) or `cairn-store` object.
///
/// Returns `(pubkey_bytes, source_path_opt)` where `source_path_opt` is `Some(raw)` when the
/// key was loaded from a file or store object.
#[forbid(unsafe_code)]
fn resolve_pubkey_arg<'a>(raw: &'a str, cmd_label: &str) -> Result<([u8; 32], Option<&'a str>)> {
    if let Ok(pubkey) = hex_decode_32(raw.trim()) {
        return Ok((pubkey, None));
    }

    let content = if raw.contains('/') {
        fs::read_to_string(raw).map_err(|e| {
            Error::exit_with(
                1,
                format!(
                    "{BOLD_RED}{cmd_label}:{RESET} failed to read public key file '{raw}' ({e})"
                ),
            )
        })?
    } else if let Ok(text) = fs::read_to_string(raw) {
        text
    } else if let Ok(text) = store::get_string(raw) {
        text
    } else {
        return Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}{cmd_label}:{RESET} invalid public key '{raw}' (expected 64-hex Ed25519 key or path to .pub file)"
            ),
        ));
    };

    let pubkey = hex_decode_32(content.trim()).map_err(|msg| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}{cmd_label}:{RESET} invalid public key in '{raw}': {msg}"),
        )
    })?;
    Ok((pubkey, Some(raw)))
}

#[forbid(unsafe_code)]
fn import_trusted_key(
    name: &str,
    pubkey: [u8; 32],
    from_source: Option<&str>,
    allow_existing_same: bool,
) -> Result<()> {
    validate_ident("key name", name)?;

    let pub_obj = key_pub_obj_name(name);
    let rev_obj = key_revoked_obj_name(name);

    if let Some(existing) = find_store_obj(&pub_obj)? {
        let is_revoked = find_store_obj(&rev_obj)?.is_some();
        if !is_revoked {
            if allow_existing_same
                && let Ok(existing_bytes) = store::get(&pub_obj)
                && existing_bytes.len() == 32
                && ct_eq(&existing_bytes, &pubkey)
            {
                return Ok(());
            }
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
            if let Some(src) = from_source {
                println!(
                    "{BOLD_GREEN}stone key import:{RESET} restored key '{BOLD_WHITE}{name}{RESET}' from '{src}'"
                );
            } else {
                println!(
                    "{BOLD_GREEN}stone key import:{RESET} restored trusted key '{BOLD_WHITE}{name}{RESET}'"
                );
            }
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
            ("owner", "stone"),
            ("kind", "key"),
            ("role", "stone-pub"),
            ("key", name),
            ("source", "imported"),
        ],
        false,
    )?;

    let pub_hex = hex_encode(&pubkey);
    if let Some(src) = from_source {
        println!(
            "{BOLD_GREEN}stone key import:{RESET} imported key '{BOLD_WHITE}{name}{RESET}' from '{src}'"
        );
    } else {
        println!(
            "{BOLD_GREEN}stone key import:{RESET} imported trusted publisher key '{BOLD_WHITE}{name}{RESET}'"
        );
    }
    println!("  public:  {pub_obj}");
    println!("  pubkey:  {BOLD_CYAN}{pub_hex}{RESET}");
    Ok(())
}

#[forbid(unsafe_code)]
fn cmd_key_import(args: &[String]) -> Result<()> {
    if args.len() != 2 {
        return Err(Error::exit_with(
            1,
            "usage: stone key import <name> <hex|file.pub>",
        ));
    }
    let name = args[0].as_str();
    let key_arg = args[1].as_str();
    validate_ident("key name", name)?;

    let (pubkey, from_source) = resolve_pubkey_arg(key_arg, "stone key import")?;
    import_trusted_key(name, pubkey, from_source, false)
}

#[forbid(unsafe_code)]
fn cmd_key_revoke(args: &[String]) -> Result<()> {
    if args.len() != 1 {
        return Err(Error::exit_with(1, "usage: stone key revoke <name>"));
    }
    let name = args[0].as_str();
    validate_ident("key name", name)?;

    let pub_obj = key_pub_obj_name(name);
    let rev_obj = key_revoked_obj_name(name);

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
        &[
            ("owner", "stone"),
            ("kind", "key"),
            ("role", "stone-revoked"),
            ("key", name),
        ],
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
fn http_get(raw_url: &str, insecure: bool, cmd_label: &str) -> Result<Vec<u8>> {
    let url = parse_fetch_url(raw_url).map_err(|msg| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}{cmd_label}:{RESET} invalid URL '{raw_url}': {msg}"),
        )
    })?;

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
                    "{BOLD_RED}{cmd_label}:{RESET} TLS connect to {}:{} failed ({e})",
                    url.host, url.port
                ),
            )
        })?;
        tls.write_all(req.as_bytes()).map_err(|e| {
            Error::exit_with(
                1,
                format!("{BOLD_RED}{cmd_label}:{RESET} HTTPS request send failed ({e})"),
            )
        })?;
        let resp = read_all_http(|buf| tls.read(buf)).map_err(|e| {
            Error::exit_with(
                1,
                format!("{BOLD_RED}{cmd_label}:{RESET} HTTPS read failed ({e})"),
            )
        })?;
        let _ = tls.close();
        resp
    } else {
        let ip = net::resolve(url.host).map_err(|e| {
            Error::exit_with(
                1,
                format!(
                    "{BOLD_RED}{cmd_label}:{RESET} DNS resolve '{}' failed ({e})",
                    url.host
                ),
            )
        })?;
        let mut stream = net::TcpStream::connect(ip, url.port).map_err(|e| {
            Error::exit_with(
                1,
                format!(
                    "{BOLD_RED}{cmd_label}:{RESET} TCP connect to {ip}:{} failed ({e})",
                    url.port
                ),
            )
        })?;
        stream.write_all(req.as_bytes()).map_err(|e| {
            Error::exit_with(
                1,
                format!("{BOLD_RED}{cmd_label}:{RESET} HTTP request send failed ({e})"),
            )
        })?;
        let resp = read_all_http(|buf| stream.read(buf)).map_err(|e| {
            Error::exit_with(
                1,
                format!("{BOLD_RED}{cmd_label}:{RESET} HTTP read failed ({e})"),
            )
        })?;
        let _ = stream.close();
        resp
    };

    let (status_code, status_line, content_len, body) =
        split_http_response(&raw_resp).map_err(|msg| {
            Error::exit_with(1, format!("{BOLD_RED}{cmd_label}:{RESET} {msg}"))
        })?;

    if status_code != 200 {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}{cmd_label}:{RESET} remote returned '{status_line}' for '{raw_url}'"),
        ));
    }

    if let Some(expected) = content_len
        && body.len() < expected
    {
        return Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}{cmd_label}:{RESET} truncated response (got {} of {expected} bytes)",
                body.len()
            ),
        ));
    }

    Ok(body.to_vec())
}

#[forbid(unsafe_code)]
fn fetch_from_repo(
    repo: &RepoConfig,
    rel_file: &str,
    insecure: bool,
    cmd_label: &str,
) -> Result<Vec<u8>> {
    if !is_safe_rel_filename(rel_file) {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}{cmd_label}:{RESET} unsafe filename '{rel_file}' in repo '{}'", repo.name),
        ));
    }
    let base = repo.source.trim_end_matches('/');
    if repo.source.starts_with("http://") || repo.source.starts_with("https://") {
        let full_url = format!("{base}/{rel_file}");
        http_get(&full_url, insecure, cmd_label)
    } else if repo.source.starts_with('/') {
        let full_path = format!("{base}/{rel_file}");
        read_fs_streaming(&full_path).map_err(|e| {
            Error::exit_with(
                1,
                format!(
                    "{BOLD_RED}{cmd_label}:{RESET} failed to read '{full_path}' from repo '{}' ({e})",
                    repo.name
                ),
            )
        })
    } else {
        Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}{cmd_label}:{RESET} unsupported repository source '{}' for repo '{}'",
                repo.source, repo.name
            ),
        ))
    }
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
            "usage: stone fetch [--insecure] <http://...|https://...|pkg-src> [name]",
        ));
    }

    let raw_target = positional[0];
    if !raw_target.starts_with("http://") && !raw_target.starts_with("https://") {
        if positional.len() > 1 {
            return Err(Error::exit_with(
                1,
                "usage: stone fetch <pkg-src> [--insecure]",
            ));
        }
        return install_from_repo(raw_target, true, false, insecure, true, false);
    }

    let raw_url = raw_target;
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

    let body = http_get(raw_url, insecure, "stone fetch")?;

    let existed = find_store_obj(&out_name)?.is_some();
    store::put(&out_name, &body).map_err(|e| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}stone fetch:{RESET} failed to save '{out_name}' ({e})"),
        )
    })?;

    if let Ok(parsed) = StoneBundle::parse(&body) {
        let digest_hex = hex_encode(&parsed.sha256_digest);
        let pubkey_hex = hex_encode(&parsed.publisher_pubkey);
        set_tags(
            &out_name,
            &[
                ("owner", "stone"),
                ("kind", "pkg"),
                ("role", "bundle"),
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
        set_tags(
            &out_name,
            &[("owner", "stone"), ("kind", "pkg"), ("role", "bundle")],
            existed,
        )?;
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
    let priv_obj = key_priv_obj_name(key_name);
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
        .unwrap_or_else(|| String::from(pkg_name));

    let manifest = StoneManifest {
        name: String::from(pkg_name),
        version: String::from(version),
        arch: String::from(current_arch()),
        layer: String::from(layer_str),
        caps: String::from(caps),
        description: String::from(description),
        entry,
        depends,
        kind: PackageKind::Bin,
        makedepends: Vec::new(),
        tags: Vec::new(),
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
            ("owner", "stone"),
            ("kind", "pkg"),
            ("role", "bundle"),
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
fn apply_custom_tags(obj_name: &str, custom: &[(String, String)]) -> Result<()> {
    for (k, v) in custom {
        if matches!(k.as_str(), "owner" | "sha256" | "pkg" | "version") {
            continue;
        }
        let _ = store::tag(obj_name, k, None);
        match store::tag(obj_name, k, Some(v)) {
            Ok(()) => {}
            Err(Error::Errno(errno::ERR_PERM)) if is_sys_managed_tag(k) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[forbid(unsafe_code)]
fn write_sealed_blob(
    blob_obj: &str,
    payload: &[u8],
    pkg_name: &str,
    version: &str,
    layer: &str,
    digest_hex: &str,
    pubkey_hex: &str,
) -> Result<String> {
    let payload_hash = sha256(payload);
    let mut target = String::from(blob_obj);
    if let Some(existing_blob) = find_store_obj(&target)? {
        let existing_bytes = store::get(&target)?;
        let existing_hash = sha256(&existing_bytes);
        if ct_eq(&existing_hash, &payload_hash) {
            if !existing_blob.sealed {
                store::seal(&target)?;
            }
            return Ok(target);
        }
        // Same-version rebuild with different payload: preserve the existing immutable blob
        // and store this build under a content-addressed `<pkg>@<ver>-<sha8>` name.
        target = format!("{blob_obj}-{}", short_hex(digest_hex, 8));
        if let Some(alt_blob) = find_store_obj(&target)? {
            let alt_bytes = store::get(&target)?;
            let alt_hash = sha256(&alt_bytes);
            if !ct_eq(&alt_hash, &payload_hash) {
                return Err(Error::msg(
                    "sealed content blob already exists for this digest with different payload",
                ));
            }
            if !alt_blob.sealed {
                store::seal(&target)?;
            }
            return Ok(target);
        }
    }
    store::put(&target, payload)?;
    set_tags(
        &target,
        &[
            ("owner", "stone"),
            ("kind", "blob"),
            ("role", "blob"),
            ("pkg", pkg_name),
            ("version", version),
            ("layer", layer),
            ("sha256", digest_hex),
            ("signed_by", pubkey_hex),
        ],
        false,
    )?;
    store::seal(&target)?;
    Ok(target)
}

#[forbid(unsafe_code)]
fn collect_installed_sdk_files(pkg_name: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(Some(obj)) = find_store_obj(pkg_name)
        && tag_val(&obj, "kind") == Some("sdk")
        && let Ok(list_text) = store::get_string(&obj.name)
    {
        for line in list_text.lines() {
            let trimmed = line.trim();
            if trimmed
                .strip_prefix(SDK_INSTALL_ROOT)
                .is_some_and(|rest| rest.starts_with('/'))
            {
                out.push(String::from(trimmed));
            }
        }
    }
    out
}

/// Transactional journal for `/ext4/sdk` extractions so SDK installs and upgrades can be
/// rolled back atomically alongside `cairn-store` CoW snapshots on any mid-transaction failure.
#[derive(Default)]
struct SdkFsJournal {
    created: Vec<String>,
    overwritten: BTreeMap<String, Vec<u8>>,
    removed: BTreeMap<String, Vec<u8>>,
    staged_files: Vec<String>,
    staged_dirs: BTreeSet<String>,
}

impl SdkFsJournal {
    #[forbid(unsafe_code)]
    fn new() -> Self {
        Self::default()
    }

    #[forbid(unsafe_code)]
    fn record_staged_dirs(&mut self, staged_path: &str) {
        let mut cur = staged_path;
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if parent.len() < SDK_STAGING_ROOT.len() {
                break;
            }
            self.staged_dirs.insert(String::from(parent));
            if parent == SDK_STAGING_ROOT {
                break;
            }
            cur = parent;
        }
    }

    #[forbid(unsafe_code)]
    fn cleanup_staging(&mut self) {
        for path in self.staged_files.drain(..).rev() {
            let _ = fs::remove(&path);
        }
        let mut dirs: Vec<String> = self.staged_dirs.iter().cloned().collect();
        dirs.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| b.cmp(a)));
        for dir in dirs {
            let _ = fs::remove(&dir);
        }
        self.staged_dirs.clear();
        let _ = fs::remove(SDK_STAGING_ROOT);
    }

    #[forbid(unsafe_code)]
    fn stage_and_apply_sdk(
        &mut self,
        entries: &[bundle::MultiEntry<'_>],
        prior_files: &[String],
    ) -> Result<String> {
        // Stage all new files under `/ext4/sdk.staging` first so write/space errors
        // never partially mutate `/ext4/sdk`.
        ensure_dir_all(SDK_STAGING_ROOT)?;
        self.staged_dirs.insert(String::from(SDK_STAGING_ROOT));
        for entry in entries {
            let staged_dest = format!("{SDK_STAGING_ROOT}/{}", entry.name);
            if let Some((parent, _)) = staged_dest.rsplit_once('/') {
                ensure_dir_all(parent)?;
            }
            self.record_staged_dirs(&staged_dest);
            fs::write(&staged_dest, entry.data)?;
            self.staged_files.push(staged_dest);
        }

        // Apply staged entries into `/ext4/sdk`, capturing pre-images for rollback.
        ensure_dir_all(SDK_INSTALL_ROOT)?;
        let mut manifest_list = String::new();
        let mut new_paths: BTreeSet<String> = BTreeSet::new();
        for entry in entries {
            let dest = format!("{SDK_INSTALL_ROOT}/{}", entry.name);
            if let Some((parent, _)) = dest.rsplit_once('/') {
                ensure_dir_all(parent)?;
            }
            if !self.overwritten.contains_key(&dest) && !self.created.iter().any(|p| p == &dest) {
                if fs::exists(&dest) {
                    let prev = read_fs_streaming(&dest)?;
                    self.overwritten.insert(dest.clone(), prev);
                } else {
                    self.created.push(dest.clone());
                }
            }
            fs::write(&dest, entry.data)?;
            manifest_list.push_str(&dest);
            manifest_list.push('\n');
            new_paths.insert(dest);
        }

        // Remove obsolete files left over from the prior SDK version (recording pre-images).
        for old_path in prior_files {
            if !old_path
                .strip_prefix(SDK_INSTALL_ROOT)
                .is_some_and(|rest| rest.starts_with('/'))
                || new_paths.contains(old_path)
            {
                continue;
            }
            if fs::exists(old_path) {
                if !self.removed.contains_key(old_path)
                    && let Ok(prev) = read_fs_streaming(old_path)
                {
                    self.removed.insert(old_path.clone(), prev);
                }
                let _ = fs::remove(old_path);
            }
        }

        self.cleanup_staging();
        Ok(manifest_list)
    }

    #[forbid(unsafe_code)]
    fn rollback(&mut self) {
        for path in self.created.drain(..).rev() {
            let _ = fs::remove(&path);
        }
        let overwritten = core::mem::take(&mut self.overwritten);
        for (path, data) in overwritten {
            if let Some((parent, _)) = path.rsplit_once('/') {
                let _ = ensure_dir_all(parent);
            }
            let _ = fs::write(&path, &data);
        }
        let removed = core::mem::take(&mut self.removed);
        for (path, data) in removed {
            if let Some((parent, _)) = path.rsplit_once('/') {
                let _ = ensure_dir_all(parent);
            }
            let _ = fs::write(&path, &data);
        }
        self.cleanup_staging();
    }
}

#[forbid(unsafe_code)]
fn build_multi_meta_receipt(raw_bundle: &[u8], bundle: &StoneBundle<'_>) -> Result<Vec<u8>> {
    let prefix_len = STONE_HEADER_LEN + (bundle.manifest_len as usize);
    let layout = extract_multi_layout(bundle.payload).map_err(Error::msg)?;
    let mut meta = Vec::with_capacity(prefix_len + layout.len());
    meta.extend_from_slice(&raw_bundle[..prefix_len]);
    meta.extend_from_slice(&layout);
    Ok(meta)
}

/// Returns `Some(caps_spec)` if a binary package manifest declares capabilities beyond
/// `ProcCaps::DEFAULT_USER` (e.g. `proc`/`proc_spawn`, `sys`/`sys_inspect`, or
/// `tier=system`/`launch_tier=system` in tags), requiring a signed SAK launch attestation.
#[forbid(unsafe_code)]
fn extra_caps_needing_attestation(manifest: &StoneManifest) -> Option<String> {
    if manifest.kind != PackageKind::Bin {
        return None;
    }
    let mut has_extra = false;
    let mut tokens: Vec<&str> = Vec::new();
    for raw in manifest.caps.split(',') {
        let tok = raw.trim();
        if tok.is_empty() {
            continue;
        }
        tokens.push(tok);
        if !matches!(
            tok,
            "none"
                | "stdio"
                | "gui"
                | "audio"
                | "fs"
                | "fs:r"
                | "fs:w"
                | "fs:rw"
                | "fs_read"
                | "fs_write"
                | "store"
                | "store:r"
                | "store:w"
                | "store:rw"
                | "store_read"
                | "store_write"
                | "net"
        ) {
            has_extra = true;
        }
    }
    let declares_system_tier = manifest.tags.iter().any(|(k, v)| {
        (k == "tier" || k == "launch_tier") && v.eq_ignore_ascii_case("system")
    });
    if declares_system_tier {
        has_extra = true;
        if !tokens.iter().any(|t| matches!(*t, "sys" | "sys_inspect")) {
            tokens.push("sys");
        }
    }
    if !has_extra {
        return None;
    }
    Some(tokens.join(","))
}

/// Submits a non-blocking, non-elevated `ATTEST_BINARY` request to `init`'s SAK Inbox
/// (lighting up `[SAK: N]`) and prints instructions for interactive SAK review.
#[forbid(unsafe_code)]
fn submit_sak_attestation_request(target: &str, caps_spec: &str, bin_sha256: &[u8; 32]) {
    let sha_full = hex_encode(bin_sha256);
    let sha_short = short_hex(&sha_full, 12);
    match cairn::perm::request_attestation(target, caps_spec, bin_sha256) {
        Ok((req_id, _state)) => {
            println!(
                "  {YELLOW}sak:{RESET}       attestation #{req_id} queued for '{target}' (caps={caps_spec}, sha256:{sha_short})"
            );
            println!(
                "             review & approve in SAK: Ctrl+] -> inbox -> approve {req_id}"
            );
        }
        Err(err) => {
            println!(
                "  {YELLOW}sak:{RESET}       attestation request for '{target}' (caps={caps_spec}) skipped ({err}); grant manually in SAK: Ctrl+] -> capset {target} {caps_spec}"
            );
        }
    }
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
    sdk_journal: &mut SdkFsJournal,
) -> Result<Option<[u8; 32]>> {
    let prefix_len = STONE_HEADER_LEN + (bundle.manifest_len as usize);
    let bundle_sha_hex = hex_encode(&sha256(raw_bundle));

    // SDK bundle: stage and unpack headers, static libs, and linker script into /ext4/sdk
    // and register `<pkg>` (`kind=sdk`) + `<pkg>-meta` (with `SML1` layout) in cairn-store.
    if bundle.manifest.kind == PackageKind::Sdk {
        let entries = bundle.parse_entries().map_err(Error::msg)?;
        let meta_bytes = build_multi_meta_receipt(raw_bundle, bundle)?;
        let prior_files = collect_installed_sdk_files(bin_obj);
        let manifest_list = sdk_journal.stage_and_apply_sdk(&entries, &prior_files)?;

        let sdk_existed = find_store_obj(bin_obj)?.is_some();
        store::put(bin_obj, manifest_list.as_bytes())?;
        set_tags(
            bin_obj,
            &[
                ("owner", "stone"),
                ("kind", "sdk"),
                ("pkg", &bundle.manifest.name),
                ("version", &bundle.manifest.version),
                ("layer", bundle.layer_str()),
                ("sdk_root", SDK_INSTALL_ROOT),
                ("sha256", digest_hex),
                ("signed_by", pubkey_hex),
            ],
            sdk_existed,
        )?;
        apply_custom_tags(bin_obj, &bundle.manifest.tags)?;

        let meta_existed = find_store_obj(meta_obj)?.is_some();
        store::put(meta_obj, &meta_bytes)?;
        set_tags(
            meta_obj,
            &[
                ("owner", "stone"),
                ("kind", "pkg"),
                ("role", "meta"),
                ("pkg", &bundle.manifest.name),
                ("version", &bundle.manifest.version),
                ("bundle_sha256", bundle_sha_hex.as_str()),
                ("multi", "1"),
                ("pkg_kind", "sdk"),
            ],
            meta_existed,
        )?;
        if seal_active {
            store::seal(meta_obj)?;
            store::seal(bin_obj)?;
        }
        return Ok(None);
    }

    // Multi-object binary bundle containing an executable and package assets.
    if bundle.is_multi_object() {
        let entries = bundle.parse_entries().map_err(Error::msg)?;
        let meta_bytes = build_multi_meta_receipt(raw_bundle, bundle)?;
        let primary_bin = entries
            .iter()
            .find(|e| e.kind == MultiEntryKind::Bin)
            .or_else(|| {
                entries
                    .iter()
                    .find(|e| e.name == bundle.manifest.entry || e.name == bundle.manifest.name)
            })
            .ok_or_else(|| Error::msg("multi-object bin bundle missing primary binary entry"))?;

        let bin_sha256 = sha256(primary_bin.data);
        let bin_digest_hex = hex_encode(&bin_sha256);
        let actual_blob = write_sealed_blob(
            blob_obj,
            primary_bin.data,
            &bundle.manifest.name,
            &bundle.manifest.version,
            bundle.layer_str(),
            &bin_digest_hex,
            pubkey_hex,
        )?;

        let bin_existed = find_store_obj(bin_obj)?.is_some();
        store::put(bin_obj, primary_bin.data)?;
        let mut bin_tags: Vec<(&str, &str)> = vec![
            ("owner", "stone"),
            ("kind", "bin"),
            ("pkg", &bundle.manifest.name),
            ("version", &bundle.manifest.version),
            ("layer", bundle.layer_str()),
            ("blob", actual_blob.as_str()),
            ("sha256", &bin_digest_hex),
            ("signed_by", pubkey_hex),
        ];
        if !bundle.manifest.caps.is_empty() {
            bin_tags.push(("caps", bundle.manifest.caps.as_str()));
        }
        set_tags(bin_obj, &bin_tags, bin_existed)?;
        apply_custom_tags(bin_obj, &bundle.manifest.tags)?;

        let mut asset_names: Vec<&str> = Vec::new();
        for entry in &entries {
            if entry.kind == MultiEntryKind::Bin && entry.name == primary_bin.name {
                continue;
            }
            let asset_existed = find_store_obj(entry.name)?.is_some();
            store::put(entry.name, entry.data)?;
            set_tags(
                entry.name,
                &[
                    ("owner", "stone"),
                    ("kind", "data"),
                    ("role", "asset"),
                    ("pkg", &bundle.manifest.name),
                    ("version", &bundle.manifest.version),
                    ("signed_by", pubkey_hex),
                ],
                asset_existed,
            )?;
            let owned_entry_tags: Vec<(String, String)> = entry
                .tags
                .iter()
                .map(|(k, v)| (String::from(*k), String::from(*v)))
                .collect();
            apply_custom_tags(entry.name, &owned_entry_tags)?;
            if seal_active {
                store::seal(entry.name)?;
            }
            asset_names.push(entry.name);
        }

        let assets_joined = asset_names.join(",");
        let meta_existed = find_store_obj(meta_obj)?.is_some();
        store::put(meta_obj, &meta_bytes)?;
        let mut meta_tags: Vec<(&str, &str)> = vec![
            ("owner", "stone"),
            ("kind", "pkg"),
            ("role", "meta"),
            ("pkg", &bundle.manifest.name),
            ("version", &bundle.manifest.version),
            ("blob", actual_blob.as_str()),
            ("bundle_sha256", bundle_sha_hex.as_str()),
            ("multi", "1"),
        ];
        if !assets_joined.is_empty() {
            meta_tags.push(("assets", &assets_joined));
        }
        set_tags(meta_obj, &meta_tags, meta_existed)?;

        if seal_active {
            store::seal(meta_obj)?;
            store::seal(bin_obj)?;
        }
        return Ok(Some(bin_sha256));
    }

    // Single-object binary bundle.
    let bin_sha256 = sha256(bundle.payload);
    let actual_blob = write_sealed_blob(
        blob_obj,
        bundle.payload,
        &bundle.manifest.name,
        &bundle.manifest.version,
        bundle.layer_str(),
        digest_hex,
        pubkey_hex,
    )?;

    let bin_existed = find_store_obj(bin_obj)?.is_some();
    store::put(bin_obj, bundle.payload)?;
    let mut bin_tags: Vec<(&str, &str)> = vec![
        ("owner", "stone"),
        ("kind", "bin"),
        ("pkg", &bundle.manifest.name),
        ("version", &bundle.manifest.version),
        ("layer", bundle.layer_str()),
        ("blob", actual_blob.as_str()),
        ("sha256", digest_hex),
        ("signed_by", pubkey_hex),
    ];
    if !bundle.manifest.caps.is_empty() {
        bin_tags.push(("caps", bundle.manifest.caps.as_str()));
    }
    set_tags(bin_obj, &bin_tags, bin_existed)?;
    apply_custom_tags(bin_obj, &bundle.manifest.tags)?;

    let meta_existed = find_store_obj(meta_obj)?.is_some();
    store::put(meta_obj, &raw_bundle[..prefix_len])?;
    set_tags(
        meta_obj,
        &[
            ("owner", "stone"),
            ("kind", "pkg"),
            ("role", "meta"),
            ("pkg", &bundle.manifest.name),
            ("version", &bundle.manifest.version),
            ("blob", actual_blob.as_str()),
            ("bundle_sha256", bundle_sha_hex.as_str()),
        ],
        meta_existed,
    )?;

    if seal_active {
        store::seal(meta_obj)?;
        store::seal(bin_obj)?;
    }

    Ok(Some(bin_sha256))
}

// ============================================================================
// Repository Management, Sync, Search, Dependency Install & Atomic Upgrade
// ============================================================================

#[forbid(unsafe_code)]
fn load_repo_configs() -> Result<Vec<RepoConfig>> {
    if find_store_obj(REPOS_CONFIG_OBJ)?.is_none() {
        return Ok(Vec::new());
    }
    let text = store::get_string(REPOS_CONFIG_OBJ).map_err(|e| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}stone:{RESET} failed to read '{REPOS_CONFIG_OBJ}' ({e})"),
        )
    })?;
    parse_repo_configs(&text).map_err(|msg| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}stone:{RESET} corrupted '{REPOS_CONFIG_OBJ}' config: {msg}"),
        )
    })
}

#[forbid(unsafe_code)]
fn save_repo_configs(repos: &[RepoConfig]) -> Result<()> {
    let encoded = encode_repo_configs(repos);
    let existed = find_store_obj(REPOS_CONFIG_OBJ)?.is_some();
    store::put(REPOS_CONFIG_OBJ, encoded.as_bytes()).map_err(|e| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}stone:{RESET} failed to write '{REPOS_CONFIG_OBJ}' ({e})"),
        )
    })?;
    set_tags(
        REPOS_CONFIG_OBJ,
        &[
            ("owner", "stone"),
            ("kind", "config"),
            ("role", "stone-repos"),
            ("schema", REPOS_CONFIG_SCHEMA),
        ],
        existed,
    )?;
    Ok(())
}

#[forbid(unsafe_code)]
fn allowed_pubkeys_for_repo(
    repo: &RepoConfig,
    trusted: &[TrustedKey],
    cmd_label: &str,
) -> Result<Vec<[u8; 32]>> {
    if let Some(ref key_name) = repo.pub_key {
        let Some(found) = trusted.iter().find(|k| k.label == *key_name) else {
            return Err(Error::exit_with(
                1,
                format!(
                    "{BOLD_RED}{cmd_label}:{RESET} trusted key '{key_name}' for repo '{}' not found or revoked (run 'stone key import {key_name} <64-hex-pub>')",
                    repo.name
                ),
            ));
        };
        Ok(vec![found.pubkey])
    } else {
        Ok(trusted.iter().map(|k| k.pubkey).collect())
    }
}

#[forbid(unsafe_code)]
fn load_verified_cached_indexes(trusted: &[TrustedKey]) -> Result<Vec<LoadedRepoIndex>> {
    let repos = load_repo_configs()?;
    let mut loaded = Vec::new();
    for repo in repos {
        let obj_name = repo_index_obj_name(&repo.name);
        let Ok(raw_bytes) = store::get(&obj_name) else {
            continue;
        };
        let Ok(text) = core::str::from_utf8(&raw_bytes) else {
            println!(
                "{YELLOW}stone:{RESET} skipping non-UTF-8 cached index '{obj_name}' (re-run 'stone update {}')",
                repo.name
            );
            continue;
        };
        let Ok(index) = StoneRepoIndex::parse(text) else {
            println!(
                "{YELLOW}stone:{RESET} skipping malformed cached index '{obj_name}' (re-run 'stone update {}')",
                repo.name
            );
            continue;
        };
        let Ok(allowed) = allowed_pubkeys_for_repo(&repo, trusted, "stone") else {
            println!(
                "{YELLOW}stone:{RESET} skipping cached index '{}' (pinned key not trusted/revoked)",
                repo.name
            );
            continue;
        };
        if index.verify(&allowed).is_err() {
            println!(
                "{YELLOW}stone:{RESET} skipping cached index '{}' (signature/trust check failed)",
                repo.name
            );
            continue;
        }
        loaded.push(LoadedRepoIndex { repo, index });
    }
    Ok(loaded)
}

#[forbid(unsafe_code)]
fn is_versioned_blob(obj: &StoreObjectInfo) -> bool {
    obj.name.contains('@')
        || tag_val(obj, "role") == Some("blob")
        || tag_val(obj, "kind") == Some("blob")
}

#[forbid(unsafe_code)]
fn load_installed_packages() -> Result<BTreeMap<String, InstalledPkg>> {
    let mut meta_by_pkg: BTreeMap<String, Option<String>> = BTreeMap::new();
    if let Ok(metas) = store::query(Some("role=meta")) {
        for m in &metas {
            if let Some(pkg) = tag_val(m, "pkg") {
                meta_by_pkg.insert(
                    String::from(pkg),
                    tag_val(m, "bundle_sha256").map(String::from),
                );
            }
        }
    }

    let mut map = BTreeMap::new();
    for filter in ["kind=bin", "kind=sdk"] {
        let Ok(objs) = store::query(Some(filter)) else {
            continue;
        };
        for obj in &objs {
            if is_versioned_blob(obj) {
                continue;
            }
            let pkg = tag_val(obj, "pkg").unwrap_or(obj.name.as_str());
            let ver = tag_val(obj, "version").unwrap_or("0.0.0");
            let (has_meta, bundle_sha256) = match meta_by_pkg.get(pkg) {
                Some(sha) => (true, sha.clone()),
                None => (false, None),
            };
            map.insert(
                String::from(pkg),
                InstalledPkg {
                    version: String::from(ver),
                    bundle_sha256,
                    has_meta,
                },
            );
        }
    }
    Ok(map)
}

#[forbid(unsafe_code)]
fn confirm_proceed(prompt: &str, assume_yes: bool) -> Result<bool> {
    if assume_yes || !env::is_interactive() {
        return Ok(true);
    }
    print!("{BOLD_WHITE}{prompt} [Y/n]{RESET} ");
    io::flush();

    let mut line = String::new();
    let mut buf = [0u8; 32];
    loop {
        if let Ok(n) = io::read_stdin(&mut buf)
            && n > 0
        {
            for &b in &buf[..n] {
                match b {
                    0x03 => {
                        println!("^C");
                        return Ok(false);
                    }
                    b'\r' | b'\n' => {
                        println!();
                        let trimmed = line.trim();
                        return Ok(trimmed.is_empty()
                            || trimmed.eq_ignore_ascii_case("y")
                            || trimmed.eq_ignore_ascii_case("yes"));
                    }
                    0x08 | 0x7f => {
                        if line.pop().is_some() {
                            print!("\x08 \x08");
                            io::flush();
                        }
                    }
                    b' '..=b'~' => {
                        if line.len() < 16 {
                            line.push(b as char);
                            print!("{}", b as char);
                            io::flush();
                        }
                    }
                    _ => {}
                }
            }
        }
        time::sleep_ms(10);
    }
}

#[forbid(unsafe_code)]
fn cmd_repo(args: &[String]) -> Result<()> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(Error::exit_with(
            1,
            "usage: stone repo <add <name> <url_or_path> [--pub <key|file.pub>] | rm <name> | list>",
        ));
    };
    let rest = &args[1..];
    match sub {
        "add" => cmd_repo_add(rest),
        "rm" | "remove" | "del" | "delete" => cmd_repo_rm(rest),
        "list" | "ls" => cmd_repo_list(rest),
        other => Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone repo:{RESET} unknown subcommand '{other}' (expected add, rm, or list)"
            ),
        )),
    }
}

#[forbid(unsafe_code)]
fn cmd_repo_add(args: &[String]) -> Result<()> {
    let mut positional: Vec<&str> = Vec::new();
    let mut pub_arg: Option<&str> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--pub" | "--pubkey" | "--key" => {
                i += 1;
                let key = args.get(i).map(String::as_str).ok_or_else(|| {
                    Error::exit_with(1, "stone repo add: --pub/--key requires a key name, 64-hex key, or .pub file")
                })?;
                pub_arg = Some(key);
            }
            other if other.starts_with("--pub=") => {
                pub_arg = Some(&other["--pub=".len()..]);
            }
            other if other.starts_with("--pubkey=") => {
                pub_arg = Some(&other["--pubkey=".len()..]);
            }
            other if other.starts_with("--key=") => {
                pub_arg = Some(&other["--key=".len()..]);
            }
            other if other.starts_with('-') => {
                return Err(Error::exit_with(
                    1,
                    format!("{BOLD_RED}stone repo add:{RESET} unknown option '{other}'"),
                ));
            }
            other => positional.push(other),
        }
        i += 1;
    }

    if positional.len() != 2 {
        return Err(Error::exit_with(
            1,
            "usage: stone repo add <name> <url_or_path> [--pub|--key <key|file.pub>]",
        ));
    }

    let name = positional[0];
    let raw_source = positional[1];
    validate_ident("repo name", name)?;

    if !(raw_source.starts_with("http://")
        || raw_source.starts_with("https://")
        || raw_source.starts_with('/'))
    {
        return Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone repo add:{RESET} source '{raw_source}' must start with http://, https://, or /"
            ),
        ));
    }
    if raw_source.contains('\t') || raw_source.contains('\n') || raw_source.contains('\r') {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}stone repo add:{RESET} source contains invalid control characters"),
        ));
    }
    if raw_source.starts_with("http://") || raw_source.starts_with("https://") {
        let _ = parse_fetch_url(raw_source).map_err(|msg| {
            Error::exit_with(
                1,
                format!("{BOLD_RED}stone repo add:{RESET} invalid URL '{raw_source}': {msg}"),
            )
        })?;
    }

    let pub_key: Option<String> = match pub_arg {
        Some(spec) => {
            let is_inline_hex = hex_decode_32(spec.trim()).is_ok();
            let is_file_like = spec.contains('/') || spec.ends_with(".pub");
            if is_inline_hex || is_file_like {
                let (pubkey, from_source) = resolve_pubkey_arg(spec, "stone repo add")?;
                import_trusted_key(name, pubkey, from_source, true)?;
                Some(String::from(name))
            } else {
                validate_ident("key name", spec)?;
                Some(String::from(spec))
            }
        }
        None => None,
    };

    let source = if raw_source.len() > 1 {
        String::from(raw_source.trim_end_matches('/'))
    } else {
        String::from(raw_source)
    };

    let mut repos = load_repo_configs()?;
    let mut updated = false;
    for r in &mut repos {
        if r.name == name {
            r.source = source.clone();
            r.pub_key = pub_key.clone();
            updated = true;
            break;
        }
    }
    if !updated {
        repos.push(RepoConfig {
            name: String::from(name),
            source: source.clone(),
            pub_key: pub_key.clone(),
        });
    }
    save_repo_configs(&repos)?;

    let action = if updated { "updated" } else { "added" };
    let key_display = pub_key.as_deref().unwrap_or("any trusted");
    println!(
        "{BOLD_GREEN}stone repo add:{RESET} {action} repo '{BOLD_CYAN}{name}{RESET}' -> {source} (key: {key_display})"
    );

    if let Some(ref key_name) = pub_key {
        let trusted = load_trusted_keys().unwrap_or_default();
        if !trusted.iter().any(|k| k.label == *key_name) {
            println!(
                "  {YELLOW}note:{RESET} key '{key_name}' is not in trusted keys yet — run 'stone key import {key_name} <hex|file.pub>' before 'stone update {name}'"
            );
        }
    }
    println!("  next: run 'stone update {name}' to fetch and verify index.stone");
    Ok(())
}

#[forbid(unsafe_code)]
fn cmd_repo_rm(args: &[String]) -> Result<()> {
    if args.len() != 1 {
        return Err(Error::exit_with(1, "usage: stone repo rm <name>"));
    }
    let name = args[0].as_str();
    validate_ident("repo name", name)?;

    let mut repos = load_repo_configs()?;
    let before = repos.len();
    repos.retain(|r| r.name != name);
    if repos.len() == before {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}stone repo rm:{RESET} repository '{name}' not found"),
        ));
    }
    save_repo_configs(&repos)?;

    let idx_obj = repo_index_obj_name(name);
    if let Ok(Some(obj)) = find_store_obj(&idx_obj)
        && !obj.sealed
    {
        let _ = store::delete(&idx_obj);
    }

    println!(
        "{BOLD_GREEN}stone repo rm:{RESET} removed repository '{BOLD_WHITE}{name}{RESET}' and cached index"
    );
    Ok(())
}

#[forbid(unsafe_code)]
fn cmd_repo_list(args: &[String]) -> Result<()> {
    if !args.is_empty() {
        return Err(Error::exit_with(1, "usage: stone repo list"));
    }
    let repos = load_repo_configs()?;
    let trusted = load_trusted_keys().unwrap_or_default();

    println!(
        "{BOLD_WHITE}{:<14} {:<30} {:<12} {:<9} {}{RESET}",
        "NAME", "SOURCE", "KEY", "ARCH", "CACHE"
    );
    if repos.is_empty() {
        println!(
            "  {DIM_GRAY}(no repositories configured — run 'stone repo add <name> <url_or_path>'){RESET}"
        );
        return Ok(());
    }

    for r in &repos {
        let key_col = r.pub_key.as_deref().unwrap_or("*");
        let idx_obj = repo_index_obj_name(&r.name);
        let (arch_col, cache_col) = match store::get(&idx_obj) {
            Ok(bytes) => match core::str::from_utf8(&bytes).ok().and_then(|s| StoneRepoIndex::parse(s).ok()) {
                Some(idx) => {
                    let verified = allowed_pubkeys_for_repo(r, &trusted, "stone")
                        .ok()
                        .map(|allowed| idx.verify(&allowed).is_ok())
                        .unwrap_or(false);
                    if verified {
                        (
                            idx.arch,
                            format!("{BOLD_GREEN}{} pkg(s){RESET}", idx.entries.len()),
                        )
                    } else {
                        (idx.arch, format!("{BOLD_RED}untrusted{RESET}"))
                    }
                }
                None => (String::from("-"), format!("{BOLD_RED}corrupt{RESET}")),
            },
            Err(_) => (String::from("-"), format!("{DIM_GRAY}not synced{RESET}")),
        };
        println!(
            "{BOLD_CYAN}{:<14}{RESET} {:<30} {:<12} {:<9} {}",
            r.name, r.source, key_col, arch_col, cache_col
        );
    }
    Ok(())
}

#[forbid(unsafe_code)]
fn cmd_update(args: &[String]) -> Result<()> {
    let mut insecure = false;
    let mut target_repo: Option<&str> = None;

    for arg in args {
        match arg.as_str() {
            "--insecure" | "-k" => insecure = true,
            other if other.starts_with('-') => {
                return Err(Error::exit_with(
                    1,
                    format!("{BOLD_RED}stone update:{RESET} unknown option '{other}'"),
                ));
            }
            other => {
                if target_repo.is_some() {
                    return Err(Error::exit_with(
                        1,
                        "usage: stone update [repo] [--insecure]",
                    ));
                }
                target_repo = Some(other);
            }
        }
    }

    let repos = load_repo_configs()?;
    if repos.is_empty() {
        return Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone update:{RESET} no repositories configured (run 'stone repo add <name> <url_or_path>')"
            ),
        ));
    }

    let selected: Vec<&RepoConfig> = if let Some(name) = target_repo {
        match repos.iter().find(|r| r.name == name) {
            Some(r) => vec![r],
            None => {
                return Err(Error::exit_with(
                    1,
                    format!("{BOLD_RED}stone update:{RESET} repository '{name}' not found"),
                ));
            }
        }
    } else {
        repos.iter().collect()
    };

    let trusted = load_trusted_keys()?;
    if trusted.is_empty() {
        return Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone update:{RESET} no trusted keys in cairn-store; run 'stone key import <name> <64-hex-pub>' or 'stone keygen'"
            ),
        ));
    }

    let mut synced = 0usize;
    let mut failures = 0usize;
    for r in selected {
        let allowed = match allowed_pubkeys_for_repo(r, &trusted, "stone update") {
            Ok(keys) => keys,
            Err(e) => {
                println!("{e}");
                failures += 1;
                continue;
            }
        };

        let raw = match fetch_from_repo(r, "index.stone", insecure, "stone update") {
            Ok(bytes) => bytes,
            Err(e) => {
                println!("{e}");
                failures += 1;
                continue;
            }
        };

        let Ok(text) = core::str::from_utf8(&raw) else {
            println!(
                "{BOLD_RED}stone update:{RESET} repo '{}' index.stone is not valid UTF-8",
                r.name
            );
            failures += 1;
            continue;
        };

        let index = match StoneRepoIndex::parse(text) {
            Ok(idx) => idx,
            Err(msg) => {
                println!(
                    "{BOLD_RED}stone update:{RESET} repo '{}' invalid index.stone: {msg}",
                    r.name
                );
                failures += 1;
                continue;
            }
        };

        if let Err(msg) = index.verify(&allowed) {
            println!(
                "{BOLD_RED}stone update:{RESET} repo '{}' cryptographic verification FAILED: {msg}",
                r.name
            );
            failures += 1;
            continue;
        }

        let signer_hex = hex_encode(&index.signer_pubkey);
        let signer_label =
            find_trusted_key_name(&trusted, &index.signer_pubkey).unwrap_or("trusted");
        let idx_obj = repo_index_obj_name(&r.name);
        let existed = find_store_obj(&idx_obj)?.is_some();

        // Enforce monotonic index timestamps against replay/rollback attacks.
        if existed
            && let Ok(cached_raw) = store::get(&idx_obj)
            && let Ok(cached_text) = core::str::from_utf8(&cached_raw)
            && let Ok(cached_idx) = StoneRepoIndex::parse(cached_text)
            && index.generated_unix < cached_idx.generated_unix
        {
            println!(
                "{BOLD_RED}stone update:{RESET} repo '{}' rollback detected (index generated_unix={} < cached {})",
                r.name, index.generated_unix, cached_idx.generated_unix
            );
            failures += 1;
            continue;
        }

        store::put(&idx_obj, &raw).map_err(|e| {
            Error::exit_with(
                1,
                format!(
                    "{BOLD_RED}stone update:{RESET} failed to cache index '{idx_obj}' ({e})"
                ),
            )
        })?;
        set_tags(
            &idx_obj,
            &[
                ("owner", "stone"),
                ("kind", "data"),
                ("role", "repo-index"),
                ("repo", &r.name),
                ("arch", &index.arch),
                ("signer", &signer_hex),
                ("schema", REPO_INDEX_SCHEMA),
            ],
            existed,
        )?;

        println!(
            "{BOLD_GREEN}stone update:{RESET} synced '{BOLD_CYAN}{}{RESET}' ({}, {} pkg(s), Ed25519 OK via '{signer_label}') -> {idx_obj}",
            r.name,
            index.arch,
            index.entries.len()
        );
        synced += 1;
    }

    if failures > 0 {
        return Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone update:{RESET} {failures} repository sync(s) failed ({synced} succeeded)"
            ),
        ));
    }

    Ok(())
}

#[forbid(unsafe_code)]
fn cmd_search(args: &[String]) -> Result<()> {
    if args.len() > 1 {
        return Err(Error::exit_with(1, "usage: stone search [query]"));
    }
    let query_str = args.first().map(String::as_str).unwrap_or("");
    let trusted = load_trusted_keys().unwrap_or_default();
    let loaded = load_verified_cached_indexes(&trusted)?;

    if loaded.is_empty() {
        println!(
            "{YELLOW}stone search:{RESET} no synced verified repository indexes (run 'stone repo add ...' and 'stone update')"
        );
        return Ok(());
    }

    let installed = load_installed_packages()?;

    println!(
        "{BOLD_WHITE}{:<12} {:<16} {:<10} {:<8} {:>7}  {:<22} {}{RESET}",
        "REPO", "PACKAGE", "VERSION", "ARCH", "SIZE", "STATUS", "DESCRIPTION"
    );

    let mut matches = 0usize;
    for lr in &loaded {
        for entry in &lr.index.entries {
            if !query_str.is_empty()
                && !contains_ignore_case(&entry.pkg, query_str)
                && !contains_ignore_case(&entry.desc, query_str)
            {
                continue;
            }
            matches += 1;
            let status = match installed.get(&entry.pkg) {
                Some(inst) => {
                    if compare_versions(&entry.version, &inst.version) == CmpOrdering::Greater {
                        let label = format!("[installed v{}]", inst.version);
                        format!("{YELLOW}{label:<22}{RESET}")
                    } else if candidate_needs_upgrade(entry, inst) {
                        let label = format!("[v{} rebuilt]", inst.version);
                        format!("{YELLOW}{label:<22}{RESET}")
                    } else {
                        let label = format!("[installed v{}]", inst.version);
                        format!("{BOLD_GREEN}{label:<22}{RESET}")
                    }
                }
                None => format!("{DIM_GRAY}{:<22}{RESET}", "available"),
            };
            let kind_prefix = match entry.kind.as_str() {
                "src" => "[src] ",
                "sdk" => "[sdk] ",
                _ => "",
            };
            let desc = if entry.desc.is_empty() {
                "-"
            } else {
                entry.desc.as_str()
            };
            println!(
                "{DIM_GRAY}{:<12}{RESET} {BOLD_CYAN}{:<16}{RESET} {:<10} {:<8} {:>7}  {} {kind_prefix}{}",
                lr.repo.name,
                entry.pkg,
                entry.version,
                entry.arch,
                format_human_size(entry.size),
                status,
                desc
            );
        }
    }

    if matches == 0 {
        println!(
            "  {DIM_GRAY}(no packages matching '{query_str}'){RESET}"
        );
    }
    Ok(())
}

#[forbid(unsafe_code)]
fn is_store_bundle_object(name: &str) -> Result<bool> {
    let Some(obj) = find_store_obj(name)? else {
        return Ok(false);
    };
    if tag_val(&obj, "role") == Some("bundle") {
        return Ok(true);
    }
    if let Ok(raw) = store::get(name)
        && raw.starts_with(&STONE_MAGIC)
    {
        return Ok(true);
    }
    Ok(false)
}

#[forbid(unsafe_code)]
fn cmd_install(args: &[String]) -> Result<()> {
    let mut target_arg: Option<&str> = None;
    let mut seal_active = false;
    let mut assume_yes = false;
    let mut insecure = false;
    let mut no_build = false;
    let mut reinstall = false;

    for arg in args {
        match arg.as_str() {
            "--seal" => seal_active = true,
            "--no-seal" => seal_active = false,
            "--yes" | "-y" => assume_yes = true,
            "--insecure" | "-k" => insecure = true,
            "--no-build" => no_build = true,
            "--no-wait" => {}
            "--reinstall" | "--force" | "-f" => reinstall = true,
            other if other.starts_with('-') => {
                return Err(Error::exit_with(
                    1,
                    format!("{BOLD_RED}stone install:{RESET} unknown option '{other}'"),
                ));
            }
            other => {
                if target_arg.is_some() {
                    return Err(Error::exit_with(
                        1,
                        "usage: stone install <pkg_or_file.stone> [--yes] [--reinstall] [--seal] [--insecure] [--no-build] [--no-wait]",
                    ));
                }
                target_arg = Some(other);
            }
        }
    }

    let Some(target) = target_arg else {
        return Err(Error::exit_with(
            1,
            "usage: stone install <pkg_or_file.stone> [--yes] [--reinstall] [--seal] [--insecure] [--no-build] [--no-wait]",
        ));
    };

    if target.ends_with(".stone") || target.starts_with('/') || is_store_bundle_object(target)? {
        return install_direct_bundle(target, assume_yes, seal_active, insecure, no_build);
    }

    install_from_repo(target, assume_yes, seal_active, insecure, no_build, reinstall)
}

struct AppliedSummary {
    pkg: String,
    previous_version: Option<String>,
    is_rebuild: bool,
    version: String,
    layer: String,
    payload_size: u64,
    signer_label: String,
    pending_attestation: Option<(String, [u8; 32])>,
}

struct VerifiedPlanBundle<'a> {
    item: &'a PlannedInstall,
    raw: Vec<u8>,
    signer_label: String,
}

#[forbid(unsafe_code)]
fn apply_planned_installs(
    plan: &[PlannedInstall],
    trusted: &[TrustedKey],
    seal_active: bool,
    insecure: bool,
    cmd_label: &str,
) -> Result<Vec<AppliedSummary>> {
    let mut installed_now: BTreeSet<String> = load_installed_packages()?.into_keys().collect();

    // Fetch, size-check, SHA-256 check, parse, and Ed25519-verify all planned
    // bundles before mutating either `/ext4/sdk` or `cairn-store`.
    let mut verified: Vec<VerifiedPlanBundle<'_>> = Vec::with_capacity(plan.len());
    for item in plan {
        let entry = &item.candidate.entry;
        let repo = &item.candidate.repo;

        let raw = fetch_from_repo(repo, &entry.file, insecure, cmd_label)?;
        if raw.len() as u64 != entry.size {
            return Err(Error::exit_with(
                1,
                format!(
                    "size mismatch for '{}' from repo '{}' (expected {} bytes, got {})",
                    entry.file,
                    repo.name,
                    entry.size,
                    raw.len()
                ),
            ));
        }

        let file_digest = sha256(&raw);
        if !ct_eq(&file_digest, &entry.sha256) {
            return Err(Error::exit_with(
                1,
                format!(
                    "SHA-256 mismatch for '{}' from repo '{}' against signed index",
                    entry.file, repo.name
                ),
            ));
        }

        let bundle = StoneBundle::parse(&raw).map_err(|msg| {
            Error::exit_with(1, format!("invalid STN1 bundle '{}': {msg}", entry.file))
        })?;

        if bundle.manifest.name != entry.pkg || bundle.manifest.version != entry.version {
            return Err(Error::exit_with(
                1,
                format!(
                    "bundle manifest ({} v{}) disagrees with signed index ({} v{})",
                    bundle.manifest.name, bundle.manifest.version, entry.pkg, entry.version
                ),
            ));
        }

        validate_ident("package name", &bundle.manifest.name)?;
        validate_ident("version", &bundle.manifest.version)?;

        let allowed_pubkeys = allowed_pubkeys_for_repo(repo, trusted, cmd_label)?;
        if let Err(msg) = bundle.verify(&allowed_pubkeys) {
            return Err(Error::exit_with(
                1,
                format!(
                    "cryptographic verification FAILED for '{}' v{}: {msg}",
                    entry.pkg, entry.version
                ),
            ));
        }

        for dep in &bundle.manifest.depends {
            if !installed_now.contains(dep) && find_store_obj(dep)?.is_none() {
                return Err(Error::exit_with(
                    1,
                    format!(
                        "unsatisfied dependency '{dep}' declared in bundle '{}' v{}",
                        bundle.manifest.name, bundle.manifest.version
                    ),
                ));
            }
        }

        let signer_label =
            find_trusted_key_name(trusted, &bundle.publisher_pubkey).unwrap_or("trusted");
        installed_now.insert(bundle.manifest.name.clone());
        verified.push(VerifiedPlanBundle {
            item,
            raw,
            signer_label: String::from(signer_label),
        });
    }

    // Commit all verified bundles, rolling back any `/ext4/sdk` filesystem mutations
    // if any commit step fails (the caller rolls back the `cairn-store` CoW snapshot).
    let mut sdk_journal = SdkFsJournal::new();
    let mut summaries = Vec::with_capacity(verified.len());
    let commit_res: Result<()> = (|| {
        for vb in &verified {
            let bundle = StoneBundle::parse(&vb.raw).map_err(|msg| {
                Error::exit_with(
                    1,
                    format!("invalid STN1 bundle '{}': {msg}", vb.item.candidate.entry.file),
                )
            })?;
            let pkg_name = &bundle.manifest.name;
            let blob_obj = blob_obj_name(pkg_name, &bundle.manifest.version);
            let meta_obj = meta_obj_name(pkg_name);
            let digest_hex = hex_encode(&bundle.sha256_digest);
            let pubkey_hex = hex_encode(&bundle.publisher_pubkey);

            let installed_bin_sha256 = install_verified_bundle(
                &vb.raw,
                &bundle,
                &blob_obj,
                pkg_name,
                &meta_obj,
                &digest_hex,
                &pubkey_hex,
                seal_active,
                &mut sdk_journal,
            )?;

            let pending_attestation = installed_bin_sha256.and_then(|bin_sha| {
                extra_caps_needing_attestation(&bundle.manifest)
                    .map(|caps_spec| (caps_spec, bin_sha))
            });

            summaries.push(AppliedSummary {
                pkg: pkg_name.clone(),
                previous_version: vb.item.previous_version.clone(),
                is_rebuild: vb.item.is_rebuild,
                version: bundle.manifest.version.clone(),
                layer: String::from(bundle.layer_str()),
                payload_size: bundle.payload.len() as u64,
                signer_label: vb.signer_label.clone(),
                pending_attestation,
            });
        }
        Ok(())
    })();

    if let Err(err) = commit_res {
        sdk_journal.rollback();
        return Err(err);
    }

    Ok(summaries)
}

#[forbid(unsafe_code)]
fn execute_atomic_plan(
    cmd_label: &str,
    snap_base: &str,
    plan: &[PlannedInstall],
    trusted: &[TrustedKey],
    seal_active: bool,
    insecure: bool,
) -> Result<()> {
    let snap_label = create_unique_snapshot(snap_base).map_err(|e| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}{cmd_label}:{RESET} failed to create CoW snapshot '{snap_base}' ({e})"),
        )
    })?;

    match apply_planned_installs(plan, trusted, seal_active, insecure, cmd_label) {
        Ok(summaries) => {
            println!(
                "{BOLD_GREEN}{cmd_label}:{RESET} committed {} package(s) atomically (snapshot: '{BOLD_CYAN}{snap_label}{RESET}')",
                summaries.len()
            );
            for s in &summaries {
                let ver_change = match &s.previous_version {
                    Some(_) if s.is_rebuild => {
                        format!("{BOLD_GREEN}v{}{RESET} {YELLOW}(rebuilt){RESET}", s.version)
                    }
                    Some(old) => format!("v{old} -> {BOLD_GREEN}v{}{RESET}", s.version),
                    None => format!("{BOLD_GREEN}v{}{RESET}", s.version),
                };
                println!(
                    "  {BOLD_CYAN}{:<16}{RESET} {} ({}, {}, Ed25519 OK via '{}')",
                    s.pkg,
                    ver_change,
                    s.layer,
                    format_human_size(s.payload_size),
                    s.signer_label
                );
                if let Some((caps_spec, bin_sha256)) = &s.pending_attestation {
                    submit_sak_attestation_request(&s.pkg, caps_spec, bin_sha256);
                }
            }
            Ok(())
        }
        Err(err) => {
            let rb_note = match store::rollback(&snap_label) {
                Ok(()) => format!("atomically rolled back cairn-store to '{snap_label}'"),
                Err(rb_err) => format!("rollback to '{snap_label}' failed ({rb_err})"),
            };
            Err(Error::exit_with(
                1,
                format!("{BOLD_RED}{cmd_label}:{RESET} transaction failed ({err}); {rb_note}"),
            ))
        }
    }
}

#[forbid(unsafe_code)]
fn install_from_repo(
    pkg_name: &str,
    assume_yes: bool,
    seal_active: bool,
    insecure: bool,
    no_build: bool,
    reinstall: bool,
) -> Result<()> {
    validate_ident("package name", pkg_name)?;

    let trusted = load_trusted_keys()?;
    if trusted.is_empty() {
        return Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone install:{RESET} no trusted keys in cairn-store; run 'stone key import <name> <64-hex-pub>' or 'stone keygen'"
            ),
        ));
    }

    let loaded = load_verified_cached_indexes(&trusted)?;
    if loaded.is_empty() {
        return Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone install:{RESET} '{pkg_name}' is not a local bundle and no verified repo indexes are cached (run 'stone repo add ...' and 'stone update')"
            ),
        ));
    }

    let candidates = best_candidates(&loaded, current_arch());

    // Source package (`-src`) build and install workflow.
    if let Some(cand) = candidates.get(pkg_name)
        && cand.entry.kind == "src"
    {
        return install_src_from_candidate(
            cand,
            &trusted,
            &candidates,
            assume_yes,
            seal_active,
            insecure,
            no_build,
        );
    }

    let installed = load_installed_packages()?;

    let plan =
        resolve_install_plan(&[pkg_name], &candidates, &installed, reinstall).map_err(|msg| {
            Error::exit_with(1, format!("{BOLD_RED}stone install:{RESET} {msg}"))
        })?;

    if plan.is_empty() {
        let cur = installed
            .get(pkg_name)
            .map(|p| p.version.as_str())
            .unwrap_or("unknown");
        println!(
            "{BOLD_GREEN}stone install:{RESET} '{BOLD_CYAN}{pkg_name}{RESET}' v{cur} is already up to date (use --reinstall to force)"
        );
        return Ok(());
    }

    let total_bytes: u64 = plan.iter().map(|p| p.candidate.entry.size).sum();
    println!(
        "{BOLD_WHITE}Install plan ({} package(s), {}):{RESET}",
        plan.len(),
        format_human_size(total_bytes)
    );
    for (idx, item) in plan.iter().enumerate() {
        let role = if item.is_dependency { "dep" } else { "req" };
        let ver_str = match &item.previous_version {
            Some(_) if item.is_rebuild => format!("v{} (rebuilt)", item.candidate.entry.version),
            Some(old) => format!("v{old} -> v{}", item.candidate.entry.version),
            None => format!("v{}", item.candidate.entry.version),
        };
        println!(
            "  {}. {BOLD_CYAN}{:<16}{RESET} {:<18} {:>7}  [{role}] from {}",
            idx + 1,
            item.candidate.entry.pkg,
            ver_str,
            format_human_size(item.candidate.entry.size),
            item.candidate.repo.name
        );
    }

    if !confirm_proceed("Proceed with install?", assume_yes)? {
        println!("{YELLOW}stone install:{RESET} aborted");
        return Ok(());
    }

    let snap_base = format!("pre-stone-{pkg_name}");
    execute_atomic_plan(
        "stone install",
        &snap_base,
        &plan,
        &trusted,
        seal_active,
        insecure,
    )
}

#[forbid(unsafe_code)]
fn install_src_from_candidate(
    cand: &repo::RepoCandidate,
    trusted: &[TrustedKey],
    candidates: &BTreeMap<String, repo::RepoCandidate>,
    assume_yes: bool,
    seal_active: bool,
    insecure: bool,
    no_build: bool,
) -> Result<()> {
    let entry = &cand.entry;
    let repo = &cand.repo;
    let trusted_pubkeys: Vec<[u8; 32]> = trusted.iter().map(|k| k.pubkey).collect();

    println!(
        "{BOLD_CYAN}stone:{RESET} fetching source package {BOLD_WHITE}{}{RESET} v{} ({}) from '{}'...",
        entry.pkg,
        entry.version,
        format_human_size(entry.size),
        repo.name
    );

    let raw = fetch_from_repo(repo, &entry.file, insecure, "stone install")?;
    if raw.len() as u64 != entry.size {
        return Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone install:{RESET} size mismatch for '{}' (expected {}, got {})",
                entry.file,
                entry.size,
                raw.len()
            ),
        ));
    }
    let file_digest = sha256(&raw);
    if !ct_eq(&file_digest, &entry.sha256) {
        return Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone install:{RESET} SHA-256 mismatch for '{}' against signed index",
                entry.file
            ),
        ));
    }

    let bundle = StoneBundle::parse(&raw).map_err(|msg| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}stone install:{RESET} invalid STN1 bundle '{}': {msg}", entry.file),
        )
    })?;
    if bundle.manifest.name != entry.pkg || bundle.manifest.version != entry.version {
        return Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone install:{RESET} bundle manifest ({} v{}) disagrees with signed index ({} v{})",
                bundle.manifest.name, bundle.manifest.version, entry.pkg, entry.version
            ),
        ));
    }
    if bundle.manifest.kind != PackageKind::Src {
        return Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone install:{RESET} expected source package (kind=src) for '{}', got kind={}",
                entry.pkg,
                bundle.manifest.kind.as_str()
            ),
        ));
    }
    validate_ident("package name", &bundle.manifest.name)?;
    validate_ident("version", &bundle.manifest.version)?;
    if let Err(msg) = bundle.verify(&trusted_pubkeys) {
        return Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone install:{RESET} cryptographic verification FAILED for '{}': {msg}",
                entry.pkg
            ),
        ));
    }

    let signer_label = find_trusted_key_name(trusted, &bundle.publisher_pubkey).unwrap_or("trusted");
    println!(
        "{BOLD_GREEN}stone:{RESET} verified {} v{} (Ed25519 OK via '{signer_label}')",
        bundle.manifest.name, bundle.manifest.version
    );

    handle_verified_src_bundle(
        &bundle,
        Some((trusted, candidates)),
        assume_yes,
        seal_active,
        insecure,
        no_build,
    )
}

#[forbid(unsafe_code)]
fn unpack_src_bundle(bundle: &StoneBundle<'_>) -> Result<String> {
    validate_ident("package name", &bundle.manifest.name)?;
    let entries = bundle.parse_entries().map_err(|msg| {
        Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone:{RESET} source bundle '{}' has invalid STM1 payload: {msg}",
                bundle.manifest.name
            ),
        )
    })?;

    let base_name = bundle
        .manifest
        .name
        .strip_suffix("-src")
        .filter(|s| !s.is_empty())
        .unwrap_or(&bundle.manifest.name);
    validate_ident("source directory name", base_name)?;
    let work_dir = format!("{SRC_WORK_ROOT}/{base_name}");
    ensure_dir_all(&work_dir)?;

    for entry in &entries {
        let dest = format!("{work_dir}/{}", entry.name);
        if let Some((parent, _)) = dest.rsplit_once('/') {
            ensure_dir_all(parent)?;
        }
        fs::write(&dest, entry.data).map_err(|e| {
            Error::exit_with(
                1,
                format!("{BOLD_RED}stone:{RESET} failed to extract '{dest}' ({e})"),
            )
        })?;
    }

    println!(
        "{BOLD_GREEN}stone:{RESET} unpacked {} file(s) -> {BOLD_CYAN}{work_dir}{RESET}",
        entries.len()
    );
    Ok(work_dir)
}

#[forbid(unsafe_code)]
fn ensure_makedepends(
    makedepends: &[String],
    repo_ctx: Option<(&[TrustedKey], &BTreeMap<String, repo::RepoCandidate>)>,
    assume_yes: bool,
    seal_active: bool,
    insecure: bool,
) -> Result<()> {
    if makedepends.is_empty() {
        return Ok(());
    }
    let installed = load_installed_packages()?;
    let mut missing: Vec<String> = Vec::new();
    for dep in makedepends {
        if !installed.contains_key(dep) && find_store_obj(dep)?.is_none() {
            missing.push(dep.clone());
        }
    }
    if missing.is_empty() {
        return Ok(());
    }

    // Resolve and auto-install missing build dependencies from synced repos.
    let (owned_trusted, owned_cands);
    let (trusted, candidates) = match repo_ctx {
        Some((t, c)) => (t, c),
        None => {
            owned_trusted = load_trusted_keys().unwrap_or_default();
            let loaded = load_verified_cached_indexes(&owned_trusted)?;
            owned_cands = best_candidates(&loaded, current_arch());
            (&owned_trusted[..], &owned_cands)
        }
    };

    if candidates.is_empty() {
        return Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone build:{RESET} missing makedepends [{}] and no synced repos configured",
                missing.join(", ")
            ),
        ));
    }

    let plan = resolve_makedepends_plan(&missing, candidates, &installed).map_err(|msg| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}stone build:{RESET} failed to resolve makedepends: {msg}"),
        )
    })?;

    if plan.is_empty() {
        return Ok(());
    }

    let total_bytes: u64 = plan.iter().map(|p| p.candidate.entry.size).sum();
    println!(
        "{BOLD_WHITE}Installing {} build dependenc(y/ies) ({}):{RESET}",
        plan.len(),
        format_human_size(total_bytes)
    );
    for (idx, item) in plan.iter().enumerate() {
        println!(
            "  {}. {BOLD_CYAN}{:<16}{RESET} v{:<12} {:>7}  [makedep] from {}",
            idx + 1,
            item.candidate.entry.pkg,
            item.candidate.entry.version,
            format_human_size(item.candidate.entry.size),
            item.candidate.repo.name
        );
    }

    if !confirm_proceed("Install missing makedepends?", assume_yes)? {
        return Err(Error::exit_with(
            1,
            format!("{YELLOW}stone build:{RESET} aborted by user"),
        ));
    }

    execute_atomic_plan(
        "stone makedepends",
        "pre-stone-makedeps",
        &plan,
        trusted,
        seal_active,
        insecure,
    )
}

#[forbid(unsafe_code)]
fn handle_verified_src_bundle(
    bundle: &StoneBundle<'_>,
    repo_ctx: Option<(&[TrustedKey], &BTreeMap<String, repo::RepoCandidate>)>,
    assume_yes: bool,
    seal_active: bool,
    insecure: bool,
    no_build: bool,
) -> Result<()> {
    let work_dir = unpack_src_bundle(bundle)?;
    if no_build {
        println!("  next: run 'stone build {work_dir}' to compile and install");
        return Ok(());
    }

    // Collect makedepends from bundle manifest first, then merge STONEBUILD makedepends inside build_from_dir.
    if !bundle.manifest.makedepends.is_empty() {
        ensure_makedepends(
            &bundle.manifest.makedepends,
            repo_ctx,
            assume_yes,
            seal_active,
            insecure,
        )?;
    }

    build_from_dir(&work_dir, repo_ctx, assume_yes, seal_active, insecure)
}

#[forbid(unsafe_code)]
fn run_tcc_step(work_dir: &str, args: &[String], step_label: &str) -> Result<()> {
    let mut cmd = process::Command::new("tcc");
    if args.len() > TCC_MAX_DIRECT_ARGS {
        // TinyCC natively supports `@listfile` response files, bypassing Cairn's
        // 16-argument launch limit for multi-file links.
        let rsp_path = format!("{}/build/tcc.rsp", work_dir.trim_end_matches('/'));
        let mut rsp_body = String::new();
        for a in args {
            rsp_body.push_str(a);
            rsp_body.push('\n');
        }
        fs::write(&rsp_path, rsp_body.as_bytes()).map_err(|e| {
            Error::exit_with(
                1,
                format!("{BOLD_RED}stone build:{RESET} failed to write '{rsp_path}' ({e})"),
            )
        })?;
        cmd.arg(format!("@{rsp_path}"));
    } else {
        cmd.args(args);
    }

    let out = cmd.output().map_err(|e| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}stone build:{RESET} failed to spawn tcc ({step_label}): {e}"),
        )
    })?;
    if out.status != 0 {
        let stderr_text = String::from_utf8_lossy(&out.stdout);
        if !stderr_text.trim().is_empty() {
            println!("{stderr_text}");
        }
        return Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone build:{RESET} tcc failed during {step_label} (exit status {})",
                out.status
            ),
        ));
    }
    Ok(())
}

#[forbid(unsafe_code)]
fn build_from_dir(
    dir: &str,
    repo_ctx: Option<(&[TrustedKey], &BTreeMap<String, repo::RepoCandidate>)>,
    assume_yes: bool,
    seal_active: bool,
    insecure: bool,
) -> Result<()> {
    let work_dir = dir.trim_end_matches('/');
    let sb_path = format!("{work_dir}/STONEBUILD");
    let raw_sb = fs::read_to_string(&sb_path).map_err(|e| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}stone build:{RESET} failed to read '{sb_path}' ({e})"),
        )
    })?;

    let sb = StoneBuild::parse(&raw_sb).map_err(|msg| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}stone build:{RESET} invalid '{sb_path}': {msg}"),
        )
    })?;
    validate_ident("package name", &sb.pkgname)?;
    validate_ident("version", &sb.pkgver)?;

    // Merge makedepends + depends and auto-install any missing build/runtime prerequisites.
    let mut all_deps = sb.makedepends.clone();
    for d in &sb.depends {
        if !all_deps.contains(d) {
            all_deps.push(d.clone());
        }
    }
    ensure_makedepends(&all_deps, repo_ctx, assume_yes, seal_active, insecure)?;

    println!(
        "{BOLD_CYAN}stone build:{RESET} building {BOLD_WHITE}{}{RESET} v{} in {work_dir}...",
        sb.pkgname, sb.pkgver
    );

    let out_elf = if let Some(ref custom_cmd) = sb.build_cmd {
        let parts = split_shell_words(custom_cmd);
        let Some(prog) = parts.first() else {
            return Err(Error::exit_with(
                1,
                format!("{BOLD_RED}stone build:{RESET} empty build_cmd in '{sb_path}'"),
            ));
        };
        ensure_dir_all(&format!("{work_dir}/build"))?;
        let mut cmd = process::Command::new(prog);
        cmd.args(&parts[1..]);
        let out = cmd.output().map_err(|e| {
            Error::exit_with(
                1,
                format!("{BOLD_RED}stone build:{RESET} failed to spawn '{prog}': {e}"),
            )
        })?;
        if out.status != 0 {
            let text = String::from_utf8_lossy(&out.stdout);
            if !text.trim().is_empty() {
                println!("{text}");
            }
            return Err(Error::exit_with(
                1,
                format!(
                    "{BOLD_RED}stone build:{RESET} build_cmd '{prog}' failed (status {})",
                    out.status
                ),
            ));
        }
        if sb.bin_output.starts_with('/') {
            sb.bin_output.clone()
        } else {
            format!("{work_dir}/{}", sb.bin_output)
        }
    } else {
        let plan = sb
            .resolve_build_plan(work_dir, SDK_INSTALL_ROOT)
            .map_err(|msg| {
                Error::exit_with(1, format!("{BOLD_RED}stone build:{RESET} {msg}"))
            })?;
        ensure_dir_all(&plan.obj_dir)?;
        let total = plan.compile_steps.len();
        for (idx, step) in plan.compile_steps.iter().enumerate() {
            println!(
                "  {DIM_GRAY}[{}/{}]{RESET} cc {}",
                idx + 1,
                total,
                step.src_path
            );
            run_tcc_step(work_dir, &step.args, &step.src_path)?;
        }
        println!("  {BOLD_CYAN}[link]{RESET} {}", plan.out_elf);
        run_tcc_step(work_dir, &plan.link_args, "link")?;
        plan.out_elf
    };

    let elf_bytes = read_fs_streaming(&out_elf).map_err(|e| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}stone build:{RESET} failed to read built ELF '{out_elf}' ({e})"),
        )
    })?;
    let detected_layer = cairn_abi_layer(&elf_bytes).as_str();
    let elf_digest_hex = hex_encode(&sha256(&elf_bytes));

    let snap_label = create_unique_snapshot(&format!("pre-stone-build-{}", sb.pkgname)).map_err(|e| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}stone build:{RESET} failed to create pre-install snapshot ({e})"),
        )
    })?;

    let install_res: Result<Vec<String>> = (|| {
        let bin_obj = &sb.bin_name;
        let bin_existed = find_store_obj(bin_obj)?.is_some();
        store::put(bin_obj, &elf_bytes)?;
        set_tags(
            bin_obj,
            &[
                ("owner", "stone"),
                ("kind", "bin"),
                ("pkg", &sb.pkgname),
                ("version", &sb.pkgver),
                ("layer", detected_layer),
                ("sha256", &elf_digest_hex),
                ("source", "stonebuild"),
            ],
            bin_existed,
        )?;
        apply_custom_tags(bin_obj, &sb.tags)?;
        if seal_active {
            store::seal(bin_obj)?;
        }

        let mut installed_assets = Vec::new();
        for asset in &sb.assets {
            let asset_src = if asset.src.starts_with('/') {
                asset.src.clone()
            } else {
                format!("{work_dir}/{}", asset.src)
            };
            if !fs::exists(&asset_src) {
                continue;
            }
            let asset_bytes = read_fs_streaming(&asset_src)?;
            let asset_existed = find_store_obj(&asset.dest)?.is_some();
            store::put(&asset.dest, &asset_bytes)?;
            set_tags(
                &asset.dest,
                &[
                    ("owner", "stone"),
                    ("kind", "data"),
                    ("role", "asset"),
                    ("pkg", &sb.pkgname),
                    ("version", &sb.pkgver),
                ],
                asset_existed,
            )?;
            apply_custom_tags(&asset.dest, &asset.tags)?;
            if seal_active {
                store::seal(&asset.dest)?;
            }
            installed_assets.push(asset.dest.clone());
        }
        Ok(installed_assets)
    })();

    match install_res {
        Ok(assets) => {
            println!(
                "{BOLD_GREEN}stone build:{RESET} installed {BOLD_WHITE}{}{RESET} v{} -> {} ({}, {}, snapshot: '{snap_label}')",
                sb.pkgname,
                sb.pkgver,
                sb.bin_name,
                detected_layer,
                format_human_size(elf_bytes.len() as u64)
            );
            if !assets.is_empty() {
                println!("  assets:    {}", assets.join(", "));
            }
            Ok(())
        }
        Err(err) => {
            let rb_note = match store::rollback(&snap_label) {
                Ok(()) => format!("atomically rolled back cairn-store to '{snap_label}'"),
                Err(rb_err) => format!("rollback to '{snap_label}' failed ({rb_err})"),
            };
            Err(Error::exit_with(
                1,
                format!("{BOLD_RED}stone build:{RESET} install failed ({err}); {rb_note}"),
            ))
        }
    }
}

#[forbid(unsafe_code)]
fn cmd_build(args: &[String]) -> Result<()> {
    let mut dir_arg: Option<&str> = None;
    let mut seal_active = false;
    let mut assume_yes = false;
    let mut insecure = false;

    for arg in args {
        match arg.as_str() {
            "--seal" => seal_active = true,
            "--no-seal" => seal_active = false,
            "--yes" | "-y" => assume_yes = true,
            "--insecure" | "-k" => insecure = true,
            other if other.starts_with('-') => {
                return Err(Error::exit_with(
                    1,
                    format!("{BOLD_RED}stone build:{RESET} unknown option '{other}'"),
                ));
            }
            other => {
                if dir_arg.is_some() {
                    return Err(Error::exit_with(
                        1,
                        "usage: stone build <dir> [--yes] [--seal] [--insecure]",
                    ));
                }
                dir_arg = Some(other);
            }
        }
    }

    let Some(dir) = dir_arg else {
        return Err(Error::exit_with(
            1,
            "usage: stone build <dir> [--yes] [--seal] [--insecure]",
        ));
    };

    build_from_dir(dir, None, assume_yes, seal_active, insecure)
}

#[forbid(unsafe_code)]
fn cmd_upgrade(args: &[String]) -> Result<()> {
    let mut target_pkg: Option<&str> = None;
    let mut assume_yes = false;
    let mut seal_active = false;
    let mut insecure = false;
    let mut reinstall = false;

    for arg in args {
        match arg.as_str() {
            "--yes" | "-y" => assume_yes = true,
            "--seal" => seal_active = true,
            "--no-seal" => seal_active = false,
            "--insecure" | "-k" => insecure = true,
            "--no-wait" => {}
            "--reinstall" | "--force" | "-f" => reinstall = true,
            other if other.starts_with('-') => {
                return Err(Error::exit_with(
                    1,
                    format!("{BOLD_RED}stone upgrade:{RESET} unknown option '{other}'"),
                ));
            }
            other => {
                if target_pkg.is_some() {
                    return Err(Error::exit_with(
                        1,
                        "usage: stone upgrade [pkg] [--yes] [--reinstall] [--seal] [--insecure]",
                    ));
                }
                target_pkg = Some(other);
            }
        }
    }

    let trusted = load_trusted_keys()?;
    if trusted.is_empty() {
        return Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone upgrade:{RESET} no trusted keys in cairn-store; run 'stone key import <name> <64-hex-pub>' or 'stone keygen'"
            ),
        ));
    }

    let loaded = load_verified_cached_indexes(&trusted)?;
    if loaded.is_empty() {
        return Err(Error::exit_with(
            1,
            format!(
                "{BOLD_RED}stone upgrade:{RESET} no synced verified repository indexes (run 'stone update')"
            ),
        ));
    }

    let installed = load_installed_packages()?;
    if installed.is_empty() {
        println!("{YELLOW}stone upgrade:{RESET} no installed stones to upgrade");
        return Ok(());
    }

    let candidates = best_candidates(&loaded, current_arch());
    let mut upgrade_roots: Vec<String> = Vec::new();

    if let Some(pkg) = target_pkg {
        validate_ident("package name", pkg)?;
        let Some(cur) = installed.get(pkg) else {
            return Err(Error::exit_with(
                1,
                format!("{BOLD_RED}stone upgrade:{RESET} package '{pkg}' is not installed"),
            ));
        };
        if let Some(cand) = candidates.get(pkg)
            && (reinstall || candidate_needs_upgrade(&cand.entry, cur))
        {
            upgrade_roots.push(String::from(pkg));
        } else {
            println!(
                "{BOLD_GREEN}stone upgrade:{RESET} '{BOLD_CYAN}{pkg}{RESET}' v{} is already up to date (use --reinstall to force)",
                cur.version
            );
            return Ok(());
        }
    } else {
        for (pkg, cur) in &installed {
            if let Some(cand) = candidates.get(pkg)
                && (reinstall || candidate_needs_upgrade(&cand.entry, cur))
            {
                upgrade_roots.push(pkg.clone());
            }
        }
    }

    if upgrade_roots.is_empty() {
        println!("{BOLD_GREEN}stone upgrade:{RESET} all installed stones are up to date");
        return Ok(());
    }

    let root_refs: Vec<&str> = upgrade_roots.iter().map(String::as_str).collect();
    let plan = resolve_install_plan(&root_refs, &candidates, &installed, reinstall).map_err(
        |msg| Error::exit_with(1, format!("{BOLD_RED}stone upgrade:{RESET} {msg}")),
    )?;

    if plan.is_empty() {
        println!("{BOLD_GREEN}stone upgrade:{RESET} all installed stones are up to date");
        return Ok(());
    }

    let total_bytes: u64 = plan.iter().map(|p| p.candidate.entry.size).sum();
    println!(
        "{BOLD_WHITE}Upgrade plan ({} package(s), {}):{RESET}",
        plan.len(),
        format_human_size(total_bytes)
    );
    for (idx, item) in plan.iter().enumerate() {
        let change = match &item.previous_version {
            Some(_) if item.is_rebuild => format!(
                "{BOLD_GREEN}v{}{RESET} {YELLOW}(rebuilt){RESET}",
                item.candidate.entry.version
            ),
            Some(old) => format!("v{old} -> {BOLD_GREEN}v{}{RESET}", item.candidate.entry.version),
            None => format!("{YELLOW}(new dep){RESET} v{}", item.candidate.entry.version),
        };
        println!(
            "  {}. {BOLD_CYAN}{:<16}{RESET} {} ({:>7}, repo: {})",
            idx + 1,
            item.candidate.entry.pkg,
            change,
            format_human_size(item.candidate.entry.size),
            item.candidate.repo.name
        );
    }

    if !confirm_proceed("Proceed with upgrade?", assume_yes)? {
        println!("{YELLOW}stone upgrade:{RESET} aborted");
        return Ok(());
    }

    execute_atomic_plan(
        "stone upgrade",
        "pre-stone-upgrade",
        &plan,
        &trusted,
        seal_active,
        insecure,
    )
}

#[forbid(unsafe_code)]
fn install_direct_bundle(
    bundle_name: &str,
    assume_yes: bool,
    seal_active: bool,
    insecure: bool,
    no_build: bool,
) -> Result<()> {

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

    if bundle.manifest.kind == PackageKind::Src {
        println!(
            "{BOLD_GREEN}stone add:{RESET} verified source bundle {BOLD_WHITE}{}{RESET} v{} (Ed25519 OK via '{signer_label}')",
            bundle.manifest.name, bundle.manifest.version
        );
        return handle_verified_src_bundle(
            &bundle,
            None,
            assume_yes,
            seal_active,
            insecure,
            no_build,
        );
    }

    let pkg_name = &bundle.manifest.name;

    // Check optional `depends=foo,bar` prerequisites before taking snapshots or mutating store.
    if !bundle.manifest.depends.is_empty() {
        let mut missing: Vec<&str> = Vec::new();
        for dep in &bundle.manifest.depends {
            if find_store_obj(dep)?.is_none() {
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
    let bin_obj = pkg_name;
    let meta_obj = meta_obj_name(pkg_name);
    let digest_hex = hex_encode(&bundle.sha256_digest);
    let pubkey_hex = hex_encode(&bundle.publisher_pubkey);

    let snap_label = create_unique_snapshot(&format!("pre-stone-{pkg_name}")).map_err(|e| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}stone add:{RESET} failed to create pre-install snapshot ({e})"),
        )
    })?;

    let mut sdk_journal = SdkFsJournal::new();
    let installed_bin_sha256 = match install_verified_bundle(
        &raw,
        &bundle,
        &blob_obj,
        bin_obj,
        &meta_obj,
        &digest_hex,
        &pubkey_hex,
        seal_active,
        &mut sdk_journal,
    ) {
        Ok(sha) => sha,
        Err(err) => {
            sdk_journal.rollback();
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
    };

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
    if let Some(bin_sha256) = installed_bin_sha256
        && let Some(caps_spec) = extra_caps_needing_attestation(&bundle.manifest)
    {
        submit_sak_attestation_request(bin_obj, &caps_spec, &bin_sha256);
    }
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

    let mut objs = if show_all {
        store::query(Some("pkg"))?
    } else if show_bundles {
        store::query(Some("role=bundle"))?
    } else {
        let mut combined = store::query(Some("kind=bin"))?;
        if let Ok(sdks) = store::query(Some("kind=sdk")) {
            combined.extend(sdks);
        }
        combined.retain(|obj| !is_versioned_blob(obj));
        combined
    };
    objs.sort_by(|a, b| a.name.cmp(&b.name));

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
            if let Ok(bundles) = store::query(Some("role=bundle"))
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
            tag_val(obj, "pkg").unwrap_or(obj.name.as_str())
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

/// Reconstruct an installed stone's signed bundle bytes from `<pkg>-meta` + payload
/// (preferring the immutable sealed `<pkg>@<version>` blob when present, and returning
/// the sealed blob object name alongside the reconstructed bytes).
#[forbid(unsafe_code)]
fn reconstruct_installed_bundle(pkg_name: &str) -> Option<(Vec<u8>, Option<String>)> {
    let meta_obj = meta_obj_name(pkg_name);
    let prefix = store::get(&meta_obj).ok()?;
    if prefix.len() >= STONE_HEADER_LEN
        && prefix[0..4] == STONE_MAGIC
        && (prefix[13] & STONE_FLAG_MULTI_OBJECT) != 0
    {
        return None;
    }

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
        (store::get(pkg_name).ok()?, None)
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

    // Case 2: Installed stone (`<name>` with `<name>-meta` receipt) or exact `cairn-store` object.
    if let Some(obj) = find_store_obj(query)? {
        if let Ok(raw) = store::get(query)
            && raw.starts_with(&STONE_MAGIC)
            && let Ok(bundle) = StoneBundle::parse(&raw)
        {
            print_bundle_info(&obj.name, Some(&obj), &bundle, &trusted);
            return Ok(());
        }
        if let Some((reconstructed, _)) = reconstruct_installed_bundle(query)
            && let Ok(bundle) = StoneBundle::parse(&reconstructed)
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
    println!("{BOLD_WHITE}Kind:{RESET}        {}", bundle.manifest.kind.as_str());
    println!("{BOLD_WHITE}Arch:{RESET}        {}", if bundle.manifest.arch.is_empty() { "-" } else { &bundle.manifest.arch });
    println!("{BOLD_WHITE}ABI Layer:{RESET}   {} {DIM_GRAY}(ELF probe: {detected}){RESET}", bundle.layer_str());
    println!("{BOLD_WHITE}Entry:{RESET}       {}", if bundle.manifest.entry.is_empty() { "-" } else { &bundle.manifest.entry });
    println!("{BOLD_WHITE}Caps:{RESET}        {}", if bundle.manifest.caps.is_empty() { "-" } else { &bundle.manifest.caps });
    if !bundle.manifest.depends.is_empty() {
        println!("{BOLD_WHITE}Depends:{RESET}     {}", bundle.manifest.depends.join(", "));
    }
    if !bundle.manifest.makedepends.is_empty() {
        println!("{BOLD_WHITE}Makedepends:{RESET} {}", bundle.manifest.makedepends.join(", "));
    }
    if !bundle.manifest.tags.is_empty() {
        let tag_list: Vec<String> = bundle
            .manifest
            .tags
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        println!("{BOLD_WHITE}Bundle Tags:{RESET} {}", tag_list.join(", "));
    }
    println!("{BOLD_WHITE}Description:{RESET} {}", if bundle.manifest.description.is_empty() { "-" } else { &bundle.manifest.description });
    println!("{BOLD_WHITE}Sealed:{RESET}      {sealed_str}");
    println!(
        "{BOLD_WHITE}Size:{RESET}        payload {} ({} bytes), manifest {} bytes",
        format_human_size(bundle.payload.len() as u64),
        bundle.payload.len(),
        bundle.manifest_len
    );
    if bundle.is_multi_object()
        && let Ok(entries) = bundle.parse_entries()
    {
        println!("{BOLD_WHITE}Objects:{RESET}     {} embedded entry(ies)", entries.len());
        for e in entries.iter().take(16) {
            println!(
                "  - [{}] {} ({})",
                e.kind.as_str(),
                e.name,
                format_human_size(e.data.len() as u64)
            );
        }
        if entries.len() > 16 {
            println!("  {DIM_GRAY}... (+{} more){RESET}", entries.len() - 16);
        }
    }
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

    // Check installed multi-object / SDK metadata receipt using the signed bundle header flag
    // (`STONE_FLAG_MULTI_OBJECT`), never trusting the unsealed `multi=1` tag alone.
    if !target.starts_with('/') {
        let meta_name = meta_obj_name(target);
        if let Ok(Some(meta_info)) = find_store_obj(&meta_name)
            && let Ok(meta_bytes) = store::get(&meta_name)
            && meta_bytes.len() >= STONE_HEADER_LEN
            && meta_bytes[0..4] == STONE_MAGIC
            && (meta_bytes[13] & STONE_FLAG_MULTI_OBJECT) != 0
        {
            let mut io_err: Option<Error> = None;
            let receipt = StoneMetaReceipt::parse_and_verify_with(
                &meta_bytes,
                &trusted_pubkeys,
                |manifest, entry, is_primary_bin| match manifest.kind {
                    PackageKind::Sdk => {
                        let path = format!("{SDK_INSTALL_ROOT}/{}", entry.name);
                        read_fs_streaming(&path).map_err(|e| {
                            io_err = Some(Error::exit_with(
                                1,
                                format!(
                                    "{BOLD_RED}stone verify:{RESET} missing or unreadable SDK file '{path}' for '{target}' ({e})"
                                ),
                            ));
                        })
                    }
                    PackageKind::Bin => {
                        let obj_name = if is_primary_bin {
                            target
                        } else {
                            entry.name.as_str()
                        };
                        store::get(obj_name).map_err(|e| {
                            io_err = Some(Error::exit_with(
                                1,
                                format!(
                                    "{BOLD_RED}stone verify:{RESET} missing or unreadable installed object '{obj_name}' for '{target}' ({e})"
                                ),
                            ));
                        })
                    }
                    PackageKind::Src => {
                        io_err = Some(Error::exit_with(
                            1,
                            format!(
                                "{BOLD_RED}stone verify:{RESET} unexpected source package receipt for installed stone '{target}'"
                            ),
                        ));
                        Err(())
                    }
                },
            );

            let receipt = match receipt {
                Ok(r) => r,
                Err(msg) => {
                    if let Some(err) = io_err {
                        return Err(err);
                    }
                    return Err(Error::exit_with(
                        1,
                        format!(
                            "{BOLD_RED}stone verify:{RESET} FAIL for installed stone '{target}': {msg}"
                        ),
                    ));
                }
            };

            let target_matches_manifest = receipt.manifest.name == target
                || (receipt.manifest.kind == PackageKind::Bin && receipt.manifest.entry == target);
            if !target_matches_manifest {
                return Err(Error::exit_with(
                    1,
                    format!(
                        "{BOLD_RED}stone verify:{RESET} receipt manifest package '{}' does not match target '{target}'",
                        receipt.manifest.name
                    ),
                ));
            }

            let mut verified_blob_label: Option<String> = None;
            match receipt.manifest.kind {
                PackageKind::Bin => {
                    let expected_blob = tag_val(&meta_info, "blob")
                        .map(String::from)
                        .unwrap_or_else(|| blob_obj_name(target, &receipt.manifest.version));
                    let Some(blob_info) = find_store_obj(&expected_blob)? else {
                        return Err(Error::exit_with(
                            1,
                            format!(
                                "{BOLD_RED}stone verify:{RESET} missing sealed content blob '{expected_blob}' for '{target}'"
                            ),
                        ));
                    };
                    if !blob_info.sealed {
                        return Err(Error::exit_with(
                            1,
                            format!(
                                "{BOLD_RED}stone verify:{RESET} content blob '{expected_blob}' is NOT sealed immutable"
                            ),
                        ));
                    }
                    let blob_bytes = store::get(&expected_blob)?;
                    let active_bytes = store::get(target)?;
                    if !ct_eq(&sha256(&blob_bytes), &sha256(&active_bytes)) {
                        return Err(Error::exit_with(
                            1,
                            format!(
                                "{BOLD_RED}stone verify:{RESET} active binary '{target}' diverges from sealed blob '{expected_blob}'"
                            ),
                        ));
                    }
                    verified_blob_label = Some(expected_blob);
                }
                PackageKind::Sdk => {
                    if find_store_obj(target)?.is_none() {
                        return Err(Error::exit_with(
                            1,
                            format!(
                                "{BOLD_RED}stone verify:{RESET} missing SDK package record '{target}' in cairn-store"
                            ),
                        ));
                    }
                }
                PackageKind::Src => {
                    return Err(Error::exit_with(
                        1,
                        format!(
                            "{BOLD_RED}stone verify:{RESET} unexpected source package receipt for installed stone '{target}'"
                        ),
                    ));
                }
            }

            let pub_hex = hex_encode(&receipt.publisher_pubkey);
            let dig_hex = hex_encode(&receipt.sha256_digest);
            let key_name =
                find_trusted_key_name(&trusted, &receipt.publisher_pubkey).unwrap_or("trusted");
            println!(
                "{BOLD_GREEN}stone verify: OK{RESET} — installed multi-object stone '{target}' ({} v{}, {}, {})",
                receipt.manifest.name,
                receipt.manifest.version,
                receipt.manifest.kind.as_str(),
                receipt.layer_str()
            );
            if let Some(blob_name) = verified_blob_label {
                println!("  blob:      {BOLD_GREEN}OK{RESET} ({blob_name}, sealed)");
            }
            println!(
                "  entries:   {BOLD_GREEN}OK{RESET} ({} verified)",
                receipt.entries.len()
            );
            println!("  sha256:    {BOLD_GREEN}OK{RESET} ({dig_hex})");
            println!("  ed25519:   {BOLD_GREEN}OK{RESET} (valid RFC 8032 signature)");
            println!("  trust:     {BOLD_GREEN}OK{RESET} (trusted key '{key_name}', {pub_hex})");
            return Ok(());
        }
    }

    let (source_desc, bundle_bytes, installed_pkg_and_blob) = if target.starts_with('/') {
        let bytes = read_fs_streaming(target).map_err(|e| {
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
    } else if let Some((reconstructed, blob_opt)) = reconstruct_installed_bundle(target) {
        (
            format!("installed stone '{target}'"),
            reconstructed,
            Some((String::from(target), blob_opt)),
        )
    } else {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}stone verify:{RESET} '{target}' not found or missing signed metadata receipt"),
        ));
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

    // For installed packages, verify the active `<pkg>` binary matches the sealed content blob
    // (`<pkg>@<version>`) and that the blob is sealed immutable.
    let mut verified_blob_label: Option<String> = None;
    if let Some((ref pkg_name, ref blob_opt)) = installed_pkg_and_blob {
        let expected_blob = blob_opt
            .clone()
            .unwrap_or_else(|| blob_obj_name(pkg_name, &bundle.manifest.version));
        let Some(blob_info) = find_store_obj(&expected_blob)? else {
            return Err(Error::exit_with(
                1,
                format!(
                    "{BOLD_RED}stone verify:{RESET} missing sealed content blob '{expected_blob}' for '{pkg_name}'"
                ),
            ));
        };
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
        let active_bin = store::get(pkg_name).map_err(|e| {
            Error::exit_with(
                1,
                format!("{BOLD_RED}stone verify:{RESET} active binary '{pkg_name}' missing ({e})"),
            )
        })?;
        let active_hash = sha256(&active_bin);
        if !ct_eq(&active_hash, &blob_hash) {
            return Err(Error::exit_with(
                1,
                format!(
                    "{BOLD_RED}stone verify:{RESET} active binary '{pkg_name}' diverges from sealed blob '{expected_blob}'"
                ),
            ));
        }
        verified_blob_label = Some(expected_blob);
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

    let pkg_tagged = store::query(Some(&format!("pkg={name}"))).unwrap_or_default();
    let primary_obj = find_store_obj(name)?;

    if primary_obj.is_none() && pkg_tagged.is_empty() {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}stone rm:{RESET} '{name}' not found in cairn-store"),
        ));
    }

    if let Some(ref obj) = primary_obj
        && obj.sealed
    {
        return Err(Error::exit_with(
            1,
            format!(
                "{YELLOW}stone rm:{RESET} '{}' is sealed immutable in cairn-store and cannot be deleted directly; use 'stone rollback pre-stone-{name}' (or 'stone snapshots') to revert",
                obj.name
            ),
        ));
    }

    // If removing an installed SDK package, collect its unpacked /ext4/sdk file paths before deleting.
    let mut sdk_files_to_remove: Vec<String> = Vec::new();
    if let Some(ref obj) = primary_obj
        && tag_val(obj, "kind") == Some("sdk")
        && let Ok(list_text) = store::get_string(&obj.name)
    {
        for line in list_text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with(SDK_INSTALL_ROOT) {
                sdk_files_to_remove.push(String::from(trimmed));
            }
        }
    }

    let snap_label = create_unique_snapshot(&format!("pre-stone-rm-{name}")).map_err(|e| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}stone rm:{RESET} failed to create pre-removal snapshot ({e})"),
        )
    })?;

    // Collect all unsealed store objects belonging to `pkg=<name>` (binary, bundled assets,
    // metadata receipt `<name>-meta`, etc.). Sealed versioned blobs `<name>@<ver>` are skipped.
    let mut to_delete: Vec<String> = Vec::new();
    if let Some(ref obj) = primary_obj
        && !obj.sealed
    {
        to_delete.push(obj.name.clone());
    }
    for obj in &pkg_tagged {
        if obj.sealed || tag_val(obj, "kind") == Some("blob") {
            continue;
        }
        if !to_delete.iter().any(|n| n == &obj.name) {
            to_delete.push(obj.name.clone());
        }
    }
    let meta_name = meta_obj_name(name);
    if let Ok(Some(meta)) = find_store_obj(&meta_name)
        && !meta.sealed
        && !to_delete.iter().any(|n| n == &meta_name)
    {
        to_delete.push(meta_name);
    }

    let mut removed: Vec<String> = Vec::new();
    for obj_name in &to_delete {
        if let Err(err) = store::delete(obj_name) {
            if err.errno() == Some(errno::ERR_PERM) {
                continue;
            }
            let _ = store::rollback(&snap_label);
            return Err(Error::exit_with(
                1,
                format!(
                    "{BOLD_RED}stone rm:{RESET} failed to delete '{obj_name}' ({err}); rolled back to '{snap_label}'"
                ),
            ));
        }
        removed.push(obj_name.clone());
    }

    for sdk_file in &sdk_files_to_remove {
        let _ = fs::remove(sdk_file);
    }

    println!(
        "{BOLD_GREEN}stone rm:{RESET} removed {} object(s) [{}] (pre-removal snapshot: '{snap_label}')",
        removed.len(),
        removed.join(", ")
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

#[cfg(test)]
mod tests {
    use super::*;
    use bundle::{OwnedMultiEntry, encode_multi_payload};
    use cairn::mock::{MockHost, with_mock_runtime};

    fn seed_trusted_key(seed: &[u8; 32]) {
        let pk = ed25519_public_key(seed);
        let pub_obj = key_pub_obj_name("repo");
        store::put(&pub_obj, &pk).unwrap();
        set_tags(
            &pub_obj,
            &[
                ("owner", "stone"),
                ("kind", "key"),
                ("role", "stone-pub"),
                ("key", "repo"),
            ],
            false,
        )
        .unwrap();
    }

    #[test]
    fn mock_multi_object_doom_install_verify_and_rm() {
        let seed = [0x55u8; 32];
        let manifest = StoneManifest {
            name: String::from("doom"),
            version: String::from("1.10"),
            arch: String::from("aarch64"),
            layer: String::from("native"),
            caps: String::from("stdio,fs,store,gui,audio"),
            description: String::from("Official id Software DOOM (1993)"),
            entry: String::from("doom"),
            depends: Vec::new(),
            kind: PackageKind::Bin,
            makedepends: Vec::new(),
            tags: vec![
                (String::from("ui"), String::from("gui")),
                (String::from("label"), String::from("DOOM")),
                (
                    String::from("desc"),
                    String::from("Official id Software DOOM (1993)"),
                ),
                (String::from("icon"), String::from("doom")),
                (String::from("audio"), String::from("play")),
            ],
        };
        let payload = encode_multi_payload(&[
            OwnedMultiEntry {
                kind: MultiEntryKind::Bin,
                name: String::from("doom"),
                tags: Vec::new(),
                data: b"\x7fELF-doom-bin".to_vec(),
            },
            OwnedMultiEntry {
                kind: MultiEntryKind::Asset,
                name: String::from("DOOM.wad"),
                tags: vec![(String::from("app"), String::from("doom"))],
                data: b"IWAD-mock-wad".to_vec(),
            },
        ])
        .unwrap();
        let raw = StoneBundle::pack(&manifest, 0, STONE_FLAG_MULTI_OBJECT, &payload, &seed).unwrap();

        let host = MockHost::new().with_file("/host/doom.stone", &raw);
        let (_, res) = with_mock_runtime(host, || -> Result<()> {
            seed_trusted_key(&seed);

            install_direct_bundle("/host/doom.stone", true, false, false, false)?;

            let doom_obj = find_store_obj("doom")?.expect("doom installed");
            assert_eq!(tag_val(&doom_obj, "ui"), Some("gui"));
            assert_eq!(tag_val(&doom_obj, "label"), Some("DOOM"));
            assert_eq!(tag_val(&doom_obj, "icon"), Some("doom"));
            assert_eq!(tag_val(&doom_obj, "audio"), Some("play"));
            assert_eq!(tag_val(&doom_obj, "pkg"), Some("doom"));
            assert_eq!(store::get("doom")?, b"\x7fELF-doom-bin");

            let wad_obj = find_store_obj("DOOM.wad")?.expect("DOOM.wad installed");
            assert_eq!(tag_val(&wad_obj, "pkg"), Some("doom"));
            assert_eq!(tag_val(&wad_obj, "app"), Some("doom"));
            assert_eq!(store::get("DOOM.wad")?, b"IWAD-mock-wad");

            cmd_verify(&[String::from("doom")])?;

            // Tampering a bundled asset must be caught by `stone verify`.
            store::put("DOOM.wad", b"IWAD-tampered")?;
            assert!(cmd_verify(&[String::from("doom")]).is_err());
            store::put("DOOM.wad", b"IWAD-mock-wad")?;
            cmd_verify(&[String::from("doom")])?;

            // Tampering the unsealed `blob` tag on the metadata receipt to a nonexistent blob must fail closed.
            let _ = store::tag("doom-meta", "blob", None);
            store::tag("doom-meta", "blob", Some("missing-blob"))?;
            assert!(cmd_verify(&[String::from("doom")]).is_err());
            let _ = store::tag("doom-meta", "blob", None);
            store::tag("doom-meta", "blob", Some("doom@1.10"))?;
            cmd_verify(&[String::from("doom")])?;

            // Removing a multi-object package must remove its binary, assets, and metadata receipt.
            cmd_rm(&[String::from("doom")])?;
            assert!(find_store_obj("doom")?.is_none());
            assert!(find_store_obj("DOOM.wad")?.is_none());
            assert!(find_store_obj("doom-meta")?.is_none());
            Ok(())
        });
        res.expect("multi-object doom lifecycle");
    }

    #[test]
    fn mock_sdk_install_and_src_no_build_unpack() {
        let seed = [0x77u8; 32];

        let sdk_manifest = StoneManifest {
            name: String::from("cairn-sdk"),
            version: String::from("0.1.0"),
            arch: String::from("aarch64"),
            layer: String::from("native"),
            caps: String::from("fs,store"),
            description: String::from("Cairn C SDK"),
            entry: String::from("cairn-sdk"),
            depends: Vec::new(),
            kind: PackageKind::Sdk,
            makedepends: Vec::new(),
            tags: Vec::new(),
        };
        let sdk_payload = encode_multi_payload(&[
            OwnedMultiEntry {
                kind: MultiEntryKind::SdkFile,
                name: String::from("include/cairn_app.h"),
                tags: Vec::new(),
                data: b"/* cairn_app.h */\n".to_vec(),
            },
            OwnedMultiEntry {
                kind: MultiEntryKind::SdkFile,
                name: String::from("lib/libcairn_c_rt.a"),
                tags: Vec::new(),
                data: b"!<arch>\n".to_vec(),
            },
        ])
        .unwrap();
        let sdk_raw =
            StoneBundle::pack(&sdk_manifest, 0, STONE_FLAG_MULTI_OBJECT, &sdk_payload, &seed)
                .unwrap();

        let src_manifest = StoneManifest {
            name: String::from("hello-src"),
            version: String::from("0.1.0"),
            arch: String::from("aarch64"),
            layer: String::from("native"),
            caps: String::from("stdio,store"),
            description: String::from("Hello source package"),
            entry: String::from("hello-src"),
            depends: Vec::new(),
            kind: PackageKind::Src,
            makedepends: vec![String::from("tcc"), String::from("cairn-sdk")],
            tags: Vec::new(),
        };
        let src_payload = encode_multi_payload(&[
            OwnedMultiEntry {
                kind: MultiEntryKind::SrcFile,
                name: String::from("STONEBUILD"),
                tags: Vec::new(),
                data: include_bytes!("../../../ports/hello-src/STONEBUILD").to_vec(),
            },
            OwnedMultiEntry {
                kind: MultiEntryKind::SrcFile,
                name: String::from("main.c"),
                tags: Vec::new(),
                data: include_bytes!("../../../ports/hello-src/main.c").to_vec(),
            },
        ])
        .unwrap();
        let src_raw =
            StoneBundle::pack(&src_manifest, 0, STONE_FLAG_MULTI_OBJECT, &src_payload, &seed)
                .unwrap();

        let host = MockHost::new()
            .with_file("/host/cairn-sdk.stone", &sdk_raw)
            .with_file("/host/hello-src.stone", &src_raw);
        let (_, res) = with_mock_runtime(host, || -> Result<()> {
            seed_trusted_key(&seed);

            // Install cairn-sdk to /ext4/sdk
            install_direct_bundle("/host/cairn-sdk.stone", true, false, false, false)?;
            assert_eq!(
                fs::read("/ext4/sdk/include/cairn_app.h")?,
                b"/* cairn_app.h */\n"
            );
            assert_eq!(fs::read("/ext4/sdk/lib/libcairn_c_rt.a")?, b"!<arch>\n");
            let installed = load_installed_packages()?;
            assert_eq!(
                installed.get("cairn-sdk").map(|p| p.version.as_str()),
                Some("0.1.0")
            );
            assert!(installed.get("cairn-sdk").unwrap().has_meta);
            assert!(installed.get("cairn-sdk").unwrap().bundle_sha256.is_some());

            // `stone verify cairn-sdk` verifies every installed `/ext4/sdk` file against signed SHA-256.
            cmd_verify(&[String::from("cairn-sdk")])?;
            fs::write("/ext4/sdk/include/cairn_app.h", b"/* tampered! */\n")?;
            assert!(cmd_verify(&[String::from("cairn-sdk")]).is_err());
            fs::write("/ext4/sdk/include/cairn_app.h", b"/* cairn_app.h */\n")?;
            cmd_verify(&[String::from("cairn-sdk")])?;

            // Unpack hello-src with --no-build
            install_direct_bundle("/host/hello-src.stone", true, false, false, true)?;
            assert!(fs::exists("/ext4/src/hello/STONEBUILD"));
            assert!(fs::exists("/ext4/src/hello/main.c"));

            // Traversal package names must be rejected by unpack_src_bundle & validate_ident.
            assert!(validate_ident("package name", "..").is_err());
            assert!(validate_ident("package name", "..-src").is_err());
            assert!(validate_ident("package name", "../../ext4/sdk").is_err());
            Ok(())
        });
        res.expect("sdk install & src unpack");
    }

    #[test]
    fn mock_key_import_from_pub_file_and_store() {
        let seed = [0x33u8; 32];
        let pubkey = ed25519_public_key(&seed);
        let pub_hex = hex_encode(&pubkey);
        let file_contents = format!("  {pub_hex}\n");

        let host = MockHost::new()
            .with_file("/host/repo.pub", file_contents.as_bytes())
            .with_file("/host/bad.pub", b"not-a-valid-hex-key\n");

        let (_, res) = with_mock_runtime(host, || -> Result<()> {
            // 1. `stone key import local /host/repo.pub`
            cmd_key_import(&[String::from("local"), String::from("/host/repo.pub")])?;
            let trusted = load_trusted_keys()?;
            let found = trusted
                .iter()
                .find(|k| k.label == "local")
                .expect("local key imported from /host/repo.pub");
            assert_eq!(found.pubkey, pubkey);

            // 2. Importing from a cairn-store object also works.
            let seed2 = [0x44u8; 32];
            let pubkey2 = ed25519_public_key(&seed2);
            let pub_hex2 = format!("{}\n", hex_encode(&pubkey2));
            store::put("mirror.pub", pub_hex2.as_bytes())?;
            cmd_key_import(&[String::from("mirror"), String::from("mirror.pub")])?;
            let trusted2 = load_trusted_keys()?;
            let found2 = trusted2
                .iter()
                .find(|k| k.label == "mirror")
                .expect("mirror key imported from store object");
            assert_eq!(found2.pubkey, pubkey2);

            // 3. Invalid key file fails cleanly.
            assert!(cmd_key_import(&[String::from("bad"), String::from("/host/bad.pub")]).is_err());
            Ok(())
        });
        res.expect("key import from file & store");
    }

    #[test]
    fn mock_repo_add_auto_imports_pub_file() {
        let seed = [0x88u8; 32];
        let pubkey = ed25519_public_key(&seed);
        let pub_hex = hex_encode(&pubkey);
        let file_contents = format!("{pub_hex}\n");

        let host = MockHost::new().with_file("/host/repo.pub", file_contents.as_bytes());

        let (_, res) = with_mock_runtime(host, || -> Result<()> {
            // One-shot `stone repo add local /host --pub /host/repo.pub` imports key 'local'
            // and binds repo 'local' to key 'local'.
            cmd_repo_add(&[
                String::from("local"),
                String::from("/host"),
                String::from("--pub"),
                String::from("/host/repo.pub"),
            ])?;

            let trusted = load_trusted_keys()?;
            let key = trusted
                .iter()
                .find(|k| k.label == "local")
                .expect("auto-imported key 'local'");
            assert_eq!(key.pubkey, pubkey);

            let repos = load_repo_configs()?;
            assert_eq!(repos.len(), 1);
            assert_eq!(repos[0].name, "local");
            assert_eq!(repos[0].source, "/host");
            assert_eq!(repos[0].pub_key.as_deref(), Some("local"));

            // Re-running with the same key file is idempotent.
            cmd_repo_add(&[
                String::from("local"),
                String::from("/host"),
                String::from("--pub=/host/repo.pub"),
            ])?;

            // Inline 64-hex with --pub also auto-imports under repo name.
            let seed2 = [0x99u8; 32];
            let pubkey2 = ed25519_public_key(&seed2);
            cmd_repo_add(&[
                String::from("extra"),
                String::from("/ext4/repo"),
                String::from("--pub"),
                hex_encode(&pubkey2),
            ])?;
            let trusted2 = load_trusted_keys()?;
            assert_eq!(
                trusted2.iter().find(|k| k.label == "extra").unwrap().pubkey,
                pubkey2
            );
            Ok(())
        });
        res.expect("repo add auto-import pub file");
    }

    #[test]
    fn extra_caps_attestation_submitted_non_blocking_on_install() {
        let seed = [0x66u8; 32];
        let elf_bytes = b"\x7fELF-priv-tool-payload";
        let expected_sha = sha256(elf_bytes);

        let priv_manifest = StoneManifest {
            name: String::from("privtool"),
            version: String::from("1.0.0"),
            arch: String::from("aarch64"),
            layer: String::from("native"),
            caps: String::from("stdio,fs,store,net,proc"),
            description: String::from("Tool needing proc_spawn"),
            entry: String::from("privtool"),
            depends: Vec::new(),
            kind: PackageKind::Bin,
            makedepends: Vec::new(),
            tags: Vec::new(),
        };
        assert_eq!(
            extra_caps_needing_attestation(&priv_manifest).as_deref(),
            Some("stdio,fs,store,net,proc")
        );

        let default_manifest = StoneManifest {
            name: String::from("plaintool"),
            version: String::from("1.0.0"),
            arch: String::from("aarch64"),
            layer: String::from("native"),
            caps: String::from("stdio,fs,store,net"),
            description: String::from("Default-user tool"),
            entry: String::from("plaintool"),
            depends: Vec::new(),
            kind: PackageKind::Bin,
            makedepends: Vec::new(),
            tags: Vec::new(),
        };
        assert_eq!(extra_caps_needing_attestation(&default_manifest), None);

        let sys_tier_manifest = StoneManifest {
            name: String::from("systool"),
            version: String::from("1.0.0"),
            arch: String::from("aarch64"),
            layer: String::from("native"),
            caps: String::from("stdio,fs"),
            description: String::from("System-tier tool"),
            entry: String::from("systool"),
            depends: Vec::new(),
            kind: PackageKind::Bin,
            makedepends: Vec::new(),
            tags: vec![(String::from("tier"), String::from("system"))],
        };
        assert_eq!(
            extra_caps_needing_attestation(&sys_tier_manifest).as_deref(),
            Some("stdio,fs,sys")
        );

        let priv_raw = StoneBundle::pack(&priv_manifest, 0, 0, elf_bytes, &seed).unwrap();
        let plain_raw = StoneBundle::pack(&default_manifest, 0, 0, b"\x7fELF-plain", &seed).unwrap();

        let host = MockHost::new()
            .with_file("/host/privtool.stone", &priv_raw)
            .with_file("/host/plaintool.stone", &plain_raw);
        let (final_host, res) = with_mock_runtime(host, || -> Result<()> {
            seed_trusted_key(&seed);

            // Default-user package installs cleanly without submitting an attestation request.
            cmd_install(&[String::from("/host/plaintool.stone"), String::from("--no-wait")])?;

            // Extra-caps package installs cleanly (non-blocking) and submits ATTEST_BINARY.
            cmd_install(&[String::from("/host/privtool.stone"), String::from("--no-wait")])?;
            Ok(())
        });
        res.expect("install with attestation");

        assert_eq!(final_host.perm_requests.len(), 1);
        let req = &final_host.perm_requests[0];
        assert_eq!(req.cap_kind, cairn::perm::cap::ATTEST_BINARY);
        assert_eq!(req.scope, cairn::perm::scope::ONCE);
        assert_eq!(req.target, "privtool");
        assert_eq!(req.reason, "stdio,fs,store,net,proc");
        assert_eq!(req.binary_sha256, expected_sha);

        let out = final_host.stdout_str();
        assert!(out.contains("attestation #1 queued for 'privtool'"));
        assert!(out.contains("Ctrl+] -> inbox -> approve 1"));
    }
}
