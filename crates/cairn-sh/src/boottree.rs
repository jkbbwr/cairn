//! Zero-dependency parser and live supervision tree renderer for Cairn's declarative `boot.tree`.
//!
//! Parses nested `supervisor` / `service` blocks from `userspace/boot.tree` without recursion
//! or external crates, and renders a UTF-8 box-drawing supervision graph overlaid with live
//! capability-scoped domain telemetry.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write;

use cairn_abi::TrustTier;

use crate::commands::{format_human_size, parse_human_size};
use crate::highlight::{
    BOLD_CYAN, BOLD_GREEN, BOLD_RED, BOLD_WHITE, DIM_GRAY, MAGENTA, RESET, YELLOW,
};
use crate::{ShellDomainEntry, domain_state_name, trust_tier_name};

/// Kind of node declared in a `boot.tree` supervision manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeKind {
    /// Supervision boundary owning nested child supervisors and services.
    Supervisor,
    /// Leaf service domain launched from an ELF binary.
    Service,
}

/// Declarative supervision node parsed from `boot.tree`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootNode {
    pub kind: NodeKind,
    pub name: String,
    pub elf: Option<String>,
    pub tier: TrustTier,
    pub quota_bytes: u64,
    pub pci_match: Option<String>,
    pub restart: String,
    pub optional: bool,
    pub autostart: bool,
    pub children: Vec<BootNode>,
}

/// Parse Cairn's declarative nested-block `boot.tree` format into a forest of [`BootNode`]s.
///
/// Supported syntax:
/// - `# ...` comments and blank lines are ignored.
/// - `supervisor <name> [key=val ...] { ... }`
/// - `service <name> [key=val ...]` (optionally followed by an empty `{}` block)
/// - Attributes: `elf`, `tier`, `quota`, `match`, `restart`, `optional`, `autostart`, `needs`, `caps`.
pub fn parse_boot_tree(src: &str) -> Result<Vec<BootNode>, &'static str> {
    let mut roots: Vec<BootNode> = Vec::new();
    let mut stack: Vec<BootNode> = Vec::new();

    for raw_line in src.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }

        let tokens = tokenize_line(line);
        let mut idx = 0;

        while idx < tokens.len() {
            match tokens[idx] {
                "}" => {
                    let completed = stack.pop().ok_or("unexpected '}'")?;
                    attach_node(&mut roots, &mut stack, completed);
                    idx += 1;
                }
                "supervisor" | "service" => {
                    if let Some(parent) = stack.last() {
                        if parent.kind == NodeKind::Service {
                            return Err("service cannot contain nested children");
                        }
                    }

                    let kind = if tokens[idx] == "supervisor" {
                        NodeKind::Supervisor
                    } else {
                        NodeKind::Service
                    };
                    idx += 1;

                    let name = *tokens.get(idx).ok_or("missing node name")?;
                    if name == "{" || name == "}" || name.contains('=') {
                        return Err("invalid node name");
                    }
                    idx += 1;

                    let mut node = BootNode {
                        kind,
                        name: name.to_string(),
                        elf: None,
                        tier: TrustTier::User,
                        quota_bytes: 0,
                        pci_match: None,
                        restart: "never".to_string(),
                        optional: false,
                        autostart: true,
                        children: Vec::new(),
                    };

                    while idx < tokens.len() && tokens[idx] != "{" && tokens[idx] != "}" {
                        apply_attribute(&mut node, tokens[idx])?;
                        idx += 1;
                    }

                    if idx < tokens.len() && tokens[idx] == "{" {
                        idx += 1;
                        stack.push(node);
                    } else if kind == NodeKind::Supervisor {
                        return Err("supervisor requires '{ ... }' block");
                    } else {
                        attach_node(&mut roots, &mut stack, node);
                    }
                }
                _ => return Err("expected 'supervisor', 'service', or '}'"),
            }
        }
    }

    if !stack.is_empty() {
        return Err("unclosed '{' block");
    }

    Ok(roots)
}

fn attach_node(roots: &mut Vec<BootNode>, stack: &mut [BootNode], node: BootNode) {
    if let Some(parent) = stack.last_mut() {
        parent.children.push(node);
    } else {
        roots.push(node);
    }
}

/// Split a comment-stripped line into whitespace-delimited tokens, isolating `{` and `}`.
fn tokenize_line(line: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut pos = 0;

    while pos < len {
        while pos < len && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= len {
            break;
        }
        if bytes[pos] == b'{' || bytes[pos] == b'}' {
            tokens.push(&line[pos..pos + 1]);
            pos += 1;
            continue;
        }
        let start = pos;
        while pos < len
            && !bytes[pos].is_ascii_whitespace()
            && bytes[pos] != b'{'
            && bytes[pos] != b'}'
        {
            pos += 1;
        }
        tokens.push(&line[start..pos]);
    }

    tokens
}

fn apply_attribute(node: &mut BootNode, token: &str) -> Result<(), &'static str> {
    let Some((key, val)) = token.split_once('=') else {
        return Err("expected key=value attribute");
    };
    if key.is_empty() || val.is_empty() {
        return Err("empty attribute key or value");
    }

    match key {
        "elf" => node.elf = Some(val.to_string()),
        "tier" => {
            node.tier = match val {
                "kernel" => TrustTier::Kernel,
                "system" => TrustTier::System,
                "user" => TrustTier::User,
                "untrusted" => TrustTier::Untrusted,
                _ => return Err("invalid tier value"),
            };
        }
        "quota" => {
            let bytes = parse_human_size(val).map_err(|_| "invalid quota value")?;
            if bytes == 0 {
                return Err("quota must be non-zero");
            }
            node.quota_bytes = bytes;
        }
        "match" => node.pci_match = Some(val.to_string()),
        "restart" => match val {
            "never" | "on-fault" | "always" => node.restart = val.to_string(),
            _ => return Err("invalid restart policy"),
        },
        "optional" => node.optional = parse_bool(val)?,
        "autostart" => node.autostart = parse_bool(val)?,
        "needs" | "caps" => {
            // Accepted declarative dependency/capability CSV lists.
        }
        _ => return Err("unknown attribute"),
    }

    Ok(())
}

fn parse_bool(val: &str) -> Result<bool, &'static str> {
    match val {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err("invalid boolean value"),
    }
}

/// Render a UTF-8 box-drawing supervision graph combining declared `boot.tree` nodes with
/// live capability-scoped domains, including any dynamically spawned ad-hoc domains under `init`.
pub fn render_supervision_tree(
    roots: &[BootNode],
    live_domains: &[ShellDomainEntry],
    out: &mut String,
) {
    if roots.is_empty() {
        render_live_only_tree(live_domains, out);
        return;
    }

    let _ = writeln!(
        out,
        "{BOLD_WHITE}Cairn Supervision Tree{RESET} {DIM_GRAY}(boot.tree + live CSpace){RESET}"
    );

    // Pre-match declared nodes against live domains so unmatched ad-hoc domains can be
    // appended cleanly under `init` (or at the top level if no `init` root is declared).
    let mut matched_live = vec![false; live_domains.len()];
    mark_declared_matches(roots, live_domains, &mut matched_live);

    let ad_hoc: Vec<&ShellDomainEntry> = live_domains
        .iter()
        .enumerate()
        .filter_map(|(i, d)| (!matched_live[i]).then_some(d))
        .collect();

    let has_init_node = contains_named_node(roots, "init");
    let mut claimed = vec![false; live_domains.len()];
    let mut ad_hoc_attached = false;

    for root in roots {
        let attach_here = !ad_hoc_attached && has_init_node && root.name == "init";
        if attach_here {
            ad_hoc_attached = true;
        }
        render_declared_node(
            root,
            "",
            true,
            true,
            live_domains,
            &mut claimed,
            if attach_here { &ad_hoc } else { &[] },
            has_init_node && !ad_hoc_attached,
            &ad_hoc,
            &mut ad_hoc_attached,
            out,
        );
    }

    if !ad_hoc_attached && !ad_hoc.is_empty() {
        for (idx, dom) in ad_hoc.iter().enumerate() {
            let is_last = idx + 1 == ad_hoc.len();
            render_adhoc_domain(dom, "", is_last, false, out);
        }
    }

    let declared_count = count_nodes(roots);
    let _ = writeln!(
        out,
        "{DIM_GRAY}{} declared node(s) | {} live domain(s) ({} dynamic){RESET}",
        declared_count,
        live_domains.len(),
        ad_hoc.len()
    );
}

fn render_live_only_tree(live_domains: &[ShellDomainEntry], out: &mut String) {
    let _ = writeln!(
        out,
        "{BOLD_WHITE}Cairn Supervision Tree{RESET} {DIM_GRAY}(live CSpace — no boot.tree){RESET}"
    );
    if live_domains.is_empty() {
        let _ = writeln!(out, "  {DIM_GRAY}(no live domains in local CSpace){RESET}");
        return;
    }

    let init_idx = live_domains.iter().position(|d| d.alias == "init");
    let children: Vec<&ShellDomainEntry> = live_domains
        .iter()
        .enumerate()
        .filter_map(|(i, d)| (Some(i) != init_idx).then_some(d))
        .collect();

    if let Some(i) = init_idx {
        let init_dom = &live_domains[i];
        let badge = format_live_badge(init_dom);
        let quota = if init_dom.quota_limit > 0 {
            format!(", quota={}", format_human_size(init_dom.quota_limit))
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "{BOLD_WHITE}{}{RESET} {MAGENTA}[sv]{RESET} {DIM_GRAY}({}{}){RESET}  {}",
            init_dom.alias,
            trust_tier_name(init_dom.trust_tier),
            quota,
            badge
        );
    } else {
        let _ = writeln!(
            out,
            "{BOLD_WHITE}init{RESET} {MAGENTA}[sv]{RESET} {DIM_GRAY}(system){RESET}  {DIM_GRAY}STOPPED{RESET}"
        );
    }

    for (idx, dom) in children.iter().enumerate() {
        let is_last = idx + 1 == children.len();
        render_adhoc_domain(dom, "", is_last, true, out);
    }

    let _ = writeln!(
        out,
        "{DIM_GRAY}{} live domain(s){RESET}",
        live_domains.len()
    );
}

#[allow(clippy::too_many_arguments)]
fn render_declared_node(
    node: &BootNode,
    prefix: &str,
    is_root: bool,
    is_last: bool,
    live_domains: &[ShellDomainEntry],
    claimed: &mut [bool],
    direct_adhoc: &[&ShellDomainEntry],
    search_init_in_subtree: bool,
    all_adhoc: &[&ShellDomainEntry],
    ad_hoc_attached: &mut bool,
    out: &mut String,
) {
    let live_match = claim_live_domain(node, live_domains, claimed);

    let connector = if is_root {
        ""
    } else if is_last {
        "└── "
    } else {
        "├── "
    };

    let (name_color, kind_badge) = match node.kind {
        NodeKind::Supervisor => (BOLD_WHITE, format!("{MAGENTA}[sv]{RESET}")),
        NodeKind::Service => (BOLD_CYAN, format!("{DIM_GRAY}[svc]{RESET}")),
    };

    let mut meta = Vec::new();
    meta.push(trust_tier_name(node.tier).to_string());

    if node.quota_bytes > 0 {
        meta.push(format!("quota={}", format_human_size(node.quota_bytes)));
    } else if let Some(d) = live_match {
        if d.quota_limit > 0 {
            meta.push(format!("quota={}", format_human_size(d.quota_limit)));
        }
    }

    if let Some(ref elf) = node.elf {
        meta.push(format!("elf={elf}"));
    }
    if node.restart != "never" {
        meta.push(format!("restart={}", node.restart));
    }
    if !node.autostart {
        meta.push("manual".to_string());
    }

    let status_badge = match live_match {
        Some(dom) => format_live_badge(dom),
        None if node.optional => format!("{YELLOW}OPTIONAL{RESET}"),
        None => format!("{DIM_GRAY}STOPPED{RESET}"),
    };

    let _ = writeln!(
        out,
        "{DIM_GRAY}{prefix}{connector}{RESET}{name_color}{}{RESET} {kind_badge} {DIM_GRAY}({}){RESET}  {status_badge}",
        node.name,
        meta.join(", ")
    );

    let child_prefix = if is_root {
        String::new()
    } else if is_last {
        format!("{prefix}    ")
    } else {
        format!("{prefix}│   ")
    };

    let attach_here = if !direct_adhoc.is_empty() {
        direct_adhoc
    } else if search_init_in_subtree && !*ad_hoc_attached && node.name == "init" {
        *ad_hoc_attached = true;
        all_adhoc
    } else {
        &[]
    };

    let total_children = node.children.len() + attach_here.len();

    for (idx, child) in node.children.iter().enumerate() {
        let child_is_last = idx + 1 == total_children;
        render_declared_node(
            child,
            &child_prefix,
            false,
            child_is_last,
            live_domains,
            claimed,
            &[],
            search_init_in_subtree && !*ad_hoc_attached,
            all_adhoc,
            ad_hoc_attached,
            out,
        );
    }

    for (idx, dom) in attach_here.iter().enumerate() {
        let dom_is_last = node.children.len() + idx + 1 == total_children;
        render_adhoc_domain(dom, &child_prefix, dom_is_last, true, out);
    }
}

fn render_adhoc_domain(
    dom: &ShellDomainEntry,
    prefix: &str,
    is_last: bool,
    with_connector: bool,
    out: &mut String,
) {
    let connector = if !with_connector {
        ""
    } else if is_last {
        "└── "
    } else {
        "├── "
    };

    let mut meta = Vec::new();
    meta.push(trust_tier_name(dom.trust_tier).to_string());
    if dom.quota_limit > 0 {
        meta.push(format!("quota={}", format_human_size(dom.quota_limit)));
    }
    meta.push("dynamic".to_string());

    let badge = format_live_badge(dom);
    let _ = writeln!(
        out,
        "{DIM_GRAY}{prefix}{connector}{RESET}{BOLD_CYAN}{}{RESET} {DIM_GRAY}[svc]{RESET} {DIM_GRAY}({}){RESET}  {badge}",
        dom.alias,
        meta.join(", ")
    );
}

fn format_live_badge(dom: &ShellDomainEntry) -> String {
    let state_text = domain_state_name(dom.state);
    let color = match dom.state {
        0 => BOLD_GREEN,
        1 => BOLD_CYAN,
        2 => BOLD_RED,
        _ => DIM_GRAY,
    };
    format!("{color}{state_text} @{}{RESET}", dom.cap_id)
}

fn boot_node_matches_domain(node: &BootNode, dom: &ShellDomainEntry) -> bool {
    if dom.alias == node.name {
        return true;
    }
    if let Some(ref elf) = node.elf {
        let stem = elf.strip_suffix(".elf").unwrap_or(elf.as_str());
        if dom.alias == stem {
            return true;
        }
    }
    false
}

fn mark_declared_matches(
    nodes: &[BootNode],
    live_domains: &[ShellDomainEntry],
    matched: &mut [bool],
) {
    for node in nodes {
        if let Some(idx) = live_domains
            .iter()
            .enumerate()
            .position(|(i, d)| !matched[i] && boot_node_matches_domain(node, d))
        {
            matched[idx] = true;
        }
        mark_declared_matches(&node.children, live_domains, matched);
    }
}

fn claim_live_domain<'a>(
    node: &BootNode,
    live_domains: &'a [ShellDomainEntry],
    claimed: &mut [bool],
) -> Option<&'a ShellDomainEntry> {
    let idx = live_domains
        .iter()
        .enumerate()
        .position(|(i, d)| !claimed[i] && boot_node_matches_domain(node, d))?;
    claimed[idx] = true;
    Some(&live_domains[idx])
}

fn contains_named_node(nodes: &[BootNode], name: &str) -> bool {
    for node in nodes {
        if node.name == name || contains_named_node(&node.children, name) {
            return true;
        }
    }
    false
}

fn count_nodes(nodes: &[BootNode]) -> usize {
    nodes
        .iter()
        .map(|n| 1 + count_nodes(&n.children))
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_BOOT_TREE: &str = r#"
# Cairn OS declarative capability supervision boot tree (Stage 1: initrd.tar).
# Nested blocks define strict MemoryQuota, TrustTier, and CDT boundaries.

supervisor init tier=system {
    service blk0 elf=virtio-blk.elf tier=system quota=4M match=pci:1af4:1042 restart=on-fault
    service net0 elf=virtio-net.elf tier=system quota=4M match=pci:1af4:1041 optional=true

    supervisor demo-sv tier=user quota=12M {
        service fault-probe elf=fault-probe.elf tier=user quota=4M autostart=false
        service ping elf=ping.elf tier=user quota=4M autostart=false
        service pong elf=pong.elf tier=user quota=4M autostart=false
    }
}
"#;

    fn mock_domain(alias: &str, cap_id: u32, tier: TrustTier, state: i64) -> ShellDomainEntry {
        ShellDomainEntry {
            alias: alias.into(),
            cap_id,
            domain_id: cap_id + 1,
            trust_tier: tier,
            state,
            ring_enters: 10,
            sqes_processed: 20,
            faults_inline: 0,
            faults_pager: 0,
            quota_used: 256 * 1024,
            quota_limit: 4 * 1024 * 1024,
            tap_active: false,
        }
    }

    #[test]
    fn parses_userspace_boot_tree_manifest() {
        let roots = parse_boot_tree(SAMPLE_BOOT_TREE).expect("valid boot.tree");
        assert_eq!(roots.len(), 1);

        let init = &roots[0];
        assert_eq!(init.kind, NodeKind::Supervisor);
        assert_eq!(init.name, "init");
        assert_eq!(init.tier, TrustTier::System);
        assert_eq!(init.children.len(), 3);

        let blk0 = &init.children[0];
        assert_eq!(blk0.kind, NodeKind::Service);
        assert_eq!(blk0.name, "blk0");
        assert_eq!(blk0.elf.as_deref(), Some("virtio-blk.elf"));
        assert_eq!(blk0.tier, TrustTier::System);
        assert_eq!(blk0.quota_bytes, 4 * 1024 * 1024);
        assert_eq!(blk0.pci_match.as_deref(), Some("pci:1af4:1042"));
        assert_eq!(blk0.restart, "on-fault");
        assert!(!blk0.optional);
        assert!(blk0.autostart);

        let net0 = &init.children[1];
        assert_eq!(net0.name, "net0");
        assert_eq!(net0.pci_match.as_deref(), Some("pci:1af4:1041"));
        assert!(net0.optional);

        let demo_sv = &init.children[2];
        assert_eq!(demo_sv.kind, NodeKind::Supervisor);
        assert_eq!(demo_sv.name, "demo-sv");
        assert_eq!(demo_sv.tier, TrustTier::User);
        assert_eq!(demo_sv.quota_bytes, 12 * 1024 * 1024);
        assert_eq!(demo_sv.children.len(), 3);
        assert_eq!(demo_sv.children[0].name, "fault-probe");
        assert!(!demo_sv.children[0].autostart);
        assert_eq!(demo_sv.children[1].name, "ping");
        assert_eq!(demo_sv.children[2].name, "pong");
    }

    #[test]
    fn handles_comments_empty_service_blocks_and_extra_attrs() {
        let src = r#"
            # Leading comment
            supervisor root tier=kernel needs=bus0 caps=dma,irq { # inline comment
                service worker elf=worker.elf tier=untrusted quota=512K restart=always {}
                service empty_multiline elf=empty.elf {
                }
            }
        "#;
        let roots = parse_boot_tree(src).expect("valid tree");
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].tier, TrustTier::Kernel);
        assert_eq!(roots[0].children.len(), 2);
        assert_eq!(roots[0].children[0].quota_bytes, 512 * 1024);
        assert_eq!(roots[0].children[0].restart, "always");
        assert_eq!(roots[0].children[0].tier, TrustTier::Untrusted);
        assert_eq!(roots[0].children[1].name, "empty_multiline");
    }

    #[test]
    fn rejects_unclosed_braces_and_invalid_syntax() {
        assert!(parse_boot_tree("supervisor init tier=system {\n  service blk0 elf=blk.elf\n").is_err());
        assert!(parse_boot_tree("}").is_err());
        assert!(parse_boot_tree("supervisor init tier=system").is_err());
        assert!(parse_boot_tree("service bad elf=a.elf {\n service nested elf=b.elf \n}").is_err());
        assert!(parse_boot_tree("service bad tier=invalid").is_err());
        assert!(parse_boot_tree("service bad quota=notanumber").is_err());
        assert!(parse_boot_tree("service bad restart=sometimes").is_err());
    }

    #[test]
    fn renders_supervision_tree_with_live_badges_and_adhoc_domains() {
        let roots = parse_boot_tree(SAMPLE_BOOT_TREE).expect("valid boot.tree");
        let live = vec![
            mock_domain("init", 0, TrustTier::System, 0),
            mock_domain("blk0", 7, TrustTier::System, 0),
            mock_domain("ping0", 12, TrustTier::User, 0),
        ];

        let mut out = String::new();
        render_supervision_tree(&roots, &live, &mut out);

        assert!(out.contains("init"));
        assert!(out.contains("[sv]"));
        assert!(out.contains("[svc]"));
        assert!(out.contains("RUNNING @0"));
        assert!(out.contains("RUNNING @7"));
        assert!(out.contains("OPTIONAL"));
        assert!(out.contains("STOPPED"));
        assert!(out.contains("├── "));
        assert!(out.contains("└── "));
        assert!(out.contains("│   "));
        // Dynamically spawned ad-hoc domain attached under init.
        assert!(out.contains("ping0"));
        assert!(out.contains("RUNNING @12"));
        assert!(out.contains("dynamic"));
    }

    #[test]
    fn renders_live_only_fallback_when_manifest_absent() {
        let live = vec![
            mock_domain("init", 0, TrustTier::System, 0),
            mock_domain("blk0", 7, TrustTier::System, 1),
        ];
        let mut out = String::new();
        render_supervision_tree(&[], &live, &mut out);

        assert!(out.contains("init"));
        assert!(out.contains("RUNNING @0"));
        assert!(out.contains("└── "));
        assert!(out.contains("blk0"));
        assert!(out.contains("PARKED @7"));
    }
}
