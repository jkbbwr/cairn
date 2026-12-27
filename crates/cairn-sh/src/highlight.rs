//! Fish-like live ANSI syntax highlighter.
//!
//! Tokenizes the input line while preserving every whitespace byte verbatim so that
//! visible display width matches `buf.chars().count()` and cursor column math stays
//! 100% exact.

use alloc::string::String;

use crate::commands::KNOWN_COMMANDS;

pub const RESET: &str = "\x1b[0m";
pub const BOLD_GREEN: &str = "\x1b[1;32m";
pub const BOLD_RED: &str = "\x1b[1;31m";
pub const YELLOW: &str = "\x1b[33m";
pub const BOLD_YELLOW: &str = "\x1b[1;33m";
pub const BOLD_CYAN: &str = "\x1b[1;36m";
pub const CYAN: &str = "\x1b[36m";
pub const GREEN: &str = "\x1b[32m";
pub const RED: &str = "\x1b[31m";
pub const BOLD_MAGENTA: &str = "\x1b[1;35m";
pub const MAGENTA: &str = "\x1b[35m";
pub const BLUE: &str = "\x1b[34m";
pub const DIM_GRAY: &str = "\x1b[90m";
pub const BOLD_WHITE: &str = "\x1b[1;37m";

/// Legacy empty fallback slice; live executables are discovered dynamically from `cairn-store`
/// (`kind=bin`) and `initrd` via `CompletionContext::initrd_bins` and passed in `known_programs`.
pub const KNOWN_INITRD_PROGRAMS: &[&str] = &[];

/// Strip an optional `.elf` suffix from an initrd binary name to obtain its command basename.
pub fn initrd_program_basename(name: &str) -> &str {
    name.strip_suffix(".elf").unwrap_or(name)
}

/// Returns `true` if `tok` is a known built-in shell command.
pub fn is_known_command(tok: &str) -> bool {
    KNOWN_COMMANDS.contains(&tok)
}

/// Returns `true` if `tok` matches a known standalone initrd program basename (or `.elf` name).
pub fn is_known_program(tok: &str, known_programs: &[&str]) -> bool {
    if tok.is_empty() {
        return false;
    }
    let tok_base = initrd_program_basename(tok);
    if KNOWN_INITRD_PROGRAMS.contains(&tok_base) {
        return true;
    }
    known_programs
        .iter()
        .any(|p| *p == tok || initrd_program_basename(p) == tok_base)
}

/// Returns `true` if `tok` is a bare `#label` tag token (e.g. `#config`).
pub fn is_label_token(tok: &str) -> bool {
    tok.starts_with('#') && tok.len() >= 2
}

/// Splits a `key=val` or `key:val` tag token into `(key, sep, val)` when both sides are
/// non-empty and the token does not start with `/`, `-`, `+`, `#`, or `@`.
pub fn split_kv_token(tok: &str) -> Option<(&str, char, &str)> {
    if tok.is_empty()
        || tok.starts_with('/')
        || tok.starts_with('-')
        || tok.starts_with('+')
        || tok.starts_with('#')
        || tok.starts_with('@')
    {
        return None;
    }
    let (sep_idx, sep_ch) = if let Some(idx) = tok.find('=') {
        (idx, '=')
    } else if let Some(idx) = tok.find(':') {
        (idx, ':')
    } else {
        return None;
    };
    let key = &tok[..sep_idx];
    let val = &tok[sep_idx + 1..];
    if key.is_empty() || val.is_empty() {
        return None;
    }
    Some((key, sep_ch, val))
}

/// Returns `true` if `tok` looks like a local capability handle (`@0`, `@12`, ...).
pub fn is_cap_handle(tok: &str) -> bool {
    let Some(rest) = tok.strip_prefix('@') else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
}

/// Returns `true` if `tok` looks like an IPv4 address or `ip:port` endpoint (`10.0.2.2`, `10.0.2.2:80`).
pub fn is_ipv4_endpoint(tok: &str) -> bool {
    let (ip_str, port_opt) = match tok.split_once(':') {
        Some((ip, port)) => (ip, Some(port)),
        None => (tok, None),
    };
    let mut count = 0usize;
    for part in ip_str.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) || part.parse::<u8>().is_err()
        {
            return false;
        }
        count += 1;
    }
    if count != 4 {
        return false;
    }
    match port_opt {
        None => true,
        Some(p) => !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok(),
    }
}

/// Returns `true` if `tok` is a decimal/hex number or human-readable size (`0x2000`, `4M`, `512`).
pub fn is_number_or_size(tok: &str) -> bool {
    if tok.is_empty() {
        return false;
    }
    if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }

    let bytes = tok.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        return false;
    }
    let suffix = &tok[i..];
    matches!(
        suffix,
        "" | "b"
            | "B"
            | "k"
            | "K"
            | "m"
            | "M"
            | "g"
            | "G"
            | "kb"
            | "KB"
            | "mb"
            | "MB"
            | "gb"
            | "GB"
            | "KiB"
            | "MiB"
            | "GiB"
            | "kib"
            | "mib"
            | "gib"
    )
}

/// Returns `true` if `tok` looks like an absolute filesystem path (e.g. `/ext4`, `/boot`, `/tmp`).
pub fn is_fs_path(tok: &str) -> bool {
    tok.len() >= 2 && tok.starts_with('/')
}

/// Returns `true` if `tok` is a shell variable reference (`$VAR`, `${VAR}`, `$?`).
pub fn is_var_ref(tok: &str) -> bool {
    let Some(rest) = tok.strip_prefix('$') else {
        return false;
    };
    !rest.is_empty()
}

/// Append a syntax-highlighted version of `buf` into `out`, preserving exact whitespace.
pub fn render_highlighted(buf: &str, known_aliases: &[&str], out: &mut String) {
    render_highlighted_with_options(buf, known_aliases, &[], false, out);
}

/// Append a syntax-highlighted version of `buf` into `out`, recognizing built-in commands,
/// built-in initrd program basenames, and dynamic `known_programs` (`.elf` or basename) in
/// command position.
pub fn render_highlighted_with_programs(
    buf: &str,
    known_aliases: &[&str],
    known_programs: &[&str],
    out: &mut String,
) {
    render_highlighted_with_options(buf, known_aliases, known_programs, false, out);
}

/// Append a syntax-highlighted version of `buf` into `out`, disabling all ANSI escape sequences
/// when `no_color` is `true` (e.g. `NO_COLOR` environment variable set).
pub fn render_highlighted_with_options(
    buf: &str,
    known_aliases: &[&str],
    known_programs: &[&str],
    no_color: bool,
    out: &mut String,
) {
    if no_color {
        out.push_str(buf);
        return;
    }

    let bytes = buf.as_bytes();
    let len = bytes.len();
    let mut pos = 0;
    let mut is_first_token = true;

    while pos < len {
        // Emit whitespace runs verbatim without styling.
        if bytes[pos].is_ascii_whitespace() {
            let start = pos;
            while pos < len && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            out.push_str(&buf[start..pos]);
            continue;
        }

        // Control operators & redirections (multi-char checked first).
        if let Some((op_len, resets_cmd)) = match_operator(bytes, pos, true) {
            let tok = &buf[pos..pos + op_len];
            write_colored(out, BOLD_YELLOW, tok);
            pos += op_len;
            is_first_token = resets_cmd;
            continue;
        }

        // Quoted string token (`"..."` or `'...'`).
        if bytes[pos] == b'"' || bytes[pos] == b'\'' {
            let quote = bytes[pos];
            let start = pos;
            pos += 1;
            while pos < len {
                if quote == b'"' && bytes[pos] == b'\\' && pos + 1 < len {
                    pos += 2;
                    continue;
                }
                let b = bytes[pos];
                pos += 1;
                if b == quote {
                    break;
                }
            }
            let tok = &buf[start..pos];
            if is_first_token {
                is_first_token = false;
                // A quoted string in command position is never a known command.
                write_colored(out, BOLD_RED, tok);
            } else {
                write_colored(out, MAGENTA, tok);
            }
            continue;
        }

        // Regular token up to whitespace or an unquoted shell operator.
        let start = pos;
        while pos < len && !bytes[pos].is_ascii_whitespace() {
            if pos > start && match_operator(bytes, pos, false).is_some() {
                break;
            }
            pos += 1;
        }
        let tok = &buf[start..pos];

        if is_first_token {
            is_first_token = false;
            if is_known_command(tok) || is_known_program(tok, known_programs) {
                write_colored(out, BOLD_GREEN, tok);
            } else if let Some((key, sep, val)) = split_kv_token(tok) {
                // Leading inline `K=V` assignment keeps command position open for the next token.
                out.push_str(CYAN);
                out.push_str(key);
                out.push_str(DIM_GRAY);
                out.push(sep);
                out.push_str(BOLD_WHITE);
                out.push_str(val);
                out.push_str(RESET);
                is_first_token = true;
            } else {
                write_colored(out, BOLD_RED, tok);
            }
        } else if is_var_ref(tok) {
            write_colored(out, CYAN, tok);
        } else if is_fs_path(tok) {
            write_colored(out, CYAN, tok);
        } else if tok.starts_with("--") && tok.len() >= 3 {
            write_colored(out, YELLOW, tok);
        } else if tok.starts_with('+') && tok.len() >= 2 {
            write_colored(out, GREEN, tok);
        } else if tok.starts_with('-') && tok.len() >= 2 {
            write_colored(out, RED, tok);
        } else if is_label_token(tok) {
            write_colored(out, BOLD_MAGENTA, tok);
        } else if is_cap_handle(tok) || known_aliases.contains(&tok) {
            write_colored(out, BOLD_CYAN, tok);
        } else if is_ipv4_endpoint(tok) || is_number_or_size(tok) {
            write_colored(out, BLUE, tok);
        } else if let Some((key, sep, val)) = split_kv_token(tok) {
            out.push_str(CYAN);
            out.push_str(key);
            out.push_str(DIM_GRAY);
            out.push(sep);
            out.push_str(BOLD_WHITE);
            out.push_str(val);
            out.push_str(RESET);
        } else {
            out.push_str(tok);
        }
    }
}

/// Match a shell pipe, control operator, or redirection operator at `bytes[pos..]`.
/// Returns `Some((byte_len, resets_command_position))`.
fn match_operator(bytes: &[u8], pos: usize, at_tok_start: bool) -> Option<(usize, bool)> {
    let rem = &bytes[pos..];
    if at_tok_start {
        if rem.starts_with(b"2>&1") {
            return Some((4, false));
        }
        if rem.starts_with(b"2>>") {
            return Some((3, false));
        }
        if rem.starts_with(b"2>") {
            return Some((2, false));
        }
    }
    if rem.starts_with(b"&&") || rem.starts_with(b"||") {
        return Some((2, true));
    }
    if rem.starts_with(b">>") {
        return Some((2, false));
    }
    match rem.first().copied()? {
        b'|' | b';' | b'&' => Some((1, true)),
        b'>' | b'<' => Some((1, false)),
        _ => None,
    }
}

#[inline]
fn write_colored(out: &mut String, color: &str, text: &str) {
    out.push_str(color);
    out.push_str(text);
    out.push_str(RESET);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn highlights_known_and_unknown_commands() {
        let mut out = String::new();
        render_highlighted("ps", &["init"], &mut out);
        assert_eq!(out, "\x1b[1;32mps\x1b[0m");

        out.clear();
        render_highlighted("sv status", &["init"], &mut out);
        assert_eq!(out, "\x1b[1;32msv\x1b[0m status");

        out.clear();
        render_highlighted("reboot", &["init"], &mut out);
        assert_eq!(out, "\x1b[1;32mreboot\x1b[0m");

        out.clear();
        render_highlighted("boguscmd", &["init"], &mut out);
        assert_eq!(out, "\x1b[1;31mboguscmd\x1b[0m");

        out.clear();
        render_highlighted("scope space=work", &[], &mut out);
        assert!(out.contains("\x1b[1;32mscope\x1b[0m"));
        assert!(out.contains("\x1b[36mspace\x1b[90m=\x1b[1;37mwork\x1b[0m"));

        out.clear();
        render_highlighted("which play", &[], &mut out);
        assert_eq!(out, "\x1b[1;32mwhich\x1b[0m play");

        out.clear();
        render_highlighted("ref #39", &[], &mut out);
        assert_eq!(out, "\x1b[1;32mref\x1b[0m \x1b[1;35m#39\x1b[0m");
    }

    #[test]
    fn highlights_flags_caps_aliases_numbers_and_strings() {
        let mut out = String::new();
        render_highlighted(
            "spawn ping.elf --tier user --quota 4M --as init @12 0x2000 \"hello world\" 'raw'",
            &["init", "blk"],
            &mut out,
        );
        assert!(out.contains("\x1b[1;32mspawn\x1b[0m"));
        assert!(out.contains(" ping.elf "));
        assert!(out.contains("\x1b[33m--tier\x1b[0m"));
        assert!(out.contains("\x1b[33m--quota\x1b[0m"));
        assert!(out.contains("\x1b[34m4M\x1b[0m"));
        assert!(out.contains("\x1b[1;36minit\x1b[0m"));
        assert!(out.contains("\x1b[1;36m@12\x1b[0m"));
        assert!(out.contains("\x1b[34m0x2000\x1b[0m"));
        assert!(out.contains("\x1b[35m\"hello world\"\x1b[0m"));
        assert!(out.contains("\x1b[35m'raw'\x1b[0m"));
    }

    #[test]
    fn highlights_store_tags_labels_kv_and_modifiers() {
        let mut out = String::new();
        render_highlighted(
            "put httpd.conf \"port = 8080\" #config app=httpd env:prod",
            &[],
            &mut out,
        );
        assert!(out.contains("\x1b[1;32mput\x1b[0m"));
        assert!(out.contains("\x1b[1;35m#config\x1b[0m"));
        assert!(out.contains("\x1b[36mapp\x1b[90m=\x1b[1;37mhttpd\x1b[0m"));
        assert!(out.contains("\x1b[36menv\x1b[90m:\x1b[1;37mprod\x1b[0m"));

        out.clear();
        render_highlighted(
            "tag httpd.conf +#prod +tier=edge -#draft -old -env=dev",
            &[],
            &mut out,
        );
        assert!(out.contains("\x1b[1;32mtag\x1b[0m"));
        assert!(out.contains("\x1b[32m+#prod\x1b[0m"));
        assert!(out.contains("\x1b[32m+tier=edge\x1b[0m"));
        assert!(out.contains("\x1b[31m-#draft\x1b[0m"));
        assert!(out.contains("\x1b[31m-old\x1b[0m"));
        assert!(out.contains("\x1b[31m-env=dev\x1b[0m"));

        // Paths with colons or slashes are not mistaken for k=v tags.
        assert_eq!(split_kv_token("/ext4/a:b"), None);
        assert_eq!(split_kv_token("=nonempty"), None);
        assert_eq!(split_kv_token("nonempty="), None);
        assert_eq!(split_kv_token("url=http://a:80"), Some(("url", '=', "http://a:80")));
    }

    #[test]
    fn preserves_exact_whitespace() {
        let input = "  caps   @0  ";
        let mut out = String::new();
        render_highlighted(input, &["init"], &mut out);
        assert_eq!(out, "  \x1b[1;32mcaps\x1b[0m   \x1b[1;36m@0\x1b[0m  ");
    }

    #[test]
    fn highlights_networking_and_describe_commands() {
        let mut out = String::new();
        render_highlighted("net", &[], &mut out);
        assert_eq!(out, "\x1b[1;32mnet\x1b[0m");

        out.clear();
        render_highlighted("ping 10.0.2.2 3", &[], &mut out);
        assert_eq!(
            out,
            "\x1b[1;32mping\x1b[0m \x1b[34m10.0.2.2\x1b[0m \x1b[34m3\x1b[0m"
        );

        out.clear();
        render_highlighted("http 10.0.2.2:80 /", &[], &mut out);
        assert_eq!(out, "\x1b[1;32mhttp\x1b[0m \x1b[34m10.0.2.2:80\x1b[0m /");

        out.clear();
        render_highlighted("describe blk", &["init", "blk"], &mut out);
        assert_eq!(out, "\x1b[1;32mdescribe\x1b[0m \x1b[1;36mblk\x1b[0m");
    }

    #[test]
    fn highlights_dmesg_logs_and_initrd_program_basenames() {
        let mut out = String::new();
        render_highlighted("dmesg", &[], &mut out);
        assert_eq!(out, "\x1b[1;32mdmesg\x1b[0m");

        out.clear();
        render_highlighted("logs kmsg 20", &[], &mut out);
        assert_eq!(out, "\x1b[1;32mlogs\x1b[0m kmsg \x1b[34m20\x1b[0m");

        let live_progs = [
            "smp-probe.elf",
            "broker-svc",
            "blk-svc",
            "tty-svc",
            "fault-probe",
            "term",
            "linux-emu",
        ];
        for prog in [
            "smp-probe",
            "broker-svc",
            "blk-svc",
            "tty-svc",
            "fault-probe",
            "term",
            "linux-emu",
        ] {
            out.clear();
            render_highlighted_with_programs(prog, &[], &live_progs, &mut out);
            assert_eq!(out, alloc::format!("\x1b[1;32m{prog}\x1b[0m"));
        }

        // Dynamic initrd binary passed via known_programs highlights green by basename.
        out.clear();
        render_highlighted_with_programs("custom-tool --flag", &[], &["custom-tool.elf"], &mut out);
        assert_eq!(
            out,
            "\x1b[1;32mcustom-tool\x1b[0m \x1b[33m--flag\x1b[0m"
        );
    }

    #[test]
    fn no_color_disables_all_ansi_escapes() {
        let input = "ls /ext4/app | grep -i $FOO && echo ok > /ext4/out 2>&1";
        let mut out = String::new();
        render_highlighted_with_options(input, &["init"], &[], true, &mut out);
        assert_eq!(out, input);
        assert!(!out.contains('\x1b'));
    }

    #[test]
    fn highlights_pipes_redirects_chain_ops_vars_and_paths() {
        let mut out = String::new();
        render_highlighted(
            "cat /ext4/log.txt | grep $PAT > /ext4/out.txt 2> /boot/err.log && sort /ext4/out.txt || echo $? ; ls /boot &",
            &[],
            &mut out,
        );
        assert!(out.contains("\x1b[1;32mcat\x1b[0m"));
        assert!(out.contains("\x1b[36m/ext4/log.txt\x1b[0m"));
        assert!(out.contains("\x1b[1;33m|\x1b[0m"));
        assert!(out.contains("\x1b[1;32mgrep\x1b[0m"));
        assert!(out.contains("\x1b[36m$PAT\x1b[0m"));
        assert!(out.contains("\x1b[1;33m>\x1b[0m"));
        assert!(out.contains("\x1b[1;33m2>\x1b[0m"));
        assert!(out.contains("\x1b[36m/boot/err.log\x1b[0m"));
        assert!(out.contains("\x1b[1;33m&&\x1b[0m"));
        assert!(out.contains("\x1b[1;32msort\x1b[0m"));
        assert!(out.contains("\x1b[1;33m||\x1b[0m"));
        assert!(out.contains("\x1b[1;32mecho\x1b[0m"));
        assert!(out.contains("\x1b[36m$?\x1b[0m"));
        assert!(out.contains("\x1b[1;33m;\x1b[0m"));
        assert!(out.contains("\x1b[1;32mls\x1b[0m"));
        assert!(out.contains("\x1b[36m/boot\x1b[0m"));
        assert!(out.contains("\x1b[1;33m&\x1b[0m"));

        out.clear();
        render_highlighted("cat < /ext4/in.txt >> /ext4/out.txt 2>&1", &[], &mut out);
        assert!(out.contains("\x1b[1;33m<\x1b[0m"));
        assert!(out.contains("\x1b[1;33m>>\x1b[0m"));
        assert!(out.contains("\x1b[1;33m2>&1\x1b[0m"));
    }
}
