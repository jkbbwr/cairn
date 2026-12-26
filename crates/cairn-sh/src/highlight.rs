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
pub const BOLD_CYAN: &str = "\x1b[1;36m";
pub const MAGENTA: &str = "\x1b[35m";
pub const BLUE: &str = "\x1b[34m";
pub const DIM_GRAY: &str = "\x1b[90m";
pub const BOLD_WHITE: &str = "\x1b[1;37m";

/// Returns `true` if `tok` is a known built-in shell command.
pub fn is_known_command(tok: &str) -> bool {
    KNOWN_COMMANDS.contains(&tok)
}

/// Returns `true` if `tok` looks like a local capability handle (`@0`, `@12`, ...).
pub fn is_cap_handle(tok: &str) -> bool {
    let Some(rest) = tok.strip_prefix('@') else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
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

/// Append a syntax-highlighted version of `buf` into `out`, preserving exact whitespace.
pub fn render_highlighted(buf: &str, known_aliases: &[&str], out: &mut String) {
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

        // Regular whitespace-delimited token.
        let start = pos;
        while pos < len && !bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let tok = &buf[start..pos];

        if is_first_token {
            is_first_token = false;
            if is_known_command(tok) {
                write_colored(out, BOLD_GREEN, tok);
            } else {
                write_colored(out, BOLD_RED, tok);
            }
        } else if tok.starts_with('-') && tok.len() >= 2 {
            write_colored(out, YELLOW, tok);
        } else if is_cap_handle(tok) || known_aliases.contains(&tok) {
            write_colored(out, BOLD_CYAN, tok);
        } else if is_number_or_size(tok) {
            write_colored(out, BLUE, tok);
        } else {
            out.push_str(tok);
        }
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
        render_highlighted("boguscmd", &["init"], &mut out);
        assert_eq!(out, "\x1b[1;31mboguscmd\x1b[0m");
    }

    #[test]
    fn highlights_flags_caps_aliases_numbers_and_strings() {
        let mut out = String::new();
        render_highlighted(
            "spawn ping.elf --tier user --quota 4M --as init @12 0x2000 \"hello world\" 'raw'",
            &["init", "blk0"],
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
    fn preserves_exact_whitespace() {
        let input = "  caps   @0  ";
        let mut out = String::new();
        render_highlighted(input, &["init"], &mut out);
        assert_eq!(out, "  \x1b[1;32mcaps\x1b[0m   \x1b[1;36m@0\x1b[0m  ");
    }
}
