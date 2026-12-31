//! Lightweight syntax tokenizer and `egui::text::LayoutJob` builder for `cairn-edit-gui`.
//!
//! Supports `.rs`, `.c`/`.h`, `.toml`, `.json`, and `.sh` with zero external regex/parser
//! dependencies, plus optional inline find-match highlighting.

use std::path::Path;

use cairn_egui::egui::{
    Color32, FontId, TextFormat,
    text::LayoutJob,
};

/// Recognized source language for syntax highlighting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Language {
    Rust,
    C,
    Toml,
    Json,
    Shell,
    Plain,
}

impl Language {
    /// Infers syntax highlighting language from a file path's extension.
    pub fn from_path(path: Option<&Path>) -> Self {
        let Some(ext) = path.and_then(|p| p.extension()).and_then(|e| e.to_str()) else {
            return Self::Plain;
        };
        match ext.to_ascii_lowercase().as_str() {
            "rs" => Self::Rust,
            "c" | "h" => Self::C,
            "toml" => Self::Toml,
            "json" => Self::Json,
            "sh" | "bash" | "zsh" => Self::Shell,
            _ => Self::Plain,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Rust => "Rust",
            Self::C => "C",
            Self::Toml => "TOML",
            Self::Json => "JSON",
            Self::Shell => "Shell",
            Self::Plain => "Plain",
        }
    }
}

/// Token categories emitted by [`tokenize`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenKind {
    Plain,
    Keyword,
    Type,
    String,
    Comment,
    Number,
    Key,
}

/// A contiguous byte range `[start..end)` of source text with a [`TokenKind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenSpan {
    pub start: usize,
    pub end: usize,
    pub kind: TokenKind,
}

const COLOR_PLAIN: Color32 = Color32::from_rgb(226, 232, 240);
const COLOR_KEYWORD: Color32 = Color32::from_rgb(192, 132, 252);
const COLOR_TYPE: Color32 = Color32::from_rgb(56, 189, 248);
const COLOR_STRING: Color32 = Color32::from_rgb(134, 239, 172);
const COLOR_COMMENT: Color32 = Color32::from_rgb(100, 116, 139);
const COLOR_NUMBER: Color32 = Color32::from_rgb(251, 191, 36);
const COLOR_KEY: Color32 = Color32::from_rgb(125, 211, 252);
const BG_MATCH: Color32 = Color32::from_rgb(113, 63, 18);

impl TokenKind {
    pub const fn color(self) -> Color32 {
        match self {
            Self::Plain => COLOR_PLAIN,
            Self::Keyword => COLOR_KEYWORD,
            Self::Type => COLOR_TYPE,
            Self::String => COLOR_STRING,
            Self::Comment => COLOR_COMMENT,
            Self::Number => COLOR_NUMBER,
            Self::Key => COLOR_KEY,
        }
    }
}

const RUST_KEYWORDS: &[&str] = &[
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum",
    "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move",
    "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super", "trait", "true",
    "type", "unsafe", "use", "where", "while",
];

const RUST_TYPES: &[&str] = &[
    "bool", "char", "str", "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64",
    "i128", "isize", "f32", "f64", "String", "Vec", "Option", "Result", "Box", "Path", "PathBuf",
];

const C_KEYWORDS: &[&str] = &[
    "auto", "break", "case", "const", "continue", "default", "do", "else", "enum", "extern",
    "for", "goto", "if", "inline", "register", "restrict", "return", "sizeof", "static", "struct",
    "switch", "typedef", "union", "volatile", "while", "NULL", "true", "false",
];

const C_TYPES: &[&str] = &[
    "void", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "bool",
    "size_t", "ssize_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t",
    "int32_t", "int64_t", "uintptr_t",
];

const SHELL_KEYWORDS: &[&str] = &[
    "if", "then", "else", "elif", "fi", "for", "in", "do", "done", "while", "until", "case",
    "esac", "function", "return", "local", "export", "readonly", "set", "unset", "shift", "exit",
    "true", "false", "echo", "printf",
];

const JSON_KEYWORDS: &[&str] = &["true", "false", "null"];

#[inline]
fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

#[inline]
fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn push_span(spans: &mut Vec<TokenSpan>, start: usize, end: usize, kind: TokenKind) {
    if start >= end {
        return;
    }
    if let Some(last) = spans.last_mut()
        && last.kind == kind
        && last.end == start
    {
        last.end = end;
        return;
    }
    spans.push(TokenSpan { start, end, kind });
}

fn scan_quoted(bytes: &[u8], start: usize, quote: u8, allow_escape: bool) -> usize {
    let mut i = start + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if allow_escape && b == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if b == quote {
            return i + 1;
        }
        if b == b'\n' {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

fn scan_line_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

fn scan_block_comment(bytes: &[u8], start: usize) -> usize {
    let mut i = start + 2;
    while i + 1 < bytes.len() {
        if bytes[i] == b'*' && bytes[i + 1] == b'/' {
            return i + 2;
        }
        i += 1;
    }
    bytes.len()
}

fn scan_number(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    if i + 1 < bytes.len() && bytes[i] == b'0' && matches!(bytes[i + 1], b'x' | b'X' | b'b' | b'B')
    {
        i += 2;
        while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
            i += 1;
        }
        return i;
    }
    while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_' || bytes[i] == b'.') {
        i += 1;
    }
    i
}

/// Tokenizes `text` into contiguous non-overlapping [`TokenSpan`] ranges covering `0..text.len()`.
pub fn tokenize(text: &str, lang: Language) -> Vec<TokenSpan> {
    if text.is_empty() {
        return Vec::new();
    }
    if lang == Language::Plain {
        return vec![TokenSpan {
            start: 0,
            end: text.len(),
            kind: TokenKind::Plain,
        }];
    }

    let bytes = text.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0usize;
    let mut line_start = true;

    while i < bytes.len() {
        let b = bytes[i];

        if b == b'\n' {
            push_span(&mut spans, i, i + 1, TokenKind::Plain);
            i += 1;
            line_start = true;
            continue;
        }

        // Line & block comments
        match lang {
            Language::Rust | Language::C => {
                if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    let end = scan_line_end(bytes, i);
                    push_span(&mut spans, i, end, TokenKind::Comment);
                    i = end;
                    line_start = false;
                    continue;
                }
                if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    let end = scan_block_comment(bytes, i);
                    push_span(&mut spans, i, end, TokenKind::Comment);
                    i = end;
                    line_start = false;
                    continue;
                }
                // C preprocessor directives at start of line (`#include`, `#define`)
                if lang == Language::C && line_start && b == b'#' {
                    let end = scan_line_end(bytes, i);
                    push_span(&mut spans, i, end, TokenKind::Keyword);
                    i = end;
                    line_start = false;
                    continue;
                }
            }
            Language::Toml | Language::Shell => {
                if b == b'#' {
                    let end = scan_line_end(bytes, i);
                    push_span(&mut spans, i, end, TokenKind::Comment);
                    i = end;
                    line_start = false;
                    continue;
                }
            }
            Language::Json | Language::Plain => {}
        }

        // TOML `[section]` headers
        if lang == Language::Toml && line_start && b == b'[' {
            let end = scan_line_end(bytes, i);
            push_span(&mut spans, i, end, TokenKind::Type);
            i = end;
            line_start = false;
            continue;
        }

        // Strings & char literals
        if b == b'"' {
            let end = scan_quoted(bytes, i, b'"', true);
            let mut kind = TokenKind::String;
            if lang == Language::Json {
                let mut look = end;
                while look < bytes.len() && matches!(bytes[look], b' ' | b'\t') {
                    look += 1;
                }
                if look < bytes.len() && bytes[look] == b':' {
                    kind = TokenKind::Key;
                }
            }
            push_span(&mut spans, i, end, kind);
            i = end;
            line_start = false;
            continue;
        }

        if b == b'\'' && matches!(lang, Language::Toml | Language::Shell | Language::C) {
            let end = scan_quoted(bytes, i, b'\'', lang != Language::Toml);
            push_span(&mut spans, i, end, TokenKind::String);
            i = end;
            line_start = false;
            continue;
        }

        // Shell `$VAR` expansion
        if lang == Language::Shell && b == b'$' && i + 1 < bytes.len() {
            let mut end = i + 1;
            if bytes[end] == b'{' {
                while end < bytes.len() && bytes[end] != b'}' && bytes[end] != b'\n' {
                    end += 1;
                }
                if end < bytes.len() && bytes[end] == b'}' {
                    end += 1;
                }
            } else {
                while end < bytes.len() && is_ident_cont(bytes[end]) {
                    end += 1;
                }
            }
            if end > i + 1 {
                push_span(&mut spans, i, end, TokenKind::Type);
                i = end;
                line_start = false;
                continue;
            }
        }

        // Numbers
        if b.is_ascii_digit() && (i == 0 || !is_ident_cont(bytes[i - 1])) {
            let end = scan_number(bytes, i);
            push_span(&mut spans, i, end, TokenKind::Number);
            i = end;
            line_start = false;
            continue;
        }

        // Identifiers / keywords / types / TOML keys
        if is_ident_start(b) {
            let mut end = i + 1;
            while end < bytes.len()
                && (is_ident_cont(bytes[end]) || (lang == Language::Toml && bytes[end] == b'-'))
            {
                end += 1;
            }
            let word = &text[i..end];
            let kind = match lang {
                Language::Rust => {
                    if RUST_KEYWORDS.contains(&word) {
                        TokenKind::Keyword
                    } else if RUST_TYPES.contains(&word) {
                        TokenKind::Type
                    } else {
                        TokenKind::Plain
                    }
                }
                Language::C => {
                    if C_KEYWORDS.contains(&word) {
                        TokenKind::Keyword
                    } else if C_TYPES.contains(&word) {
                        TokenKind::Type
                    } else {
                        TokenKind::Plain
                    }
                }
                Language::Shell => {
                    if SHELL_KEYWORDS.contains(&word) {
                        TokenKind::Keyword
                    } else {
                        TokenKind::Plain
                    }
                }
                Language::Json => {
                    if JSON_KEYWORDS.contains(&word) {
                        TokenKind::Keyword
                    } else {
                        TokenKind::Plain
                    }
                }
                Language::Toml => {
                    if word == "true" || word == "false" {
                        TokenKind::Keyword
                    } else if line_start {
                        let mut look = end;
                        while look < bytes.len() && matches!(bytes[look], b' ' | b'\t') {
                            look += 1;
                        }
                        if look < bytes.len() && bytes[look] == b'=' {
                            TokenKind::Key
                        } else {
                            TokenKind::Plain
                        }
                    } else {
                        TokenKind::Plain
                    }
                }
                Language::Plain => TokenKind::Plain,
            };
            push_span(&mut spans, i, end, kind);
            i = end;
            line_start = false;
            continue;
        }

        // Advance one full UTF-8 character as plain text.
        let ch_len = text[i..].chars().next().map_or(1, char::len_utf8);
        if !matches!(b, b' ' | b'\t') {
            line_start = false;
        }
        push_span(&mut spans, i, i + ch_len, TokenKind::Plain);
        i += ch_len;
    }

    spans
}

/// Finds all non-overlapping case-insensitive byte ranges of `query` in `text`.
pub fn find_match_ranges(text: &str, query: &str) -> Vec<(usize, usize)> {
    if query.is_empty() || text.is_empty() {
        return Vec::new();
    }
    let hay = text.to_ascii_lowercase();
    let needle = query.to_ascii_lowercase();
    let mut matches = Vec::new();
    let mut offset = 0usize;
    while offset < hay.len() {
        let Some(pos) = hay[offset..].find(&needle) else {
            break;
        };
        let start = offset + pos;
        let end = start + needle.len();
        if text.is_char_boundary(start) && text.is_char_boundary(end) {
            matches.push((start, end));
        }
        offset = end;
    }
    matches
}

/// Builds an `egui::text::LayoutJob` with syntax colors and optional find-match highlighting.
pub fn build_layout_job(
    text: &str,
    lang: Language,
    find_query: &str,
    font_size: f32,
) -> LayoutJob {
    let mut job = LayoutJob::default();
    // Keep logical lines 1:1 with visual lines so the line-number gutter aligns cleanly.
    job.wrap.max_width = f32::INFINITY;

    let font_id = FontId::monospace(font_size);
    let spans = tokenize(text, lang);
    let matches = find_match_ranges(text, find_query);

    if matches.is_empty() {
        for span in spans {
            job.append(
                &text[span.start..span.end],
                0.0,
                TextFormat::simple(font_id.clone(), span.kind.color()),
            );
        }
        return job;
    }

    let mut m_idx = 0usize;
    for span in spans {
        let mut cursor = span.start;
        while cursor < span.end {
            while m_idx < matches.len() && matches[m_idx].1 <= cursor {
                m_idx += 1;
            }
            if m_idx < matches.len() && matches[m_idx].0 < span.end {
                let (m_start, m_end) = matches[m_idx];
                if cursor < m_start {
                    let seg_end = m_start.min(span.end);
                    job.append(
                        &text[cursor..seg_end],
                        0.0,
                        TextFormat::simple(font_id.clone(), span.kind.color()),
                    );
                    cursor = seg_end;
                    continue;
                }
                let seg_end = m_end.min(span.end);
                let mut fmt = TextFormat::simple(font_id.clone(), Color32::WHITE);
                fmt.background = BG_MATCH;
                job.append(&text[cursor..seg_end], 0.0, fmt);
                cursor = seg_end;
            } else {
                job.append(
                    &text[cursor..span.end],
                    0.0,
                    TextFormat::simple(font_id.clone(), span.kind.color()),
                );
                cursor = span.end;
            }
        }
    }

    job
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_supported_languages() {
        assert_eq!(Language::from_path(Some(Path::new("/ext4/main.rs"))), Language::Rust);
        assert_eq!(Language::from_path(Some(Path::new("/ext4/a.c"))), Language::C);
        assert_eq!(Language::from_path(Some(Path::new("/ext4/a.h"))), Language::C);
        assert_eq!(Language::from_path(Some(Path::new("/ext4/Cargo.toml"))), Language::Toml);
        assert_eq!(Language::from_path(Some(Path::new("/ext4/pkg.json"))), Language::Json);
        assert_eq!(Language::from_path(Some(Path::new("/ext4/run.sh"))), Language::Shell);
        assert_eq!(Language::from_path(Some(Path::new("/ext4/readme.txt"))), Language::Plain);
        assert_eq!(Language::from_path(None), Language::Plain);
    }

    #[test]
    fn tokenizes_rust_keywords_strings_comments_numbers_and_types() {
        let src = "fn main() {\n    // greet\n    let count: usize = 42;\n    let s = \"hello\";\n}\n";
        let spans = tokenize(src, Language::Rust);
        let reconstructed: String = spans.iter().map(|s| &src[s.start..s.end]).collect();
        assert_eq!(reconstructed, src);

        assert!(spans.iter().any(|s| s.kind == TokenKind::Keyword && &src[s.start..s.end] == "fn"));
        assert!(spans.iter().any(|s| s.kind == TokenKind::Comment && &src[s.start..s.end] == "// greet"));
        assert!(spans.iter().any(|s| s.kind == TokenKind::Type && &src[s.start..s.end] == "usize"));
        assert!(spans.iter().any(|s| s.kind == TokenKind::Number && &src[s.start..s.end] == "42"));
        assert!(spans.iter().any(|s| s.kind == TokenKind::String && &src[s.start..s.end] == "\"hello\""));
    }

    #[test]
    fn tokenizes_c_toml_json_and_shell() {
        let c_src = "#include <stdio.h>\n/* block */\nint x = 0x10;\n";
        let c_spans = tokenize(c_src, Language::C);
        assert!(c_spans.iter().any(|s| s.kind == TokenKind::Keyword && &c_src[s.start..s.end] == "#include <stdio.h>"));
        assert!(c_spans.iter().any(|s| s.kind == TokenKind::Comment && &c_src[s.start..s.end] == "/* block */"));
        assert!(c_spans.iter().any(|s| s.kind == TokenKind::Type && &c_src[s.start..s.end] == "int"));
        assert!(c_spans.iter().any(|s| s.kind == TokenKind::Number && &c_src[s.start..s.end] == "0x10"));

        let toml_src = "[package]\nname = \"cairn\"\nflag = true # ok\n";
        let t_spans = tokenize(toml_src, Language::Toml);
        assert!(t_spans.iter().any(|s| s.kind == TokenKind::Type && &toml_src[s.start..s.end] == "[package]"));
        assert!(t_spans.iter().any(|s| s.kind == TokenKind::Key && &toml_src[s.start..s.end] == "name"));
        assert!(t_spans.iter().any(|s| s.kind == TokenKind::String && &toml_src[s.start..s.end] == "\"cairn\""));
        assert!(t_spans.iter().any(|s| s.kind == TokenKind::Keyword && &toml_src[s.start..s.end] == "true"));
        assert!(t_spans.iter().any(|s| s.kind == TokenKind::Comment && &toml_src[s.start..s.end] == "# ok"));

        let json_src = "{\"enabled\": true, \"count\": 7}";
        let j_spans = tokenize(json_src, Language::Json);
        assert!(j_spans.iter().any(|s| s.kind == TokenKind::Key && &json_src[s.start..s.end] == "\"enabled\""));
        assert!(j_spans.iter().any(|s| s.kind == TokenKind::Keyword && &json_src[s.start..s.end] == "true"));
        assert!(j_spans.iter().any(|s| s.kind == TokenKind::Number && &json_src[s.start..s.end] == "7"));

        let sh_src = "if [ -n \"$HOME\" ]; then echo 'hi'; fi\n";
        let s_spans = tokenize(sh_src, Language::Shell);
        assert!(s_spans.iter().any(|s| s.kind == TokenKind::Keyword && &sh_src[s.start..s.end] == "if"));
        assert!(s_spans.iter().any(|s| s.kind == TokenKind::Keyword && &sh_src[s.start..s.end] == "echo"));
        assert!(s_spans.iter().any(|s| s.kind == TokenKind::String && &sh_src[s.start..s.end] == "'hi'"));
    }

    #[test]
    fn find_match_ranges_counts_case_insensitively_and_builds_layout_job() {
        let src = "let alpha = Alpha + ALPHA;\n// alpha";
        let matches = find_match_ranges(src, "alpha");
        assert_eq!(matches.len(), 4);
        assert!(find_match_ranges(src, "").is_empty());

        let job = build_layout_job(src, Language::Rust, "alpha", 13.0);
        assert_eq!(job.text, src);
        assert!(job.sections.iter().any(|sec| sec.format.background == BG_MATCH));
    }
}
