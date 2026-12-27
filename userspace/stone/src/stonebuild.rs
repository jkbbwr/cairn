//! Pure `#![no_std]` declarative `STONEBUILD` parser and on-device build planner.
//!
//! Supports both declarative `STONEBUILD` recipes (e.g. `ports/hello-src/STONEBUILD`)
//! and bash-array + `build()`/`package()` recipes (e.g. `ports/doom/STONEBUILD`) without
//! requiring an external shell interpreter during `stone build` / `stone install <pkg>-src`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Bundled asset declared in a `STONEBUILD` recipe (`assets=(...)` or `install_asset`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoneBuildAsset {
    pub src: String,
    pub dest: String,
    pub tags: Vec<(String, String)>,
}

/// Parsed representation of a `STONEBUILD` recipe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoneBuild {
    pub pkgname: String,
    pub pkgver: String,
    pub pkgrel: String,
    pub pkgdesc: String,
    pub arch: Vec<String>,
    pub makedepends: Vec<String>,
    pub depends: Vec<String>,
    pub tags: Vec<(String, String)>,
    pub sources: Vec<String>,
    pub cc_sources: Vec<String>,
    pub cflags: Vec<String>,
    pub ldflags: Vec<String>,
    pub assets: Vec<StoneBuildAsset>,
    pub bin_name: String,
    pub bin_output: String,
    pub build_cmd: Option<String>,
    pub uses_custom_libc_srcs: bool,
}

/// Single compiler invocation planned for `tcc`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompileStep {
    pub src_path: String,
    pub obj_path: String,
    pub args: Vec<String>,
}

/// Concrete build plan ready for on-device execution by `stone build`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildPlan {
    pub obj_dir: String,
    pub out_elf: String,
    pub compile_steps: Vec<CompileStep>,
    pub link_args: Vec<String>,
}

impl StoneBuild {
    /// Parse a `STONEBUILD` UTF-8 text file into a structured [`StoneBuild`].
    #[forbid(unsafe_code)]
    pub fn parse(raw: &str) -> Result<Self, String> {
        let mut scalars: BTreeMap<String, String> = BTreeMap::new();
        let mut arrays: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut build_body: Vec<String> = Vec::new();
        let mut package_body: Vec<String> = Vec::new();

        let lines: Vec<&str> = raw
            .lines()
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .collect();
        let mut idx = 0usize;

        while idx < lines.len() {
            let line = strip_comment(lines[idx]).trim();
            idx += 1;
            if line.is_empty() {
                continue;
            }

            // Detect function blocks: `build() {` or `package() {`
            if let Some(fn_name) = parse_fn_header(line) {
                let mut depth = count_braces(line);
                let mut body = Vec::new();
                while idx < lines.len() && depth > 0 {
                    let raw_body_line = lines[idx];
                    idx += 1;
                    let cleaned = strip_comment(raw_body_line).trim();
                    depth += count_braces(cleaned);
                    if depth == 0 && cleaned == "}" {
                        break;
                    }
                    if !cleaned.is_empty() {
                        body.push(String::from(cleaned));
                    }
                }
                match fn_name {
                    "build" => build_body = body,
                    "package" => package_body = body,
                    _ => {}
                }
                continue;
            }

            let Some((raw_key, raw_val)) = line.split_once('=') else {
                continue;
            };
            let key = raw_key.trim();
            if !is_valid_ident(key) {
                continue;
            }
            let val = raw_val.trim();

            if let Some(after_open) = val.strip_prefix('(') {
                // Single-line or multi-line bash array.
                let mut collected = String::new();
                if let Some(close_pos) = find_unquoted_char(after_open, ')') {
                    collected.push_str(&after_open[..close_pos]);
                } else {
                    collected.push_str(after_open);
                    collected.push(' ');
                    while idx < lines.len() {
                        let next_line = strip_comment(lines[idx]);
                        idx += 1;
                        if let Some(close_pos) = find_unquoted_char(next_line, ')') {
                            collected.push_str(&next_line[..close_pos]);
                            break;
                        }
                        collected.push_str(next_line);
                        collected.push(' ');
                    }
                }
                let items = split_shell_words(&collected);
                arrays.insert(String::from(key), items);
            } else {
                let unquoted = unquote_scalar(val);
                scalars.insert(String::from(key), unquoted);
            }
        }

        let pkgname = scalars
            .get("pkgname")
            .cloned()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| String::from("STONEBUILD missing required 'pkgname'"))?;
        let pkgver = scalars
            .get("pkgver")
            .cloned()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| String::from("STONEBUILD missing required 'pkgver'"))?;
        let pkgrel = scalars
            .get("pkgrel")
            .cloned()
            .unwrap_or_else(|| String::from("1"));
        let pkgdesc = scalars.get("pkgdesc").cloned().unwrap_or_default();

        let arch = arrays.get("arch").cloned().unwrap_or_default();
        let makedepends = get_list(&arrays, &scalars, "makedepends");
        let depends = get_list(&arrays, &scalars, "depends");
        let sources = arrays
            .get("sources")
            .or_else(|| arrays.get("source"))
            .cloned()
            .unwrap_or_default();

        let mut tags: Vec<(String, String)> = Vec::new();
        for item in get_list(&arrays, &scalars, "tags") {
            if let Some((k, v)) = item.split_once('=')
                && !k.is_empty()
            {
                upsert_tag(&mut tags, k, v);
            }
        }

        let mut cc_sources = get_list(&arrays, &scalars, "cc_sources");
        let mut cflags = if let Some(arr) = arrays.get("cflags") {
            arr.clone()
        } else if let Some(s) = scalars.get("cflags") {
            split_shell_words(s)
        } else {
            Vec::new()
        };
        let ldflags = if let Some(arr) = arrays.get("ldflags") {
            arr.clone()
        } else if let Some(s) = scalars.get("ldflags") {
            split_shell_words(s)
        } else {
            Vec::new()
        };
        let build_cmd = scalars.get("build_cmd").cloned().filter(|s| !s.is_empty());

        let mut assets: Vec<StoneBuildAsset> = Vec::new();
        for item in get_list(&arrays, &scalars, "assets") {
            if let Some((dest, src)) = item.split_once('=') {
                assets.push(StoneBuildAsset {
                    src: String::from(src),
                    dest: String::from(dest),
                    tags: Vec::new(),
                });
            } else if !item.is_empty() {
                assets.push(StoneBuildAsset {
                    src: item.clone(),
                    dest: item,
                    tags: Vec::new(),
                });
            }
        }

        let mut bin_name = pkgname.clone();
        let mut bin_output = format!("build/{pkgname}.elf");
        let mut uses_custom_libc_srcs = false;

        // Extract compiler flags, source loops, and output name from `build() { ... }`.
        parse_build_block(
            &build_body,
            &arrays,
            &mut cflags,
            &mut cc_sources,
            &mut bin_output,
            &mut uses_custom_libc_srcs,
        );

        // Extract `install_bin` and `install_asset` calls from `package() { ... }`.
        parse_package_block(
            &package_body,
            &mut bin_output,
            &mut bin_name,
            &mut tags,
            &mut assets,
        );

        Ok(Self {
            pkgname,
            pkgver,
            pkgrel,
            pkgdesc,
            arch,
            makedepends,
            depends,
            tags,
            sources,
            cc_sources,
            cflags,
            ldflags,
            assets,
            bin_name,
            bin_output,
            build_cmd,
            uses_custom_libc_srcs,
        })
    }

    /// Expand variables and generate concrete compile + link steps for on-device `tcc`.
    #[forbid(unsafe_code)]
    pub fn resolve_build_plan(
        &self,
        work_dir: &str,
        sdk_root: &str,
    ) -> Result<BuildPlan, String> {
        let work = work_dir.trim_end_matches('/');
        let sdk = sdk_root.trim_end_matches('/');
        let sdk_inc = format!("{sdk}/include");
        let libc_inc = format!("{sdk}/cairn-libc/include");
        let libc_src = format!("{sdk}/cairn-libc/src");
        let rt_lib = format!("{sdk}/lib/libcairn_c_rt.a");
        let libc_lib = format!("{sdk}/lib/libcairn_libc.a");

        if self.cc_sources.is_empty() {
            return Err(format!(
                "STONEBUILD for '{}' has no C source files (cc_sources or build() loop)",
                self.pkgname
            ));
        }

        let mut expanded_cflags: Vec<String> = Vec::new();
        let mut has_sdk_inc = false;
        let mut has_libc_inc = false;
        for flag in &self.cflags {
            let expanded = expand_sdk_vars(flag, &sdk_inc, &libc_inc, &libc_src, &rt_lib, &libc_lib);
            let resolved = if let Some(inc_path) = expanded.strip_prefix("-I") {
                if inc_path.starts_with('/') {
                    if inc_path == sdk_inc {
                        has_sdk_inc = true;
                    }
                    if inc_path == libc_inc {
                        has_libc_inc = true;
                    }
                    format!("-I{inc_path}")
                } else {
                    format!("-I{work}/{inc_path}")
                }
            } else {
                expanded
            };
            expanded_cflags.push(resolved);
        }
        if !has_sdk_inc {
            expanded_cflags.push(format!("-I{sdk_inc}"));
        }
        if !has_libc_inc {
            expanded_cflags.push(format!("-I{libc_inc}"));
        }

        let obj_dir = format!("{work}/build/obj");
        let out_elf = if self.bin_output.starts_with('/') {
            self.bin_output.clone()
        } else {
            format!("{work}/{}", self.bin_output)
        };

        let mut compile_steps = Vec::with_capacity(self.cc_sources.len());
        let mut obj_paths = Vec::with_capacity(self.cc_sources.len());

        for (i, raw_src) in self.cc_sources.iter().enumerate() {
            let expanded = expand_sdk_vars(raw_src, &sdk_inc, &libc_inc, &libc_src, &rt_lib, &libc_lib);
            let src_path = if expanded.starts_with('/') {
                expanded
            } else {
                format!("{work}/{expanded}")
            };
            let stem = src_path
                .rsplit('/')
                .next()
                .unwrap_or("unit")
                .trim_end_matches(".c");
            let obj_path = format!("{obj_dir}/{i:03}_{stem}.o");

            let mut args = expanded_cflags.clone();
            args.push(String::from("-c"));
            args.push(src_path.clone());
            args.push(String::from("-o"));
            args.push(obj_path.clone());

            compile_steps.push(CompileStep {
                src_path,
                obj_path: obj_path.clone(),
                args,
            });
            obj_paths.push(obj_path);
        }

        let mut link_args = Vec::new();
        link_args.push(String::from("-nostdlib"));
        link_args.push(String::from("-o"));
        link_args.push(out_elf.clone());
        link_args.extend(obj_paths);
        if !self.uses_custom_libc_srcs {
            link_args.push(libc_lib.clone());
        }
        link_args.push(rt_lib.clone());
        for lf in &self.ldflags {
            link_args.push(expand_sdk_vars(
                lf, &sdk_inc, &libc_inc, &libc_src, &rt_lib, &libc_lib,
            ));
        }

        Ok(BuildPlan {
            obj_dir,
            out_elf,
            compile_steps,
            link_args,
        })
    }
}

#[forbid(unsafe_code)]
fn expand_sdk_vars(
    s: &str,
    sdk_inc: &str,
    libc_inc: &str,
    libc_src: &str,
    rt_lib: &str,
    libc_lib: &str,
) -> String {
    let mut out = String::from(s);
    for (pat, rep) in [
        ("${SDK_INC}", sdk_inc),
        ("$SDK_INC", sdk_inc),
        ("${LIBC_INC}", libc_inc),
        ("$LIBC_INC", libc_inc),
        ("${LIBC_SRC}", libc_src),
        ("$LIBC_SRC", libc_src),
        ("${RT_LIB}", rt_lib),
        ("$RT_LIB", rt_lib),
        ("${LIBC_LIB}", libc_lib),
        ("$LIBC_LIB", libc_lib),
    ] {
        if out.contains(pat) {
            out = out.replace(pat, rep);
        }
    }
    out
}

#[forbid(unsafe_code)]
fn parse_build_block(
    body: &[String],
    arrays: &BTreeMap<String, Vec<String>>,
    cflags: &mut Vec<String>,
    cc_sources: &mut Vec<String>,
    bin_output: &mut String,
    uses_custom_libc_srcs: &mut bool,
) {
    let mut active_loop_var: Option<String> = None;
    let mut active_loop_array: Option<String> = None;

    for line in body {
        let trimmed = line.trim();

        // Extract `CFLAGS="..."`
        if let Some(rest) = trimmed.strip_prefix("CFLAGS=") {
            let val = unquote_scalar(rest.trim());
            for tok in split_shell_words(&val) {
                if !cflags.contains(&tok) {
                    cflags.push(tok);
                }
            }
            continue;
        }

        // Detect `for f in "${array_name[@]}"; do`
        if let Some(rest) = trimmed.strip_prefix("for ") {
            if let Some((var, after_in)) = rest.split_once(" in ") {
                let var = var.trim();
                if let Some(start) = after_in.find("${")
                    && let Some(end) = after_in[start + 2..].find("[@]}")
                {
                    let arr_name = &after_in[start + 2..start + 2 + end];
                    active_loop_var = Some(String::from(var));
                    active_loop_array = Some(String::from(arr_name));
                }
            }
            continue;
        }

        if trimmed == "done" {
            active_loop_var = None;
            active_loop_array = None;
            continue;
        }

        // Detect `$CC ... -c "<prefix>/$f"` inside a `for` loop
        let words = split_shell_words(trimmed);
        if let (Some(var), Some(arr_name)) = (&active_loop_var, &active_loop_array) {
            let needle = format!("${var}");
            if let Some(c_idx) = words.iter().position(|w| w == "-c")
                && let Some(src_pat) = words.get(c_idx + 1)
                && src_pat.contains(&needle)
                && let Some(items) = arrays.get(arr_name)
            {
                if src_pat.contains("$LIBC_SRC") || src_pat.contains("${LIBC_SRC}") {
                    *uses_custom_libc_srcs = true;
                }
                for item in items {
                    let concrete = src_pat.replace(&needle, item);
                    if !cc_sources.contains(&concrete) {
                        cc_sources.push(concrete);
                    }
                }
            }
            continue;
        }

        // Detect final link line `$CC -o "build/doom.elf" ...` (without `-c`)
        if !words.iter().any(|w| w == "-c")
            && let Some(o_idx) = words.iter().position(|w| w == "-o")
            && let Some(out) = words.get(o_idx + 1)
            && !out.is_empty()
            && !out.contains('$')
        {
            *bin_output = out.clone();
        }
    }
}

#[forbid(unsafe_code)]
fn parse_package_block(
    body: &[String],
    bin_output: &mut String,
    bin_name: &mut String,
    tags: &mut Vec<(String, String)>,
    assets: &mut Vec<StoneBuildAsset>,
) {
    // Rejoin backslash-continued lines inside `package() { ... }`.
    let mut joined_lines: Vec<String> = Vec::new();
    let mut current = String::new();
    for line in body {
        let t = line.trim();
        if let Some(stripped) = t.strip_suffix('\\') {
            current.push_str(stripped.trim_end());
            current.push(' ');
        } else {
            current.push_str(t);
            joined_lines.push(core::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        joined_lines.push(current);
    }

    for line in &joined_lines {
        let words = split_shell_words(line);
        let Some(cmd) = words.first().map(String::as_str) else {
            continue;
        };
        match cmd {
            "install_bin" => {
                if let Some(src) = words.get(1) {
                    *bin_output = src.clone();
                }
                if let Some(dest) = words.get(2) {
                    *bin_name = dest.clone();
                }
                for tag_word in words.iter().skip(3) {
                    if let Some((k, v)) = tag_word.split_once('=')
                        && !k.is_empty()
                    {
                        upsert_tag(tags, k, v);
                    }
                }
            }
            "install_asset" => {
                if let (Some(src), Some(dest)) = (words.get(1), words.get(2)) {
                    let mut asset_tags = Vec::new();
                    for tag_word in words.iter().skip(3) {
                        if let Some((k, v)) = tag_word.split_once('=')
                            && !k.is_empty()
                        {
                            upsert_tag(&mut asset_tags, k, v);
                        }
                    }
                    if !assets.iter().any(|a| a.dest == *dest) {
                        assets.push(StoneBuildAsset {
                            src: src.clone(),
                            dest: dest.clone(),
                            tags: asset_tags,
                        });
                    }
                }
            }
            _ => {}
        }
    }
}

#[forbid(unsafe_code)]
fn upsert_tag(tags: &mut Vec<(String, String)>, key: &str, val: &str) {
    if let Some((_, existing)) = tags.iter_mut().find(|(k, _)| k == key) {
        *existing = String::from(val);
    } else {
        tags.push((String::from(key), String::from(val)));
    }
}

#[forbid(unsafe_code)]
fn get_list(
    arrays: &BTreeMap<String, Vec<String>>,
    scalars: &BTreeMap<String, String>,
    key: &str,
) -> Vec<String> {
    if let Some(arr) = arrays.get(key) {
        return arr.clone();
    }
    if let Some(val) = scalars.get(key) {
        return val
            .split([',', ' '])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
    }
    Vec::new()
}

#[forbid(unsafe_code)]
fn parse_fn_header(line: &str) -> Option<&str> {
    let before_brace = line.strip_suffix('{')?.trim();
    let name = before_brace.strip_suffix("()")?.trim();
    if is_valid_ident(name) {
        Some(name)
    } else {
        None
    }
}

#[forbid(unsafe_code)]
fn is_valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[forbid(unsafe_code)]
fn strip_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut prev_space = true;
    for (idx, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
                prev_space = false;
            }
            '"' if !in_single => {
                in_double = !in_double;
                prev_space = false;
            }
            '#' if !in_single && !in_double && prev_space => {
                return &line[..idx];
            }
            c if c.is_whitespace() => {
                prev_space = true;
            }
            _ => {
                prev_space = false;
            }
        }
    }
    line
}

#[forbid(unsafe_code)]
fn count_braces(line: &str) -> i32 {
    let mut in_single = false;
    let mut in_double = false;
    let mut delta = 0i32;
    for ch in line.chars() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '{' if !in_single && !in_double => delta += 1,
            '}' if !in_single && !in_double => delta -= 1,
            _ => {}
        }
    }
    delta
}

#[forbid(unsafe_code)]
fn find_unquoted_char(s: &str, target: char) -> Option<usize> {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in s.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            c if c == target && !in_single && !in_double => return Some(idx),
            _ => {}
        }
    }
    None
}

#[forbid(unsafe_code)]
fn unquote_scalar(s: &str) -> String {
    let s = s.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        String::from(&s[1..s.len() - 1])
    } else {
        String::from(s)
    }
}

/// Split a shell-like line into tokens, respecting `'...'` and `"..."` quotes.
#[forbid(unsafe_code)]
pub fn split_shell_words(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut has_token = false;

    for ch in input.chars() {
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
                has_token = true;
            }
            '"' if !in_single => {
                in_double = !in_double;
                has_token = true;
            }
            c if c.is_whitespace() && !in_single && !in_double => {
                if has_token {
                    out.push(core::mem::take(&mut cur));
                    has_token = false;
                }
            }
            c => {
                cur.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn parses_real_doom_stonebuild_and_plans_compile_steps() {
        let raw = include_str!("../../../ports/doom/STONEBUILD");
        let sb = StoneBuild::parse(raw).expect("parse ports/doom/STONEBUILD");

        assert_eq!(sb.pkgname, "doom");
        assert_eq!(sb.pkgver, "1.10");
        assert_eq!(sb.bin_name, "doom");
        assert_eq!(sb.bin_output, "build/doom.elf");
        assert_eq!(
            sb.makedepends,
            vec![String::from("tcc"), String::from("cairn-sdk")]
        );
        assert!(sb.uses_custom_libc_srcs);
        // 65 doom_core_srcs + 7 cairn_port_srcs + 7 cairn_libc_srcs = 79 files
        assert!(
            sb.cc_sources.len() >= 70,
            "expected >= 70 doom C sources, got {}",
            sb.cc_sources.len()
        );
        assert!(sb.cc_sources.iter().any(|s| s == "upstream/linuxdoom-1.10/d_main.c"));
        assert!(sb.cc_sources.iter().any(|s| s == "cairn/cairn_start.c"));
        assert!(sb.cc_sources.iter().any(|s| s == "$LIBC_SRC/stdio.c"));

        assert!(sb.tags.iter().any(|(k, v)| k == "ui" && v == "gui"));
        assert!(sb.tags.iter().any(|(k, v)| k == "label" && v == "DOOM"));
        assert!(sb.tags.iter().any(|(k, v)| k == "icon" && v == "doom"));
        assert!(sb.tags.iter().any(|(k, v)| k == "audio" && v == "play"));

        assert_eq!(sb.assets.len(), 1);
        assert_eq!(sb.assets[0].src, "DOOM.wad");
        assert_eq!(sb.assets[0].dest, "DOOM.wad");

        let plan = sb
            .resolve_build_plan("/ext4/src/doom", "/ext4/sdk")
            .expect("resolve doom build plan");
        assert_eq!(plan.out_elf, "/ext4/src/doom/build/doom.elf");
        assert_eq!(plan.compile_steps.len(), sb.cc_sources.len());
        assert!(
            plan.compile_steps[0]
                .args
                .iter()
                .any(|a| a == "-DNORMALUNIX")
        );
        assert!(
            plan.compile_steps[0]
                .args
                .iter()
                .any(|a| a == "-I/ext4/sdk/include")
        );
        assert!(
            plan.compile_steps[0]
                .args
                .iter()
                .any(|a| a == "-I/ext4/src/doom/cairn")
        );
        assert!(plan.link_args.iter().any(|a| a == "/ext4/sdk/lib/libcairn_c_rt.a"));
        assert!(!plan.link_args.iter().any(|a| a == "/ext4/sdk/lib/libcairn_libc.a"));
    }

    #[test]
    fn parses_real_hello_src_stonebuild_and_plans_compile_steps() {
        let raw = include_str!("../../../ports/hello-src/STONEBUILD");
        let sb = StoneBuild::parse(raw).expect("parse ports/hello-src/STONEBUILD");

        assert_eq!(sb.pkgname, "hello-src");
        assert_eq!(sb.pkgver, "0.1.0");
        assert_eq!(
            sb.makedepends,
            vec![String::from("tcc"), String::from("cairn-sdk")]
        );
        assert_eq!(sb.cc_sources, vec![String::from("main.c")]);
        assert!(!sb.uses_custom_libc_srcs);

        let plan = sb
            .resolve_build_plan("/ext4/src/hello-src", "/ext4/sdk")
            .expect("resolve hello-src build plan");
        assert_eq!(plan.compile_steps.len(), 1);
        assert_eq!(plan.compile_steps[0].src_path, "/ext4/src/hello-src/main.c");
        assert_eq!(plan.out_elf, "/ext4/src/hello-src/build/hello-src.elf");
        assert!(plan.link_args.iter().any(|a| a == "/ext4/sdk/lib/libcairn_libc.a"));
        assert!(plan.link_args.iter().any(|a| a == "/ext4/sdk/lib/libcairn_c_rt.a"));
    }

    #[test]
    fn parses_declarative_stonebuild_with_depends_ldflags_assets_and_build_cmd() {
        let raw = r#"
pkgname=demo-tool
pkgver=2.3.4
pkgdesc="Declarative test recipe"
makedepends=(tcc cairn-sdk)
depends=(sqlite3)
tags=("ui=cli" "label=Demo Tool")
cc_sources=(src/a.c src/b.c)
cflags="-O2 -DFOO=1"
ldflags="-Wl,--gc-sections"
assets=("demo.dat=data/demo.dat")
build_cmd="tcc -o build/demo-tool.elf src/a.c"
"#;
        let sb = StoneBuild::parse(raw).expect("parse declarative STONEBUILD");
        assert_eq!(sb.pkgname, "demo-tool");
        assert_eq!(sb.pkgver, "2.3.4");
        assert_eq!(sb.depends, vec![String::from("sqlite3")]);
        assert_eq!(sb.cflags, vec![String::from("-O2"), String::from("-DFOO=1")]);
        assert_eq!(sb.ldflags, vec![String::from("-Wl,--gc-sections")]);
        assert_eq!(sb.assets.len(), 1);
        assert_eq!(sb.assets[0].dest, "demo.dat");
        assert_eq!(sb.assets[0].src, "data/demo.dat");
        assert_eq!(
            sb.build_cmd.as_deref(),
            Some("tcc -o build/demo-tool.elf src/a.c")
        );
    }
}
