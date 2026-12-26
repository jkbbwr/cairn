//! Zero-dependency procedural macros for Cairn OS userspace applications (`#[cairn::main]`).
//!
//! Generates the bare-metal `_start` entry point in `.text._start`, installs a demand-zero
//! `#[global_allocator]` (`cairn::DemandZeroHeap`) unless `no_heap` is specified, installs a
//! panic handler that reports panics over Cairn's active output channel, and delegates to the
//! annotated function with automatic [`cairn::Termination`] exit handling.

extern crate proc_macro;

use proc_macro::{Delimiter, TokenStream, TokenTree};

/// Default demand-zero virtual heap size (64 MiB, faulted lazily by Ring-0 — zero physical
/// frames are charged until pages are actually touched).
const DEFAULT_HEAP_BYTES: usize = 64 * 1024 * 1024;

enum HeapConfig {
    None,
    Bytes(usize),
}

fn compile_error(msg: &str) -> TokenStream {
    let escaped = msg.replace('\\', "\\\\").replace('"', "\\\"");
    format!("::core::compile_error!(\"{escaped}\");")
        .parse()
        .unwrap()
}

fn parse_size_spec(raw: &str) -> Result<usize, &'static str> {
    let s = raw.trim().trim_matches('"').replace('_', "");
    if s.is_empty() {
        return Err("heap size must not be empty");
    }
    let (num_str, mult) = if let Some(n) = s.strip_suffix("MiB").or_else(|| s.strip_suffix("MB")).or_else(|| s.strip_suffix('M')) {
        (n, 1024usize * 1024)
    } else if let Some(n) = s.strip_suffix("KiB").or_else(|| s.strip_suffix("KB")).or_else(|| s.strip_suffix('K')) {
        (n, 1024usize)
    } else if let Some(n) = s.strip_suffix('B') {
        (n, 1usize)
    } else {
        (s.as_str(), 1usize)
    };
    let val: usize = num_str
        .parse()
        .map_err(|_| "invalid heap size (expected integer bytes or e.g. \"2M\", \"512K\")")?;
    let bytes = val.checked_mul(mult).ok_or("heap size overflow")?;
    if bytes == 0 {
        return Err("heap size must be > 0 (use `no_heap` to disable the heap)");
    }
    Ok(bytes)
}

fn parse_attr(attr: TokenStream) -> Result<HeapConfig, &'static str> {
    let tokens: Vec<TokenTree> = attr.into_iter().collect();
    if tokens.is_empty() {
        return Ok(HeapConfig::Bytes(DEFAULT_HEAP_BYTES));
    }

    match tokens.as_slice() {
        [TokenTree::Ident(id)] if id.to_string() == "no_heap" => Ok(HeapConfig::None),
        [TokenTree::Ident(id), TokenTree::Punct(eq), TokenTree::Literal(lit)]
            if id.to_string() == "heap" && eq.as_char() == '=' =>
        {
            Ok(HeapConfig::Bytes(parse_size_spec(&lit.to_string())?))
        }
        _ => Err(
            "invalid #[cairn::main] attribute; expected `#[cairn::main]`, `#[cairn::main(no_heap)]`, or `#[cairn::main(heap = \"2M\")]`",
        ),
    }
}

/// Extract the function name identifier immediately following the `fn` keyword.
fn find_fn_name(item: &TokenStream) -> Option<String> {
    let mut iter = item.clone().into_iter().peekable();
    while let Some(tt) = iter.next() {
        match tt {
            TokenTree::Ident(id) if id.to_string() == "fn" => {
                if let Some(TokenTree::Ident(name)) = iter.next() {
                    return Some(name.to_string());
                }
                return None;
            }
            // Skip outer attributes like `#[allow(...)]`.
            TokenTree::Punct(p) if p.as_char() == '#' => {
                if let Some(TokenTree::Group(g)) = iter.peek()
                    && g.delimiter() == Delimiter::Bracket
                {
                    let _ = iter.next();
                }
            }
            _ => {}
        }
    }
    None
}

/// Marks a function as the Cairn OS userspace application entry point.
///
/// # Examples
///
/// ```ignore
/// #![no_std]
/// #![no_main]
///
/// use cairn::prelude::*;
///
/// #[cairn::main]
/// fn main() -> Result<()> {
///     println!("Hello from Cairn OS!");
///     Ok(())
/// }
/// ```
///
/// Optional arguments:
/// - `#[cairn::main]` — enables a 2 MiB demand-zero heap (`DemandZeroHeap`).
/// - `#[cairn::main(heap = "4M")]` / `#[cairn::main(heap = 1048576)]` — custom heap size.
/// - `#[cairn::main(no_heap)]` — disables `#[global_allocator]` setup for zero-alloc binaries.
#[proc_macro_attribute]
pub fn main(attr: TokenStream, item: TokenStream) -> TokenStream {
    let heap_cfg = match parse_attr(attr) {
        Ok(cfg) => cfg,
        Err(msg) => return compile_error(msg),
    };

    let Some(fn_name) = find_fn_name(&item) else {
        return compile_error("#[cairn::main] can only be applied to a `fn` item");
    };

    let glue_src = match heap_cfg {
        HeapConfig::Bytes(bytes) => format!(
            r#"
#[global_allocator]
static __CAIRN_GLOBAL_HEAP: ::cairn::DemandZeroHeap = ::cairn::DemandZeroHeap::new();

#[panic_handler]
fn __cairn_panic_handler(info: &::core::panic::PanicInfo) -> ! {{
    ::cairn::__rt::handle_panic(info)
}}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {{
    ::cairn::__rt::run_entry(
        boot_ptr,
        ::core::option::Option::Some((&__CAIRN_GLOBAL_HEAP, {bytes}usize)),
        {fn_name},
    )
}}
"#
        ),
        HeapConfig::None => format!(
            r#"
#[panic_handler]
fn __cairn_panic_handler(info: &::core::panic::PanicInfo) -> ! {{
    ::cairn::__rt::handle_panic(info)
}}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {{
    ::cairn::__rt::run_entry(
        boot_ptr,
        ::core::option::Option::None,
        {fn_name},
    )
}}
"#
        ),
    };

    let mut out = item;
    let glue: TokenStream = glue_src.parse().expect("valid generated entry glue");
    out.extend(glue);
    out
}
