//! Zero-dependency procedural macros for Cairn OS userspace applications (`#[cairn::main]`).
//!
//! Generates the bare-metal `_start` entry point in `.text._start`, installs a demand-zero
//! `#[global_allocator]` (`cairn::DemandZeroHeap`) unless `no_heap` is specified, installs a
//! panic handler that reports panics over Cairn's active output channel, and delegates to the
//! annotated function — supporting both synchronous `fn main()` and asynchronous
//! `async fn main()` via [`cairn::task::block_on`] — with automatic [`cairn::Termination`]
//! exit handling.

extern crate proc_macro;

use proc_macro::{Delimiter, TokenStream, TokenTree};

/// Default demand-zero virtual heap reservation (4 GiB, faulted lazily by Ring-0 — zero
/// physical frames are charged until pages are actually touched; physical memory is governed
/// by the domain's kernel `MemoryQuota` capability).
const DEFAULT_HEAP_BYTES: usize = 4 * 1024 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
enum HeapConfig {
    None,
    Bytes(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SimpleDelimiter {
    Parenthesis,
    Brace,
    Bracket,
    None,
}

#[derive(Debug, PartialEq, Eq)]
enum SimpleToken {
    Ident(String),
    Punct(char),
    Literal(String),
    Group(SimpleDelimiter),
}

#[derive(Debug, PartialEq, Eq)]
struct FnHeader {
    name: String,
    is_async: bool,
}

fn collect_simple_tokens(stream: TokenStream) -> Vec<SimpleToken> {
    stream
        .into_iter()
        .map(|tt| match tt {
            TokenTree::Ident(id) => SimpleToken::Ident(id.to_string()),
            TokenTree::Punct(p) => SimpleToken::Punct(p.as_char()),
            TokenTree::Literal(lit) => SimpleToken::Literal(lit.to_string()),
            TokenTree::Group(g) => SimpleToken::Group(match g.delimiter() {
                Delimiter::Parenthesis => SimpleDelimiter::Parenthesis,
                Delimiter::Brace => SimpleDelimiter::Brace,
                Delimiter::Bracket => SimpleDelimiter::Bracket,
                Delimiter::None => SimpleDelimiter::None,
            }),
        })
        .collect()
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
    let (num_str, mult) = if let Some(n) = s
        .strip_suffix("MiB")
        .or_else(|| s.strip_suffix("MB"))
        .or_else(|| s.strip_suffix('M'))
    {
        (n, 1024usize * 1024)
    } else if let Some(n) = s
        .strip_suffix("KiB")
        .or_else(|| s.strip_suffix("KB"))
        .or_else(|| s.strip_suffix('K'))
    {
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

fn parse_attr_tokens(tokens: &[SimpleToken]) -> Result<HeapConfig, &'static str> {
    if tokens.is_empty() {
        return Ok(HeapConfig::Bytes(DEFAULT_HEAP_BYTES));
    }

    match tokens {
        [SimpleToken::Ident(id)] if id == "no_heap" => Ok(HeapConfig::None),
        [SimpleToken::Ident(id), SimpleToken::Punct('='), SimpleToken::Literal(lit)]
            if id == "heap" =>
        {
            Ok(HeapConfig::Bytes(parse_size_spec(lit)?))
        }
        _ => Err(
            "invalid #[cairn::main] attribute; expected `#[cairn::main]`, `#[cairn::main(no_heap)]`, or `#[cairn::main(heap = \"2M\")]`",
        ),
    }
}

/// Extract the function name identifier following `fn` and detect a leading `async` qualifier.
fn parse_fn_header(tokens: &[SimpleToken]) -> Option<FnHeader> {
    let mut i = 0;
    let mut is_async = false;
    while i < tokens.len() {
        match &tokens[i] {
            // Skip outer attributes like `#[allow(...)]` or `#[doc = "..."]`.
            SimpleToken::Punct('#') => {
                if matches!(
                    tokens.get(i + 1),
                    Some(SimpleToken::Group(SimpleDelimiter::Bracket))
                ) {
                    i += 2;
                    continue;
                }
            }
            // Stop before entering a braced item body (e.g. `struct Foo { ... }`).
            SimpleToken::Group(SimpleDelimiter::Brace) => return None,
            SimpleToken::Ident(id) if id == "async" => {
                is_async = true;
            }
            SimpleToken::Ident(id) if id == "fn" => {
                if let Some(SimpleToken::Ident(name)) = tokens.get(i + 1) {
                    return Some(FnHeader {
                        name: name.clone(),
                        is_async,
                    });
                }
                return None;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn render_glue(heap_cfg: &HeapConfig, header: &FnHeader) -> String {
    let fn_name = &header.name;
    if !header.is_async {
        // Preserve 100% of existing sync `fn main()` generated code unchanged.
        return match heap_cfg {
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
    }

    // Async entry point: bootstrap heap + runtime identically, drive the async `main()`
    // through `::cairn::task::block_on`, and convert its return value via `Termination::report`.
    match heap_cfg {
        HeapConfig::Bytes(bytes) => format!(
            r#"
#[global_allocator]
static __CAIRN_GLOBAL_HEAP: ::cairn::DemandZeroHeap = ::cairn::DemandZeroHeap::new();

#[panic_handler]
fn __cairn_panic_handler(info: &::core::panic::PanicInfo) -> ! {{
    ::cairn::__rt::handle_panic(info)
}}

fn __cairn_async_entry() -> ::cairn::ExitCode {{
    ::cairn::Termination::report(::cairn::task::block_on({fn_name}()))
}}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {{
    ::cairn::__rt::run_entry(
        boot_ptr,
        ::core::option::Option::Some((&__CAIRN_GLOBAL_HEAP, {bytes}usize)),
        __cairn_async_entry,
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

fn __cairn_async_entry() -> ::cairn::ExitCode {{
    ::cairn::Termination::report(::cairn::task::block_on({fn_name}()))
}}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {{
    ::cairn::__rt::run_entry(
        boot_ptr,
        ::core::option::Option::None,
        __cairn_async_entry,
    )
}}
"#
        ),
    }
}

/// Marks a synchronous or asynchronous function as the Cairn OS userspace application entry point.
///
/// # Examples
///
/// Synchronous entry point:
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
/// Asynchronous entry point (driven by `cairn::task::block_on`):
/// ```ignore
/// #![no_std]
/// #![no_main]
///
/// use cairn::prelude::*;
///
/// #[cairn::main(heap = "4M")]
/// async fn main() -> Result<()> {
///     cairn::task::sleep_ms(10).await;
///     println!("Hello from async Cairn OS!");
///     Ok(())
/// }
/// ```
///
/// Optional arguments:
/// - `#[cairn::main]` — enables a 64 MiB demand-zero heap (`DemandZeroHeap`).
/// - `#[cairn::main(heap = "4M")]` / `#[cairn::main(heap = 1048576)]` — custom heap size.
/// - `#[cairn::main(no_heap)]` — disables `#[global_allocator]` setup for zero-alloc binaries.
#[proc_macro_attribute]
pub fn main(attr: TokenStream, item: TokenStream) -> TokenStream {
    let attr_tokens = collect_simple_tokens(attr);
    let heap_cfg = match parse_attr_tokens(&attr_tokens) {
        Ok(cfg) => cfg,
        Err(msg) => return compile_error(msg),
    };

    let item_tokens = collect_simple_tokens(item.clone());
    let Some(header) = parse_fn_header(&item_tokens) else {
        return compile_error("#[cairn::main] can only be applied to a `fn` item");
    };

    let glue_src = render_glue(&heap_cfg, &header);
    let mut out = item;
    let glue: TokenStream = glue_src.parse().expect("valid generated entry glue");
    out.extend(glue);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(s: &str) -> SimpleToken {
        SimpleToken::Ident(s.to_string())
    }

    fn lit(s: &str) -> SimpleToken {
        SimpleToken::Literal(s.to_string())
    }

    #[test]
    fn parses_heap_attributes() {
        assert_eq!(
            parse_attr_tokens(&[]),
            Ok(HeapConfig::Bytes(DEFAULT_HEAP_BYTES))
        );
        assert_eq!(parse_attr_tokens(&[id("no_heap")]), Ok(HeapConfig::None));
        assert_eq!(
            parse_attr_tokens(&[id("heap"), SimpleToken::Punct('='), lit("\"4M\"")]),
            Ok(HeapConfig::Bytes(4 * 1024 * 1024))
        );
        assert_eq!(
            parse_attr_tokens(&[id("heap"), SimpleToken::Punct('='), lit("1048576")]),
            Ok(HeapConfig::Bytes(1048576))
        );
        assert_eq!(
            parse_attr_tokens(&[id("heap"), SimpleToken::Punct('='), lit("\"512KiB\"")]),
            Ok(HeapConfig::Bytes(512 * 1024))
        );
        assert!(parse_attr_tokens(&[id("heap"), SimpleToken::Punct('='), lit("\"0\"")]).is_err());
        assert!(parse_attr_tokens(&[id("unknown")]).is_err());
    }

    #[test]
    fn parses_sync_and_async_fn_headers() {
        // `fn main() {}`
        let sync_tokens = [
            id("fn"),
            id("main"),
            SimpleToken::Group(SimpleDelimiter::Parenthesis),
            SimpleToken::Group(SimpleDelimiter::Brace),
        ];
        assert_eq!(
            parse_fn_header(&sync_tokens),
            Some(FnHeader {
                name: "main".to_string(),
                is_async: false,
            })
        );

        // `async fn main() -> Result<()> {}`
        let async_tokens = [
            id("async"),
            id("fn"),
            id("main"),
            SimpleToken::Group(SimpleDelimiter::Parenthesis),
            SimpleToken::Punct('-'),
            SimpleToken::Punct('>'),
            id("Result"),
            SimpleToken::Group(SimpleDelimiter::Brace),
        ];
        assert_eq!(
            parse_fn_header(&async_tokens),
            Some(FnHeader {
                name: "main".to_string(),
                is_async: true,
            })
        );

        // `#[allow(dead_code)] pub(crate) async unsafe fn app_entry() {}`
        let qualified_async = [
            SimpleToken::Punct('#'),
            SimpleToken::Group(SimpleDelimiter::Bracket),
            id("pub"),
            SimpleToken::Group(SimpleDelimiter::Parenthesis),
            id("async"),
            id("unsafe"),
            id("fn"),
            id("app_entry"),
            SimpleToken::Group(SimpleDelimiter::Parenthesis),
            SimpleToken::Group(SimpleDelimiter::Brace),
        ];
        assert_eq!(
            parse_fn_header(&qualified_async),
            Some(FnHeader {
                name: "app_entry".to_string(),
                is_async: true,
            })
        );

        // Outer attribute before sync fn must not confuse parser.
        let attr_sync = [
            SimpleToken::Punct('#'),
            SimpleToken::Group(SimpleDelimiter::Bracket),
            id("fn"),
            id("main"),
            SimpleToken::Group(SimpleDelimiter::Parenthesis),
            SimpleToken::Group(SimpleDelimiter::Brace),
        ];
        assert_eq!(
            parse_fn_header(&attr_sync),
            Some(FnHeader {
                name: "main".to_string(),
                is_async: false,
            })
        );

        // Non-fn item rejected.
        let struct_tokens = [
            id("struct"),
            id("NotAFn"),
            SimpleToken::Group(SimpleDelimiter::Brace),
        ];
        assert_eq!(parse_fn_header(&struct_tokens), None);
    }

    #[test]
    fn renders_sync_and_async_entry_glue() {
        let sync_hdr = FnHeader {
            name: "main".to_string(),
            is_async: false,
        };
        let sync_glue = render_glue(&HeapConfig::Bytes(2 * 1024 * 1024), &sync_hdr);
        assert!(sync_glue.contains("static __CAIRN_GLOBAL_HEAP"));
        assert!(sync_glue.contains("2097152usize"));
        assert!(sync_glue.contains("main,\n    )"));
        assert!(!sync_glue.contains("block_on"));

        let async_hdr = FnHeader {
            name: "main".to_string(),
            is_async: true,
        };
        let async_glue = render_glue(&HeapConfig::Bytes(4 * 1024 * 1024), &async_hdr);
        assert!(async_glue.contains("static __CAIRN_GLOBAL_HEAP"));
        assert!(async_glue.contains("4194304usize"));
        assert!(async_glue.contains("::cairn::Termination::report(::cairn::task::block_on(main()))"));
        assert!(async_glue.contains("__cairn_async_entry"));

        let async_no_heap = render_glue(&HeapConfig::None, &async_hdr);
        assert!(!async_no_heap.contains("__CAIRN_GLOBAL_HEAP"));
        assert!(async_no_heap.contains("::core::option::Option::None"));
        assert!(async_no_heap.contains("::cairn::task::block_on(main())"));
    }
}
