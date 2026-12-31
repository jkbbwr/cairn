// Stub crate used solely to precompile Cairn's `core`, `alloc`, `std`,
// `panic_abort`, and `compiler_builtins` rlibs into `build/cairn-std-sysroot/`.
pub fn _touch() -> usize {
    let v = std::vec![1usize, 2, 3];
    v.len()
}
