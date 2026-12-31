//! Cairn OS global allocator for `std::alloc::System`.

use crate::alloc::Layout;
use crate::sys::pal::ffi;

#[inline]
pub unsafe fn alloc(layout: Layout) -> *mut u8 {
    unsafe { ffi::cairn_alloc(layout.size(), layout.align()) }
}

#[inline]
pub unsafe fn alloc_zeroed(layout: Layout) -> *mut u8 {
    let ptr = unsafe { ffi::cairn_alloc(layout.size(), layout.align()) };
    if !ptr.is_null() {
        unsafe { core::ptr::write_bytes(ptr, 0, layout.size()) };
    }
    ptr
}

#[inline]
pub unsafe fn dealloc(ptr: *mut u8, layout: Layout) {
    unsafe { ffi::cairn_free(ptr, layout.size(), layout.align()) }
}

#[inline]
pub unsafe fn realloc(ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
    unsafe { super::realloc_fallback(ptr, layout, new_size) }
}
