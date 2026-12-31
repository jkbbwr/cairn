//! Zero-dependency kernel heap (`#[global_allocator]`) backed by contiguous physical frames.
//!
//! Uses a simple spinlocked free-list allocator with block splitting and coalescing so
//! `alloc::vec::Vec`, `alloc::boxed::Box`, and `cairn-core` arenas work cleanly in `#![no_std]`.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::mm::frame::{self, PAGE_SIZE};

const HEADER_ALIGN: usize = 16;

#[repr(C, align(16))]
struct BlockHeader {
    size: usize,
    next: *mut BlockHeader,
}

const HEADER_SIZE: usize = core::mem::size_of::<BlockHeader>();

const _: () = {
    assert!(HEADER_SIZE == HEADER_ALIGN);
};

struct HeapInner {
    head: *mut BlockHeader,
    total_bytes: usize,
    used_bytes: usize,
}

impl HeapInner {
    const fn new() -> Self {
        Self {
            head: null_mut(),
            total_bytes: 0,
            used_bytes: 0,
        }
    }

    unsafe fn init(&mut self, start: *mut u8, size: usize) {
        let aligned_start = (start as usize + HEADER_ALIGN - 1) & !(HEADER_ALIGN - 1);
        let end = (start as usize + size) & !(HEADER_ALIGN - 1);
        if end <= aligned_start + HEADER_SIZE {
            return;
        }
        let block = aligned_start as *mut BlockHeader;
        unsafe {
            (*block).size = end - aligned_start;
            (*block).next = null_mut();
        }
        self.head = block;
        self.total_bytes = end - aligned_start;
        self.used_bytes = 0;
    }

    unsafe fn alloc(&mut self, layout: Layout) -> *mut u8 {
        let align = layout.align().max(HEADER_ALIGN);
        let req_size = layout.size().max(1);
        let mut prev: *mut BlockHeader = null_mut();
        let mut cur = self.head;

        while !cur.is_null() {
            let block_start = cur as usize;
            let block_size = unsafe { (*cur).size };
            let Some(block_end) = block_start.checked_add(block_size) else {
                return null_mut();
            };

            // User pointer sits right after a BlockHeader (or aligned further up).
            // Use checked arithmetic so large layouts in higher-half HHDM can never wrap.
            let Some(raw_user) = block_start.checked_add(HEADER_SIZE) else {
                return null_mut();
            };
            let Some(aligned_sum) = raw_user.checked_add(align - 1) else {
                return null_mut();
            };
            let user_addr = aligned_sum & !(align - 1);
            let Some(end_raw) = user_addr
                .checked_add(req_size)
                .and_then(|v| v.checked_add(HEADER_ALIGN - 1))
            else {
                return null_mut();
            };
            let alloc_end = end_raw & !(HEADER_ALIGN - 1);

            if alloc_end <= block_end {
                let next_block = unsafe { (*cur).next };
                let prefix = user_addr - HEADER_SIZE - block_start;
                let suffix = block_end - alloc_end;

                let mut replacement = next_block;

                if suffix >= HEADER_SIZE + HEADER_ALIGN {
                    let suf_hdr = alloc_end as *mut BlockHeader;
                    unsafe {
                        (*suf_hdr).size = suffix;
                        (*suf_hdr).next = replacement;
                    }
                    replacement = suf_hdr;
                }

                // Keep any non-zero alignment prefix as a free block so no bytes are leaked.
                // Because `block_start`, `HEADER_SIZE`, and `align` are all multiples of
                // `HEADER_ALIGN == HEADER_SIZE`, any non-zero `prefix` is `>= HEADER_SIZE` and
                // holds a valid `BlockHeader` that coalesces back on `dealloc()`.
                let used_hdr = if prefix >= HEADER_SIZE {
                    unsafe {
                        (*cur).size = prefix;
                        (*cur).next = replacement;
                    }
                    replacement = cur;
                    (user_addr - HEADER_SIZE) as *mut BlockHeader
                } else {
                    cur
                };

                if prev.is_null() {
                    self.head = replacement;
                } else {
                    unsafe {
                        (*prev).next = replacement;
                    }
                }

                let actual_end = if suffix >= HEADER_SIZE + HEADER_ALIGN {
                    alloc_end
                } else {
                    block_end
                };
                let alloc_block_size = actual_end - (used_hdr as usize);
                unsafe {
                    (*used_hdr).size = alloc_block_size;
                    (*used_hdr).next = null_mut();
                }
                self.used_bytes += alloc_block_size;
                return user_addr as *mut u8;
            }

            prev = cur;
            cur = unsafe { (*cur).next };
        }
        null_mut()
    }

    unsafe fn dealloc(&mut self, ptr: *mut u8) {
        if ptr.is_null() {
            return;
        }
        let hdr = ((ptr as usize) - HEADER_SIZE) as *mut BlockHeader;
        let hdr_size = unsafe { (*hdr).size };
        self.used_bytes = self.used_bytes.saturating_sub(hdr_size);

        // Insert sorted by address to coalesce adjacent free blocks.
        let mut prev: *mut BlockHeader = null_mut();
        let mut cur = self.head;
        while !cur.is_null() && (cur as usize) < (hdr as usize) {
            prev = cur;
            cur = unsafe { (*cur).next };
        }

        unsafe {
            (*hdr).next = cur;
        }
        if prev.is_null() {
            self.head = hdr;
        } else {
            unsafe {
                (*prev).next = hdr;
            }
        }

        // Coalesce with next block.
        if !cur.is_null() && (hdr as usize) + unsafe { (*hdr).size } == (cur as usize) {
            unsafe {
                (*hdr).size += (*cur).size;
                (*hdr).next = (*cur).next;
            }
        }
        // Coalesce with previous block.
        if !prev.is_null() && (prev as usize) + unsafe { (*prev).size } == (hdr as usize) {
            unsafe {
                (*prev).size += (*hdr).size;
                (*prev).next = (*hdr).next;
            }
        }
    }
}

pub struct KernelHeap {
    lock: AtomicBool,
    inner: UnsafeCell<HeapInner>,
}

unsafe impl Sync for KernelHeap {}

impl KernelHeap {
    const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: UnsafeCell::new(HeapInner::new()),
        }
    }

    #[inline]
    fn with_lock<R>(&self, f: impl FnOnce(&mut HeapInner) -> R) -> R {
        let saved_irq = loop {
            let irq = crate::arch::irq_save_disable();
            if self
                .lock
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                break irq;
            }
            crate::arch::irq_restore(irq);
            while self.lock.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        };
        let res = f(unsafe { &mut *self.inner.get() });
        self.lock.store(false, Ordering::Release);
        crate::arch::irq_restore(saved_irq);
        res
    }
}

unsafe impl GlobalAlloc for KernelHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.with_lock(|inner| unsafe { inner.alloc(layout) })
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        self.with_lock(|inner| unsafe { inner.dealloc(ptr) })
    }
}

#[global_allocator]
static KERNEL_HEAP: KernelHeap = KernelHeap::new();

/// Initializes the kernel heap with `pages` contiguous physical frames (e.g. 512 pages = 2 MiB).
pub fn init(pages: usize) -> usize {
    let pa = frame::alloc_contiguous(pages).expect("failed to allocate kernel heap frames");
    let start = frame::phys_to_virt(pa);
    let size = pages * PAGE_SIZE;
    KERNEL_HEAP.with_lock(|inner| unsafe { inner.init(start, size) });
    size
}
