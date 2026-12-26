//! ARM PL011 UART driver for QEMU `virt` (`0x0900_0000`).

use core::sync::atomic::{AtomicUsize, Ordering};

/// QEMU `virt` PL011 physical base address.
const PL011_PHYS_BASE: u64 = 0x0900_0000;
/// Data register offset.
const UART_DR: usize = 0x00;
/// Flag register offset.
const UART_FR: usize = 0x18;
/// Receive FIFO empty bit in `UART_FR`.
const UART_FR_RXFE: u32 = 1 << 4;
/// Transmit FIFO full bit in `UART_FR`.
const UART_FR_TXFF: u32 = 1 << 5;

static UART_BASE: AtomicUsize = AtomicUsize::new(0);

pub fn init() {
    UART_BASE.store(super::mm::mmio_virt(PL011_PHYS_BASE), Ordering::Release);
}

#[inline]
pub fn console_write_byte(b: u8) {
    let base = UART_BASE.load(Ordering::Acquire);
    if base == 0 {
        return;
    }
    unsafe {
        let fr = (base + UART_FR) as *const u32;
        let dr = (base + UART_DR) as *mut u32;
        while (fr.read_volatile() & UART_FR_TXFF) != 0 {
            core::hint::spin_loop();
        }
        dr.write_volatile(b as u32);
    }
}

#[inline]
pub fn console_read_byte() -> Option<u8> {
    let base = UART_BASE.load(Ordering::Acquire);
    if base == 0 {
        return None;
    }
    unsafe {
        let fr = (base + UART_FR) as *const u32;
        let dr = (base + UART_DR) as *const u32;
        if (fr.read_volatile() & UART_FR_RXFE) == 0 {
            Some((dr.read_volatile() & 0xFF) as u8)
        } else {
            None
        }
    }
}
