//! 16550A COM1 (`0x3F8`) serial console driver for x86_64.

use super::cpu::{inb, outb};

const COM1_PORT: u16 = 0x3F8;
const REG_DATA: u16 = COM1_PORT;
const REG_IER: u16 = COM1_PORT + 1;
const REG_FCR: u16 = COM1_PORT + 2;
const REG_LCR: u16 = COM1_PORT + 3;
const REG_MCR: u16 = COM1_PORT + 4;
const REG_LSR: u16 = COM1_PORT + 5;

/// Interrupt Enable Register bit 0: Received Data Available Interrupt (ERBFI).
const IER_ERBFI: u8 = 1 << 0;
/// Line Status Register bit 0: Data Ready (DR).
const LSR_DR: u8 = 1 << 0;
/// Line Status Register bit 5: Transmitter Holding Register Empty (THRE).
const LSR_THRE: u8 = 1 << 5;

/// Initializes COM1 at 115200 baud, 8N1, FIFO enabled, polling mode.
pub fn init() {
    unsafe {
        outb(REG_IER, 0x00); // Disable all UART interrupts
        outb(REG_LCR, 0x80); // Enable DLAB (set baud rate divisor)
        outb(REG_DATA, 0x01); // Divisor low byte = 1 (115200 baud)
        outb(REG_IER, 0x00); // Divisor high byte = 0
        outb(REG_LCR, 0x03); // 8 bits, no parity, one stop bit, DLAB=0
        outb(REG_FCR, 0xC7); // Enable FIFO, clear RX/TX, 14-byte threshold
        outb(REG_MCR, 0x0B); // IRQs enabled on UART side, RTS/DSR set
    }
}

/// Enables or disables COM1 receive-data-available interrupts (`REG_IER` bit 0, `ERBFI`).
pub fn set_rx_irq_enabled(enable: bool) {
    unsafe {
        let ier = inb(REG_IER);
        let next = if enable {
            ier | IER_ERBFI
        } else {
            ier & !IER_ERBFI
        };
        outb(REG_IER, next);
    }
}

/// Writes a single byte synchronously to COM1 (`0x3F8`).
#[inline]
pub fn console_write_byte(b: u8) {
    unsafe {
        while (inb(REG_LSR) & LSR_THRE) == 0 {
            core::hint::spin_loop();
        }
        outb(REG_DATA, b);
    }
}

/// Non-blocking single-byte read from COM1 (`0x3F8`).
#[inline]
pub fn console_read_byte() -> Option<u8> {
    unsafe {
        if (inb(REG_LSR) & LSR_DR) != 0 {
            Some(inb(REG_DATA))
        } else {
            None
        }
    }
}
