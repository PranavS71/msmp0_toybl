//! UART0 on PA10 (TX) / PA11 (RX): the LaunchPad's back-channel UART, which
//! the XDS110 debug probe turns into a USB serial port on the PC. Same pins
//! and setup as TI's uart_rw_multibyte_fifo_poll example, at 115200 baud.
//!
//! Polled, no interrupts: the bootloader does one thing at a time, and no
//! interrupt handler means no extra code path for a glitch to land in.

use crate::mmio::{pincm, powerUp, Reg, PINCM_CONNECTED, PINCM_INPUT_ENABLE};

pub const UART0: usize = 0x4010_8000;
const TX_PINCM: usize = 25; // PA10
const RX_PINCM: usize = 26; // PA11
const PIN_FUNCTION_UART0: u32 = 0x2; // IOMUX_PINCM25_PF_UART0_TX / PINCM26_PF_UART0_RX

// Registers (hw_uart.h), offsets from UART0.
const CLKDIV: usize = 0x1000;
const CLKSEL: usize = 0x1008;
const CTL0: usize = 0x1100;
const LCRH: usize = 0x1104;
const STAT: usize = 0x1108;
const IBRD: usize = 0x1110;
const FBRD: usize = 0x1114;
const TXDATA: usize = 0x1120;
const RXDATA: usize = 0x1124;

const CLKSEL_BUSCLK: u32 = 0x8;
const CTL0_ENABLE: u32 = 0x1;
const CTL0_RX_ENABLE: u32 = 0x8;
const CTL0_TX_ENABLE: u32 = 0x10;
const CTL0_FIFO_ENABLE: u32 = 0x2_0000;
const LCRH_8_BITS: u32 = 0x30; // 8 data bits, no parity, 1 stop bit
const STAT_BUSY: u32 = 0x01;
const STAT_RX_EMPTY: u32 = 0x04;
const STAT_TX_FULL: u32 = 0x80;
const RXDATA_BYTE: u32 = 0xFF;
/// Framing, parity, break or overrun error on the received byte.
const RXDATA_ERRORS: u32 = 0x0F00;

/// 115200 baud from the 32 MHz bus clock with 16x oversampling:
/// 32e6 / (16 * 115200) = 17.361 -> integer 17, fraction 0.361 * 64 = 23.
const BAUD_INTEGER: u32 = 17;
const BAUD_FRACTION: u32 = 23;

/// How long to wait for the next byte of a frame that has started. Each
/// poll is several cycles, so this is roughly 100 ms at 32 MHz: far longer
/// than one byte takes (87 us), short enough that a half-sent frame
/// doesn't wedge the bootloader.
const BYTE_TIMEOUT_SPINS: u32 = 400_000;
/// "The line has gone quiet": used to throw away the rest of a bad frame.
const IDLE_SPINS: u32 = 80_000;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum UartError {
    Timeout,
    /// The byte arrived damaged (framing/parity/overrun).
    LineError,
}

pub struct Uart {
    _private: (),
}

impl Uart {
    pub fn init() -> Self {
        // SAFETY: UART0 is a peripheral with a GPRCM block.
        unsafe { powerUp(UART0) };
        pincm(TX_PINCM).write(PINCM_CONNECTED | PIN_FUNCTION_UART0);
        pincm(RX_PINCM).write(PINCM_CONNECTED | PINCM_INPUT_ENABLE | PIN_FUNCTION_UART0);

        reg(CLKSEL).write(CLKSEL_BUSCLK);
        reg(CLKDIV).write(0); // divide by 1
        reg(CTL0).write(0); // disabled while configuring
        reg(LCRH).write(LCRH_8_BITS);
        reg(IBRD).write(BAUD_INTEGER);
        reg(FBRD).write(BAUD_FRACTION);
        // The baud divisor only takes effect after a write to LCRH
        // (TI's DL_UART_setBaudRateDivisor does the same).
        reg(LCRH).write(LCRH_8_BITS);
        reg(CTL0).write(CTL0_ENABLE | CTL0_RX_ENABLE | CTL0_TX_ENABLE | CTL0_FIFO_ENABLE);
        Uart { _private: () }
    }

    pub fn writeByte(&mut self, byte: u8) {
        while reg(STAT).read() & STAT_TX_FULL != 0 {}
        reg(TXDATA).write(u32::from(byte));
    }

    pub fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.writeByte(byte);
        }
    }

    /// Wait until every byte has actually left the pin. Needed before a
    /// launch, or the reply would be cut off.
    pub fn flush(&mut self) {
        while reg(STAT).read() & STAT_BUSY != 0 {}
    }

    /// Next byte. `timeoutSpins` None waits forever (idle, waiting for a
    /// command); Some(n) gives up after n polls (in the middle of a frame).
    pub fn readByte(&mut self, timeoutSpins: Option<u32>) -> Result<u8, UartError> {
        let mut spins = 0u32;
        while reg(STAT).read() & STAT_RX_EMPTY != 0 {
            if let Some(limit) = timeoutSpins {
                spins += 1;
                if spins >= limit {
                    return Err(UartError::Timeout);
                }
            }
        }
        let data = reg(RXDATA).read();
        if data & RXDATA_ERRORS != 0 {
            return Err(UartError::LineError);
        }
        Ok((data & RXDATA_BYTE) as u8)
    }

    /// Fill `buf` completely, each byte within the timeout.
    pub fn readExact(&mut self, buf: &mut [u8]) -> Result<(), UartError> {
        for byte in buf.iter_mut() {
            *byte = self.readByte(Some(BYTE_TIMEOUT_SPINS))?;
        }
        Ok(())
    }

    /// Throw away bytes until the line has been quiet for a while. After a
    /// bad frame, its leftover bytes must not be mistaken for a new frame.
    pub fn drainUntilIdle(&mut self) {
        while self.readByte(Some(IDLE_SPINS)) != Err(UartError::Timeout) {}
    }
}

fn reg(offset: usize) -> Reg {
    // SAFETY: offset is one of the UART register offsets above.
    unsafe { Reg::at(UART0 + offset) }
}
