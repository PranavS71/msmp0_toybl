//! UART0 on PA10/PA11 (XDS110 back-channel), 115200 8N1, per TI's uart_rw_multibyte_fifo_poll.
//! Polled, no interrupts: no extra code path for a glitch to land in.

use crate::mmio::{pincm, powerUp, Reg, PINCM_CONNECTED, PINCM_INPUT_ENABLE};

pub const UART0: usize = 0x4010_8000;
const TX_PINCM: usize = 25;
const RX_PINCM: usize = 26;
const PIN_FUNCTION_UART0: u32 = 0x2;

// hw_uart.h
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
const LCRH_8_BITS: u32 = 0x30;
const STAT_BUSY: u32 = 0x01;
const STAT_RX_EMPTY: u32 = 0x04;
const STAT_TX_FULL: u32 = 0x80;
const RXDATA_BYTE: u32 = 0xFF;
const RXDATA_ERRORS: u32 = 0x0F00;

/// 32e6 / (16 * 115200) = 17.361 -> 17 + 0.361 * 64 = 23.
const BAUD_INTEGER: u32 = 17;
const BAUD_FRACTION: u32 = 23;

/// ~100 ms per byte, so a half-sent frame doesn't wedge the bootloader.
const BYTE_TIMEOUT_SPINS: u32 = 400_000;
const IDLE_SPINS: u32 = 80_000;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum UartError {
    Timeout,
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
        reg(CLKDIV).write(0);
        reg(CTL0).write(0);
        reg(LCRH).write(LCRH_8_BITS);
        reg(IBRD).write(BAUD_INTEGER);
        reg(FBRD).write(BAUD_FRACTION);
        // Baud divisor only takes effect after an LCRH write.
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

    /// So a launch doesn't cut off the reply.
    pub fn flush(&mut self) {
        while reg(STAT).read() & STAT_BUSY != 0 {}
    }

    /// `None` waits forever.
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

    pub fn readExact(&mut self, buf: &mut [u8]) -> Result<(), UartError> {
        for byte in buf.iter_mut() {
            *byte = self.readByte(Some(BYTE_TIMEOUT_SPINS))?;
        }
        Ok(())
    }

    /// So a bad frame's tail isn't read as a new frame.
    pub fn drainUntilIdle(&mut self) {
        while self.readByte(Some(IDLE_SPINS)) != Err(UartError::Timeout) {}
    }
}

fn reg(offset: usize) -> Reg {
    // SAFETY: offset is one of the UART register offsets above.
    unsafe { Reg::at(UART0 + offset) }
}
