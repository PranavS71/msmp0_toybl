//! LP-MSPM0L2228 LaunchPad: reset cause, the recovery button, the LED, and
//! the TRNG. Pins come from TI's LaunchPad examples (gpio_software_poll,
//! uart_rw_multibyte_fifo_poll):
//!
//!   LED1  PA0  (PINCM1)   open-drain, active low (J2 on, J12 pull-up)
//!   S3    PB8  (PINCM29)  button to GND, internal pull-up, so pressed = 0
//!
//! The "button combination" for recovery: hold S3 and press reset (S1).
//! S2 (PA18) is NOT used on purpose: PA18 is the chip's default BSL invoke
//! pin, so holding it at reset can start TI's ROM bootloader instead of ours
//! (until NONMAIN disables the BSL on the last day).

use crate::mmio::{pincm, powerUp, Reg, PINCM_CONNECTED, PINCM_FUNCTION_GPIO, PINCM_INPUT_ENABLE, PINCM_PULL_UP};
use toybl_core::boot::ResetCause;

pub const GPIOA: usize = 0x400A_0000;
pub const GPIOB: usize = 0x400A_2000;
const SYSCTL: usize = 0x400A_F000;
const TRNG: usize = 0x4044_4000;

// GPIO registers (hw_gpio.h), offsets from the port's base.
const DOUTSET: usize = 0x1290;
const DOUTCLR: usize = 0x12A0;
const DOESET: usize = 0x12D0;
const DIN: usize = 0x1380;

const LED_PIN: u32 = 1 << 0; // PA0
const LED_PINCM: usize = 1;
const BUTTON_PIN: u32 = 1 << 8; // PB8
const BUTTON_PINCM: usize = 29;

/// How many times the button is sampled, and the gap between samples.
/// It counts as held only if every sample says pressed: that filters
/// contact bounce, and a single glitched read can't fake it.
const BUTTON_SAMPLES: u32 = 8;
const BUTTON_SAMPLE_GAP_CYCLES: u32 = 32_000; // ~1 ms at 32 MHz
/// Let the internal pull-up charge the pin before the first read.
const PULL_UP_SETTLE_CYCLES: u32 = 32_000;

// SYSCTL reset cause (hw_sysctl_mspm0l122x_l222x.h). Reading it clears it.
const RSTCAUSE: usize = SYSCTL + 0x1220;
const RSTCAUSE_ID_MASK: u32 = 0x1F;
const RST_BOOT_NRST: u32 = 0x0C; // reset button pressed < 1 s
const RST_BOOT_SW: u32 = 0x0D;
const RST_SYS_SW: u32 = 0x1B; // SYSRESETREQ, what our own fatal() does
const RST_CPU_SW: u32 = 0x1D;

pub struct Board {
    _private: (),
}

impl Board {
    /// Power the GPIO ports, set up the LED (off) and the button.
    pub fn init() -> Self {
        // SAFETY: GPIOA/GPIOB are GPIO peripherals with a GPRCM block.
        unsafe {
            powerUp(GPIOA);
            powerUp(GPIOB);
        }
        let board = Board { _private: () };

        pincm(LED_PINCM).write(PINCM_CONNECTED | PINCM_FUNCTION_GPIO);
        board.ledOff();
        gpio(GPIOA, DOESET).write(LED_PIN);

        pincm(BUTTON_PINCM).write(PINCM_CONNECTED | PINCM_FUNCTION_GPIO | PINCM_INPUT_ENABLE | PINCM_PULL_UP);
        cortex_m::asm::delay(PULL_UP_SETTLE_CYCLES);
        board
    }

    /// Why the chip reset. Call once: the register clears when read.
    ///
    /// Only the reset button (short press) and software resets count as
    /// Warm, i.e. "go back to the image that was running". Everything else
    /// is PowerOn, the safe choice (bootloader mode): power-up, brown-out,
    /// reset button held over 1 s, the debugger's reset after flashing,
    /// watchdog, ECC, lockup, and any cause we don't recognise.
    pub fn resetCause(&self) -> ResetCause {
        // SAFETY: RSTCAUSE is a 32-bit SYSCTL register.
        let cause = unsafe { Reg::at(RSTCAUSE) }.read() & RSTCAUSE_ID_MASK;
        match cause {
            RST_BOOT_NRST | RST_BOOT_SW | RST_SYS_SW | RST_CPU_SW => ResetCause::Warm,
            _ => ResetCause::PowerOn,
        }
    }

    /// True if S3 is held down (every sample reads 0).
    pub fn recoveryButtonHeld(&self) -> bool {
        let mut pressedCount = 0;
        for _ in 0..BUTTON_SAMPLES {
            if gpio(GPIOB, DIN).read() & BUTTON_PIN == 0 {
                pressedCount += 1;
            }
            cortex_m::asm::delay(BUTTON_SAMPLE_GAP_CYCLES);
        }
        pressedCount == BUTTON_SAMPLES
    }

    /// LED1 is active low: driving the pin low turns it on.
    pub fn ledOn(&self) {
        gpio(GPIOA, DOUTCLR).write(LED_PIN);
    }

    pub fn ledOff(&self) {
        gpio(GPIOA, DOUTSET).write(LED_PIN);
    }
}

fn gpio(port: usize, offset: usize) -> Reg {
    // SAFETY: port is GPIOA or GPIOB and offset is one of the GPIO register
    // offsets above.
    unsafe { Reg::at(port + offset) }
}

// TRNG registers (hw_trng.h).
const TRNG_RIS: usize = TRNG + 0x1030;
const TRNG_ICLR: usize = TRNG + 0x1048;
const TRNG_CTL: usize = TRNG + 0x1100;
const TRNG_DATA_CAPTURE: usize = TRNG + 0x1108;
const TRNG_CLKDIVIDE: usize = TRNG + 0x1110;
const TRNG_IRQ_HEALTH_FAIL: u32 = 0x1;
const TRNG_IRQ_CMD_FAIL: u32 = 0x2;
const TRNG_IRQ_CMD_DONE: u32 = 0x4;
const TRNG_IRQ_CAPTURED: u32 = 0x8;
const TRNG_CTL_CMD_MASK: u32 = 0x3;
const TRNG_CMD_NORMAL: u32 = 0x3;
const TRNG_CTL_DECIM_MASK: u32 = 0x700;
const TRNG_DECIM_BY_4: u32 = 0x3 << 8;
const TRNG_CLOCK_DIVIDE_BY_2: u32 = 0x1;

/// Random delays: 0 to RANDOM_DELAY_MASK steps (~0 to 4 ms). Enough jitter
/// that a glitch can't be timed against a fixed point in the second
/// verification run.
const RANDOM_DELAY_MASK: u32 = 0x3FFF;
const CYCLES_PER_DELAY_STEP: u32 = 8;

fn trng(register: usize) -> Reg {
    // SAFETY: register is one of the TRNG register addresses above.
    unsafe { Reg::at(register) }
}

/// The chip's true random number generator. Same setup as TI's trng_sample.
pub struct Trng {
    _private: (),
}

impl Trng {
    pub fn init() -> Self {
        // SAFETY: TRNG is a peripheral with a GPRCM block.
        unsafe { powerUp(TRNG) };
        trng(TRNG_CLKDIVIDE).write(TRNG_CLOCK_DIVIDE_BY_2);
        trng(TRNG_CTL).modify(|ctl| (ctl & !TRNG_CTL_CMD_MASK) | TRNG_CMD_NORMAL);
        loop {
            let ris = trng(TRNG_RIS).read();
            if ris & TRNG_IRQ_CMD_FAIL != 0 {
                crate::fatal();
            }
            if ris & TRNG_IRQ_CMD_DONE != 0 {
                break;
            }
        }
        trng(TRNG_ICLR).write(TRNG_IRQ_CMD_DONE);
        trng(TRNG_CTL).modify(|ctl| (ctl & !TRNG_CTL_DECIM_MASK) | TRNG_DECIM_BY_4);
        Trng { _private: () }
    }

    /// The next 32 random bits. If the TRNG's own health test fails we
    /// can't trust anything random, so we reset rather than carry on with
    /// predictable delays.
    pub fn next(&mut self) -> u32 {
        loop {
            let ris = trng(TRNG_RIS).read();
            if ris & TRNG_IRQ_HEALTH_FAIL != 0 {
                crate::fatal();
            }
            if ris & TRNG_IRQ_CAPTURED != 0 {
                break;
            }
        }
        trng(TRNG_ICLR).write(TRNG_IRQ_CAPTURED);
        trng(TRNG_DATA_CAPTURE).read()
    }

    /// Wait a random time. Passed to verifyHardened.
    pub fn randomDelay(&mut self) {
        let steps = self.next() & RANDOM_DELAY_MASK;
        cortex_m::asm::delay(steps * CYCLES_PER_DELAY_STEP + 1);
    }
}
