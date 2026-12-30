//! LP-MSPM0L2228 LaunchPad: reset cause, recovery button, LED, TRNG.
//! LED3 = PA0 (active low), S2 = PB8 (pressed = 0), S3 = NRST; S1 (BSL) unused.
//! Recovery: hold S2, press and release S3.

use crate::mmio::{pincm, powerUp, Reg, PINCM_CONNECTED, PINCM_FUNCTION_GPIO, PINCM_INPUT_ENABLE, PINCM_PULL_UP};
use toybl_core::boot::ResetCause;

pub const GPIOA: usize = 0x400A_0000;
pub const GPIOB: usize = 0x400A_2000;
const SYSCTL: usize = 0x400A_F000;
const TRNG: usize = 0x4044_4000;

// hw_gpio.h
const DOUTSET: usize = 0x1290;
const DOUTCLR: usize = 0x12A0;
const DOESET: usize = 0x12D0;
const DIN: usize = 0x1380;

const LED_PIN: u32 = 1 << 0;
const LED_PINCM: usize = 1;
const BUTTON_PIN: u32 = 1 << 8;
const BUTTON_PINCM: usize = 29;

/// All samples must read pressed: filters bounce and glitched reads.
const BUTTON_SAMPLES: u32 = 8;
const BUTTON_SAMPLE_GAP_CYCLES: u32 = 32_000; // ~1 ms at 32 MHz
/// Let the pull-up charge the pin before the first read.
const PULL_UP_SETTLE_CYCLES: u32 = 32_000;

// hw_sysctl_mspm0l122x_l222x.h
const RSTCAUSE: usize = SYSCTL + 0x1220;
const RSTCAUSE_ID_MASK: u32 = 0x1F;

const BORTHRESHOLD: usize = SYSCTL + 0x1308;
const BORCLRCMD: usize = SYSCTL + 0x130C;
const BOR_LEVEL_3: u32 = 3; // highest; drop to 2 if a healthy 3.3 V board resets
const BORCLRCMD_GO: u32 = 0xC700_0001;
const RST_BOOT_NRST: u32 = 0x0C;
const RST_BOOT_SW: u32 = 0x0D;
const RST_SYS_SW: u32 = 0x1B;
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

        // BOR catches slow under-volting; fast glitches are covered by double verify.
        // SAFETY: BORTHRESHOLD and BORCLRCMD are SYSCTL registers.
        unsafe {
            Reg::at(BORTHRESHOLD).write(BOR_LEVEL_3);
            Reg::at(BORCLRCMD).write(BORCLRCMD_GO);
        }
        board
    }

    /// Call once: the register clears on read. Unknown causes map to PowerOn.
    pub fn resetCause(&self) -> ResetCause {
        // SAFETY: RSTCAUSE is a 32-bit SYSCTL register.
        let cause = unsafe { Reg::at(RSTCAUSE) }.read() & RSTCAUSE_ID_MASK;
        match cause {
            RST_BOOT_NRST | RST_BOOT_SW | RST_SYS_SW | RST_CPU_SW => ResetCause::Warm,
            _ => ResetCause::PowerOn,
        }
    }

    /// True if S2 is held down.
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

    pub fn ledOn(&self) {
        gpio(GPIOA, DOUTCLR).write(LED_PIN);
    }

    pub fn ledOff(&self) {
        gpio(GPIOA, DOUTSET).write(LED_PIN);
    }
}

fn gpio(port: usize, offset: usize) -> Reg {
    // SAFETY: port is GPIOA or GPIOB and offset is a GPIO register offset above.
    unsafe { Reg::at(port + offset) }
}

// hw_trng.h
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

/// ~0-4 ms random delay so a glitch can't be timed against verification.
const RANDOM_DELAY_MASK: u32 = 0x3FFF;
const CYCLES_PER_DELAY_STEP: u32 = 8;

fn trng(register: usize) -> Reg {
    // SAFETY: register is one of the TRNG register addresses above.
    unsafe { Reg::at(register) }
}

/// Same setup as TI's trng_sample.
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

    /// Resets on health-test failure rather than run with predictable delays.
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

    pub fn randomDelay(&mut self) {
        let steps = self.next() & RANDOM_DELAY_MASK;
        cortex_m::asm::delay(steps * CYCLES_PER_DELAY_STEP + 1);
    }
}
