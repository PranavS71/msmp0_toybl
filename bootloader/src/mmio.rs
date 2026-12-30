//! Memory-mapped registers; addresses come from TI's SDK headers (mspm0l222x.h, hw_*.h).

#[derive(Clone, Copy)]
pub struct Reg(usize);

impl Reg {
    /// # Safety
    /// `address` must be a 32-bit readable and writable register of this chip.
    pub const unsafe fn at(address: usize) -> Self {
        Reg(address)
    }

    #[inline(always)]
    pub fn read(self) -> u32 {
        // SAFETY: guaranteed by the caller of `at`.
        unsafe { core::ptr::read_volatile(self.0 as *const u32) }
    }

    #[inline(always)]
    pub fn write(self, value: u32) {
        // SAFETY: as above.
        unsafe { core::ptr::write_volatile(self.0 as *mut u32, value) }
    }

    #[inline(always)]
    pub fn modify(self, change: impl FnOnce(u32) -> u32) {
        self.write(change(self.read()));
    }
}

/// GPRCM offsets, same on every MSPM0 peripheral; writes need the key in the top byte.
const PWREN: usize = 0x800;
const RSTCTL: usize = 0x804;
const PWREN_KEY: u32 = 0x2600_0000;
const PWREN_ENABLE: u32 = 0x1;
const RSTCTL_KEY: u32 = 0xB100_0000;
const RSTCTL_RESET_ASSERT: u32 = 0x1;
const RSTCTL_RESET_STICKY_CLEAR: u32 = 0x2;
/// TI's POWER_STARTUP_DELAY.
const POWER_STARTUP_CYCLES: u32 = 16;

/// TI's DL_xxx_reset + DL_xxx_enablePower.
/// # Safety
/// `base` must be the base address of an MSPM0 peripheral with a GPRCM block.
pub unsafe fn powerUp(base: usize) {
    // SAFETY: the caller guarantees base has a GPRCM block at these offsets.
    let (rstctl, pwren) = unsafe { (Reg::at(base + RSTCTL), Reg::at(base + PWREN)) };
    rstctl.write(RSTCTL_KEY | RSTCTL_RESET_STICKY_CLEAR | RSTCTL_RESET_ASSERT);
    pwren.write(PWREN_KEY | PWREN_ENABLE);
    cortex_m::asm::delay(POWER_STARTUP_CYCLES);
}

pub const IOMUX: usize = 0x4042_8000;
pub const PINCM_CONNECTED: u32 = 0x0000_0080;
pub const PINCM_INPUT_ENABLE: u32 = 0x0004_0000;
pub const PINCM_PULL_UP: u32 = 0x0002_0000;
pub const PINCM_FUNCTION_GPIO: u32 = 0x1;

/// `number` is 1-based, like the datasheet.
pub fn pincm(number: usize) -> Reg {
    // SAFETY: PINCM registers sit at IOMUX + 0x04 + 4*index; callers pass valid pins.
    unsafe { Reg::at(IOMUX + 0x4 + 4 * (number - 1)) }
}
