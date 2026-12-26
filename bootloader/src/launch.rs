//! Handing the CPU to a verified image, so that it can only touch what it's
//! been given.
//!
//! Before the jump:
//!   1. The decrypted code is already in IMAGE_CODE (verify wrote it there).
//!   2. The image's stack is wiped.
//!   3. The MPU is set up. With PRIVDEFENA, privileged code (the bootloader,
//!      fault handlers) still sees the whole memory map, but unprivileged
//!      code may touch ONLY these regions; anything else is a fault:
//!        0  image code   0x20206000  1 KB  read + execute (not writable)
//!        1  image stack  0x20207000  4 KB  read + write, never execute
//!        2  GPIOA+GPIOB  0x400A0000 16 KB  read + write, never execute
//!        3  UART0        0x40108000  8 KB  read + write, never execute
//!      Not reachable from the image: bank 0 (bootloader code, both keys),
//!      bank 1 (other images), the bootloader's RAM, FLASHCTL, SYSCTL,
//!      the TRNG, the MPU and SCB (always privileged-only on Cortex-M).
//!   4. Switch to the image stack (PSP) and unprivileged mode (nPRIV) in
//!      one go, clear every register, jump to the entry point.
//!
//! Unprivileged code can't undo any of this: writing CONTROL to get
//! privilege back is ignored, CPSID is ignored, the MPU registers fault. The
//! only way out is a reset, which comes back to the bootloader. GPIO and
//! UART are given so test images can blink the LED and print; they can't
//! reach anything secret.
//!
//! If the image faults (e.g. it tries to read the keys), the HardFault
//! handler runs, privileged, in the bootloader (see main.rs).

use crate::mmio::Reg;
use core::hint::black_box;
use toybl_format::CODE_SIZE;

pub const IMAGE_CODE: usize = 0x2020_6000;
pub const IMAGE_STACK: usize = 0x2020_7000;
pub const IMAGE_STACK_SIZE: usize = 4 * 1024;
const IMAGE_STACK_TOP: usize = IMAGE_STACK + IMAGE_STACK_SIZE;
const GPIO_BLOCK: usize = crate::board::GPIOA; // GPIOA + GPIOB
const UART_BLOCK: usize = crate::uart::UART0;

// ARMv6-M MPU registers (Cortex-M0+ Technical Reference Manual).
const MPU_CTRL: usize = 0xE000_ED94;
const MPU_RBAR: usize = 0xE000_ED9C;
const MPU_RASR: usize = 0xE000_EDA0;
const CTRL_ENABLE: u32 = 1 << 0;
const CTRL_PRIVDEFENA: u32 = 1 << 2; // privileged code keeps the default map
const RBAR_VALID: u32 = 1 << 4; // "also select region number bits 3:0"

// RASR fields.
const RASR_ENABLE: u32 = 1;
const fn rasrSize(bytes: usize) -> u32 {
    // Region size is 2^(SIZE+1) bytes.
    (bytes.trailing_zeros() - 1) << 1
}
const XN: u32 = 1 << 28; // execute never
const AP_READ_ONLY: u32 = 0b110 << 24; // privileged RO, unprivileged RO
const AP_FULL: u32 = 0b011 << 24; // privileged RW, unprivileged RW
const SHAREABLE: u32 = 1 << 18;
const CACHEABLE: u32 = 1 << 17;
const BUFFERABLE: u32 = 1 << 16;
const NORMAL_MEMORY: u32 = SHAREABLE | CACHEABLE; // SRAM
const DEVICE_MEMORY: u32 = SHAREABLE | BUFFERABLE; // peripherals

struct Region {
    base: usize,
    attributes: u32,
}

const REGIONS: [Region; 4] = [
    Region { base: IMAGE_CODE, attributes: rasrSize(CODE_SIZE) | AP_READ_ONLY | NORMAL_MEMORY },
    Region { base: IMAGE_STACK, attributes: rasrSize(IMAGE_STACK_SIZE) | AP_FULL | XN | NORMAL_MEMORY },
    Region { base: GPIO_BLOCK, attributes: rasrSize(16 * 1024) | AP_FULL | XN | DEVICE_MEMORY },
    Region { base: UART_BLOCK, attributes: rasrSize(8 * 1024) | AP_FULL | XN | DEVICE_MEMORY },
];

// A region must be a power of two, at least 256 bytes, aligned to its size.
const _: () = assert!(CODE_SIZE.is_power_of_two() && IMAGE_CODE % CODE_SIZE == 0);
const _: () = assert!(IMAGE_STACK_SIZE.is_power_of_two() && IMAGE_STACK % IMAGE_STACK_SIZE == 0);
const _: () = assert!(GPIO_BLOCK % (16 * 1024) == 0 && UART_BLOCK % (8 * 1024) == 0);

fn reg(address: usize) -> Reg {
    // SAFETY: address is one of the MPU registers above.
    unsafe { Reg::at(address) }
}

/// The image's code area, for verify to decrypt into.
///
/// # Safety
/// Don't hold two of these at once. The bootloader is single-threaded with
/// no interrupts, and every caller drops it before calling again.
pub unsafe fn imageCode() -> &'static mut [u8; CODE_SIZE] {
    // SAFETY: memory.x keeps IMAGE out of the linker's RAM region, so no
    // Rust variable lives here; the caller guarantees exclusivity.
    unsafe { &mut *(IMAGE_CODE as *mut [u8; CODE_SIZE]) }
}

fn wipe(address: usize, length: usize) {
    for offset in (0..length).step_by(4) {
        // SAFETY: only called on the IMAGE area, which no Rust variable uses.
        unsafe { core::ptr::write_volatile((address + offset) as *mut u32, 0) };
    }
}

/// Wipe the decrypted code and the image stack. After an upload (verify
/// decrypted the code into IMAGE_CODE) and whenever a launch doesn't happen.
pub fn wipeImageRam() {
    wipe(IMAGE_CODE, CODE_SIZE);
    wipe(IMAGE_STACK, IMAGE_STACK_SIZE);
}

/// Jump into the verified image. Never returns.
pub fn launch(entryOffset: u16) -> ! {
    let entryOffset = usize::from(entryOffset);
    // Header::parse already refused a bad entry point. Check again, here,
    // right before it's used: a glitch between the two would otherwise send
    // the CPU somewhere we didn't choose. black_box keeps the compiler from
    // deleting this as "already checked".
    if black_box(entryOffset) >= CODE_SIZE || black_box(entryOffset) % 2 != 0 {
        crate::fatal();
    }

    wipe(IMAGE_STACK, IMAGE_STACK_SIZE);

    reg(MPU_CTRL).write(0);
    for (number, region) in (0u32..).zip(REGIONS.iter()) {
        reg(MPU_RBAR).write(region.base as u32 | RBAR_VALID | number);
        reg(MPU_RASR).write(region.attributes | RASR_ENABLE);
    }
    reg(MPU_CTRL).write(CTRL_ENABLE | CTRL_PRIVDEFENA);
    // The MPU settings must be in force before the next instruction runs.
    cortex_m::asm::dsb();
    cortex_m::asm::isb();

    // Thumb code: bit 0 of a branch target must be 1.
    let entry = (IMAGE_CODE + entryOffset) as u32 | 1;
    let stackTop = IMAGE_STACK_TOP as u32;

    // SAFETY: the image was verified and decrypted into IMAGE_CODE, the MPU
    // confines it, and this never returns, so no Rust code runs on the
    // image's stack or without privilege.
    unsafe {
        core::arch::asm!(
            "msr psp, r0",       // image stack pointer
            "movs r0, #3",       // CONTROL: SPSEL=1 (use PSP), nPRIV=1 (unprivileged)
            "msr control, r0",
            "isb",               // the new CONTROL takes effect here
            // Leave the image nothing of ours: every register but the
            // entry address (r1) is zeroed. LR = 0, so if the image
            // returns, it faults instead of jumping into the bootloader.
            "movs r0, #0",
            "movs r2, #0",
            "movs r3, #0",
            "movs r4, #0",
            "movs r5, #0",
            "movs r6, #0",
            "movs r7, #0",
            "mov r8, r0",
            "mov r9, r0",
            "mov r10, r0",
            "mov r11, r0",
            "mov r12, r0",
            "mov lr, r0",
            "bx r1",
            in("r0") stackTop,
            in("r1") entry,
            options(noreturn),
        );
    }
}
