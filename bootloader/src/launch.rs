//! Hand the CPU to a verified image, unprivileged on PSP, confined by the MPU.
//! With PRIVDEFENA the bootloader keeps the full map; the image reaches only:
//!   0  image code   0x20206000  1 KB  read + execute
//!   1  image stack  0x20207000  4 KB  read + write, XN
//!   2  GPIOA+GPIOB  0x400A0000 16 KB  read + write, XN
//!   3  UART0        0x40108000  8 KB  read + write, XN
//! Flash (keys, other images), bootloader RAM, FLASHCTL, SYSCTL, TRNG, MPU: unreachable.
//! Privilege is dropped via SVC + exception return (see SVCall).

use crate::mmio::Reg;
use core::hint::black_box;
use core::sync::atomic::{AtomicBool, Ordering};
use cortex_m_rt::exception;
use toybl_format::CODE_SIZE;
use toybl_verify::infective::infectiveEntry;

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
/// Don't hold two of these at once.
pub unsafe fn imageCode() -> &'static mut [u8; CODE_SIZE] {
    // SAFETY: memory.x keeps IMAGE out of Rust's RAM; the caller ensures exclusivity.
    unsafe { &mut *(IMAGE_CODE as *mut [u8; CODE_SIZE]) }
}

fn wipe(address: usize, length: usize) {
    for offset in (0..length).step_by(4) {
        // SAFETY: only called on the IMAGE area, which no Rust variable uses.
        unsafe { core::ptr::write_volatile((address + offset) as *mut u32, 0) };
    }
}

/// Wipe the decrypted code and the image stack.
pub fn wipeImageRam() {
    wipe(IMAGE_CODE, CODE_SIZE);
    wipe(IMAGE_STACK, IMAGE_STACK_SIZE);
}

/// Jump into the verified image. Never returns.
pub fn launch(entryOffset: u16, seal: u32) -> ! {
    // Computed from the seal with no branch: a skipped check upstream gives
    // an address the image can't execute (see toybl-verify infective.rs).
    let entry = infectiveEntry(IMAGE_CODE as u32, entryOffset, seal);
    let entryOffset = usize::from(entryOffset);
    // Re-check right before the jump against glitches; black_box stops the
    // compiler removing it as already checked.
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
    cortex_m::asm::dsb();
    cortex_m::asm::isb();

    // Privilege is dropped by an exception return, not by writing CONTROL in
    // thread mode: after that write, the next instruction would be fetched
    // from bootloader flash, which the MPU (rightly) forbids. Instead, fake an
    // exception frame on the image stack and return "into" the image.
    let frame = IMAGE_STACK_TOP - FRAME_WORDS * 4;
    for (index, value) in [0, 0, 0, 0, 0, 0, entry, XPSR_THUMB].into_iter().enumerate() {
        // r0, r1, r2, r3, r12, lr (0: a returning image faults), pc, xPSR
        // SAFETY: inside the image stack, which no Rust variable uses.
        unsafe { core::ptr::write_volatile((frame + 4 * index) as *mut u32, value) };
    }
    LAUNCH_ARMED.store(true, Ordering::SeqCst);
    // SAFETY: SVCall below finishes the launch and never returns here.
    unsafe { core::arch::asm!("msr psp, {0}", "svc #0", in(reg) frame as u32, options(noreturn)) }
}

const FRAME_WORDS: usize = 8;
const XPSR_THUMB: u32 = 1 << 24;
const EXC_RETURN_THREAD_PSP: u32 = 0xFFFF_FFFD;

/// Set only by launch(), so an image calling `svc` itself gets a reset.
static LAUNCH_ARMED: AtomicBool = AtomicBool::new(false);

/// Second half of launch(), in handler mode (still privileged): set nPRIV,
/// zero r4-r11, and exception-return to thread mode on PSP. The hardware pops
/// the frame and starts at the entry point, already unprivileged.
#[exception]
unsafe fn SVCall() {
    if !LAUNCH_ARMED.load(Ordering::SeqCst) {
        crate::fatal();
    }
    LAUNCH_ARMED.store(false, Ordering::SeqCst);
    // SAFETY: the frame on PSP was built by launch(); nothing returns here.
    unsafe {
        core::arch::asm!(
            "movs r1, #1",       // CONTROL.nPRIV = 1
            "msr control, r1",
            "isb",
            "movs r1, #0",
            "mov r4, r1",
            "mov r5, r1",
            "mov r6, r1",
            "mov r7, r1",
            "mov r8, r1",
            "mov r9, r1",
            "mov r10, r1",
            "mov r11, r1",
            "bx r0",
            in("r0") EXC_RETURN_THREAD_PSP,
            options(noreturn),
        );
    }
}
