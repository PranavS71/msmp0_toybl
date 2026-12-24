#![no_std]
#![no_main]
#![allow(non_snake_case)]

use core::hint::black_box;
use cortex_m_rt::entry;
use toybl_format::{CODE_SIZE, IMAGE_SIZE};

#[entry]
fn main() -> ! {
    // TEMPORARY size check: call verifyImage so Ed25519 + Ascon get linked in
    // and `cargo size` shows their real cost. black_box stops the compiler
    // from seeing the inputs, so it can't delete the call. These zero buffers
    // are placeholders, not keys. Replaced by the real command loop later.
    let image = black_box([0u8; IMAGE_SIZE]);
    let publicKey = black_box([0u8; 32]);
    let masterKey = black_box([0u8; 16]);
    let mut code = [0u8; CODE_SIZE];
    let result = toybl_verify::verifyImage(&image, &publicKey, &masterKey, 0, &mut code);
    black_box(result.is_ok());

    loop {
        cortex_m::asm::wfi();
    }
}

#[panic_handler]
fn onPanic(_info: &core::panic::PanicInfo) -> ! {
    // TODO(board): record a fault in the records log, then reset into
    // bootloader mode. Never print _info: it would leak where we failed.
    cortex_m::peripheral::SCB::sys_reset()
}
