#![no_std]
#![allow(non_snake_case)]

pub mod header;
pub mod protocol;

#[cfg(test)]
mod fuzz;

pub const MAGIC: u32 = 0x4C42_5954; // "TYBL" when stored little-endian
pub const FORMAT_VERSION: u16 = 1;
pub const HEADER_SIZE: usize = 32;
pub const CODE_SIZE: usize = 1024;
pub const TAG_SIZE: usize = 16;
pub const SIGNATURE_SIZE: usize = 64;
pub const MAX_IMAGES: u32 = 8;
pub const SIGNED_SIZE: usize = HEADER_SIZE + CODE_SIZE + TAG_SIZE; // 1072
pub const IMAGE_SIZE: usize = SIGNED_SIZE + SIGNATURE_SIZE;        // 1136
