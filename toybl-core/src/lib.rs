//! Storage logic shared by the bootloader and PC tests: the flash interface,
//! slots, version floors and the active image record. No hardware code here.

#![no_std]
#![allow(non_snake_case)]

pub mod flash;
pub mod slots;
pub mod records;

