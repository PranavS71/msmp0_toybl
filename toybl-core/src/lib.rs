//! Storage logic shared by the bootloader and PC tests: the flash interface,
//! slots, version floors, the active image record, installing and the
//! boot decision. No hardware code here.

#![no_std]
#![allow(non_snake_case)]

pub mod faults;
pub mod flash;
pub mod slots;
pub mod records;
pub mod install;
pub mod boot;
pub mod commands;

#[cfg(test)]
mod fuzz;

