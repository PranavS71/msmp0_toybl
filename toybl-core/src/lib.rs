//! Storage and boot logic shared by the bootloader and host tests.
//! No hardware code here.

#![no_std]
#![allow(non_snake_case)]

pub mod faults;
pub mod flash;
pub mod slots;
pub mod records;
pub mod install;
pub mod boot;
pub mod commands;

