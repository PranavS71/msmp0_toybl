//! The real Flash (toybl-core's trait) on the L2228's flash controller, for
//! the storage area in bank 1 only. Command sequence from TI's DriverLib
//! (dl_flashctl.c): clear status -> unprotect sector -> set command type,
//! address, data -> execute -> poll STATCMD.
//!
//! Safety rules built in:
//!   - Only STORAGE_START..STORAGE_END (slots + record logs) can be read,
//!     erased or written. Bank 0 (the bootloader and its keys) and NONMAIN
//!     are out of range, whatever address a bug or a glitch produces.
//!   - Flash stays write-protected except for one sector group during one
//!     command; the controller re-protects everything after every command.
//!   - Every erase and write is read back and checked.
//!
//! Reads use the *uncorrected* alias (0x00400000 + address). A word torn by
//! a power cut has a broken ECC code, and a normal read of it raises an NMI.
//! The bootloader would then reset every time it looked at that slot: a
//! boot loop. The raw alias never faults; a torn word just reads as garbage,
//! which our formats already catch (signature + tag on images, a 16-bit
//! check on records, exact 8-byte markers).
//!
//! Bank 1 can be erased/written while the CPU runs from bank 0, so none of
//! this has to run from RAM (TI's single-bank parts need that).

use crate::mmio::Reg;
use toybl_core::flash::{Flash, FlashError, ERASED, SECTOR_SIZE, WORD_SIZE};
use toybl_core::slots::SLOTS_BASE;

/// The storage area: 9 slots of 2 kB, then the floor log and the active log
/// (2 sectors each). See slots.rs and records.rs.
pub const STORAGE_START: u32 = SLOTS_BASE; // 0x20000, first sector of bank 1
pub const STORAGE_END: u32 = 0x2_5800;

const UNCORRECTED_ALIAS: u32 = 0x0040_0000;
const SECTOR: u32 = SECTOR_SIZE as u32;
const SECTORS_PER_BANK: u32 = 128; // 128 kB banks of 1 kB sectors

const FLASHCTL: usize = 0x400C_D000;
// Registers (hw_flashctl.h), offsets from FLASHCTL.
const CMDEXEC: usize = 0x1100;
const CMDTYPE: usize = 0x1104;
const CMDADDR: usize = 0x1120;
const CMDBYTEN: usize = 0x1124;
const CMDDATA0: usize = 0x1130;
const CMDDATA1: usize = 0x1134;
const CMDWEPROTA: usize = 0x11D0;
const CMDWEPROTB: usize = 0x11D4;
const STATCMD: usize = 0x13D0;

const EXECUTE: u32 = 0x1;
const COMMAND_PROGRAM: u32 = 0x1;
const COMMAND_ERASE: u32 = 0x2;
const COMMAND_CLEAR_STATUS: u32 = 0x5;
const SIZE_ONE_WORD: u32 = 0x00;
const SIZE_SECTOR: u32 = 0x40;
/// Program all 8 data bytes plus the hardware-generated ECC byte.
const BYTES_64_WITH_ECC: u32 = 0x1FF;
const STAT_DONE: u32 = 0x1;
const STAT_PASS: u32 = 0x2;
const STAT_IN_PROGRESS: u32 = 0x4;
const PROTECT_ALL: u32 = 0xFFFF_FFFF;

// The whole storage area is in the first 32 sectors of bank 1, which only
// CMDWEPROTB bits 0-3 control (bank 0's first 32 sectors use CMDWEPROTA,
// and bank 0's others use bits 4-15). So unprotecting a storage sector can
// never unprotect the bootloader.
const _: () = assert!((STORAGE_END - 1) / SECTOR % SECTORS_PER_BANK < 32);
const _: () = assert!(STORAGE_START / SECTOR == SECTORS_PER_BANK);

pub struct BankOneFlash {
    _private: (),
}

impl BankOneFlash {
    pub fn new() -> Self {
        BankOneFlash { _private: () }
    }
}

fn reg(offset: usize) -> Reg {
    // SAFETY: offset is one of the FLASHCTL register offsets above.
    unsafe { Reg::at(FLASHCTL + offset) }
}

/// `length` bytes at `address` must lie inside the storage area.
fn checkRange(address: u32, length: usize) -> Result<(), FlashError> {
    let end = u32::try_from(length)
        .ok()
        .and_then(|length| address.checked_add(length))
        .ok_or(FlashError::OutOfRange)?;
    if address < STORAGE_START || end > STORAGE_END {
        return Err(FlashError::OutOfRange);
    }
    Ok(())
}

fn rawByte(address: u32) -> u8 {
    // SAFETY: callers have range-checked `address` into the storage area,
    // and the uncorrected alias maps all of main flash.
    unsafe { core::ptr::read_volatile((UNCORRECTED_ALIAS + address) as *const u8) }
}

fn isErased(address: u32, length: usize) -> bool {
    (address..address + length as u32).all(|a| rawByte(a) == ERASED)
}

/// Allow erase/program of the 8-sector group holding `address` (bank 1).
fn unprotect(address: u32) {
    let sectorInBank = (address / SECTOR) % SECTORS_PER_BANK;
    reg(CMDWEPROTA).write(PROTECT_ALL);
    reg(CMDWEPROTB).write(!(1 << (sectorInBank / 8)));
}

/// Run one flash command and wait for it. `data` is set for a program.
fn runCommand(commandType: u32, address: u32, data: Option<[u32; 2]>) -> Result<(), FlashError> {
    // Clear the previous command's status (this also re-protects everything).
    reg(CMDTYPE).write(COMMAND_CLEAR_STATUS);
    reg(CMDEXEC).write(EXECUTE);
    while reg(STATCMD).read() & STAT_IN_PROGRESS != 0 {}

    unprotect(address);
    reg(CMDTYPE).write(commandType);
    if let Some([low, high]) = data {
        reg(CMDBYTEN).write(BYTES_64_WITH_ECC);
        reg(CMDDATA0).write(low);
        reg(CMDDATA1).write(high);
    }
    reg(CMDADDR).write(address);
    reg(CMDEXEC).write(EXECUTE);

    loop {
        let status = reg(STATCMD).read();
        if status & STAT_DONE != 0 {
            return if status & STAT_PASS != 0 { Ok(()) } else { Err(FlashError::CommandFailed) };
        }
    }
}

impl Flash for BankOneFlash {
    fn read(&self, address: u32, buf: &mut [u8]) -> Result<(), FlashError> {
        checkRange(address, buf.len())?;
        for (a, byte) in (address..).zip(buf.iter_mut()) {
            *byte = rawByte(a);
        }
        Ok(())
    }

    fn erase(&mut self, address: u32) -> Result<(), FlashError> {
        checkRange(address, SECTOR_SIZE)?;
        if address % SECTOR != 0 {
            return Err(FlashError::Misaligned);
        }
        runCommand(COMMAND_ERASE | SIZE_SECTOR, address, None)?;
        if !isErased(address, SECTOR_SIZE) {
            return Err(FlashError::CommandFailed);
        }
        Ok(())
    }

    fn write(&mut self, address: u32, data: &[u8]) -> Result<(), FlashError> {
        checkRange(address, data.len())?;
        if address % WORD_SIZE as u32 != 0 || data.len() % WORD_SIZE != 0 {
            return Err(FlashError::Misaligned);
        }
        // Same rule as MockFlash: refuse before writing anything if any
        // target byte isn't erased (retireSlot relies on this).
        if !isErased(address, data.len()) {
            return Err(FlashError::NotErased);
        }
        for (wordAddress, word) in (address..).step_by(WORD_SIZE).zip(data.chunks_exact(WORD_SIZE)) {
            let low = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
            let high = u32::from_le_bytes([word[4], word[5], word[6], word[7]]);
            runCommand(COMMAND_PROGRAM | SIZE_ONE_WORD, wordAddress, Some([low, high]))?;
        }
        // Read everything back: a write that "passed" but stored something
        // else (weak cell, glitch during programming) is a failure.
        if !(address..).zip(data).all(|(a, &expected)| rawByte(a) == expected) {
            return Err(FlashError::CommandFailed);
        }
        Ok(())
    }
}
