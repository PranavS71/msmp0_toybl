//! Infective jump: the entry address is computed from the verification seal
//! with no branch to skip. A wrong seal or bad offset gives an address the
//! unprivileged image can't execute, so the CPU faults instead of running it.
//!
//! launch.rs keeps an explicit `if` too: a glitch that skips the `if` still
//! meets a poisoned address, and one that corrupts this arithmetic still
//! meets the `if`. Beating both takes two glitches in one boot.

use crate::harden::SEAL_OK;
use crate::secure::isNonzero;
use toybl_format::CODE_SIZE;

/// codeBase + entryOffset if the seal and offset are good, else an
/// address outside the code area. Arithmetic only, no comparisons.
pub fn infectiveEntry(codeBase: u32, entryOffset: u16, seal: u32) -> u32 {
    let offset = u32::from(entryOffset);
    let sealBad = isNonzero(seal ^ SEAL_OK);
    let oddBad = offset & 1;
    // offset - CODE_SIZE has its top bit set exactly when offset is in range.
    let rangeBad = (offset.wrapping_sub(CODE_SIZE as u32) >> 31) ^ 1;
    let bad = sealBad | oddBad | rangeBad;
    // +2 GB: 0x2020_6xxx becomes 0xA020_6xxx, outside every MPU region.
    codeBase.wrapping_add(offset).wrapping_add(bad << 31)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harden::{STAGE_CODE_AGREES, STAGE_FIRST_RUN, STAGE_RESULTS_AGREE, STAGE_SECOND_RUN};

    const BASE: u32 = 0x2020_6000;

    fn insideCode(address: u32) -> bool {
        address >= BASE && address < BASE + CODE_SIZE as u32
    }

    #[test]
    fn goodSealGivesTheEntry() {
        for offset in [0u16, 2, 0x10, 0x200, CODE_SIZE as u16 - 2] {
            assert_eq!(infectiveEntry(BASE, offset, SEAL_OK), BASE + u32::from(offset));
        }
    }

    #[test]
    fn everySingleBitFlipOfTheSealLeavesTheCode() {
        for bit in 0..32 {
            let entry = infectiveEntry(BASE, 0x10, SEAL_OK ^ (1 << bit));
            assert!(!insideCode(entry), "bit {bit}: {entry:#x}");
        }
    }

    #[test]
    fn skippedOrRepeatedStagesLeaveTheCode() {
        // What a glitch that skips or repeats one stage leaves in the counter.
        for stage in [STAGE_FIRST_RUN, STAGE_SECOND_RUN, STAGE_RESULTS_AGREE, STAGE_CODE_AGREES] {
            for seal in [SEAL_OK.wrapping_sub(stage), SEAL_OK.wrapping_add(stage)] {
                let entry = infectiveEntry(BASE, 0x10, seal);
                assert!(!insideCode(entry), "seal {seal:#x}: {entry:#x}");
            }
        }
    }

    #[test]
    fn clearedOrSetRegistersLeaveTheCode() {
        for seal in [0, u32::MAX, SEAL_OK.wrapping_add(1), SEAL_OK.wrapping_sub(1)] {
            assert!(!insideCode(infectiveEntry(BASE, 0x10, seal)), "seal {seal:#x}");
        }
    }

    #[test]
    fn badOffsetsLeaveTheCodeEvenWithTheGoodSeal() {
        for offset in [1u16, 3, 0x11, CODE_SIZE as u16, CODE_SIZE as u16 + 2, u16::MAX] {
            let entry = infectiveEntry(BASE, offset, SEAL_OK);
            assert!(!insideCode(entry), "offset {offset:#x}: {entry:#x}");
        }
    }
}
