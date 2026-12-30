//! Infective jump: the image's entry address is COMPUTED from the
//! verification seal, with no branch deciding "good or bad". Skipping a
//! check then doesn't give a valid jump, it gives an address the image
//! can't execute (the MPU lets it execute only its 1 KB code area), so the
//! CPU faults instead of running anything.
//!
//! Rules: no `if` / `match` / early return on the seal or offset (a branch
//! is exactly what a glitch skips). Good inputs give codeBase + entryOffset;
//! any wrong seal, odd offset or offset >= CODE_SIZE gives an address
//! outside the code area.

use crate::harden::SEAL_OK;
use crate::secure::isNonzero;
use toybl_format::CODE_SIZE;

/// The address to start the image at: codeBase + entryOffset if `seal` is
/// SEAL_OK and the offset is valid, an unexecutable address otherwise.
pub fn infectiveEntry(codeBase: u32, entryOffset: u16, seal: u32) -> u32 {
    let offset = u32::from(entryOffset);
    // Each is 1 when something is wrong, 0 when fine. No comparisons, so
    // the compiler has nothing to turn into a conditional branch.
    let sealBad = isNonzero(seal ^ SEAL_OK);
    let oddBad = offset & 1;
    // offset - CODE_SIZE wraps to a huge value (top bit set) only when
    // offset < CODE_SIZE; the top bit inverted is "out of range".
    let rangeBad = (offset.wrapping_sub(CODE_SIZE as u32) >> 31) ^ 1;
    let bad = sealBad | oddBad | rangeBad;
    // bad = 1 moves the address by 2 GB: 0x2020_6xxx becomes 0xA020_6xxx.
    // The image runs unprivileged, and that's outside all four of its MPU
    // regions, so the very first instruction fetch faults.
    codeBase.wrapping_add(offset).wrapping_add(bad.wrapping_mul(0x8000_0000))
}

// Why launch.rs keeps its explicit `if` as well: the two defences fail in
// different ways. A glitch can skip the `if`, but then the address is still
// poisoned; a glitch can corrupt the arithmetic, but then the `if` (with a
// separate copy of the offset) still catches a bad offset. Beating both
// takes two well-timed glitches in one boot, behind random delays.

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
