//! Infective jump: the image's entry address is COMPUTED from the
//! verification seal, with no branch deciding "good or bad". Skipping a
//! check then doesn't give a valid jump, it gives an address the image
//! can't execute (the MPU lets it execute only its 1 KB code area), so the
//! CPU faults instead of running anything.
//!
//! YOUR JOB: infectiveEntry. Check: `cargo test -p toybl-verify infective`.
//!
//! Rules for your code:
//!   - No `if` / `match` / `?` / early return on the seal or the offset.
//!     A branch is exactly what a glitch skips. Use arithmetic and bit
//!     operations only (wrapping_*, ^, |, &, >>, as).
//!   - Correct inputs: return codeBase + entryOffset.
//!   - ANY wrong seal (even one flipped bit), an odd offset or an offset
//!     >= CODE_SIZE: return an address outside codeBase..codeBase+CODE_SIZE.
//!
//! Hints:
//!   - diff = seal ^ SEAL_OK is 0 only for the good seal.
//!   - For x != 0, (x | x.wrapping_neg()) has its top bit set; for x == 0 it's 0.
//!     Shifting that right by 31 gives a branch-free "is nonzero" (1 or 0).
//!   - Combine "seal is wrong" and "offset is bad" into one 0/1 value, then
//!     turn it into a big jump away from the code area (codeBase is
//!     0x2020_6000; what does adding 0x8000_0000 do to it?).
//!
//! Question to answer in your code:
//!   - launch.rs still has its explicit `if` check too. Why keep both?

use crate::harden::SEAL_OK;
use toybl_format::CODE_SIZE;

/// The address to start the image at: codeBase + entryOffset if `seal` is
/// SEAL_OK and the offset is valid, an unexecutable address otherwise.
pub fn infectiveEntry(codeBase: u32, entryOffset: u16, seal: u32) -> u32 {
    todo!()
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
