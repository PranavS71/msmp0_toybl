//! Glitch-resistant booleans. A Rust `bool` is 0 or 1: one flipped bit, or a
//! register a glitch clears, turns false into true. Here true and false are
//! 32-bit patterns that differ in every bit, and every other value (what a
//! glitch leaves behind) is treated as false.

use core::hint::black_box;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecureBool(u32);

impl SecureBool {
    pub const TRUE: SecureBool = SecureBool(0x3CA5_965A);
    pub const FALSE: SecureBool = SecureBool(!0x3CA5_965A);

    /// TRUE if x == 0, computed without a branch.
    pub fn isZero(x: u32) -> SecureBool {
        // isNonzero is 0 or 1; negating gives 0 or all-ones, which flips
        // every bit of TRUE into FALSE.
        SecureBool(Self::TRUE.0 ^ isNonzero(x).wrapping_neg())
    }

    /// Only the exact TRUE pattern counts. black_box keeps the full compare.
    pub fn isTrue(self) -> bool {
        black_box(self.0) == Self::TRUE.0
    }

    /// 0 for TRUE, nonzero for anything else: for mixing into a seal
    /// without branching.
    pub fn error(self) -> u32 {
        self.0 ^ Self::TRUE.0
    }
}

/// 1 if x != 0, else 0: for any nonzero x, x or -x has the top bit set.
pub fn isNonzero(x: u32) -> u32 {
    (x | x.wrapping_neg()) >> 31
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trueAndFalseDifferInEveryBit() {
        assert_eq!(SecureBool::TRUE.0 ^ SecureBool::FALSE.0, u32::MAX);
        assert_eq!(SecureBool::isZero(0), SecureBool::TRUE);
        for x in [1, 2, 0x80, 0x8000_0000, u32::MAX] {
            assert_eq!(SecureBool::isZero(x), SecureBool::FALSE);
        }
    }

    #[test]
    fn noSingleBitFlipOrClearedRegisterIsTrue() {
        for bit in 0..32 {
            assert!(!SecureBool(SecureBool::FALSE.0 ^ (1 << bit)).isTrue());
            assert!(!SecureBool(SecureBool::TRUE.0 ^ (1 << bit)).isTrue());
        }
        assert!(!SecureBool(0).isTrue());
        assert!(!SecureBool(u32::MAX).isTrue());
        assert_eq!(SecureBool::TRUE.error(), 0);
        assert_ne!(SecureBool::FALSE.error(), 0);
    }
}
