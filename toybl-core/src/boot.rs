//! Reset decision; the board supplies cause and button, then verifies and jumps.
//! Run only on a warm reset, button released, with a bootable active image.
//! Anything else goes to bootloader mode (fail safe).

use crate::flash::Flash;
use crate::records::{readActive, readFloor, setActive};
use crate::slots::{newestSlot, slotState, SlotState};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ResetCause {
    /// Power-on or brown-out; unknown causes map here too (safe choice).
    PowerOn,
    /// Reset pin, or a software reset from the bootloader.
    Warm,
}

/// Where an image to run lives, and the lowest version it may have.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct BootTarget {
    pub slot: usize,
    pub imageId: u32,
    /// Version floor, passed to the verifier.
    pub minVersion: u32,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum BootAction {
    BootloaderMode,
    /// Verify the image in this slot (hardened), then run it.
    Run(BootTarget),
}

/// Newest copy of `imageId`, if present and not below its floor.
pub fn findBootable(flash: &impl Flash, imageId: u32) -> Option<BootTarget> {
    let slot = newestSlot(flash, imageId).ok()??;
    let floor = readFloor(flash, imageId).ok()?;
    match slotState(flash, slot) {
        Ok(SlotState::Live { version, .. }) if version >= floor => Some(BootTarget { slot, imageId, minVersion: floor }),
        _ => None,
    }
}

pub fn bootDecision(flash: &mut impl Flash, cause: ResetCause, buttonHeld: bool) -> BootAction {
    if cause == ResetCause::Warm
        && !buttonHeld
        && let Ok(Some(imageId)) = readActive(flash)
        && let Some(target) = findBootable(flash, imageId)
    {
        return BootAction::Run(target);
    }
    // Clear active so a plain reset stays here; a failed write still fails safe.
    let _ = setActive(flash, None);
    BootAction::BootloaderMode
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::{readActive, setActive};
    use crate::slots::newestSlot;
    use crate::install::tests::{code, install, newFlash, Mock};
    use toybl_verify::testSupport::makeImage;

    /// Flash with image 3 installed and recorded as running.
    fn running() -> Mock {
        let mut flash = newFlash();
        install(&mut flash, &makeImage(3, 7, &code(0x33))).unwrap();
        setActive(&mut flash, Some(3)).unwrap();
        flash
    }

    #[test]
    fn powerOnGoesToBootloaderMode() {
        let mut flash = running();
        assert_eq!(bootDecision(&mut flash, ResetCause::PowerOn, false), BootAction::BootloaderMode);
    }

    #[test]
    fn freshBoardGoesToBootloaderMode() {
        let mut flash = newFlash();
        assert_eq!(bootDecision(&mut flash, ResetCause::Warm, false), BootAction::BootloaderMode);
    }

    #[test]
    fn warmResetRerunsTheActiveImage() {
        let mut flash = running();
        let BootAction::Run(target) = bootDecision(&mut flash, ResetCause::Warm, false) else {
            panic!("expected Run");
        };
        assert_eq!(target.imageId, 3);
        assert_eq!(target.minVersion, 7);
        assert_eq!(Some(target.slot), newestSlot(&flash, 3).unwrap());
    }

    #[test]
    fn buttonWinsAndBootloaderModeSticks() {
        let mut flash = running();
        assert_eq!(bootDecision(&mut flash, ResetCause::Warm, true), BootAction::BootloaderMode);
        // Released and reset again: stays in bootloader mode.
        assert_eq!(bootDecision(&mut flash, ResetCause::Warm, false), BootAction::BootloaderMode);
    }

    #[test]
    fn missingImageFallsBackToBootloaderMode() {
        // Active says image 5, but image 5 was never installed.
        let mut flash = newFlash();
        setActive(&mut flash, Some(5)).unwrap();
        assert_eq!(bootDecision(&mut flash, ResetCause::Warm, false), BootAction::BootloaderMode);
        assert_eq!(readActive(&flash), Ok(None));
    }

    #[test]
    fn updateOfActiveImageRunsTheNewVersion() {
        let mut flash = running();
        install(&mut flash, &makeImage(3, 8, &code(0x88))).unwrap();
        let BootAction::Run(target) = bootDecision(&mut flash, ResetCause::Warm, false) else {
            panic!("expected Run");
        };
        assert_eq!(target.minVersion, 8);
    }
}
