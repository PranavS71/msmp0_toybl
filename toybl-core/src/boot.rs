//! What to do at reset. Pure logic: the board code supplies the reset cause
//! and the button state, then does the hardened verify and the jump itself.
//!
//! The rules (from the task):
//!   power-on (incl. right after flashing)  -> bootloader mode
//!   button held at reset                   -> bootloader mode
//!   reset while an image was running       -> run that image again
//!   anything unclear or broken             -> bootloader mode (fail safe)
//!
//! YOUR JOB: write findBootable and bootDecision. Write install.rs first:
//! these tests use install(). Check: `cargo test -p toybl-core boot`.
//!
//! Things to decide and be able to explain:
//!   - How many paths lead to Run? (Aim for exactly one.)
//!   - A flash read fails while deciding. Which way must that go, and why?
//!   - Hold button + reset gets you to bootloader mode. Then a plain reset:
//!     should it stay in bootloader mode or jump back into the image?
//!     What must bootDecision write to flash to make that happen?
//!   - Why does bootDecision only decide, and not verify or jump itself?
//!
//! Tools you already have:
//!   records.rs: readActive, setActive, readFloor
//!   slots.rs:   newestSlot, slotState

use crate::flash::Flash;
use crate::records::{readActive, readFloor, setActive};
use crate::slots::{newestSlot, slotState, SlotState};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ResetCause {
    /// Power-on or brown-out. The board maps any cause it doesn't
    /// recognise to this one too, because it leads to the safe choice.
    PowerOn,
    /// Reset pin, or a software reset from the bootloader.
    Warm,
}

/// Where an image to run lives, and the lowest version it may have.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct BootTarget {
    pub slot: usize,
    pub imageId: u32,
    /// Pass this to the verifier: the image's version floor.
    pub minVersion: u32,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum BootAction {
    BootloaderMode,
    /// Verify the image in this slot (hardened), then run it.
    Run(BootTarget),
}

/// The newest copy of `imageId`, if it exists and isn't below its floor.
/// Used at reset and by the Run command.
pub fn findBootable(flash: &impl Flash, imageId: u32) -> Option<BootTarget> {
    let slot = newestSlot(flash, imageId).ok()??;
    let floor = readFloor(flash, imageId).ok()?;
    if let Ok(SlotState::Live { version, .. }) = slotState(flash, slot) {
        if version >= floor {
            return Some(BootTarget {
                slot,
                imageId,
                minVersion: floor,
            });
        }
    }
    None
}

pub fn bootDecision(flash: &mut impl Flash, cause: ResetCause, buttonHeld: bool) -> BootAction {
    // The only way to Run: warm reset, button not held, an image was
    // running, and it can still be found. Everything else falls through.
    if cause == ResetCause::Warm && !buttonHeld {
        if let Ok(Some(imageId)) = readActive(flash) {
            if let Some(target) = findBootable(flash, imageId) {
                return BootAction::Run(target);
            }
        }
    }
    // Bootloader mode: forget the running image, so a plain reset from
    // here stays in bootloader mode. If this write fails we still go there.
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
        // Button released, reset again: we were in bootloader mode, so stay there.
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
