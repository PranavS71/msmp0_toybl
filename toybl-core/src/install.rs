//! Installing an uploaded image, and repairing an install that a power cut
//! interrupted.
//!
//! YOUR JOB: write installImage and repair (and any helpers you want).
//! The tests at the bottom are the spec: `cargo test -p toybl-core install`.
//! (boot.rs's tests use install() too, so they pass once this does.)
//!
//! Things to decide and be able to explain:
//!   - Which checks happen BEFORE any crypto, and why that's safe.
//!   - From which point on the only answer is Rejected.
//!   - The order of: write new copy / raise floor / retire old copy,
//!     and what's in flash if the power dies between any two of them.
//!   - What "repair" must do if the power died mid-install last time.
//!   - What happens if the floor is u32::MAX and you compute floor + 1.
//!
//! Tools you already have:
//!   slots.rs:   findSpareSlot, writeImage, retireSlot, newestSlot, slotState
//!   records.rs: readFloor, raiseFloor, IMAGE_IDS
//!   header.rs:  Header::parse

use crate::flash::Flash;
use crate::records::{raiseFloor, readFloor};
use crate::slots::{findSpareSlot, newestSlot, retireSlot, slotState, writeImage, SlotError, SlotState, SLOT_COUNT};
use toybl_format::header::Header;
use toybl_format::protocol::Status;
use toybl_format::{HEADER_SIZE, IMAGE_SIZE, MAX_IMAGES};
use toybl_verify::VerifyError;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum InstallError {
    BadFormat,
    OldVersion,
    Rejected,
    NoFreeSlot,
    FlashFailed,
}

// TODO: From<SlotError> and From<RecordError> for InstallError, so `?` works.

/// What the host is told when an install fails.
impl From<InstallError> for Status {
    fn from(error: InstallError) -> Self {
        match error {
            InstallError::BadFormat => Status::BadFormat,
            InstallError::OldVersion => Status::OldVersion,
            InstallError::Rejected => Status::Rejected,
            InstallError::NoFreeSlot => Status::NoFreeSlot,
            InstallError::FlashFailed => Status::FlashFailed,
        }
    }
}

/// Verify and store an uploaded image. `verify(image, minVersion)` does the
/// full crypto check (the board passes a hardened one, tests a plain one).
pub fn installImage(
    flash: &mut impl Flash,
    image: &[u8; IMAGE_SIZE],
    verify: impl FnOnce(&[u8; IMAGE_SIZE], u32) -> Result<Header, VerifyError>,
) -> Result<Header, InstallError> {
    repair(flash)?;

    let headerBytes: &[u8; HEADER_SIZE] = image[..HEADER_SIZE].try_into().unwrap();
    let header = Header::parse(headerBytes).map_err(|_| InstallError::BadFormat)?;
    let floor = readFloor(flash, header.imageId).map_err(|_| InstallError::FlashFailed)?;
    if header.version <= floor {
        return Err(InstallError::OldVersion);
    }
    let minVersion = floor.checked_add(1).ok_or(InstallError::OldVersion)?;

    let slotpath = findSpareSlot(flash)
        .map_err(|_| InstallError::FlashFailed)?
        .ok_or(InstallError::NoFreeSlot)?;
    verify(image, minVersion).map_err(|_| InstallError::Rejected)?;
    writeImage(flash, slotpath, image).map_err(|_| InstallError::FlashFailed)?;
    raiseFloor(flash, header.imageId, header.version).map_err(|_| InstallError::FlashFailed)?;
    retireOthers(flash, header.imageId, slotpath).map_err(|_| InstallError::FlashFailed)?;
    Ok(header)
}

/// Retire every Live copy of `imageId` except the one in slot `keep`.
/// Used after an install (keep = the new copy) and by repair (keep = newest).
fn retireOthers(flash: &mut impl Flash, imageId: u32, keep: usize) -> Result<(), SlotError> {
    for slot in 0..SLOT_COUNT {
        if slot == keep {
            continue;
        }
        if let SlotState::Live { imageId: id, .. } = slotState(flash, slot)? {
            if id == imageId {
                retireSlot(flash, slot)?;
            }
        }
    }
    Ok(())
}

/// Finish an install a power cut interrupted.
pub fn repair(flash: &mut impl Flash) -> Result<(), InstallError> {
    for imageId in 0..MAX_IMAGES {
        let newest = match newestSlot(flash, imageId).map_err(|_| InstallError::FlashFailed)? {
            Some(slot) => slot,
            None => continue,
        };
        // Floor up to the newest copy FIRST, then retire the others.
        if let SlotState::Live { version, .. } = slotState(flash, newest).map_err(|_| InstallError::FlashFailed)? {
            raiseFloor(flash, imageId, version).map_err(|_| InstallError::FlashFailed)?;
        }
        retireOthers(flash, imageId, newest).map_err(|_| InstallError::FlashFailed)?;
    }
    Ok(())
}

/// How many Live copies of `imageId` exist. (Used by the tests.)
#[cfg(test)]
fn countLive(flash: &impl Flash, imageId: u32) -> Result<usize, SlotError> {
    let mut liveCount = 0;
    for slot in 0..SLOT_COUNT {
        if let SlotState::Live { imageId: id, .. } = slotState(flash, slot)? {
            if id == imageId {
                liveCount += 1;
            }
        }
    }
    Ok(liveCount)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::flash::MockFlash;
    use crate::records::readFloor;
    use crate::slots::newestSlot;
    use crate::slots::{slotAddress, SLOTS_BASE};
    use toybl_format::CODE_SIZE;
    use toybl_verify::testSupport::{makeImage, testPublicKey, TEST_MASTER_KEY};
    use toybl_verify::verifyImage;

    /// Slots + floor log + active log: 0x20000 .. 0x25800.
    pub type Mock = MockFlash<0x5800>;

    pub fn newFlash() -> Mock {
        Mock::new(SLOTS_BASE)
    }

    pub fn code(fill: u8) -> [u8; CODE_SIZE] {
        [fill; CODE_SIZE]
    }

    /// Install with the plain (unhardened) verifier and the TEST_ONLY keys.
    pub fn install(flash: &mut Mock, image: &[u8; IMAGE_SIZE]) -> Result<Header, InstallError> {
        installImage(flash, image, |image, minVersion| {
            let mut decrypted = [0u8; CODE_SIZE];
            verifyImage(image, &testPublicKey(), &TEST_MASTER_KEY, minVersion, &mut decrypted)
        })
    }

    fn readSlot(flash: &Mock, slot: usize) -> [u8; IMAGE_SIZE] {
        let mut buf = [0u8; IMAGE_SIZE];
        flash.read(slotAddress(slot).unwrap(), &mut buf).unwrap();
        buf
    }

    #[test]
    fn installsAndRaisesFloor() {
        let mut flash = newFlash();
        let image = makeImage(3, 5, &code(0xAA));
        assert_eq!(install(&mut flash, &image).unwrap().version, 5);
        assert_eq!(readFloor(&flash, 3), Ok(5));
        let slot = newestSlot(&flash, 3).unwrap().unwrap();
        assert_eq!(readSlot(&flash, slot), image);
    }

    #[test]
    fn rollbackAndReinstallAreRefused() {
        let mut flash = newFlash();
        install(&mut flash, &makeImage(3, 5, &code(1))).unwrap();
        assert_eq!(install(&mut flash, &makeImage(3, 4, &code(1))), Err(InstallError::OldVersion));
        assert_eq!(install(&mut flash, &makeImage(3, 5, &code(1))), Err(InstallError::OldVersion));
        assert!(install(&mut flash, &makeImage(3, 6, &code(1))).is_ok());
    }

    #[test]
    fn tamperedImageIsRejectedAndNothingWritten() {
        let mut flash = newFlash();
        let mut image = makeImage(3, 5, &code(1));
        image[100] ^= 1; // inside the encrypted code
        assert_eq!(install(&mut flash, &image), Err(InstallError::Rejected));
        assert_eq!(newestSlot(&flash, 3), Ok(None));
        assert_eq!(readFloor(&flash, 3), Ok(0)); // floor untouched
    }

    #[test]
    fn badHeaderIsBadFormat() {
        let mut flash = newFlash();
        let mut image = makeImage(3, 5, &code(1));
        image[0] = 0; // magic
        assert_eq!(install(&mut flash, &image), Err(InstallError::BadFormat));
    }

    #[test]
    fn floorAtMaxBlocksFurtherInstalls() {
        let mut flash = newFlash();
        install(&mut flash, &makeImage(3, u32::MAX, &code(1))).unwrap();
        assert_eq!(install(&mut flash, &makeImage(3, u32::MAX, &code(1))), Err(InstallError::OldVersion));
    }

    #[test]
    fn allEightImagesAndManyUpdatesFit() {
        let mut flash = newFlash();
        for id in 0..8 {
            install(&mut flash, &makeImage(id, 1, &code(id as u8))).unwrap();
        }
        for version in 2..6 {
            install(&mut flash, &makeImage(5, version, &code(0x55))).unwrap();
        }
        for id in 0..8 {
            assert_eq!(countLive(&flash, id), Ok(1), "image {id}");
        }
        assert_eq!(readFloor(&flash, 5), Ok(5));
    }

    #[test]
    fn powerCutAtEveryStepOfAnUpdate() {
        let old = makeImage(3, 1, &code(0x11));
        let new = makeImage(3, 2, &code(0x22));
        let mut base = newFlash();
        install(&mut base, &old).unwrap();

        let mut finishedCleanly = false;
        let (mut oldSurvived, mut newWon) = (0, 0);
        for cut in 0..30 {
            let mut flash = base.clone();
            flash.powerCutAfter(cut);
            let result = install(&mut flash, &new);
            flash.powerOn();
            if result.is_ok() {
                finishedCleanly = true;
            }

            // Right after the cut: some whole copy (old or new) is the newest,
            // and it's at or above the floor, so it can still boot.
            let slot = newestSlot(&flash, 3).unwrap().expect("image lost");
            let stored = readSlot(&flash, slot);
            assert!(stored == old || stored == new, "cut {cut}: torn image chosen");
            let SlotState::Live { version, .. } = slotState(&flash, slot).unwrap() else {
                panic!()
            };
            assert!(version >= readFloor(&flash, 3).unwrap(), "cut {cut}: newest below floor");

            // The next command repairs: one copy left, and if the new copy
            // won, the old version can never come back.
            repair(&mut flash).unwrap();
            assert_eq!(countLive(&flash, 3), Ok(1), "cut {cut}");
            if stored == new {
                newWon += 1;
                assert_eq!(readFloor(&flash, 3), Ok(2), "cut {cut}");
                assert_eq!(install(&mut flash, &old), Err(InstallError::OldVersion));
            } else {
                oldSurvived += 1;
                assert!(install(&mut flash, &new).is_ok(), "cut {cut}: retry failed");
            }

            if finishedCleanly {
                // Both outcomes must have happened, or the cuts missed the
                // interesting moments. (The clean run counts as one newWon.)
                assert!(oldSurvived > 0 && newWon > 1, "old {oldSurvived}, new {newWon}");
                return;
            }
        }
        panic!("install never finished without a cut");
    }
}
