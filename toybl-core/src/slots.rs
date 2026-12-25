// The 9 image slots in flash bank 1, and the rules for using them safely.
// Slot layout (2 kB = 2 sectors each):
//   0    .. 1136  image
//   1136 .. 1144  COMPLETE marker: written last, "this copy is whole"
//   1144 .. 1152  RETIRED marker: written when a newer copy replaces it
//
// Nothing here decides whether an image is trustworthy: that's
// toybl-verify's job. These functions only pick and fill slots.

use crate::flash::{Flash, FlashError, SECTOR_SIZE};
use toybl_format::header::Header;
use toybl_format::{HEADER_SIZE, IMAGE_SIZE};

pub const SLOTS_BASE: u32 = 0x2_0000;
pub const SLOT_SIZE: usize = 2 * SECTOR_SIZE;
pub const SLOT_COUNT: usize = 9;
const COMPLETE_OFFSET: usize = IMAGE_SIZE; // 1136
const RETIRED_OFFSET: usize = COMPLETE_OFFSET + 8; // 1144
const COMPLETE_MARKER: [u8; 8] = *b"TBLDONE!";
const RETIRED_MARKER: [u8; 8] = *b"TBLOLD!!";

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum SlotState {
    Free,
    /// Fully written and not replaced.
    Live { imageId: u32, version: u32 },
    /// Replaced by a newer copy; can be reused as the spare.
    Retired,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum SlotError {
    /// Slot number 9 or above.
    InvalidSlot,
    SlotInUse,
    /// The image read back from flash differs from what was written.
    ReadbackMismatch,
    /// The flash itself failed (or, in tests, the power was cut).
    Flash(FlashError),
}

/// Lets `?` turn a FlashError into a SlotError automatically.
impl From<FlashError> for SlotError {
    fn from(error: FlashError) -> Self {
        SlotError::Flash(error)
    }
}

/// Start address of a slot, or None if there's no such slot.
pub fn slotAddress(slot: usize) -> Option<u32> {
    if slot >= SLOT_COUNT {
        return None;
    }
    Some(SLOTS_BASE + (slot * SLOT_SIZE) as u32)
}

/// What's in a slot, judged only by its markers and header format.
pub fn slotState(flash: &impl Flash, slot: usize) -> Result<SlotState, SlotError> {
    let address = slotAddress(slot).ok_or(SlotError::InvalidSlot)?;

    let mut completeMarker = [0u8; 8];
    flash.read(address + COMPLETE_OFFSET as u32, &mut completeMarker)?;
    if completeMarker != COMPLETE_MARKER {
        return Ok(SlotState::Free);
    }

    let mut retiredMarker = [0u8; 8];
    flash.read(address + RETIRED_OFFSET as u32, &mut retiredMarker)?;
    if retiredMarker == RETIRED_MARKER {
        return Ok(SlotState::Retired);
    }

    let mut headerBytes = [0u8; HEADER_SIZE];
    flash.read(address, &mut headerBytes)?;
    match Header::parse(&headerBytes) {
        Ok(header) => Ok(SlotState::Live {
            imageId: header.imageId,
            version: header.version,
        }),
        Err(_) => Ok(SlotState::Free),
    }
}

/// The first slot that isn't Live (Free or Retired), or None if all 9 are Live.
/// With only 8 image IDs that should never happen; the caller reports
pub fn findSpareSlot(flash: &impl Flash) -> Result<Option<usize>, SlotError> {
    for slot in 0..SLOT_COUNT {
        if !matches!(slotState(flash, slot)?, SlotState::Live { .. }) {
            return Ok(Some(slot));
        }
    }
    Ok(None)
}

/// Write an image into a spare slot: erase, write the image, read it back,
/// then the COMPLETE marker last. A copy that doesn't read back exactly
/// never gets the marker, so it stays Free and is never used.
pub fn writeImage(flash: &mut impl Flash, slot: usize, image: &[u8; IMAGE_SIZE]) -> Result<(), SlotError> {
    let address = slotAddress(slot).ok_or(SlotError::InvalidSlot)?;
    if matches!(slotState(flash, slot)?, SlotState::Live { .. }) {
        return Err(SlotError::SlotInUse);
    }

    flash.erase(address)?;
    flash.erase(address + SECTOR_SIZE as u32)?;
    flash.write(address, image)?;

    let mut readBack = [0u8; IMAGE_SIZE];
    flash.read(address, &mut readBack)?;
    if readBack != *image {
        return Err(SlotError::ReadbackMismatch);
    }

    flash.write(address + COMPLETE_OFFSET as u32, &COMPLETE_MARKER)?;
    Ok(())
}

/// Mark a slot as replaced: one 8-byte write, so it either happens or it doesn't.
/// If an earlier attempt was cut mid-write, that word is neither erased nor
/// the marker, and flash can't be written twice. Then erase the slot's second
/// sector instead: that removes the COMPLETE marker, so the slot reads as
/// Free, which is just as good as Retired.
pub fn retireSlot(flash: &mut impl Flash, slot: usize) -> Result<(), SlotError> {
    let address = slotAddress(slot).ok_or(SlotError::InvalidSlot)?;
    match flash.write(address + RETIRED_OFFSET as u32, &RETIRED_MARKER) {
        Err(FlashError::NotErased) => flash.erase(address + SECTOR_SIZE as u32)?,
        other => other?,
    }
    Ok(())
}

/// Of all Live slots holding `imageId`, the one with the highest version.
/// Two Live copies can exist if power was cut after a new copy was completed but before the old one was retired.
pub fn newestSlot(flash: &impl Flash, imageId: u32) -> Result<Option<usize>, SlotError> {
    let mut newest: Option<(usize, u32)> = None; // (slot, version)
    for slot in 0..SLOT_COUNT {
        if let SlotState::Live { imageId: id, version } = slotState(flash, slot)? {
            let isNewer = match newest {
                None => true,
                Some((_, best)) => version > best,
            };
            if id == imageId && isNewer {
                newest = Some((slot, version));
            }
        }
    }
    Ok(newest.map(|(slot, _)| slot))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flash::MockFlash;
    use toybl_format::{FORMAT_VERSION, MAGIC};

    type Mock = MockFlash<{ SLOT_COUNT * SLOT_SIZE }>;

    /// An image whose header parses. The rest is filler: slots don't verify.
    fn image(imageId: u32, version: u32, fill: u8) -> [u8; IMAGE_SIZE] {
        let mut image = [fill; IMAGE_SIZE];
        image[0..4].copy_from_slice(&MAGIC.to_le_bytes());
        image[4..6].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        image[6..8].copy_from_slice(&0u16.to_le_bytes());
        image[8..12].copy_from_slice(&imageId.to_le_bytes());
        image[12..16].copy_from_slice(&version.to_le_bytes());
        image
    }

    fn readImage(flash: &Mock, slot: usize) -> [u8; IMAGE_SIZE] {
        let mut buf = [0u8; IMAGE_SIZE];
        flash.read(slotAddress(slot).unwrap(), &mut buf).unwrap();
        buf
    }

    /// The update sequence the bootloader will use (minus verification).
    fn update(flash: &mut Mock, new: &[u8; IMAGE_SIZE], imageId: u32) -> Result<(), SlotError> {
        let old = newestSlot(flash, imageId)?;
        let spare = findSpareSlot(flash)?.expect("no spare slot");
        writeImage(flash, spare, new)?;
        if let Some(old) = old {
            retireSlot(flash, old)?;
        }
        Ok(())
    }

    #[test]
    fn slotAddressesAndLimits() {
        assert_eq!(slotAddress(0), Some(0x2_0000));
        assert_eq!(slotAddress(1), Some(0x2_0800));
        assert_eq!(slotAddress(8), Some(0x2_4000)); // 9th slot is valid
        assert_eq!(slotAddress(9), None);
        assert_eq!(slotAddress(usize::MAX), None);
    }

    #[test]
    fn stateFollowsMarkers() {
        let mut flash = Mock::new(SLOTS_BASE);
        assert_eq!(slotState(&flash, 0), Ok(SlotState::Free));
        writeImage(&mut flash, 0, &image(3, 1, 0xAA)).unwrap();
        assert_eq!(slotState(&flash, 0), Ok(SlotState::Live { imageId: 3, version: 1 }));
        retireSlot(&mut flash, 0).unwrap();
        assert_eq!(slotState(&flash, 0), Ok(SlotState::Retired));
        assert_eq!(slotState(&flash, 9), Err(SlotError::InvalidSlot));
    }

    #[test]
    fn refusesToOverwriteLiveSlot() {
        let mut flash = Mock::new(SLOTS_BASE);
        writeImage(&mut flash, 0, &image(3, 1, 0xAA)).unwrap();
        assert_eq!(writeImage(&mut flash, 0, &image(3, 2, 0xBB)), Err(SlotError::SlotInUse));
        assert_eq!(readImage(&flash, 0), image(3, 1, 0xAA));
    }

    #[test]
    fn retiredSlotsGetReused() {
        // 20 updates of one image: only possible if retired slots are reused.
        let mut flash = Mock::new(SLOTS_BASE);
        for version in 1..=20 {
            update(&mut flash, &image(3, version, version as u8), 3).unwrap();
        }
        let newest = newestSlot(&flash, 3).unwrap().unwrap();
        assert_eq!(readImage(&flash, newest), image(3, 20, 20));
    }

    #[test]
    fn allEightImagesStillLeaveASpare() {
        let mut flash = Mock::new(SLOTS_BASE);
        for id in 0..8 {
            update(&mut flash, &image(id, 1, id as u8), id).unwrap();
        }
        assert!(findSpareSlot(&flash).unwrap().is_some());
        update(&mut flash, &image(5, 2, 0x55), 5).unwrap(); // updating still works
        for id in 0..8 {
            assert!(newestSlot(&flash, id).unwrap().is_some(), "image {id} lost");
        }
    }

    #[test]
    fn newestPicksHighestVersionIncludingZero() {
        let mut flash = Mock::new(SLOTS_BASE);
        writeImage(&mut flash, 4, &image(3, 0, 0)).unwrap();
        assert_eq!(newestSlot(&flash, 3), Ok(Some(4))); // version 0 is still an image
        writeImage(&mut flash, 2, &image(3, 7, 7)).unwrap();
        writeImage(&mut flash, 6, &image(3, 5, 5)).unwrap();
        writeImage(&mut flash, 1, &image(4, 9, 9)).unwrap(); // different image ID
        assert_eq!(newestSlot(&flash, 3), Ok(Some(2)));
        assert_eq!(newestSlot(&flash, 1), Ok(None));
    }

    #[test]
    fn powerCutAtEveryStepNeverLosesTheImage() {
        // Cut the power at every single erase/write of an update. Afterwards
        // there must always be a complete copy: the old one or the new one.
        let old = image(3, 1, 0x11);
        let new = image(3, 2, 0x22);
        let mut cuts = 0;

        for n in 0.. {
            let mut flash = Mock::new(SLOTS_BASE);
            update(&mut flash, &old, 3).unwrap();

            flash.powerCutAfter(n);
            let finished = update(&mut flash, &new, 3).is_ok();
            flash.powerOn();

            let slot = newestSlot(&flash, 3).unwrap().expect("image 3 was lost");
            let survivor = readImage(&flash, slot);
            assert!(survivor == old || survivor == new, "cut after {n}: half-written image chosen");
            if finished {
                assert_eq!(survivor, new);
                break; // the update had fewer steps than n: every cut point tested
            }
            cuts += 1;

            // And the next update after a cut still works.
            update(&mut flash, &image(3, 3, 0x33), 3).unwrap();
            let slot = newestSlot(&flash, 3).unwrap().unwrap();
            assert_eq!(readImage(&flash, slot), image(3, 3, 0x33));
        }
        assert_eq!(cuts, 5); // 2 erases + 2 writes + 1 retire
    }

    #[test]
    fn tornRetireMarkerStillRetires() {
        // A cut in the middle of the RETIRED write leaves junk there.
        let mut flash = Mock::new(SLOTS_BASE);
        writeImage(&mut flash, 0, &image(3, 1, 0xAA)).unwrap();
        flash.write(SLOTS_BASE + RETIRED_OFFSET as u32, b"TBL\0\0\0\0\0").unwrap();
        assert!(matches!(slotState(&flash, 0), Ok(SlotState::Live { .. })));
        retireSlot(&mut flash, 0).unwrap();
        assert!(!matches!(slotState(&flash, 0), Ok(SlotState::Live { .. })));
    }

    #[test]
    fn completeMarkerOnlyAfterReadBack() {
        // Cut right after the image write: no marker, so the slot is Free.
        let mut flash = Mock::new(SLOTS_BASE);
        flash.powerCutAfter(3); // erase, erase, image write; cut on the marker
        assert!(writeImage(&mut flash, 0, &image(3, 1, 0xAA)).is_err());
        flash.powerOn();
        assert_eq!(slotState(&flash, 0), Ok(SlotState::Free));
    }
}
