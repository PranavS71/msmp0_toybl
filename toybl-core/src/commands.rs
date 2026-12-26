//! The board's command handler: one request in, one reply out.
//!
//! The bootloader's UART loop does: read a frame -> parseCommandHeader ->
//! read payload -> checkCrc -> handleCommand -> send the Reply -> if the
//! Reply says launch, jump into the image. Everything except the UART bytes
//! and the jump is here, so it's tested on the PC (and host-tool's tests
//! drive it through a fake serial link).
//!
//! YOUR JOB: write handleCommand. Check: `cargo test -p toybl-core commands`.
//!
//! What each command must do:
//!   Ping    Ok, reply = PING_MAGIC + FORMAT_VERSION (u16 LE), 6 bytes
//!   List    Ok, reply = encodeList(...): for each image ID 0-7, the version
//!           of its newest Live copy, or None
//!   Upload  payload is the image -> installImage -> its status, no reply bytes
//!   Run     payload[0] is the image ID:
//!             ID 8 or above            -> BadFormat
//!             nothing bootable         -> NoImage
//!             read the slot's image, verify(image, target.minVersion)
//!             verify fails             -> Rejected
//!             setActive(Some(id)) fails-> FlashFailed
//!             all good                 -> Ok, launch = Some(target)
//!   Any command whose payload length is wrong -> BadLength (the UART loop
//!   already checks this; checking again costs nothing).
//!
//! Questions to answer in your code:
//!   - Why does Run verify the image again, when it was verified at upload?
//!   - Why setActive BEFORE replying Ok / launching, not after?
//!   - Why is a Run of ID 200 BadFormat and not NoImage? (Does it matter?)
//!
//! Tools you already have:
//!   install.rs  installImage         boot.rs   findBootable
//!   records.rs  setActive            slots.rs  slotAddress, newestSlot, slotState
//!   protocol.rs encodeList, PING_MAGIC, PING_PAYLOAD_SIZE, Command, Status
//!   flash.rs    Flash::read (to read a slot's 1136 bytes)

use crate::boot::{findBootable, BootTarget};
use crate::flash::Flash;
use crate::install::installImage;
use crate::records::setActive;
use crate::slots::{newestSlot, slotAddress, slotState, SlotState};
use toybl_format::header::Header;
use toybl_format::protocol::{encodeList, Command, Status, LIST_PAYLOAD_SIZE, MAX_PAYLOAD, PING_MAGIC, PING_PAYLOAD_SIZE};
use toybl_format::{FORMAT_VERSION, IMAGE_SIZE, MAX_IMAGES};
use toybl_verify::VerifyError;

/// What the UART loop sends back, and what it does afterwards.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Reply {
    pub status: Status,
    /// How many bytes of the reply buffer are the payload.
    pub length: usize,
    /// Run only: after sending the reply, launch this (already verified) image.
    pub launch: Option<BootTarget>,
}

impl Reply {
    /// A reply with no payload and no launch: most replies are just a status.
    fn just(status: Status) -> Self {
        Reply { status, length: 0, launch: None }
    }
}

/// `verify(image, minVersion)`: the board passes its hardened verify, which
/// also decrypts the code into the image's RAM ready for launch.
pub fn handleCommand(
    flash: &mut impl Flash,
    command: Command,
    payload: &[u8],
    reply: &mut [u8; MAX_PAYLOAD],
    verify: impl FnOnce(&[u8; IMAGE_SIZE], u32) -> Result<Header, VerifyError>,
) -> Reply {
    if payload.len() != command.payloadLength() {
        return Reply::just(Status::BadLength);
    }

    match command {
        Command::Ping => {
            reply[..4].copy_from_slice(&PING_MAGIC);
            reply[4..PING_PAYLOAD_SIZE].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
            Reply { status: Status::Ok, length: PING_PAYLOAD_SIZE, launch: None }
        }
        Command::List => {
            let mut versions = [None; MAX_IMAGES as usize];
            for imageId in 0..MAX_IMAGES {
                versions[imageId as usize] = newestVersion(flash, imageId);
            }
            reply[..LIST_PAYLOAD_SIZE].copy_from_slice(&encodeList(&versions));
            Reply { status: Status::Ok, length: LIST_PAYLOAD_SIZE, launch: None }
        }
        Command::Upload => {
            // Length was checked above, so this can't fail.
            let image: &[u8; IMAGE_SIZE] = payload.try_into().unwrap();
            match installImage(flash, image, verify) {
                Ok(_) => Reply::just(Status::Ok),
                Err(error) => Reply::just(error.into()),
            }
        }
        Command::Run => {
            let imageId = u32::from(payload[0]);
            if imageId >= MAX_IMAGES {
                return Reply::just(Status::BadFormat);
            }
            let Some(target) = findBootable(flash, imageId) else {
                return Reply::just(Status::NoImage);
            };
            let Some(address) = slotAddress(target.slot) else {
                return Reply::just(Status::FlashFailed);
            };
            let mut image = [0u8; IMAGE_SIZE];
            if flash.read(address, &mut image).is_err() {
                return Reply::just(Status::FlashFailed);
            }
            match verify(&image, target.minVersion) {
                // Cross-check: the signed header must name the image we were asked for.
                Ok(header) if header.imageId == imageId => {
                    if setActive(flash, Some(imageId)).is_err() {
                        return Reply::just(Status::FlashFailed);
                    }
                    Reply { status: Status::Ok, length: 0, launch: Some(target) }
                }
                _ => Reply::just(Status::Rejected),
            }
        }
    }
}

/// The version of the newest Live copy of `imageId`, or None if there isn't
/// one (or flash can't be read; List is informational, so we don't fail it).
fn newestVersion(flash: &impl Flash, imageId: u32) -> Option<u32> {
    let slot = newestSlot(flash, imageId).ok()??;
    match slotState(flash, slot) {
        Ok(SlotState::Live { version, .. }) => Some(version),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::install::tests::{code, newFlash, Mock};
    use crate::records::readActive;
    use toybl_format::protocol::{decodeList, PING_MAGIC, PING_PAYLOAD_SIZE};
    use toybl_format::{CODE_SIZE, FORMAT_VERSION};
    use toybl_verify::testSupport::{makeImage, testPublicKey, TEST_MASTER_KEY};
    use toybl_verify::verifyImage;

    /// handleCommand with the plain verifier and TEST_ONLY keys.
    fn handle(flash: &mut Mock, command: Command, payload: &[u8]) -> (Reply, [u8; MAX_PAYLOAD]) {
        let mut reply = [0u8; MAX_PAYLOAD];
        let result = handleCommand(flash, command, payload, &mut reply, |image, minVersion| {
            let mut decrypted = [0u8; CODE_SIZE];
            verifyImage(image, &testPublicKey(), &TEST_MASTER_KEY, minVersion, &mut decrypted)
        });
        (result, reply)
    }

    fn status(flash: &mut Mock, command: Command, payload: &[u8]) -> Status {
        handle(flash, command, payload).0.status
    }

    #[test]
    fn pingRepliesWithMagicAndFormatVersion() {
        let mut flash = newFlash();
        let (result, reply) = handle(&mut flash, Command::Ping, &[]);
        assert_eq!(result, Reply { status: Status::Ok, length: PING_PAYLOAD_SIZE, launch: None });
        assert_eq!(reply[..4], PING_MAGIC);
        assert_eq!(reply[4..6], FORMAT_VERSION.to_le_bytes());
    }

    #[test]
    fn uploadReportsEachOutcome() {
        let mut flash = newFlash();
        let good = makeImage(3, 5, &code(1));
        assert_eq!(handle(&mut flash, Command::Upload, &good).0, Reply { status: Status::Ok, length: 0, launch: None });
        assert_eq!(status(&mut flash, Command::Upload, &good), Status::OldVersion);

        let mut tampered = makeImage(3, 6, &code(1));
        tampered[500] ^= 1;
        assert_eq!(status(&mut flash, Command::Upload, &tampered), Status::Rejected);

        let mut badMagic = makeImage(3, 6, &code(1));
        badMagic[0] = 0;
        assert_eq!(status(&mut flash, Command::Upload, &badMagic), Status::BadFormat);
    }

    #[test]
    fn listShowsNewestVersions() {
        let mut flash = newFlash();
        handle(&mut flash, Command::Upload, &makeImage(2, 4, &code(2)));
        handle(&mut flash, Command::Upload, &makeImage(6, 1, &code(6)));
        handle(&mut flash, Command::Upload, &makeImage(6, 9, &code(6)));
        let (result, reply) = handle(&mut flash, Command::List, &[]);
        assert_eq!(result.status, Status::Ok);
        assert_eq!(result.length, 40);
        let list = decodeList(reply[..40].try_into().unwrap());
        assert_eq!(list, [None, None, Some(4), None, None, None, Some(9), None]);
    }

    #[test]
    fn runVerifiesRemembersAndLaunches() {
        let mut flash = newFlash();
        handle(&mut flash, Command::Upload, &makeImage(3, 5, &code(1)));
        let (result, _) = handle(&mut flash, Command::Run, &[3]);
        assert_eq!(result.status, Status::Ok);
        let target = result.launch.expect("Run Ok must launch");
        assert_eq!((target.imageId, target.minVersion), (3, 5));
        assert_eq!(readActive(&flash), Ok(Some(3)));
    }

    #[test]
    fn runOfMissingOrInvalidImage() {
        let mut flash = newFlash();
        assert_eq!(handle(&mut flash, Command::Run, &[5]).0, Reply { status: Status::NoImage, length: 0, launch: None });
        assert_eq!(status(&mut flash, Command::Run, &[8]), Status::BadFormat);
        assert_eq!(status(&mut flash, Command::Run, &[255]), Status::BadFormat);
    }

    #[test]
    fn runRefusesWhenVerifyFails() {
        // The stored copy no longer verifies (say, flash damaged, or a glitch):
        // no launch, and the active image isn't changed.
        let mut flash = newFlash();
        handle(&mut flash, Command::Upload, &makeImage(3, 5, &code(1)));
        let mut reply = [0u8; MAX_PAYLOAD];
        let result = handleCommand(&mut flash, Command::Run, &[3], &mut reply, |_, _| Err(VerifyError::BadTag));
        assert_eq!(result, Reply { status: Status::Rejected, length: 0, launch: None });
        assert_eq!(readActive(&flash), Ok(None));
    }

    #[test]
    fn wrongPayloadLengthIsBadLength() {
        let mut flash = newFlash();
        assert_eq!(status(&mut flash, Command::Run, &[]), Status::BadLength);
        assert_eq!(status(&mut flash, Command::Ping, &[1]), Status::BadLength);
        assert_eq!(status(&mut flash, Command::Upload, &[0u8; 100]), Status::BadLength);
    }
}
