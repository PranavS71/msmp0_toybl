//! Command handler: one request in, one reply out.
//! Everything except UART framing and the jump lives here, so it is host-tested.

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
    /// Payload bytes in the reply buffer.
    pub length: usize,
    /// Run only: launch this verified image after sending the reply.
    pub launch: Option<BootTarget>,
}

impl Reply {
    fn just(status: Status) -> Self {
        Reply { status, length: 0, launch: None }
    }
}

/// `verify` is the board's hardened verify; it also decrypts the code into RAM for launch.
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
            // Re-verify right before use: flash may have changed since upload.
            match verify(&image, target.minVersion) {
                // Signed header must name the requested image.
                Ok(header) if header.imageId == imageId => {
                    // Record before launch so a warm reset returns here.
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

/// Version of the newest Live copy; None if absent or unreadable (List is informational).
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
        // Stored copy no longer verifies: no launch, active unchanged.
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
