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

use crate::boot::BootTarget;
use crate::flash::Flash;
use toybl_format::header::Header;
use toybl_format::protocol::{Command, Status, MAX_PAYLOAD};
use toybl_format::IMAGE_SIZE;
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

/// `verify(image, minVersion)`: the board passes its hardened verify, which
/// also decrypts the code into the image's RAM ready for launch.
pub fn handleCommand(
    flash: &mut impl Flash,
    command: Command,
    payload: &[u8],
    reply: &mut [u8; MAX_PAYLOAD],
    verify: impl FnOnce(&[u8; IMAGE_SIZE], u32) -> Result<Header, VerifyError>,
) -> Reply {
    todo!()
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
