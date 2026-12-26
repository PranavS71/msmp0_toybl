//! The host side of each command: send one request, read one reply, and
//! turn it into something main can print.
//!
//! YOUR JOB: write ping, list, upload, run. Check: `cargo test -p host-tool`.
//! The tests talk to a fake board (fakeBoard.rs) that runs the real
//! toybl-core handleCommand on a fake flash, so they pass once both your
//! handleCommand and these work: a full PC-to-board round trip, no board.
//!
//! Each one:
//!   1. sendFrame(port, Command::X as u8, payload)
//!   2. readReply(port, &mut buffer)
//!   3. check the reply:
//!        ping, list: status must be Ok and length exactly PING_PAYLOAD_SIZE /
//!                    LIST_PAYLOAD_SIZE, else LinkError::UnexpectedReply
//!                    (ping also checks the first 4 bytes are PING_MAGIC)
//!        upload, run: any status is a valid answer: return it, main prints it;
//!                    but a payload (length != 0) is UnexpectedReply
//!
//! Why does the HOST check the reply length so strictly, when the board is
//! "ours"? (Hint: what's on the other end of the cable during an attack?)

use crate::link::LinkError;
use std::io::{Read, Write};
use toybl_format::protocol::Status;
use toybl_format::{IMAGE_SIZE, MAX_IMAGES};

/// Returns the board's FORMAT_VERSION.
pub fn ping(port: &mut (impl Read + Write)) -> Result<u16, LinkError> {
    let mut payload = [0u8; toybl_format::protocol::PING_PAYLOAD_SIZE];
    sendFrame(port, toybl_format::protocol::Command::Ping as u8, &[])?;
    let (status, length) = readReply(port, &mut payload)?;
    if status != Status::Ok || length != toybl_format::protocol::PING_PAYLOAD_SIZE {
        return Err(LinkError::UnexpectedReply);
    }
    Ok(u16::from_be_bytes([payload[0], payload[1]]))
}

/// Returns the installed version of each image ID, None if empty.
pub fn list(port: &mut (impl Read + Write)) -> Result<[Option<u32>; MAX_IMAGES as usize], LinkError> {
    let mut payload = [0u8; toybl_format::protocol::LIST_PAYLOAD_SIZE];
    sendFrame(port, toybl_format::protocol::Command::List as u8, &[])?;
    let (status, length) = readReply(port, &mut payload)?;
    if status != Status::Ok || length != toybl_format::protocol::LIST_PAYLOAD_SIZE {
        return Err(LinkError::UnexpectedReply);
    }
    let mut versions = [None; MAX_IMAGES as usize];
    for i in 0..MAX_IMAGES as usize {
        let offset = i * 4;
        let version_bytes = &payload[offset..offset + 4];
        let version = u32::from_be_bytes([version_bytes[0], version_bytes[1], version_bytes[2], version_bytes[3]]);
        if version != 0 {
            versions[i] = Some(version);
        }
    }
    Ok(versions)
}

/// Returns the board's verdict on the image.
pub fn upload(port: &mut (impl Read + Write), image: &[u8; IMAGE_SIZE]) -> Result<Status, LinkError> {
    let mut payload = [0u8; toybl_format::protocol::UPLOAD_PAYLOAD_SIZE];
    sendFrame(port, toybl_format::protocol::Command::Upload as u8, image)?;
    let (status, length) = readReply(port, &mut payload)?;
    if status != Status::Ok || length != toybl_format::protocol::UPLOAD_PAYLOAD_SIZE {
        return Err(LinkError::UnexpectedReply);
    }
    Ok(status)
}

/// Returns Ok if the image is now running, else why not.
pub fn run(port: &mut (impl Read + Write), imageId: u8) -> Result<Status, LinkError> {
    let mut payload = [0u8; toybl_format::protocol::RUN_PAYLOAD_SIZE];
    sendFrame(port, toybl_format::protocol::Command::Run as u8, &[imageId])?;
    let (status, length) = readReply(port, &mut payload)?;
    if status != Status::Ok || length != toybl_format::protocol::RUN_PAYLOAD_SIZE {
        return Err(LinkError::UnexpectedReply);
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fakeBoard::{FakeBoard, SilentBoard};
    use toybl_format::{CODE_SIZE, FORMAT_VERSION};
    use toybl_verify::testSupport::makeImage;

    fn code(fill: u8) -> [u8; CODE_SIZE] {
        [fill; CODE_SIZE]
    }

    #[test]
    fn pingGetsTheFormatVersion() {
        let mut board = FakeBoard::new();
        assert_eq!(ping(&mut board).unwrap(), FORMAT_VERSION);
    }

    #[test]
    fn uploadThenListThenRun() {
        let mut board = FakeBoard::new();
        assert_eq!(list(&mut board).unwrap(), [None; 8]);
        assert_eq!(upload(&mut board, &makeImage(3, 5, &code(1))).unwrap(), Status::Ok);
        assert_eq!(list(&mut board).unwrap(), [None, None, None, Some(5), None, None, None, None]);
        assert_eq!(run(&mut board, 3).unwrap(), Status::Ok);
        assert_eq!(board.launched, Some(3));
    }

    #[test]
    fn boardVerdictsComeBackAsStatuses() {
        let mut board = FakeBoard::new();
        upload(&mut board, &makeImage(3, 5, &code(1))).unwrap();
        assert_eq!(upload(&mut board, &makeImage(3, 4, &code(1))).unwrap(), Status::OldVersion);
        let mut tampered = makeImage(3, 6, &code(1));
        tampered[40] ^= 1;
        assert_eq!(upload(&mut board, &tampered).unwrap(), Status::Rejected);
        assert_eq!(run(&mut board, 6).unwrap(), Status::NoImage);
        assert_eq!(board.launched, None);
    }

    #[test]
    fn silentBoardIsAnError() {
        let mut board = SilentBoard;
        assert!(matches!(ping(&mut board), Err(LinkError::Io(_))));
    }
}
