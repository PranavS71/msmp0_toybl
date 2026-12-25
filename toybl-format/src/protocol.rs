//! The UART protocol between host-tool and the bootloader.
//!
//! Every message, in both directions, is one frame:
//!   byte 0       SYNC (0xA5)
//!   byte 1       kind: a Command (host -> board) or a Status (board -> host)
//!   bytes 2-3    payload length, u16 little-endian
//!   bytes 4..    payload
//!   last 2       CRC-16 of everything before it, little-endian
//!
//! YOUR JOB: replace every todo!() below. The tests at the bottom are the
//! spec: `cargo test -p toybl-format protocol` until they all pass.
//!
//! Questions to answer in your code:
//!   - Why must the length be checked against the command BEFORE the
//!     payload is read?
//!   - Is the CRC security? (Who can compute it?)
//!   - Why should no Status be 0x00 or 0xFF?

use crate::{IMAGE_SIZE, MAX_IMAGES};

pub const SYNC: u8 = 0xA5;
pub const FRAME_HEADER_SIZE: usize = 4;
pub const CRC_SIZE: usize = 2;
/// The biggest payload of any frame: an upload.
pub const MAX_PAYLOAD: usize = IMAGE_SIZE;
pub const MAX_FRAME: usize = FRAME_HEADER_SIZE + MAX_PAYLOAD + CRC_SIZE;

/// List reply: for each of the 8 images, 1 byte present (0/1) + u32 version.
pub const LIST_ENTRY_SIZE: usize = 5;
pub const LIST_PAYLOAD_SIZE: usize = MAX_IMAGES as usize * LIST_ENTRY_SIZE; // 40
/// Ping reply: "TYBL" + FORMAT_VERSION (u16 LE), so the host knows it's talking to us.
pub const PING_MAGIC: [u8; 4] = *b"TYBL";
pub const PING_PAYLOAD_SIZE: usize = 6;

/// Host -> board.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[repr(u8)]
pub enum Command {
    Ping = b'P',   // no payload
    List = b'L',   // no payload
    Upload = b'U', // payload: one whole 1136-byte image
    Run = b'R',    // payload: 1 byte, the image ID
}

/// Board -> host.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[repr(u8)]
pub enum Status {
    Ok = b'K',
    BadFrame = b'F',    // bad sync / unknown command / CRC mismatch
    BadLength = b'N',   // length doesn't match the command
    BadFormat = b'M',   // header doesn't parse
    OldVersion = b'O',  // version not above the floor
    Rejected = b'R',    // anything after verification started
    FlashFailed = b'W',
    NoFreeSlot = b'S',
    NoImage = b'E',     // Run on an empty image ID
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum FrameError {
    BadSync,
    UnknownKind,
    BadLength,
    BadCrc,
}

impl From<FrameError> for Status {
    fn from(error: FrameError) -> Self {
        match error {
            FrameError::BadLength => Status::BadLength,
            FrameError::BadSync | FrameError::UnknownKind | FrameError::BadCrc => Status::BadFrame,
        }
    }
}

impl Command {
    pub fn fromByte(byte: u8) -> Option<Command> {
        match byte {
            b'P' => Some(Command::Ping),
            b'L' => Some(Command::List),
            b'U' => Some(Command::Upload),
            b'R' => Some(Command::Run),
            _ => None,
        }
    }

    /// The exact payload length this command must carry.
    pub fn payloadLength(self) -> usize {
        match self {
            Command::Ping => 0,
            Command::List => 0,
            Command::Upload => IMAGE_SIZE,
            Command::Run => 1,
        }

    }
}

impl Status {
    pub fn fromByte(byte: u8) -> Option<Status> {
        match byte {
            b'K' => Some(Status::Ok),
            b'F' => Some(Status::BadFrame),
            b'N' => Some(Status::BadLength),
            b'M' => Some(Status::BadFormat),
            b'O' => Some(Status::OldVersion),
            b'R' => Some(Status::Rejected),
            b'W' => Some(Status::FlashFailed),
            b'S' => Some(Status::NoFreeSlot),
            b'E' => Some(Status::NoImage),
            _ => None,
        }
    }
}

/// CRC-16/CCITT-FALSE: poly 0x1021, start value 0xFFFF, no final XOR.
/// `parts` are treated as one buffer joined together.
pub fn crc16(parts: &[&[u8]]) -> u16 {
    let mut crc = 0xFFFFu16;
    for part in parts {
        for &byte in *part {
            crc ^= (byte as u16) << 8;
            for _ in 0..8 {
                if crc & 0x8000 != 0 {
                    crc = (crc << 1) ^ 0x1021;
                } else {
                    crc <<= 1;
                }
            }
        }
    }
    crc
}

/// Build a frame into `out`; return how many bytes of `out` to send.
pub fn encodeFrame(kind: u8, payload: &[u8], out: &mut [u8; MAX_FRAME]) -> Result<usize, FrameError> {
    let payloadLength = payload.len();
    if payloadLength > MAX_PAYLOAD {
        return Err(FrameError::BadLength);
    }
    let end = FRAME_HEADER_SIZE + payloadLength;
    out[0] = SYNC;
    out[1] = kind;
    out[2..4].copy_from_slice(&(payloadLength as u16).to_le_bytes());
    out[FRAME_HEADER_SIZE..end].copy_from_slice(payload);
    let crc = crc16(&[&out[..FRAME_HEADER_SIZE], payload]);
    out[end..end + CRC_SIZE].copy_from_slice(&crc.to_le_bytes());
    Ok(end + CRC_SIZE)
}

/// Board side: check a request's first 4 bytes. Return the command and
/// how many payload bytes to read next.
pub fn parseCommandHeader(header: &[u8; FRAME_HEADER_SIZE]) -> Result<(Command, usize), FrameError> {
    if header[0] != SYNC {
        return Err(FrameError::BadSync);
    }
    let kind = header[1];
    let length = u16::from_le_bytes([header[2], header[3]]) as usize;
    let command = Command::fromByte(kind).ok_or(FrameError::UnknownKind)?;
    if length != command.payloadLength() {
        return Err(FrameError::BadLength);
    }
    Ok((command, length))
}

/// Host side: check a reply's first 4 bytes.
pub fn parseStatusHeader(header: &[u8; FRAME_HEADER_SIZE]) -> Result<(Status, usize), FrameError> {
    if header[0] != SYNC {
        return Err(FrameError::BadSync);
    }
    let follow = header[1];
    let length = u16::from_le_bytes([header[2], header[3]]) as usize;
    let status = Status::fromByte(follow).ok_or(FrameError::UnknownKind)?;
    // Replies carry different payloads (Ping 6, List 40, others 0), so
    // only the upper bound can be checked here; the caller checks the rest.
    if length > MAX_PAYLOAD {
        return Err(FrameError::BadLength);
    }
    Ok((status, length))
}

/// Both sides: check the CRC once payload + CRC bytes have arrived.
pub fn checkCrc(
    header: &[u8; FRAME_HEADER_SIZE],
    payload: &[u8],
    crc: &[u8; CRC_SIZE],
) -> Result<(), FrameError> {
    if crc16(&[header, payload]) != u16::from_le_bytes(*crc) {
        return Err(FrameError::BadCrc);
    }
    Ok(())
}

/// List reply payload: Some(version) per installed image, None if empty.
pub fn encodeList(versions: &[Option<u32>; MAX_IMAGES as usize]) -> [u8; LIST_PAYLOAD_SIZE] {
    let mut list = [0u8; LIST_PAYLOAD_SIZE];
    for (i, version) in versions.iter().enumerate() {
        let offset = i * LIST_ENTRY_SIZE;
        match version {
            Some(v) => {
                list[offset] = 1;
                list[offset + 1..offset + 5].copy_from_slice(&v.to_le_bytes());
            }
            None => {
                list[offset] = 0;
                list[offset + 1..offset + 5].copy_from_slice(&0u32.to_le_bytes());
            }
        }
    }
    list
}

pub fn decodeList(payload: &[u8; LIST_PAYLOAD_SIZE]) -> [Option<u32>; MAX_IMAGES as usize] {
    let mut versions = [None; MAX_IMAGES as usize];
    for (i, version) in versions.iter_mut().enumerate() {
        let offset = i * LIST_ENTRY_SIZE;
        *version = if payload[offset] == 1 {
            Some(u32::from_le_bytes([payload[offset + 1], payload[offset + 2], payload[offset + 3], payload[offset + 4]]))
        } else {
            None
        };
    }
    versions
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encode a frame, then split it back into header / payload / crc.
    fn roundTrip(kind: u8, payload: &[u8]) -> ([u8; 4], [u8; MAX_FRAME], usize) {
        let mut frame = [0u8; MAX_FRAME];
        let length = encodeFrame(kind, payload, &mut frame).unwrap();
        (frame[..4].try_into().unwrap(), frame, length)
    }

    #[test]
    fn crcMatchesStandardCheckValue() {
        // Published check value for CRC-16/CCITT-FALSE.
        assert_eq!(crc16(&[b"123456789"]), 0x29B1);
        assert_eq!(crc16(&[b"1234", b"56789"]), 0x29B1); // split doesn't matter
    }

    #[test]
    fn everyCommandRoundTrips() {
        for command in [Command::Ping, Command::List, Command::Upload, Command::Run] {
            let payload = [0x42u8; MAX_PAYLOAD];
            let payload = &payload[..command.payloadLength()];
            let (header, frame, length) = roundTrip(command as u8, payload);
            assert_eq!(length, 4 + payload.len() + 2);
            assert_eq!(parseCommandHeader(&header), Ok((command, payload.len())));
            let crc: [u8; 2] = frame[length - 2..length].try_into().unwrap();
            assert_eq!(checkCrc(&header, &frame[4..length - 2], &crc), Ok(()));
        }
    }

    #[test]
    fn rejectsBadSyncAndUnknownCommand() {
        assert_eq!(parseCommandHeader(&[0x00, b'P', 0, 0]), Err(FrameError::BadSync));
        assert_eq!(parseCommandHeader(&[SYNC, b'Z', 0, 0]), Err(FrameError::UnknownKind));
    }

    #[test]
    fn rejectsWrongLengthForCommand() {
        // An upload one byte short or long, a run with no ID, a ping with junk.
        assert_eq!(parseCommandHeader(&[SYNC, b'U', 0x6F, 0x04]), Err(FrameError::BadLength)); // 1135
        assert_eq!(parseCommandHeader(&[SYNC, b'U', 0x71, 0x04]), Err(FrameError::BadLength)); // 1137
        assert_eq!(parseCommandHeader(&[SYNC, b'R', 0, 0]), Err(FrameError::BadLength));
        assert_eq!(parseCommandHeader(&[SYNC, b'P', 1, 0]), Err(FrameError::BadLength));
        // A huge claimed length is refused before anything is read.
        assert_eq!(parseCommandHeader(&[SYNC, b'U', 0xFF, 0xFF]), Err(FrameError::BadLength));
    }

    #[test]
    fn crcCatchesAnyFlippedBit() {
        let (_, frame, length) = roundTrip(Command::Run as u8, &[3]);
        for i in 0..length {
            for bit in 0..8 {
                let mut bad = frame;
                bad[i] ^= 1 << bit;
                let header: [u8; 4] = bad[..4].try_into().unwrap();
                let crc: [u8; 2] = bad[length - 2..length].try_into().unwrap();
                assert_eq!(
                    checkCrc(&header, &bad[4..length - 2], &crc),
                    Err(FrameError::BadCrc),
                    "byte {i} bit {bit}"
                );
            }
        }
    }

    #[test]
    fn statusBytesRoundTripAndAreDistinct() {
        for byte in 0..=255u8 {
            if let Some(status) = Status::fromByte(byte) {
                assert_eq!(status as u8, byte);
                assert!(byte != 0x00 && byte != 0xFF);
            }
        }
        assert_eq!(Status::fromByte(0x00), None);
        assert_eq!(Status::fromByte(0xFF), None);
    }

    #[test]
    fn statusHeaderLimitsLength() {
        assert_eq!(parseStatusHeader(&[SYNC, b'K', 0, 0]), Ok((Status::Ok, 0)));
        assert_eq!(parseStatusHeader(&[SYNC, b'K', 0xFF, 0xFF]), Err(FrameError::BadLength));
        assert_eq!(parseStatusHeader(&[SYNC, 0x00, 0, 0]), Err(FrameError::UnknownKind));
    }

    #[test]
    fn listRoundTrips() {
        let versions = [Some(0), None, Some(7), None, None, Some(u32::MAX), None, Some(1)];
        assert_eq!(decodeList(&encodeList(&versions)), versions);
    }

    #[test]
    fn oversizedPayloadIsRefused() {
        let mut frame = [0u8; MAX_FRAME];
        let tooBig = [0u8; MAX_PAYLOAD + 1];
        assert_eq!(encodeFrame(b'K', &tooBig, &mut frame), Err(FrameError::BadLength));
    }
}
