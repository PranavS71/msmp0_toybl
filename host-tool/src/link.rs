//! Frame send/receive over any Read/Write: the serial port, or a fake in tests.

use std::io::{Read, Write};
use toybl_format::protocol::{
    checkCrc, encodeFrame, parseStatusHeader, FrameError, Status, CRC_SIZE, FRAME_HEADER_SIZE, MAX_FRAME, MAX_PAYLOAD,
};

#[derive(Debug)]
pub enum LinkError {
    Io(std::io::Error),
    Frame(FrameError),
    /// Well-formed, but not what this command expects.
    UnexpectedReply,
}

impl std::fmt::Display for LinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LinkError::Io(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                write!(f, "no answer from the board (is it in bootloader mode? right port?)")
            }
            LinkError::Io(error) => write!(f, "serial port error: {error}"),
            LinkError::Frame(error) => write!(f, "garbled reply from the board: {error:?}"),
            LinkError::UnexpectedReply => write!(f, "the board's reply doesn't fit the command"),
        }
    }
}

impl From<std::io::Error> for LinkError {
    fn from(error: std::io::Error) -> Self {
        LinkError::Io(error)
    }
}

impl From<FrameError> for LinkError {
    fn from(error: FrameError) -> Self {
        LinkError::Frame(error)
    }
}

pub fn sendFrame(port: &mut impl Write, kind: u8, payload: &[u8]) -> Result<(), LinkError> {
    let mut frame = [0u8; MAX_FRAME];
    let length = encodeFrame(kind, payload, &mut frame)?;
    port.write_all(&frame[..length])?;
    port.flush()?;
    Ok(())
}

pub fn readReply(port: &mut impl Read, payload: &mut [u8; MAX_PAYLOAD]) -> Result<(Status, usize), LinkError> {
    let mut header = [0u8; FRAME_HEADER_SIZE];
    port.read_exact(&mut header)?;
    // Length checked before reading any payload: never trust the other end.
    let (status, length) = parseStatusHeader(&header)?;
    port.read_exact(&mut payload[..length])?;
    let mut crc = [0u8; CRC_SIZE];
    port.read_exact(&mut crc)?;
    checkCrc(&header, &payload[..length], &crc)?;
    Ok((status, length))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, ErrorKind};
    use toybl_format::protocol::{encodeFrame, MAX_FRAME};

    fn frame(kind: u8, payload: &[u8]) -> ([u8; MAX_FRAME], usize) {
        let mut out = [0u8; MAX_FRAME];
        let length = encodeFrame(kind, payload, &mut out).unwrap();
        (out, length)
    }

    #[test]
    fn sendFrameWritesExactlyOneFrame() {
        let mut written = Cursor::new([0u8; MAX_FRAME]);
        sendFrame(&mut written, b'R', &[3]).unwrap();
        let (expected, length) = frame(b'R', &[3]);
        assert_eq!(written.position() as usize, length);
        assert_eq!(written.get_ref()[..length], expected[..length]);
    }

    #[test]
    fn readReplyParsesAGoodFrame() {
        let (bytes, length) = frame(b'K', &[1, 2, 3]);
        let mut payload = [0u8; MAX_PAYLOAD];
        let (status, n) = readReply(&mut &bytes[..length], &mut payload).unwrap();
        assert_eq!((status, n), (Status::Ok, 3));
        assert_eq!(payload[..3], [1, 2, 3]);
    }

    #[test]
    fn readReplyRejectsBadCrc() {
        let (mut bytes, length) = frame(b'K', &[1, 2, 3]);
        bytes[5] ^= 1;
        let mut payload = [0u8; MAX_PAYLOAD];
        let result = readReply(&mut &bytes[..length], &mut payload);
        assert!(matches!(result, Err(LinkError::Frame(FrameError::BadCrc))), "{result:?}");
    }

    #[test]
    fn readReplyReportsATruncatedFrame() {
        let (bytes, length) = frame(b'K', &[1, 2, 3]);
        let mut payload = [0u8; MAX_PAYLOAD];
        let result = readReply(&mut &bytes[..length - 1], &mut payload);
        assert!(matches!(result, Err(LinkError::Io(ref e)) if e.kind() == ErrorKind::UnexpectedEof), "{result:?}");
    }

    #[test]
    fn readReplyRefusesAHugeLengthBeforeReadingIt() {
        let bytes = [0xA5, b'K', 0xFF, 0xFF];
        let mut payload = [0u8; MAX_PAYLOAD];
        let result = readReply(&mut &bytes[..], &mut payload);
        assert!(matches!(result, Err(LinkError::Frame(FrameError::BadLength))), "{result:?}");
    }
}
