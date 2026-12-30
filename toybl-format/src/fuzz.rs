//! Parser fuzz tests: random and exhaustive inputs must never panic (on the
//! board a panic is a reset, and a reset the attacker can trigger at will
//! is a glitch-timing aid), and whatever is accepted must be valid.

use crate::header::Header;
use crate::protocol::*;
use crate::{CODE_SIZE, FORMAT_VERSION, HEADER_SIZE, MAGIC, MAX_IMAGES};

/// xorshift32: tiny, deterministic (a failure replays exactly), no deps.
pub(crate) struct Rng(pub u32);

impl Rng {
    pub fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0
    }
    pub fn fill(&mut self, bytes: &mut [u8]) {
        for byte in bytes {
            *byte = self.next() as u8;
        }
    }
}

#[test]
fn everyCommandHeaderIsHandled() {
    // Exhaustive over kind and length (16M headers): only the four known
    // commands with their exact payload length get through.
    for kind in 0..=255u8 {
        for length in 0..=u16::MAX {
            let [low, high] = length.to_le_bytes();
            if let Ok((command, parsed)) = parseCommandHeader(&[SYNC, kind, low, high]) {
                assert_eq!(parsed, command.payloadLength());
                assert_eq!(parsed, usize::from(length));
                assert_eq!(Command::fromByte(kind), Some(command));
            }
        }
    }
}

#[test]
fn randomFrameHeadersNeverPanic() {
    let mut rng = Rng(0x1234_5678);
    for _ in 0..1_000_000 {
        let header = rng.next().to_le_bytes();
        let _ = parseCommandHeader(&header);
        if let Ok((_, length)) = parseStatusHeader(&header) {
            assert!(length <= MAX_PAYLOAD);
        }
    }
}

#[test]
fn randomHeadersNeverPanicAndAcceptedOnesAreValid() {
    let mut rng = Rng(0xDEAD_BEEF);
    let mut bytes = [0u8; HEADER_SIZE];
    for round in 0..1_000_000 {
        rng.fill(&mut bytes);
        // Half the time get past magic and format version, to reach the
        // entry offset and image ID checks.
        if round % 2 == 0 {
            bytes[0..4].copy_from_slice(&MAGIC.to_le_bytes());
            bytes[4..6].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        }
        if let Ok(header) = Header::parse(&bytes) {
            assert_eq!(header.entryOffset % 2, 0);
            assert!(usize::from(header.entryOffset) < CODE_SIZE);
            assert!(header.imageId < MAX_IMAGES);
        }
    }
}

#[test]
fn randomPayloadsNeverPanic() {
    let mut rng = Rng(0x0BAD_F00D);
    let mut payload = [0u8; MAX_PAYLOAD];
    let mut list = [0u8; LIST_PAYLOAD_SIZE];
    for _ in 0..20_000 {
        let length = rng.next() as usize % (MAX_PAYLOAD + 1);
        rng.fill(&mut payload[..length]);
        let header = rng.next().to_le_bytes();
        let crc = (rng.next() as u16).to_le_bytes();
        let _ = checkCrc(&header, &payload[..length], &crc);
        rng.fill(&mut list);
        let _ = decodeList(&list);
    }
}
