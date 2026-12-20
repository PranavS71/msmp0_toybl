use crate::{CODE_SIZE, FORMAT_VERSION, HEADER_SIZE, MAGIC, MAX_IMAGES};

#[derive(Debug, PartialEq, Eq)]
pub struct Header {
    pub entryOffset: u16,
    pub imageId: u32,
    pub version: u32,
    pub nonce: [u8; 16],
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    BadMagic,
    BadFormatVersion,
    BadEntryOffset,
    BadImageId,
}

impl Header {
    pub fn parse(bytes: &[u8; HEADER_SIZE]) -> Result<Header, ParseError> {
        let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if magic != MAGIC {
            return Err(ParseError::BadMagic);
        }

        let formatVersion = u16::from_le_bytes([bytes[4], bytes[5]]);
        if formatVersion != FORMAT_VERSION {
            return Err(ParseError::BadFormatVersion);
        }

        let entryOffset = u16::from_le_bytes([bytes[6], bytes[7]]);
        if entryOffset % 2 != 0 || entryOffset as usize >= CODE_SIZE {
            return Err(ParseError::BadEntryOffset);
        }

        let imageId = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if imageId >= MAX_IMAGES {
            return Err(ParseError::BadImageId);
        }

        // Any value is fine here; the version floor is checked elsewhere.
        let version = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);

        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&bytes[16..32]);

        Ok(Header {
            entryOffset,
            imageId,
            version,
            nonce,
        })
    }
}

mod tests {
    use super::*;

    fn validBytes() -> [u8; HEADER_SIZE] {
        let mut b = [0u8; HEADER_SIZE];
        b[0..4].copy_from_slice(&MAGIC.to_le_bytes());
        b[4..6].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        b[6..8].copy_from_slice(&100u16.to_le_bytes());
        b[8..12].copy_from_slice(&3u32.to_le_bytes());
        b[12..16].copy_from_slice(&42u32.to_le_bytes());
        b[16..32].copy_from_slice(&[0xAB; 16]);
        b
    }

    #[test]
    fn acceptsValidHeader() {
        let h = Header::parse(&validBytes()).unwrap();
        assert_eq!(h.entryOffset, 100);
        assert_eq!(h.imageId, 3);
        assert_eq!(h.version, 42);
        assert_eq!(h.nonce, [0xAB; 16]);
    }

    #[test]
    fn acceptsLargestValues() {
        let mut b = validBytes();
        b[6..8].copy_from_slice(&1022u16.to_le_bytes());
        b[8..12].copy_from_slice(&7u32.to_le_bytes());
        assert!(Header::parse(&b).is_ok());
    }

    #[test]
    fn rejectsOddEntryOffset() {
        let mut b = validBytes();
        b[6..8].copy_from_slice(&101u16.to_le_bytes());
        assert_eq!(Header::parse(&b), Err(ParseError::BadEntryOffset));
    }

    #[test]
    fn rejectsOffsetPastEnd() {
        let mut b = validBytes();
        b[6..8].copy_from_slice(&1024u16.to_le_bytes());
        assert_eq!(Header::parse(&b), Err(ParseError::BadEntryOffset));
    }

    // Your turn: write these three the same way
    // rejectsBadMagic         -> change bytes 0..4,  expect BadMagic
    // rejectsBadFormatVersion -> change bytes 4..6,  expect BadFormatVersion
    // rejectsImageIdEight     -> set bytes 8..12 to 8, expect BadImageId
     
    #[test]
    fn rejectsBadMagic() {
        let mut b = validBytes();
        b[0..4].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());
        assert_eq!(Header::parse(&b), Err(ParseError::BadMagic));
    }

    #[test]
    fn rejectsBadFormatVersion(){
        let mut b = validBytes();
        b[4..6].copy_from_slice(&0xFFFFu16.to_le_bytes());
        assert_eq!(Header::parse(&b), Err(ParseError::BadFormatVersion));
    }

    #[test]
    fn rejectsImageId() {
        let mut b = validBytes();
        b[8..12].copy_from_slice(&8u32.to_le_bytes());
        assert_eq!(Header::parse(&b), Err(ParseError::BadImageId));
    }
}
