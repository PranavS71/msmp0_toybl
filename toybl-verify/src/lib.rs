//! Image verification, shared by the bootloader and host-tool.
//!
//! The same code checks images on the PC (right after signing) and on the
//! board (on upload and at every boot), so the two can never disagree.
//! Glitch hardening (double checks, random delays) lives in the bootloader,
//! which wraps these functions.
//!
//! KNOWN GAP: ascon-aead 0.6.1 can't wipe its own key copy without `std`
//! (its `zeroize` feature doesn't build alone). We wipe our copies; the
//! cipher's internal copy stays on the stack until overwritten. The board
//! will use the masked Ascon core instead, so this only matters until then.

#![no_std]
#![allow(non_snake_case)]

pub mod harden;

use ascon_aead::aead::{AeadInOut, KeyInit};
use ascon_aead::{AsconAead128, AsconAead128Key, AsconAead128Nonce, AsconAead128Tag};
use ed25519_dalek::{Signature, VerifyingKey};
use toybl_format::header::{Header, ParseError};
use toybl_format::{CODE_SIZE, HEADER_SIZE, IMAGE_SIZE, SIGNED_SIZE, TAG_SIZE};
use zeroize::Zeroize;

/// Why an image was rejected. Only the bootloader's UART code decides how
/// much of this to tell the host; after the signature check it says REJECTED.
#[derive(Debug, PartialEq, Eq)]
pub enum VerifyError {
    BadFormat(ParseError),
    BadSignature,
    OldVersion,
    BadTag,
    /// Only from harden.rs: the two verification runs disagreed, which a
    /// bad image can't cause. Treat as an attack (count it, slow down).
    FaultDetected,
}

/// Master key -> this image's key: the Ascon tag of an empty message,
/// with the image's nonce and "TYBL-KDF" + imageId as associated data.
pub fn deriveImageKey(masterKey: &[u8; 16], header: &[u8; HEADER_SIZE]) -> [u8; 16] {
    let cipher = AsconAead128::new(&AsconAead128Key::from(*masterKey));
    let nonce = AsconAead128Nonce::from(nonceOf(header));

    let mut associatedData = [0u8; 12];
    associatedData[..8].copy_from_slice(b"TYBL-KDF");
    associatedData[8..].copy_from_slice(&header[8..12]); // imageId

    let mut empty: [u8; 0] = [];
    let tag = cipher
        .encrypt_inout_detached(&nonce, &associatedData, (&mut empty[..]).into())
        .expect("encrypting an empty message cannot fail");
    tag.into()
}

/// Check an image and decrypt its code into `code`.
///
/// Steps, in this order:
/// 1. header format
/// 2. Ed25519 signature over bytes 0-1071 (before the secret key is touched)
/// 3. version >= minVersion
/// 4. derive the image key, decrypt, check the Ascon tag
///
/// `minVersion` is the version floor when booting. For an upload, pass
/// floor + 1, so the same version can't be installed twice.
///
/// On any error, `code` is left wiped: decrypted bytes never escape a failure.
pub fn verifyImage(
    image: &[u8; IMAGE_SIZE],
    publicKey: &[u8; 32],
    masterKey: &[u8; 16],
    minVersion: u32,
    code: &mut [u8; CODE_SIZE],
) -> Result<Header, VerifyError> {
    code.zeroize();

    let headerBytes: &[u8; HEADER_SIZE] = image[..HEADER_SIZE].try_into().unwrap();
    let header = Header::parse(headerBytes).map_err(VerifyError::BadFormat)?;

    checkSignature(image, publicKey)?;

    if header.version < minVersion {
        return Err(VerifyError::OldVersion);
    }

    decryptCode(image, masterKey, code)?;
    Ok(header)
}

/// Ed25519 over bytes 0-1071. verify_strict also rejects weak public keys
/// and alternative encodings of the same signature.
fn checkSignature(image: &[u8; IMAGE_SIZE], publicKey: &[u8; 32]) -> Result<(), VerifyError> {
    let key = VerifyingKey::from_bytes(publicKey).map_err(|_| VerifyError::BadSignature)?;
    let signatureBytes: &[u8; 64] = image[SIGNED_SIZE..].try_into().unwrap();
    let signature = Signature::from_bytes(signatureBytes);
    key.verify_strict(&image[..SIGNED_SIZE], &signature)
        .map_err(|_| VerifyError::BadSignature)
}

/// Copy the encrypted code into `code`, decrypt it in place, check the tag.
fn decryptCode(
    image: &[u8; IMAGE_SIZE],
    masterKey: &[u8; 16],
    code: &mut [u8; CODE_SIZE],
) -> Result<(), VerifyError> {
    let headerBytes: &[u8; HEADER_SIZE] = image[..HEADER_SIZE].try_into().unwrap();
    let tagBytes: [u8; TAG_SIZE] = image[HEADER_SIZE + CODE_SIZE..SIGNED_SIZE]
        .try_into()
        .unwrap();

    let mut imageKey = deriveImageKey(masterKey, headerBytes);
    let cipher = AsconAead128::new(&AsconAead128Key::from(imageKey));
    imageKey.zeroize();

    code.copy_from_slice(&image[HEADER_SIZE..HEADER_SIZE + CODE_SIZE]);
    let result = cipher.decrypt_inout_detached(
        &AsconAead128Nonce::from(nonceOf(headerBytes)),
        headerBytes,
        (&mut code[..]).into(),
        &AsconAead128Tag::from(tagBytes),
    );

    if result.is_err() {
        code.zeroize();
        return Err(VerifyError::BadTag);
    }
    Ok(())
}

fn nonceOf(header: &[u8; HEADER_SIZE]) -> [u8; 16] {
    header[16..32].try_into().unwrap()
}

/// TEST_ONLY keys and an image builder for PC tests. Compiled only for this
/// crate's tests, or for other crates' tests through the `test-support`
/// feature (a dev-dependency). The bootloader never enables it, so these
/// keys can never end up on the chip.
#[cfg(any(test, feature = "test-support"))]
pub mod testSupport {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use toybl_format::{FORMAT_VERSION, MAGIC};

    pub const TEST_SIGNING_KEY: [u8; 32] = [0x11; 32]; // TEST_ONLY
    pub const TEST_MASTER_KEY: [u8; 16] = [0x22; 16]; // TEST_ONLY

    pub fn testPublicKey() -> [u8; 32] {
        SigningKey::from_bytes(&TEST_SIGNING_KEY).verifying_key().to_bytes()
    }

    /// Build a correct image the same way host-tool's sign does.
    pub fn makeImage(imageId: u32, version: u32, code: &[u8; CODE_SIZE]) -> [u8; IMAGE_SIZE] {
        let mut image = [0u8; IMAGE_SIZE];
        image[0..4].copy_from_slice(&MAGIC.to_le_bytes());
        image[4..6].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        image[6..8].copy_from_slice(&0u16.to_le_bytes());
        image[8..12].copy_from_slice(&imageId.to_le_bytes());
        image[12..16].copy_from_slice(&version.to_le_bytes());
        image[16..32].copy_from_slice(&[0x5A; 16]);
        image[16..20].copy_from_slice(&version.to_le_bytes()); // differing nonces

        let header: [u8; HEADER_SIZE] = image[..HEADER_SIZE].try_into().unwrap();
        let imageKey = deriveImageKey(&TEST_MASTER_KEY, &header);
        let cipher = AsconAead128::new(&AsconAead128Key::from(imageKey));
        let mut encrypted = *code;
        let tag = cipher
            .encrypt_inout_detached(
                &AsconAead128Nonce::from(nonceOf(&header)),
                &header,
                (&mut encrypted[..]).into(),
            )
            .unwrap();
        image[HEADER_SIZE..HEADER_SIZE + CODE_SIZE].copy_from_slice(&encrypted);
        image[HEADER_SIZE + CODE_SIZE..SIGNED_SIZE].copy_from_slice(&tag);

        let signature = SigningKey::from_bytes(&TEST_SIGNING_KEY).sign(&image[..SIGNED_SIZE]);
        image[SIGNED_SIZE..].copy_from_slice(&signature.to_bytes());
        image
    }
}

#[cfg(test)]
mod tests {
    use super::testSupport::*;
    use super::*;
    use ed25519_dalek::SigningKey;

    const MASTER_KEY: [u8; 16] = TEST_MASTER_KEY;
    const CODE: [u8; CODE_SIZE] = [0xAB; CODE_SIZE];

    fn publicKey() -> [u8; 32] {
        testPublicKey()
    }

    fn makeImage(version: u32) -> [u8; IMAGE_SIZE] {
        super::testSupport::makeImage(3, version, &CODE)
    }

    fn check(
        image: &[u8; IMAGE_SIZE],
        minVersion: u32,
    ) -> (Result<Header, VerifyError>, [u8; CODE_SIZE]) {
        let mut code = [0xEE; CODE_SIZE]; // junk, to prove it gets wiped
        let result = verifyImage(image, &publicKey(), &MASTER_KEY, minVersion, &mut code);
        (result, code)
    }

    #[test]
    fn acceptsGoodImageAndDecrypts() {
        let (result, code) = check(&makeImage(5), 5);
        assert_eq!(result.unwrap().version, 5);
        assert_eq!(code, CODE);
    }

    #[test]
    fn rejectsEveryChangedByte() {
        // Flip one bit in every byte of the image, one at a time:
        // every change must be rejected, and nothing decrypted may leak.
        let good = makeImage(5);
        for i in 0..IMAGE_SIZE {
            let mut bad = good;
            bad[i] ^= 0x01;
            let (result, code) = check(&bad, 5);
            assert!(result.is_err(), "byte {i} changed but image accepted");
            assert_eq!(code, [0u8; CODE_SIZE], "byte {i}: output not wiped");
        }
    }

    #[test]
    fn rejectsOldVersion() {
        let (result, code) = check(&makeImage(4), 5);
        assert_eq!(result, Err(VerifyError::OldVersion));
        assert_eq!(code, [0u8; CODE_SIZE]);
    }

    #[test]
    fn uploadOfSameVersionIsRejected() {
        // Uploads pass floor + 1, so reinstalling the current version fails.
        let (result, _) = check(&makeImage(5), 5 + 1);
        assert_eq!(result, Err(VerifyError::OldVersion));
    }

    #[test]
    fn rejectsWrongPublicKey() {
        let otherKey = SigningKey::from_bytes(&[0x33; 32]).verifying_key().to_bytes();
        let mut code = [0u8; CODE_SIZE];
        let result = verifyImage(&makeImage(5), &otherKey, &MASTER_KEY, 0, &mut code);
        assert_eq!(result, Err(VerifyError::BadSignature));
    }

    #[test]
    fn rejectsWrongMasterKey() {
        // Correctly signed, but encrypted for a different device key.
        let mut code = [0xEE; CODE_SIZE];
        let result = verifyImage(&makeImage(5), &publicKey(), &[0x44; 16], 0, &mut code);
        assert_eq!(result, Err(VerifyError::BadTag));
        assert_eq!(code, [0u8; CODE_SIZE]);
    }

    #[test]
    fn differentImageIdsGetDifferentKeys() {
        let mut header = [0u8; HEADER_SIZE];
        let a = deriveImageKey(&MASTER_KEY, &header);
        header[8] = 1;
        let b = deriveImageKey(&MASTER_KEY, &header);
        assert_ne!(a, b);
    }
}
