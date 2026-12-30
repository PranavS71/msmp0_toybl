//! Fuzz tests for everything that reads attacker- or glitch-controlled data:
//! UART payloads, and flash that a glitch or power cut may have corrupted.
//! Nothing may panic (a panic is a reset), and a corrupted flash must never
//! make an image launch without passing verification.

use crate::boot::{bootDecision, BootAction, ResetCause};
use crate::commands::handleCommand;
use crate::flash::Flash;
use crate::install::tests::{code, install, newFlash, Mock};
use crate::install::{installImage, repair};
use crate::records::{readFaults, setActive, setFaults};
use crate::slots::{slotAddress, SLOTS_BASE, SLOT_COUNT};
use toybl_format::protocol::{Command, Status, MAX_PAYLOAD};
use toybl_format::{CODE_SIZE, IMAGE_SIZE};
use toybl_verify::testSupport::{makeImage, testPublicKey, TEST_MASTER_KEY};
use toybl_verify::verifyImage;

const STORAGE_SIZE: usize = 0x5800;

struct Rng(u32);

impl Rng {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        self.next() as usize % n
    }
}

/// The real (unhardened) verifier with the TEST_ONLY keys.
fn verify(image: &[u8; IMAGE_SIZE], minVersion: u32) -> Result<toybl_format::header::Header, toybl_verify::VerifyError> {
    let mut decrypted = [0u8; CODE_SIZE];
    verifyImage(image, &testPublicKey(), &TEST_MASTER_KEY, minVersion, &mut decrypted)
}

/// A realistic storage state: several images, an update, an active image,
/// a fault count. Returned as raw bytes so it can be corrupted.
fn healthyStorage() -> [u8; STORAGE_SIZE] {
    let mut flash = newFlash();
    for imageId in 0..4 {
        install(&mut flash, &makeImage(imageId, 1, &code(imageId as u8))).unwrap();
    }
    install(&mut flash, &makeImage(2, 7, &code(9))).unwrap();
    setActive(&mut flash, Some(2)).unwrap();
    setFaults(&mut flash, 3).unwrap();
    let mut bytes = [0u8; STORAGE_SIZE];
    flash.read(SLOTS_BASE, &mut bytes).unwrap();
    bytes
}

fn flashFrom(bytes: &[u8; STORAGE_SIZE]) -> Mock {
    let mut flash = newFlash();
    flash.write(SLOTS_BASE, bytes).unwrap(); // fresh flash is erased, so this works
    flash
}

/// What glitches and torn writes do to flash: flipped bits, words that read
/// as erased, words that read as zero.
fn corrupt(rng: &mut Rng, bytes: &mut [u8; STORAGE_SIZE]) {
    for _ in 0..1 + rng.below(8) {
        let at = rng.below(STORAGE_SIZE);
        match rng.below(3) {
            0 => bytes[at] ^= 1 << rng.below(8),
            1 => bytes[at & !7..(at & !7) + 8].fill(0xFF),
            _ => bytes[at & !7..(at & !7) + 8].fill(0x00),
        }
    }
}

#[test]
fn corruptedFlashNeverPanicsOrLaunchesUnverified() {
    let healthy = healthyStorage();
    let mut rng = Rng(0xC0FF_EE11);
    let mut reply = [0u8; MAX_PAYLOAD];
    for _ in 0..400 {
        let mut bytes = healthy;
        corrupt(&mut rng, &mut bytes);
        let mut flash = flashFrom(&bytes);

        if let BootAction::Run(target) = bootDecision(&mut flash, ResetCause::Warm, false) {
            assert!(target.slot < SLOT_COUNT);
            assert!(slotAddress(target.slot).is_some());
        }
        let _ = readFaults(&flash);
        let _ = handleCommand(&mut flash, Command::List, &[], &mut reply, verify);

        // Run must only launch an image that verifies and names the right ID.
        let imageId = rng.below(8) as u8;
        let result = handleCommand(&mut flash, Command::Run, &[imageId], &mut reply, verify);
        if let Some(target) = result.launch {
            assert_eq!(result.status, Status::Ok);
            let mut image = [0u8; IMAGE_SIZE];
            flash.read(slotAddress(target.slot).unwrap(), &mut image).unwrap();
            let header = verify(&image, target.minVersion).expect("launched an image that doesn't verify");
            assert_eq!(header.imageId, u32::from(imageId));
        }

        let _ = repair(&mut flash);
        let _ = installImage(&mut flash, &makeImage(5, 100, &code(5)), verify);
    }
}

#[test]
fn randomCommandsNeverPanicOrLaunch() {
    let mut rng = Rng(0x5EED_0001);
    let mut flash = newFlash();
    install(&mut flash, &makeImage(1, 1, &code(1))).unwrap();
    let mut payload = [0u8; MAX_PAYLOAD];
    let mut reply = [0u8; MAX_PAYLOAD];
    for round in 0..300 {
        let command = [Command::Ping, Command::List, Command::Upload, Command::Run][rng.below(4)];
        // Mostly the right length (to get past the length check), sometimes not.
        let length = if round % 4 == 0 { rng.below(MAX_PAYLOAD + 1) } else { command.payloadLength() };
        for byte in &mut payload[..length] {
            *byte = rng.next() as u8;
        }
        let result = handleCommand(&mut flash, command, &payload[..length], &mut reply, verify);
        assert!(result.length <= MAX_PAYLOAD);
        // Random bytes are never a signed image, and image IDs other than 1
        // are empty, so only a Run of image 1 may launch.
        if result.launch.is_some() {
            assert!(command == Command::Run && payload[0] == 1);
        }
        if command == Command::Upload && length == IMAGE_SIZE {
            assert_ne!(result.status, Status::Ok, "random upload accepted");
        }
    }
}

#[test]
fn randomlyMangledImagesAreAlwaysRejected() {
    // Several bytes changed at once (rejectsEveryChangedByte covers one).
    let good = makeImage(3, 5, &code(0xAB));
    let mut rng = Rng(0xFACE_0FF5);
    for _ in 0..300 {
        let mut bad = good;
        for _ in 0..2 + rng.below(6) {
            let at = rng.below(IMAGE_SIZE);
            bad[at] ^= 1 + rng.below(255) as u8;
        }
        let mut decrypted = [0xEE; CODE_SIZE];
        assert!(verifyImage(&bad, &testPublicKey(), &TEST_MASTER_KEY, 0, &mut decrypted).is_err());
        assert_eq!(decrypted, [0u8; CODE_SIZE], "plaintext left behind");
    }
}
