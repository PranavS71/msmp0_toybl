//! Glitch hardening around verifyImage. Threat: one glitch skips one
//! instruction, e.g. the "bad signature" branch.
//!   - Verification runs twice, each after a random delay, so one glitch
//!     corrupts at most one run and can't be repeated at the same spot.
//!   - Both runs must agree on result, header and decrypted code.
//!   - A flow counter proves every stage ran exactly once; its total is the
//!     seal that the infective jump needs.

use crate::secure::SecureBool;
use crate::{verifyImage, VerifyError};
use core::hint::black_box;
use toybl_format::header::Header;
use toybl_format::{CODE_SIZE, IMAGE_SIZE};
use zeroize::Zeroize;

// None is 0 or all-ones, so a skipped or repeated stage, or a cleared
// register, gives the wrong total.
pub(crate) const STAGE_FIRST_RUN: u32 = 0x1F3A_C5E7;
pub(crate) const STAGE_SECOND_RUN: u32 = 0x2C6B_9D41;
pub(crate) const STAGE_RESULTS_AGREE: u32 = 0x5E82_37B9;
pub(crate) const STAGE_CODE_AGREES: u32 = 0x6A4D_E013;

/// The seal of a verification where every stage ran exactly once.
pub const SEAL_OK: u32 = STAGE_FIRST_RUN
    .wrapping_add(STAGE_SECOND_RUN)
    .wrapping_add(STAGE_RESULTS_AGREE)
    .wrapping_add(STAGE_CODE_AGREES);

/// Sums the stages that ran. black_box stops the compiler folding it away.
#[derive(Default)]
pub struct FlowCounter(u32);

impl FlowCounter {
    pub fn step(&mut self, stage: u32) {
        self.0 = black_box(self.0.wrapping_add(stage));
    }

    pub fn seal(&self) -> u32 {
        black_box(self.0)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Verified {
    pub header: Header,
    pub seal: u32,
}

type Verifier<'a> = &'a dyn Fn(&[u8; IMAGE_SIZE], &[u8; 32], &[u8; 16], u32, &mut [u8; CODE_SIZE]) -> Result<Header, VerifyError>;

/// verifyImage run twice and cross-checked; on any error `code` is wiped.
/// `randomDelay` waits a TRNG-chosen time on the board.
pub fn verifyHardened(
    image: &[u8; IMAGE_SIZE],
    publicKey: &[u8; 32],
    masterKey: &[u8; 16],
    minVersion: u32,
    code: &mut [u8; CODE_SIZE],
    randomDelay: &mut impl FnMut(),
) -> Result<Verified, VerifyError> {
    crossChecked(&verifyImage, image, publicKey, masterKey, minVersion, code, randomDelay)
}

/// The verifier is a parameter so tests can glitch exactly one run.
fn crossChecked(
    verify: Verifier,
    image: &[u8; IMAGE_SIZE],
    publicKey: &[u8; 32],
    masterKey: &[u8; 16],
    minVersion: u32,
    code: &mut [u8; CODE_SIZE],
    randomDelay: &mut impl FnMut(),
) -> Result<Verified, VerifyError> {
    let mut flow = FlowCounter::default();
    let mut secondCode = [0u8; CODE_SIZE];

    randomDelay();
    let first = verify(image, publicKey, masterKey, minVersion, code);
    flow.step(STAGE_FIRST_RUN);

    randomDelay();
    let second = verify(image, publicKey, masterKey, minVersion, &mut secondCode);
    flow.step(STAGE_SECOND_RUN);

    randomDelay();
    let codeDifference = difference(code, &secondCode);
    secondCode.zeroize();

    let header = match (first, second) {
        (Ok(a), Ok(b)) if a == b => {
            flow.step(STAGE_RESULTS_AGREE);
            a
        }
        // The same refusal twice: a genuinely bad image.
        (Err(a), Err(b)) if a == b => {
            code.zeroize();
            return Err(a);
        }
        _ => {
            code.zeroize();
            return Err(VerifyError::FaultDetected);
        }
    };

    // Branch-free: differing codes make the stage add a wrong amount.
    let codesAgree = SecureBool::isZero(u32::from(codeDifference));
    flow.step(STAGE_CODE_AGREES ^ codesAgree.error());

    // The same facts checked again in other forms, so one skip isn't enough.
    if !codesAgree.isTrue() || black_box(codeDifference) != 0 || flow.seal() != SEAL_OK {
        code.zeroize();
        return Err(VerifyError::FaultDetected);
    }
    Ok(Verified { header, seal: flow.seal() })
}

/// 0 only if identical. Constant time: reads every byte.
fn difference(a: &[u8; CODE_SIZE], b: &[u8; CODE_SIZE]) -> u8 {
    a.iter().zip(b).fold(0, |acc, (x, y)| acc | (x ^ y))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testSupport::{makeImage, testPublicKey, TEST_MASTER_KEY};
    use core::cell::Cell;

    const CODE: [u8; CODE_SIZE] = [0xAB; CODE_SIZE];

    fn run(image: &[u8; IMAGE_SIZE], minVersion: u32) -> (Result<Header, VerifyError>, [u8; CODE_SIZE], u32) {
        let mut code = [0xEE; CODE_SIZE];
        let mut delays = 0;
        let result = verifyHardened(
            image,
            &testPublicKey(),
            &TEST_MASTER_KEY,
            minVersion,
            &mut code,
            &mut || delays += 1,
        )
        .map(|verified| verified.header);
        (result, code, delays)
    }

    /// Runs crossChecked with a verifier that behaves normally except on
    /// call number `glitchedCall` (0 or 1), where `glitch` decides the result.
    fn runGlitched(
        image: &[u8; IMAGE_SIZE],
        glitchedCall: u32,
        glitch: impl Fn(&mut [u8; CODE_SIZE]) -> Result<Header, VerifyError>,
    ) -> (Result<Header, VerifyError>, [u8; CODE_SIZE]) {
        let calls = Cell::new(0);
        let verify = |image: &[u8; IMAGE_SIZE], pk: &[u8; 32], mk: &[u8; 16], min: u32, code: &mut [u8; CODE_SIZE]| {
            let call = calls.get();
            calls.set(call + 1);
            if call == glitchedCall {
                glitch(code)
            } else {
                verifyImage(image, pk, mk, min, code)
            }
        };
        let mut code = [0xEE; CODE_SIZE];
        let result = crossChecked(&verify, image, &testPublicKey(), &TEST_MASTER_KEY, 0, &mut code, &mut || {})
            .map(|verified| verified.header);
        (result, code)
    }

    /// A glitch that makes a refused image look accepted.
    fn fakeAccept(code: &mut [u8; CODE_SIZE]) -> Result<Header, VerifyError> {
        *code = CODE;
        let good = makeImage(3, 5, &CODE);
        Header::parse(good[..32].try_into().unwrap()).map_err(VerifyError::BadFormat)
    }

    #[test]
    fn passedVerificationCarriesTheGoodSeal() {
        let mut code = [0u8; CODE_SIZE];
        let verified =
            verifyHardened(&makeImage(1, 1, &CODE), &testPublicKey(), &TEST_MASTER_KEY, 0, &mut code, &mut || {}).unwrap();
        assert_eq!(verified.seal, SEAL_OK);
        assert_eq!(verified.header.imageId, 1);
    }

    #[test]
    fn goodImagePassesAndDecrypts() {
        let (result, code, delays) = run(&makeImage(3, 5, &CODE), 5);
        assert_eq!(result.unwrap().version, 5);
        assert_eq!(code, CODE);
        assert_eq!(delays, 3);
    }

    #[test]
    fn badImageGivesTheNormalError() {
        let mut image = makeImage(3, 5, &CODE);
        image[1100] ^= 1; // signature
        let (result, code, _) = run(&image, 0);
        assert_eq!(result, Err(VerifyError::BadSignature));
        assert_eq!(code, [0u8; CODE_SIZE]);
        assert_eq!(run(&makeImage(3, 4, &CODE), 5).0, Err(VerifyError::OldVersion));
    }

    #[test]
    fn glitchedAcceptInEitherRunIsCaught() {
        // A forged image: a glitch makes ONE run say Ok. The other run
        // still refuses it, so it's caught, whichever run was hit.
        let mut forged = makeImage(3, 5, &CODE);
        forged[1100] ^= 1;
        for glitchedCall in 0..2 {
            let (result, code) = runGlitched(&forged, glitchedCall, fakeAccept);
            assert_eq!(result, Err(VerifyError::FaultDetected), "run {glitchedCall}");
            assert_eq!(code, [0u8; CODE_SIZE], "run {glitchedCall}: code leaked");
        }
    }

    #[test]
    fn glitchedRejectOfGoodImageIsReportedAsFault() {
        // Refusing a good image isn't dangerous, but it IS a sign of an attack.
        let good = makeImage(3, 5, &CODE);
        let (result, _) = runGlitched(&good, 1, |_| Err(VerifyError::BadTag));
        assert_eq!(result, Err(VerifyError::FaultDetected));
    }

    #[test]
    fn glitchedDecryptionIsCaught() {
        // Both runs say Ok, but one decrypted byte differs.
        let good = makeImage(3, 5, &CODE);
        for glitchedCall in 0..2 {
            let (result, code) = runGlitched(&good, glitchedCall, |code| {
                let mut honest = [0u8; CODE_SIZE];
                let header = verifyImage(&makeImage(3, 5, &CODE), &testPublicKey(), &TEST_MASTER_KEY, 0, &mut honest);
                honest[700] ^= 0x10;
                *code = honest;
                header
            });
            assert_eq!(result, Err(VerifyError::FaultDetected), "run {glitchedCall}");
            assert_eq!(code, [0u8; CODE_SIZE]);
        }
    }

    #[test]
    fn flowCounterNeedsEveryStageExactlyOnce() {
        let total = |stages: &[u32]| {
            let mut flow = FlowCounter::default();
            stages.iter().for_each(|&stage| flow.step(stage));
            flow.seal()
        };
        assert_eq!(total(&[STAGE_FIRST_RUN, STAGE_SECOND_RUN, STAGE_RESULTS_AGREE, STAGE_CODE_AGREES]), SEAL_OK);
        assert_ne!(total(&[STAGE_FIRST_RUN, STAGE_SECOND_RUN, STAGE_CODE_AGREES]), SEAL_OK);
        assert_ne!(total(&[STAGE_FIRST_RUN, STAGE_FIRST_RUN, STAGE_RESULTS_AGREE, STAGE_CODE_AGREES]), SEAL_OK);
    }
}
