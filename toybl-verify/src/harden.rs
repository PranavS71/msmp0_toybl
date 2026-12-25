//! Glitch hardening around verifyImage.
//!
//! The threat: one voltage glitch makes one instruction misbehave, e.g. a
//! "signature bad -> return Err" branch is skipped, and a forged image is
//! accepted. The answer here:
//!
//!   1. Run the WHOLE verification twice, with a random delay before each
//!      run. One glitch can only corrupt one run, and the random delay means
//!      the attacker can't time a second glitch to hit the same spot in the
//!      second run.
//!   2. Both runs must agree completely: same result, same header, and the
//!      same decrypted code byte for byte (catches a glitched decryption).
//!      If they disagree, that's not a bad image, that's an attack:
//!      FaultDetected, so the board can count it and slow the attacker down.
//!   3. A flow counter: every stage adds its own constant, and the total is
//!      checked at the end. Skipping a stage (a glitched jump) gives a wrong
//!      total and the image is refused, even if the result looks like Ok.
//!   4. The decision is checked a second time in a different form (the code
//!      comparison is re-tested after the match), so one skipped branch
//!      isn't enough.
//!
//! What this does NOT cover (later): DFA/SIFA on Ascon itself (masked Ascon
//! with voting), the infective jump address (launch.rs), the fault counter
//! and escalating delays (bootloader, needs flash + TRNG), and checking the
//! compiled assembly still has both runs (the compiler must not merge them).
//!
//! Cost: verification takes twice as long. Measure on the board.

use crate::{verifyImage, VerifyError};
use core::hint::black_box;
use toybl_format::header::Header;
use toybl_format::{CODE_SIZE, IMAGE_SIZE};
use zeroize::Zeroize;

/// Random-looking constants: a stage that's skipped or run twice gives a
/// different total. None is 0 or all-ones, so a cleared or set register
/// doesn't look like a finished stage either.
const STAGE_FIRST_RUN: u32 = 0x1F3A_C5E7;
const STAGE_SECOND_RUN: u32 = 0x2C6B_9D41;
const STAGE_RESULTS_AGREE: u32 = 0x5E82_37B9;
const STAGE_CODE_AGREES: u32 = 0x6A4D_E013;
const FLOW_EXPECTED: u32 = STAGE_FIRST_RUN
    .wrapping_add(STAGE_SECOND_RUN)
    .wrapping_add(STAGE_RESULTS_AGREE)
    .wrapping_add(STAGE_CODE_AGREES);

/// Counts which stages actually ran. black_box stops the compiler from
/// working out the total at compile time and deleting the check.
pub struct FlowCounter(u32);

impl FlowCounter {
    pub fn new() -> Self {
        FlowCounter(black_box(0))
    }

    pub fn step(&mut self, stage: u32) {
        self.0 = black_box(self.0.wrapping_add(stage));
    }

    pub fn reached(&self, expected: u32) -> bool {
        black_box(self.0) == expected
    }
}

impl Default for FlowCounter {
    fn default() -> Self {
        Self::new()
    }
}

/// verifyImage, run twice and cross-checked. `randomDelay` is called before
/// and between the runs: on the board it waits a TRNG-chosen time; in tests
/// it can do nothing.
///
/// Same contract as verifyImage: on any error `code` is left wiped.
pub fn verifyHardened(
    image: &[u8; IMAGE_SIZE],
    publicKey: &[u8; 32],
    masterKey: &[u8; 16],
    minVersion: u32,
    code: &mut [u8; CODE_SIZE],
    randomDelay: &mut impl FnMut(),
) -> Result<Header, VerifyError> {
    crossChecked(verifyImage, image, publicKey, masterKey, minVersion, code, randomDelay)
}

/// The cross-check itself, with the verifier passed in so tests can
/// simulate a glitch that corrupts exactly one of the two runs.
fn crossChecked(
    verify: impl Fn(&[u8; IMAGE_SIZE], &[u8; 32], &[u8; 16], u32, &mut [u8; CODE_SIZE]) -> Result<Header, VerifyError>,
    image: &[u8; IMAGE_SIZE],
    publicKey: &[u8; 32],
    masterKey: &[u8; 16],
    minVersion: u32,
    code: &mut [u8; CODE_SIZE],
    randomDelay: &mut impl FnMut(),
) -> Result<Header, VerifyError> {
    let mut flow = FlowCounter::new();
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
        // Both runs refused the image for the same reason: a genuinely bad
        // image, not an attack.
        (Err(a), Err(b)) if a == b => {
            code.zeroize();
            return Err(a);
        }
        // One run accepted and one refused, or they refused differently:
        // something interfered with one of them.
        _ => {
            code.zeroize();
            return Err(VerifyError::FaultDetected);
        }
    };

    if codeDifference == 0 {
        flow.step(STAGE_CODE_AGREES);
    }

    // Second, differently shaped look at the same facts.
    if black_box(codeDifference) != 0 || !flow.reached(FLOW_EXPECTED) {
        code.zeroize();
        return Err(VerifyError::FaultDetected);
    }
    Ok(header)
}

/// OR of the XOR of every byte pair: 0 only if the buffers are identical.
/// Looks at every byte whatever it finds, so timing doesn't reveal where
/// the first difference is.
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
        );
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
        let result = crossChecked(verify, image, &testPublicKey(), &TEST_MASTER_KEY, 0, &mut code, &mut || {});
        (result, code)
    }

    /// A glitch that makes a refused image look accepted.
    fn fakeAccept(code: &mut [u8; CODE_SIZE]) -> Result<Header, VerifyError> {
        *code = CODE;
        let good = makeImage(3, 5, &CODE);
        Header::parse(good[..32].try_into().unwrap()).map_err(VerifyError::BadFormat)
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
        let mut all = FlowCounter::new();
        for stage in [STAGE_FIRST_RUN, STAGE_SECOND_RUN, STAGE_RESULTS_AGREE, STAGE_CODE_AGREES] {
            all.step(stage);
        }
        assert!(all.reached(FLOW_EXPECTED));

        let mut skipped = FlowCounter::new();
        for stage in [STAGE_FIRST_RUN, STAGE_SECOND_RUN, STAGE_CODE_AGREES] {
            skipped.step(stage);
        }
        assert!(!skipped.reached(FLOW_EXPECTED));

        let mut doubled = FlowCounter::new();
        for stage in [STAGE_FIRST_RUN, STAGE_FIRST_RUN, STAGE_RESULTS_AGREE, STAGE_CODE_AGREES] {
            doubled.step(stage);
        }
        assert!(!doubled.reached(FLOW_EXPECTED));
    }
}
