//! Fault counter: each detected glitch makes the next attempt wait longer,
//! so an attack needing thousands of tries takes weeks, not hours.
//!
//! Pessimistic: +1 is written before verifying and taken back only after a
//! clean attempt, so cutting the power right after a glitch doesn't hide it.

use crate::flash::Flash;
use crate::records::{readFaults, setFaults};
use toybl_verify::VerifyError;

/// Free faults: a rare natural fault or an honest power cut costs nothing.
pub const FREE_FAULTS: u32 = 2;
pub const FIRST_PENALTY_MS: u32 = 1_000;
/// 10 minutes.
pub const MAX_PENALTY_MS: u32 = 600_000;

/// 0 for the free faults, then 1 s doubling per fault, capped at 10 minutes.
pub fn penaltyMs(faults: u32) -> u32 {
    if faults < FREE_FAULTS {
        return 0;
    }
    // Cap the shift first: 1000 << 10 is already past the cap, and shifting
    // by 32+ would overflow.
    let doublings = (faults - FREE_FAULTS).min(10);
    (FIRST_PENALTY_MS << doublings).min(MAX_PENALTY_MS)
}

/// Run `verify` under the fault counter. Only FaultDetected counts: a bad
/// signature means the chip worked, and counting it would let anyone lock
/// the board out by sending junk over UART.
pub fn guardedVerify<T>(
    flash: &mut impl Flash,
    wait: &mut impl FnMut(u32),
    verify: impl FnOnce() -> Result<T, VerifyError>,
) -> Result<T, VerifyError> {
    // A counter that can't be read or written is one the attacker has
    // switched off: refuse rather than hand out free attempts.
    let Ok(count) = readFaults(flash) else {
        return Err(VerifyError::FaultDetected);
    };
    wait(penaltyMs(count));
    if setFaults(flash, count.saturating_add(1)).is_err() {
        return Err(VerifyError::FaultDetected);
    }

    let result = verify();

    if !matches!(result, Err(VerifyError::FaultDetected)) {
        // If this fails the count stays one too high: the safe side.
        let _ = setFaults(flash, count);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::install::tests::{newFlash, Mock};
    use crate::records::setActive;
    use core::cell::Cell;

    /// guardedVerify with a wait that records what it was asked to wait.
    fn guarded(flash: &mut Mock, result: Result<u32, VerifyError>) -> (Result<u32, VerifyError>, Option<u32>) {
        let mut waited = None;
        let outcome = guardedVerify(flash, &mut |ms| waited = Some(ms), || result);
        (outcome, waited)
    }

    #[test]
    fn noPenaltyForTheFreeFaults() {
        for faults in 0..FREE_FAULTS {
            assert_eq!(penaltyMs(faults), 0);
        }
        assert_eq!(penaltyMs(FREE_FAULTS), FIRST_PENALTY_MS);
    }

    #[test]
    fn penaltyDoublesThenCaps() {
        assert_eq!(penaltyMs(FREE_FAULTS + 1), 2 * FIRST_PENALTY_MS);
        assert_eq!(penaltyMs(FREE_FAULTS + 2), 4 * FIRST_PENALTY_MS);
        let mut previous = 0;
        for faults in 0..200 {
            let penalty = penaltyMs(faults);
            assert!(penalty >= previous, "penalty went down at {faults}");
            assert!(penalty <= MAX_PENALTY_MS);
            previous = penalty;
        }
        assert_eq!(penaltyMs(100), MAX_PENALTY_MS);
        assert_eq!(penaltyMs(u32::MAX), MAX_PENALTY_MS);
    }

    #[test]
    fn cleanAttemptsAreNotCounted() {
        let mut flash = newFlash();
        assert_eq!(guarded(&mut flash, Ok(7)), (Ok(7), Some(0)));
        assert_eq!(readFaults(&flash), Ok(0));
        // A bad image is a normal refusal, not an attack.
        assert_eq!(guarded(&mut flash, Err(VerifyError::BadSignature)).0, Err(VerifyError::BadSignature));
        assert_eq!(readFaults(&flash), Ok(0));
    }

    #[test]
    fn detectedFaultsAreCountedAndPenalised() {
        let mut flash = newFlash();
        for expected in 1..=FREE_FAULTS + 2 {
            assert_eq!(guarded(&mut flash, Err(VerifyError::FaultDetected)).0, Err(VerifyError::FaultDetected));
            assert_eq!(readFaults(&flash), Ok(expected));
        }
        // The next attempt, even a clean one, waits the penalty first.
        let (outcome, waited) = guarded(&mut flash, Ok(1));
        assert_eq!(outcome, Ok(1));
        assert_eq!(waited, Some(penaltyMs(FREE_FAULTS + 2)));
        assert_eq!(readFaults(&flash), Ok(FREE_FAULTS + 2)); // clean: unchanged
    }

    #[test]
    fn waitHappensBeforeVerify() {
        let mut flash = newFlash();
        setFaults(&mut flash, FREE_FAULTS + 1).unwrap();
        let waitedFirst = Cell::new(false);
        let verified = Cell::new(false);
        let _ = guardedVerify(
            &mut flash,
            &mut |_| waitedFirst.set(!verified.get()),
            || {
                verified.set(true);
                Ok(())
            },
        );
        assert!(waitedFirst.get() && verified.get());
    }

    #[test]
    fn powerCutDuringVerifyCountsAsAFault() {
        let mut flash = newFlash();
        setActive(&mut flash, Some(0)).unwrap(); // log set up: each change is now one write
        flash.powerCutAfter(1); // the +1 lands, the take-back doesn't
        let _ = guarded(&mut flash, Ok(1));
        flash.powerOn();
        assert_eq!(readFaults(&flash), Ok(1));
    }

    #[test]
    fn noVerifyWithoutAWorkingCounter() {
        let mut flash = newFlash();
        flash.powerCutAfter(0);
        let _ = flash.erase(0x2_0000); // cuts the power: the +1 can no longer be written
        let ran = Cell::new(false);
        let outcome = guardedVerify(&mut flash, &mut |_| {}, || {
            ran.set(true);
            Ok(())
        });
        assert_eq!(outcome, Err(VerifyError::FaultDetected));
        assert!(!ran.get(), "verified without being able to count");
    }

    #[test]
    fn countSaturatesInsteadOfOverflowing() {
        let mut flash = newFlash();
        setFaults(&mut flash, u32::MAX).unwrap();
        let _ = guarded(&mut flash, Err(VerifyError::FaultDetected));
        assert_eq!(readFaults(&flash), Ok(u32::MAX));
    }
}
