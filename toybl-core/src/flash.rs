//! The flash interface, and MockFlash: a fake flash for PC tests that
//! behaves like the L2228's and can simulate power cuts.

/// Smallest area that can be erased (datasheet: 1 kB sectors).
pub const SECTOR_SIZE: usize = 1024;
/// Smallest unit that can be written (datasheet: 64-bit flash words).
pub const WORD_SIZE: usize = 8;
/// What erased flash reads as.
pub const ERASED: u8 = 0xFF;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum FlashError {
    /// Address or length falls outside this flash.
    OutOfRange,
    /// Erase not at a sector start, or write not 8-byte aligned / sized.
    Misaligned,
    /// Tried to write over bytes that aren't erased.
    NotErased,
    /// MockFlash only: simulated power loss.
    PowerCut,
    /// Real chip only: the flash controller reported failure, or what was
    /// read back after an erase/write isn't what should be there.
    CommandFailed,
}

/// Everything the storage logic needs from flash. The real L2228 driver and
/// MockFlash both implement this, so the logic can't tell them apart.
pub trait Flash {
    /// Read `buf.len()` bytes starting at `address`. Any alignment.
    fn read(&self, address: u32, buf: &mut [u8]) -> Result<(), FlashError>;
    /// Erase the whole sector starting at `address` back to 0xFF.
    fn erase(&mut self, address: u32) -> Result<(), FlashError>;
    /// Write `data` at `address`. Both must be multiples of 8 bytes,
    /// and every target byte must already be erased.
    fn write(&mut self, address: u32, data: &[u8]) -> Result<(), FlashError>;
}

/// SIZE bytes of fake flash starting at address `base`.
#[derive(Clone)]
pub struct MockFlash<const SIZE: usize> {
    base: u32,
    memory: [u8; SIZE],
    /// Erases/writes still allowed before the power cut; None = never cut.
    operationsLeft: Option<usize>,
    /// True once the power has been cut: every later operation fails.
    dead: bool,
}

impl<const SIZE: usize> MockFlash<SIZE> {
    /// New flash, fully erased (all 0xFF).
    pub fn new(base: u32) -> Self {
        MockFlash {
            base,
            memory: [ERASED; SIZE],
            operationsLeft: None,
            dead: false,
        }
    }

    /// Cut the power during the next erase/write after `n` more succeed.
    /// The interrupted operation is left half done, like the real chip.
    pub fn powerCutAfter(&mut self, n: usize) {
        self.operationsLeft = Some(n);
    }

    /// Power comes back: operations work again. Flash keeps whatever
    /// state the cut left behind, half-written data included.
    pub fn powerOn(&mut self) {
        self.dead = false;
        self.operationsLeft = None;
    }

    /// Turn `address` + `length` into an index range in `memory`,
    /// or OutOfRange. checked_* stops address + length wrapping around.
    fn range(&self, address: u32, length: usize) -> Result<core::ops::Range<usize>, FlashError> {
        let start = address.checked_sub(self.base).ok_or(FlashError::OutOfRange)? as usize;
        let end = start.checked_add(length).ok_or(FlashError::OutOfRange)?;
        if end > SIZE {
            return Err(FlashError::OutOfRange);
        }
        Ok(start..end)
    }

    /// Count one erase/write against the power-cut budget.
    /// Returns true if this operation is the one that gets cut.
    fn cutNow(&mut self) -> Result<bool, FlashError> {
        if self.dead {
            return Err(FlashError::PowerCut);
        }
        match self.operationsLeft {
            None => Ok(false),
            Some(0) => {
                self.dead = true;
                Ok(true)
            }
            Some(n) => {
                self.operationsLeft = Some(n - 1);
                Ok(false)
            }
        }
    }
}

impl<const SIZE: usize> Flash for MockFlash<SIZE> {
    fn read(&self, address: u32, buf: &mut [u8]) -> Result<(), FlashError> {
        let range = self.range(address, buf.len())?;
        buf.copy_from_slice(&self.memory[range]);
        Ok(())
    }

    /// If the power is cut: only the first half of the sector gets erased.
    fn erase(&mut self, address: u32) -> Result<(), FlashError> {
        let range = self.range(address, SECTOR_SIZE)?;
        if range.start % SECTOR_SIZE != 0 {
            return Err(FlashError::Misaligned);
        }

        if self.cutNow()? {
            self.memory[range.start..range.start + SECTOR_SIZE / 2].fill(ERASED);
            return Err(FlashError::PowerCut);
        }
        self.memory[range].fill(ERASED);
        Ok(())
    }

    /// If the power is cut: only the first half of the 8-byte words get written.
    fn write(&mut self, address: u32, data: &[u8]) -> Result<(), FlashError> {
        // Check the request fully first, so a bad one fails with its real
        // error and doesn't use up a planned power cut.
        if data.is_empty() || data.len() % WORD_SIZE != 0 || address as usize % WORD_SIZE != 0 {
            return Err(FlashError::Misaligned);
        }
        let range = self.range(address, data.len())?;
        if self.memory[range.clone()].iter().any(|&b| b != ERASED) {
            return Err(FlashError::NotErased);
        }

        if self.cutNow()? {
            let half = data.len() / WORD_SIZE / 2 * WORD_SIZE;
            self.memory[range.start..range.start + half].copy_from_slice(&data[..half]);
            return Err(FlashError::PowerCut);
        }
        self.memory[range].copy_from_slice(data);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u32 = 0x2_0000;
    type Mock = MockFlash<{ 4 * SECTOR_SIZE }>; // 4 sectors is plenty for tests

    fn readByte(flash: &Mock, address: u32) -> u8 {
        let mut b = [0u8; 1];
        flash.read(address, &mut b).unwrap();
        b[0]
    }

    #[test]
    fn startsErased() {
        let flash = Mock::new(BASE);
        let mut buf = [0u8; 4 * SECTOR_SIZE];
        flash.read(BASE, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == ERASED));
    }

    #[test]
    fn writeThenRead() {
        let mut flash = Mock::new(BASE);
        flash.write(BASE + 16, &[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        let mut buf = [0u8; 8];
        flash.read(BASE + 16, &mut buf).unwrap();
        assert_eq!(buf, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(readByte(&flash, BASE + 15), ERASED); // neighbours untouched
        assert_eq!(readByte(&flash, BASE + 24), ERASED);
    }

    #[test]
    fn readsAnyAlignment() {
        let mut flash = Mock::new(BASE);
        flash.write(BASE, &[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        let mut buf = [0u8; 3];
        flash.read(BASE + 3, &mut buf).unwrap();
        assert_eq!(buf, [4, 5, 6]);
    }

    #[test]
    fn rejectsMisalignedWrites() {
        let mut flash = Mock::new(BASE);
        assert_eq!(flash.write(BASE + 4, &[0; 8]), Err(FlashError::Misaligned));
        assert_eq!(flash.write(BASE, &[0; 7]), Err(FlashError::Misaligned));
        assert_eq!(flash.write(BASE, &[]), Err(FlashError::Misaligned));
    }

    #[test]
    fn rejectsWritingOverData() {
        let mut flash = Mock::new(BASE);
        flash.write(BASE, &[0; 8]).unwrap();
        assert_eq!(flash.write(BASE, &[0; 8]), Err(FlashError::NotErased));
    }

    #[test]
    fn eraseResetsOneSector() {
        let mut flash = Mock::new(BASE);
        flash.write(BASE, &[0; 8]).unwrap();
        flash.write(BASE + SECTOR_SIZE as u32, &[0; 8]).unwrap();
        flash.erase(BASE).unwrap();
        assert_eq!(readByte(&flash, BASE), ERASED);
        assert_eq!(readByte(&flash, BASE + SECTOR_SIZE as u32), 0); // next sector untouched
        flash.write(BASE, &[7; 8]).unwrap(); // writable again
    }

    #[test]
    fn eraseNeedsSectorStart() {
        let mut flash = Mock::new(BASE);
        assert_eq!(flash.erase(BASE + 8), Err(FlashError::Misaligned));
    }

    #[test]
    fn rejectsOutOfRange() {
        let mut flash = Mock::new(BASE);
        let end = BASE + 4 * SECTOR_SIZE as u32;
        let mut buf = [0u8; 8];
        assert_eq!(flash.read(BASE - 8, &mut buf), Err(FlashError::OutOfRange));
        assert_eq!(flash.read(end - 4, &mut buf), Err(FlashError::OutOfRange));
        assert_eq!(flash.write(end, &[0; 8]), Err(FlashError::OutOfRange));
        assert_eq!(flash.erase(end), Err(FlashError::OutOfRange));
        // address + length would overflow a u32: must not wrap around
        assert_eq!(flash.read(u32::MAX - 3, &mut buf), Err(FlashError::OutOfRange));
    }

    #[test]
    fn powerCutDuringWriteLeavesHalf() {
        let mut flash = Mock::new(BASE);
        flash.powerCutAfter(1);
        flash.write(BASE, &[1; 8]).unwrap(); // 1 allowed
        assert_eq!(flash.write(BASE + 8, &[2; 32]), Err(FlashError::PowerCut));

        let mut buf = [0u8; 32];
        flash.read(BASE + 8, &mut buf).unwrap(); // reads still work
        assert_eq!(buf[..16], [2; 16]); // first 2 of 4 words written
        assert_eq!(buf[16..], [ERASED; 16]); // rest never arrived
    }

    #[test]
    fn deadUntilPowerOn() {
        let mut flash = Mock::new(BASE);
        flash.powerCutAfter(0);
        assert_eq!(flash.erase(BASE), Err(FlashError::PowerCut));
        assert_eq!(flash.write(BASE, &[0; 8]), Err(FlashError::PowerCut));
        flash.powerOn();
        flash.write(BASE, &[0; 8]).unwrap();
    }

    #[test]
    fn powerCutDuringEraseLeavesHalf() {
        let mut flash = Mock::new(BASE);
        flash.write(BASE, &[0; 8]).unwrap();
        flash.write(BASE + 1016, &[0; 8]).unwrap(); // last word of the sector
        flash.powerCutAfter(0);
        assert_eq!(flash.erase(BASE), Err(FlashError::PowerCut));
        flash.powerOn();
        assert_eq!(readByte(&flash, BASE), ERASED); // first half erased
        assert_eq!(readByte(&flash, BASE + 1016), 0); // second half not
    }

    #[test]
    fn readsDontCountTowardsPowerCut() {
        let mut flash = Mock::new(BASE);
        flash.powerCutAfter(1);
        let mut buf = [0u8; 8];
        flash.read(BASE, &mut buf).unwrap();
        flash.read(BASE, &mut buf).unwrap();
        flash.write(BASE, &[0; 8]).unwrap(); // still allowed
    }
}
