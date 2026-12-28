//! Values that must survive power cuts: each image's version floor (rollback
//! protection) and the active image (so a reset returns to it). Each lives in
//! an append-only log of 8-byte entries over two sectors; a change is one
//! single-write entry. When a sector fills, current values are compacted into
//! the other one.

// Sector: word 0 = header (generation), words 1..128 = entries, oldest first.
// Entry:
//   byte 0     kind       HEADER / FLOOR / ACTIVE / FAULTS
//   byte 1     imageId    0-7, or NO_IMAGE for "no active image"
//   bytes 2-5  value      u32 LE (version or generation)
//   bytes 6-7  check      16-bit check of bytes 0-5: catches torn writes

use crate::flash::{Flash, FlashError, ERASED, SECTOR_SIZE, WORD_SIZE};

/// Image IDs run from 0 to 7.
pub const IMAGE_IDS: usize = 8;

const WORDS_PER_SECTOR: usize = SECTOR_SIZE / WORD_SIZE; // 128
const KIND_HEADER: u8 = b'H';
const KIND_FLOOR: u8 = b'F';
const KIND_ACTIVE: u8 = b'A';
const KIND_FAULTS: u8 = b'X';
const NO_IMAGE: u8 = 0xFF;
const CHECK_MIX: u16 = 0xA55A;

/// One log: two sectors starting at `base`.
#[derive(Debug, Clone, Copy)]
pub struct RecordLog {
    base: u32,
}

/// Version floors: written rarely (on installs).
pub const FLOOR_LOG: RecordLog = RecordLog { base: 0x2_4800 };
/// Active image and fault count: written often, so they get their own log
/// and its frequent compactions never touch the floors.
pub const ACTIVE_LOG: RecordLog = RecordLog { base: 0x2_5000 };

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum RecordError {
    /// Image ID 8 or above.
    InvalidImageId,
    /// The flash itself failed (or, in tests, the power was cut).
    Flash(FlashError),
}

impl From<FlashError> for RecordError {
    fn from(error: FlashError) -> Self {
        RecordError::Flash(error)
    }
}

/// Lowest version of `imageId` that may boot. 0 if never installed.
pub fn readFloor(flash: &impl Flash, imageId: u32) -> Result<u32, RecordError> {
    let id = checkImageId(imageId)?;
    Ok(FLOOR_LOG.scan(flash)?.floors[id])
}

/// Raise the floor of `imageId` to `version`. Never lowers it: if `version`
/// is not higher than the current floor, nothing is written.
pub fn raiseFloor(flash: &mut impl Flash, imageId: u32, version: u32) -> Result<(), RecordError> {
    let id = checkImageId(imageId)?;
    let state = FLOOR_LOG.scan(flash)?;
    if version <= state.floors[id] {
        return Ok(());
    }
    FLOOR_LOG.append(flash, state, encode(KIND_FLOOR, id as u8, version))
}

/// Which image was running, if any.
pub fn readActive(flash: &impl Flash) -> Result<Option<u32>, RecordError> {
    Ok(ACTIVE_LOG.scan(flash)?.active)
}

/// Glitch attempts counted so far (see faults.rs). 0 if never set.
pub fn readFaults(flash: &impl Flash) -> Result<u32, RecordError> {
    Ok(ACTIVE_LOG.scan(flash)?.faults)
}

/// Set the fault count. Unlike floors it may go down (faults.rs takes back
/// its pessimistic +1 after a clean attempt). Skips the write if unchanged.
pub fn setFaults(flash: &mut impl Flash, count: u32) -> Result<(), RecordError> {
    let state = ACTIVE_LOG.scan(flash)?;
    if state.faults == count {
        return Ok(());
    }
    ACTIVE_LOG.append(flash, state, encode(KIND_FAULTS, 0, count))
}

/// Record which image is running (or None). Skips the write if unchanged,
/// to save flash wear.
pub fn setActive(flash: &mut impl Flash, imageId: Option<u32>) -> Result<(), RecordError> {
    let idByte = match imageId {
        Some(imageId) => checkImageId(imageId)? as u8,
        None => NO_IMAGE,
    };
    let state = ACTIVE_LOG.scan(flash)?;
    if state.active == imageId {
        return Ok(());
    }
    ACTIVE_LOG.append(flash, state, encode(KIND_ACTIVE, idByte, 0))
}

fn checkImageId(imageId: u32) -> Result<usize, RecordError> {
    if (imageId as usize) < IMAGE_IDS {
        Ok(imageId as usize)
    } else {
        Err(RecordError::InvalidImageId)
    }
}

/// A decoded, check-verified entry.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
struct Entry {
    kind: u8,
    imageId: u8,
    value: u32,
}

fn encode(kind: u8, imageId: u8, value: u32) -> [u8; WORD_SIZE] {
    let mut word = [0u8; WORD_SIZE];
    word[0] = kind;
    word[1] = imageId;
    word[2..6].copy_from_slice(&value.to_le_bytes());
    let check = checkOf(&word[..6]);
    word[6..8].copy_from_slice(&check.to_le_bytes());
    word
}

/// None for erased words, torn entries and anything else that isn't a
/// valid entry: those are skipped as if never written.
fn decode(word: &[u8; WORD_SIZE]) -> Option<Entry> {
    let check = u16::from_le_bytes([word[6], word[7]]);
    if check != checkOf(&word[..6]) {
        return None;
    }
    let kind = word[0];
    if ![KIND_HEADER, KIND_FLOOR, KIND_ACTIVE, KIND_FAULTS].contains(&kind) {
        return None;
    }
    Some(Entry {
        kind,
        imageId: word[1],
        value: u32::from_le_bytes([word[2], word[3], word[4], word[5]]),
    })
}

/// Fletcher-16 of the first 6 bytes, mixed with a constant so that
/// all-0x00 and all-0xFF words can never look valid.
fn checkOf(bytes: &[u8]) -> u16 {
    let (mut a, mut b) = (0u16, 0u16);
    for &byte in bytes {
        a = (a + byte as u16) % 255;
        b = (b + a) % 255;
    }
    ((b << 8) | a) ^ CHECK_MIX
}

/// What one sector holds.
struct SectorScan {
    /// Some if word 0 is a valid header: this sector can be current.
    generation: Option<u32>,
    /// First word after the last non-erased one: where the next entry goes.
    nextFree: usize,
    floors: [u32; IMAGE_IDS],
    /// Last ACTIVE entry: None = no entry, Some(None) = "no active image".
    active: Option<Option<u32>>,
    /// Last FAULTS entry.
    faults: Option<u32>,
}

/// What a whole log holds.
struct LogState {
    /// The current sector (0 or 1), its generation and next free word.
    current: Option<(usize, u32, usize)>,
    /// Highest floor seen in either sector, so a cut compaction can't lower one.
    floors: [u32; IMAGE_IDS],
    /// From the current sector only.
    active: Option<u32>,
    /// From the current sector only; 0 if none.
    faults: u32,
}

impl RecordLog {
    fn sectorAddress(&self, sector: usize) -> u32 {
        self.base + (sector * SECTOR_SIZE) as u32
    }

    fn wordAddress(&self, sector: usize, word: usize) -> u32 {
        self.sectorAddress(sector) + (word * WORD_SIZE) as u32
    }

    fn scanSector(&self, flash: &impl Flash, sector: usize) -> SectorScan {
        let mut scan = SectorScan {
            generation: None,
            nextFree: 1,
            floors: [0; IMAGE_IDS],
            active: None,
            faults: None,
        };

        for wordIndex in 0..WORDS_PER_SECTOR {
            let mut word = [0u8; WORD_SIZE];
            // A word that can't be read (ECC error from a torn write on the
            // real chip) counts as used but invalid, like any torn entry.
            let readOk = flash.read(self.wordAddress(sector, wordIndex), &mut word).is_ok();
            if readOk && word == [ERASED; WORD_SIZE] {
                continue;
            }
            if wordIndex > 0 {
                scan.nextFree = wordIndex + 1;
            }
            let Some(entry) = readOk.then(|| decode(&word)).flatten() else {
                continue; // torn or garbage
            };

            match (wordIndex, entry.kind) {
                (0, KIND_HEADER) => scan.generation = Some(entry.value),
                (0, _) | (_, KIND_HEADER) => {} // headers only count in word 0
                (_, KIND_FLOOR) => {
                    if let Some(floor) = scan.floors.get_mut(entry.imageId as usize) {
                        *floor = (*floor).max(entry.value);
                    }
                }
                (_, KIND_ACTIVE) => {
                    scan.active = Some(match entry.imageId {
                        id if (id as usize) < IMAGE_IDS => Some(id as u32),
                        _ => None,
                    });
                }
                (_, KIND_FAULTS) => scan.faults = Some(entry.value),
                _ => {}
            }
        }
        scan
    }

    fn scan(&self, flash: &impl Flash) -> Result<LogState, RecordError> {
        let sectors = [self.scanSector(flash, 0), self.scanSector(flash, 1)];

        let mut floors = [0; IMAGE_IDS];
        for sector in &sectors {
            for (floor, &seen) in floors.iter_mut().zip(&sector.floors) {
                *floor = (*floor).max(seen);
            }
        }

        // Current = the sector with a valid header and the higher generation.
        let current = match (sectors[0].generation, sectors[1].generation) {
            (Some(a), Some(b)) if b > a => Some(1),
            (Some(_), _) => Some(0),
            (None, Some(_)) => Some(1),
            (None, None) => None,
        };

        Ok(LogState {
            current: current.map(|s| (s, sectors[s].generation.unwrap(), sectors[s].nextFree)),
            floors,
            active: current.and_then(|s| sectors[s].active).flatten(),
            faults: current.and_then(|s| sectors[s].faults).unwrap_or(0),
        })
    }

    /// Add one entry to the current sector, compacting first if there's no
    /// current sector yet or it's full.
    fn append(
        &self,
        flash: &mut impl Flash,
        state: LogState,
        entry: [u8; WORD_SIZE],
    ) -> Result<(), RecordError> {
        let (sector, nextFree) = match state.current {
            Some((sector, _, nextFree)) if nextFree < WORDS_PER_SECTOR => (sector, nextFree),
            _ => self.compact(flash, &state)?,
        };
        flash.write(self.wordAddress(sector, nextFree), &entry)?;
        Ok(())
    }

    /// Copy current values into the other sector, then erase the old one.
    /// Cut-safe: the old sector stays current until the new header is written.
    /// Returns the new current sector and its next free word.
    fn compact(&self, flash: &mut impl Flash, state: &LogState) -> Result<(usize, usize), RecordError> {
        let (target, generation) = match state.current {
            Some((sector, generation, _)) => (1 - sector, generation + 1),
            None => (0, 1),
        };

        flash.erase(self.sectorAddress(target))?;

        let mut word = 1;
        for (id, &floor) in state.floors.iter().enumerate() {
            if floor > 0 {
                flash.write(self.wordAddress(target, word), &encode(KIND_FLOOR, id as u8, floor))?;
                word += 1;
            }
        }
        if let Some(id) = state.active {
            flash.write(self.wordAddress(target, word), &encode(KIND_ACTIVE, id as u8, 0))?;
            word += 1;
        }
        if state.faults > 0 {
            flash.write(self.wordAddress(target, word), &encode(KIND_FAULTS, 0, state.faults))?;
            word += 1;
        }

        // Header last: only now does the new sector become current.
        flash.write(self.wordAddress(target, 0), &encode(KIND_HEADER, 0, generation))?;

        // If this erase is cut, the old sector has a lower generation and is ignored.
        if let Some((old, _, _)) = state.current {
            flash.erase(self.sectorAddress(old))?;
        }
        Ok((target, word))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flash::MockFlash;

    /// Covers both logs: 0x24800..0x25800.
    type Mock = MockFlash<{ 4 * SECTOR_SIZE }>;

    fn newFlash() -> Mock {
        Mock::new(FLOOR_LOG.base)
    }

    /// How many entries the floor log's current sector holds.
    fn floorLogUsed(flash: &Mock) -> usize {
        FLOOR_LOG.scan(flash).unwrap().current.map_or(0, |(_, _, next)| next)
    }

    #[test]
    fn freshFlashReadsDefaults() {
        let flash = newFlash();
        assert_eq!(readFloor(&flash, 3), Ok(0));
        assert_eq!(readActive(&flash), Ok(None));
    }

    #[test]
    fn erasedAndZeroWordsAreNotEntries() {
        assert_eq!(decode(&[ERASED; WORD_SIZE]), None);
        assert_eq!(decode(&[0; WORD_SIZE]), None);
        let good = encode(KIND_FLOOR, 2, 7);
        assert!(decode(&good).is_some());
        for byte in 0..WORD_SIZE {
            let mut bad = good;
            bad[byte] ^= 0x10; // any single changed byte is caught
            assert_eq!(decode(&bad), None, "byte {byte}");
        }
    }

    #[test]
    fn floorsOnlyGoUp() {
        let mut flash = newFlash();
        raiseFloor(&mut flash, 3, 5).unwrap();
        assert_eq!(readFloor(&flash, 3), Ok(5));
        raiseFloor(&mut flash, 3, 2).unwrap(); // lower: ignored
        raiseFloor(&mut flash, 3, 5).unwrap(); // same: ignored
        assert_eq!(readFloor(&flash, 3), Ok(5));
        raiseFloor(&mut flash, 3, 9).unwrap();
        assert_eq!(readFloor(&flash, 3), Ok(9));
        assert_eq!(readFloor(&flash, 4), Ok(0)); // other images untouched
    }

    #[test]
    fn rejectsInvalidImageIds() {
        let mut flash = newFlash();
        assert_eq!(readFloor(&flash, 8), Err(RecordError::InvalidImageId));
        assert_eq!(raiseFloor(&mut flash, 8, 1), Err(RecordError::InvalidImageId));
        assert_eq!(setActive(&mut flash, Some(8)), Err(RecordError::InvalidImageId));
    }

    #[test]
    fn activeSetAndCleared() {
        let mut flash = newFlash();
        setActive(&mut flash, Some(4)).unwrap();
        assert_eq!(readActive(&flash), Ok(Some(4)));
        setActive(&mut flash, Some(6)).unwrap();
        assert_eq!(readActive(&flash), Ok(Some(6)));
        setActive(&mut flash, None).unwrap();
        assert_eq!(readActive(&flash), Ok(None));
        assert_eq!(readFloor(&flash, 4), Ok(0)); // separate log from floors
    }

    #[test]
    fn faultsSetReadAndGoDown() {
        let mut flash = newFlash();
        assert_eq!(readFaults(&flash), Ok(0));
        setFaults(&mut flash, 3).unwrap();
        setActive(&mut flash, Some(2)).unwrap();
        assert_eq!(readFaults(&flash), Ok(3));
        setFaults(&mut flash, 2).unwrap(); // unlike floors, may go down
        assert_eq!(readFaults(&flash), Ok(2));
        assert_eq!(readActive(&flash), Ok(Some(2)));
        setFaults(&mut flash, u32::MAX).unwrap();
        assert_eq!(readFaults(&flash), Ok(u32::MAX));
    }

    #[test]
    fn faultsSurviveCompaction() {
        let mut flash = newFlash();
        for step in 1..=300u32 {
            setFaults(&mut flash, step).unwrap();
        }
        setActive(&mut flash, Some(5)).unwrap();
        assert_eq!(readFaults(&flash), Ok(300));
        assert_eq!(readActive(&flash), Ok(Some(5)));
        let (_, generation, _) = ACTIVE_LOG.scan(&flash).unwrap().current.unwrap();
        assert!(generation > 1, "log never compacted");
    }

    #[test]
    fn tornEntryIsSkipped() {
        let mut flash = newFlash();
        raiseFloor(&mut flash, 1, 3).unwrap();
        // Garbage where the next entry would go, as if a write was torn.
        let next = floorLogUsed(&flash);
        flash.write(FLOOR_LOG.wordAddress(0, next), &[0x46, 1, 0xFF, 0xFF, 0xFF, 0x7F, 0, 0]).unwrap();
        assert_eq!(readFloor(&flash, 1), Ok(3)); // garbage ignored
        raiseFloor(&mut flash, 1, 4).unwrap(); // goes after the garbage
        assert_eq!(readFloor(&flash, 1), Ok(4));
    }

    #[test]
    fn compactionKeepsEveryValue() {
        let mut flash = newFlash();
        let mut expected = [0u32; IMAGE_IDS];
        // 400 raises: fills and compacts the floor log several times.
        for step in 1..=400u32 {
            let id = (step % 8) as usize;
            expected[id] = step;
            raiseFloor(&mut flash, id as u32, step).unwrap();
            setActive(&mut flash, Some(step % 8)).unwrap();
        }
        for id in 0..IMAGE_IDS {
            assert_eq!(readFloor(&flash, id as u32), Ok(expected[id]));
        }
        assert_eq!(readActive(&flash), Ok(Some(400 % 8)));
        let (_, generation, _) = FLOOR_LOG.scan(&flash).unwrap().current.unwrap();
        assert!(generation > 1, "log never compacted");
    }

    /// Cut the power at every erase/write of `change`, starting from `setup`.
    /// After each cut, `check` must accept the state, and the log must still
    /// accept a new value afterwards. Returns how many cut points there were.
    fn sweep(
        setup: impl Fn(&mut Mock),
        change: impl Fn(&mut Mock) -> Result<(), RecordError>,
        check: impl Fn(&Mock),
    ) -> usize {
        for n in 0.. {
            let mut flash = newFlash();
            setup(&mut flash);
            flash.powerCutAfter(n);
            let finished = change(&mut flash).is_ok();
            flash.powerOn();
            check(&flash);
            if finished {
                return n;
            }
        }
        unreachable!()
    }

    /// Fill the floor log's current sector so the next raise must compact.
    fn fillFloorLog(flash: &mut Mock) {
        for id in 0..IMAGE_IDS as u32 {
            raiseFloor(flash, id, 10 + id).unwrap();
        }
        let mut version = 100;
        while floorLogUsed(flash) < WORDS_PER_SECTOR {
            raiseFloor(flash, 0, version).unwrap();
            version += 1;
        }
    }

    #[test]
    fn powerCutDuringRaiseNeverLowersAFloor() {
        let cuts = sweep(
            |flash| raiseFloor(flash, 2, 5).unwrap(),
            |flash| raiseFloor(flash, 2, 6),
            |flash| {
                let floor = readFloor(flash, 2).unwrap();
                assert!(floor == 5 || floor == 6, "floor became {floor}");
            },
        );
        assert_eq!(cuts, 1); // a plain raise is a single write
    }

    #[test]
    fn powerCutDuringCompactionNeverLowersAFloor() {
        let cuts = sweep(
            fillFloorLog,
            |flash| raiseFloor(flash, 3, 500),
            |flash| {
                // Every floor keeps its value; image 3 is old or new.
                let floor3 = readFloor(flash, 3).unwrap();
                assert!(floor3 == 13 || floor3 == 500, "floor 3 became {floor3}");
                for id in [1u32, 2, 4, 5, 6, 7] {
                    assert_eq!(readFloor(flash, id), Ok(10 + id), "floor {id} changed");
                }
                assert!(readFloor(flash, 0).unwrap() >= 100, "floor 0 went down");

                // And the log still works afterwards.
                let mut flash = flash.clone();
                raiseFloor(&mut flash, 7, 600).unwrap();
                assert_eq!(readFloor(&flash, 7), Ok(600));
            },
        );
        assert!(cuts >= 10, "compaction should have many steps, saw {cuts}");
    }

    #[test]
    fn powerCutDuringActiveChange() {
        sweep(
            |flash| setActive(flash, Some(1)).unwrap(),
            |flash| setActive(flash, Some(2)),
            |flash| {
                let active = readActive(flash).unwrap();
                assert!(active == Some(1) || active == Some(2), "active became {active:?}");
            },
        );
    }

    #[test]
    fn powerCutDuringFaultChangeKeepsOldOrNew() {
        sweep(
            |flash| {
                setActive(flash, Some(1)).unwrap();
                setFaults(flash, 7).unwrap();
            },
            |flash| setFaults(flash, 8),
            |flash| {
                let faults = readFaults(flash).unwrap();
                assert!(faults == 7 || faults == 8, "faults became {faults}");
                assert_eq!(readActive(flash), Ok(Some(1)));
            },
        );
    }
}
