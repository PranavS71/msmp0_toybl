# toybl

A small secure bootloader for the TI MSPM0L2228 (Cortex-M0+), written in `no_std` Rust from the registers up, with no HAL. It accepts firmware images from an untrusted PC over UART, and only ever runs code that is signed, encrypted for this device, newer than anything it has run before, and confined by the MPU. The whole design assumes the attacker has read every line of this repo and owns a voltage glitcher.

Built as practice for the eCTF "toy bootloader" task on an LP-MSPM0L2228 LaunchPad.

---

## The threat model, and what answers it

| The attacker can... | toybl's answer |
|---|---|
| Send any bytes over UART | Length checked before payload, CRC, timeouts; every parser is total (no panics) |
| Modify an image in transit | Ed25519 over all 1072 signed bytes, then an Ascon-AEAD128 tag |
| Install their own code | Only the holder of `signing.key` can produce a valid signature |
| Replay an old, signed, vulnerable image | Per-image version floors that only go up, stored in a power-cut-safe log |
| Read images off the wire | Code is encrypted with a per-image key derived from a device master key |
| Pull the power mid-update | Write-new-then-retire-old with a spare slot; repair finishes interrupted installs |
| Run a malicious (or glitched) image | Unprivileged, 4 MPU regions, no access to flash, keys or system control |
| Glitch the CPU to skip a check | Ten layers, below; the last one makes a skipped check jump into a fault |
| Read the source | Fine. Only the two key files are secret, and they never enter the repo |

## Layout

```text
toybl-format   image header, frame format, CRC-16             no_std, shared with the PC
toybl-verify   verifyImage, double-run hardening, seal,       no_std
               secure booleans, infective jump
toybl-core     flash trait + mock, slots, record logs,         no_std, all tested on the PC
               install/repair, boot decision, commands,
               fault counter
bootloader     registers: UART0, FLASHCTL, TRNG, GPIO, MPU;    the firmware
               launch; main loop; build.rs bakes in the keys
host-tool      keygen, sign, ping, list, upload, run           PC side, still no Vec/Box/String
images         blink.S, hello.S, escape.S + build.sh            test images in Thumb assembly
```

The split is deliberate. Everything that makes a security decision lives in the three library crates and runs against `MockFlash`, which can cut the power after any number of operations. The `bootloader` crate is only the hardware plumbing around them. The board crates are `#![no_std]`, and nothing in the repo allocates.

## Image format

One image is always 1136 bytes: no variable lengths to get wrong.

```text
 0  magic "TYBL"        4    ┐
 4  format version      2    │
 6  entry offset        2    │ header (associated data for Ascon)
 8  image id 0..7       4    │
12  version u32         4    │
16  nonce              16    ┘
32  code             1024    Ascon-AEAD128 ciphertext
1056 tag               16
1072 signature         64    Ed25519 over bytes 0..1072
```

- **Signature first, decryption second.** Ascon never sees a ciphertext the signer didn't produce, which closes off differential fault analysis on the cipher.
- **Per-image keys.** imageKey = Ascon tag of an empty message under the master key, with the image's nonce and `"TYBL-KDF" ‖ imageId` as associated data.
- **The full 1 KB is authenticated,** so there is no unchecked padding that could hold executable bytes.

## Storage: surviving a power cut

Bank 1 of flash, `0x20000`–`0x257FF`:

```text
0x20000  slot 0 │ slot 1 │ ... │ slot 8      9 × 2 KB: 8 images + 1 always-spare
0x24800  floor log   (2 sectors)             per-image version floors
0x25000  active log  (2 sectors)             running image id, fault count
```

**An install never overwrites anything:**
1. Write the new image into the spare slot.
2. Write a `TBLDONE!` marker after it.
3. Raise the floor.
4. Write `TBLOLD!!` into the old copy.

If the power is cut at any point, the old copy, the new copy or both are still complete. `repair()` finishes a half-done install (floor first) before the next one starts.

**The logs are append-only records,** each with its own check value. When a sector fills, the live state is compacted into the other sector under a higher generation number. Then the old sector is erased.

**Torn writes.** These are read through the uncorrected flash alias (`0x00400000 + address`), so a torn word reads as garbage instead of raising an ECC NMI.

**Proven on the board:** 37 power cuts were timed across mid-erase, post-erase and mid-write. No image was ever lost, versions only rose, torn slots were reused, and the newest image booted afterwards.

## Boot and launch

| At reset | Result |
|---|---|
| Power-on, or any reset cause not explicitly recognised | Bootloader mode |
| S2 held while S3 is pressed | Bootloader mode |
| No active image, or it no longer verifies | Bootloader mode, and the record is cleared |
| Warm reset while an image was running | Re-verify and restart it at its entry point |

**Launching an image:**
1. Decrypt into `0x20206000`.
2. Wipe the image's stack.
3. Program the MPU:

   | Region | Base | Size | Image access |
   |---|---|---|---|
   | code | `0x20206000` | 1 KB | read + execute |
   | stack | `0x20207000` | 4 KB | read/write, execute-never |
   | GPIOA+B | `0x400A0000` | 16 KB | read/write, execute-never |
   | UART0 | `0x40108000` | 8 KB | read/write, execute-never |

   PRIVDEFENA is set, so the bootloader keeps the full memory map.
4. Write a fake exception frame onto the image stack.
5. Execute `svc`. The handler sets `CONTROL.nPRIV`, zeroes r4–r11 and exception-returns to thread mode on PSP. The CPU pops the frame and lands on the entry point, already unprivileged.

An image that calls `svc` itself gets a reset. An image that touches anything outside its regions faults, which wipes image RAM, forgets the image and drops back to bootloader mode.

## Glitch hardening

| Layer | Mechanism |
|---|---|
| 1 | The whole verification runs **twice**, each run after a **TRNG-random delay** |
| 2 | The two runs must agree on the result, the header and every decrypted byte |
| 3 | A **flow counter** adds an odd-looking constant per stage; skipping or repeating any stage changes the total |
| 4 | **Secure booleans**: true is `0x3CA5965A`, false is its complement; anything else is false |
| 5 | The "codes agree" result is mixed into the flow total **without a branch** |
| 6 | The flow total is the **seal**. The jump address is computed from it with arithmetic only; a wrong seal adds 2 GB, outside every MPU region, so the first fetch faults |
| 7 | `launch` re-checks the entry offset with an explicit `if` on a separate copy. Defeating layers 6 and 7 together needs two glitches in one boot |
| 8 | **Pessimistic fault counter**: +1 is written to flash *before* verifying and removed only after a clean attempt. After 2 free faults, each one costs 1 s, doubling to a 10-minute cap. A counter that can't be read or written refuses to verify |
| 9 | **Brown-out threshold** raised to level 3, so slow under-volting resets the chip |
| 10 | The release build's assembly was checked: both verification calls, the seal compare and the branch-free jump all survive LTO |

Bad signatures are **not** counted as faults. A bad signature means the chip did its job, and counting it would let anyone lock the board up by sending junk. Only a disagreement between the two runs counts, and an honest image can never cause one.

## Using it

**Prerequisites:**
- `rustup target add thumbv6m-none-eabi`
- OpenOCD with `board/ti/mspm0-launchpad.cfg`
- `arm-none-eabi-binutils`

```sh
mkdir -m 700 ~/.toybl-keys
cargo run -p host-tool -- keygen          # once; refuses if keys already exist
cd bootloader && ./flash.sh && cd ..      # build + flash; starts in bootloader mode
./images/build.sh                         # blink=0, hello=1, escape=2 at version 1

H="cargo run -q -p host-tool --"
$H ping   /dev/ttyACM0
$H upload /dev/ttyACM0 images/build/hello.tbl
$H list   /dev/ttyACM0
$H run    /dev/ttyACM0 1                  # "hello from a toybl image" on the UART
```

**Signing your own code** (at most 1024 bytes, linked at `0x20206000`):

```sh
$H sign code.bin <imageId> <version> <entryOffset> out.tbl
```

**`flash.sh` options:** `./flash.sh --wipe-images` also erases every slot and record.

**Protocol:** `A5 | kind | len u16 | payload | crc16`, at 115200 8N1.
- Commands: `P` ping, `L` list, `U` upload, `R` run.
- Once verification has started, every failure is reported as the single status `R`, so the host learns nothing about which check failed.

## Things the hardware taught me

- **SRAM starts at `0x20200000`, not `0x20000000`.** The usual Cortex-M assumption puts the stack in unmapped memory. The real map came from TI's SDK headers.
- **You can't drop privilege in thread mode from protected code.** The first launch wrote `CONTROL.nPRIV` and branched. It hard-faulted with PC on the `isb` right after the `msr`: the next fetch from bootloader flash was already unprivileged, and the MPU blocked it. That led to the SVC + exception-return launch.
- **The silkscreen beats the README.** On this board, S1 (PA18) held at reset enters TI's ROM BSL (PC around `0x0100233A` in the debugger), S2 is PB8 and S3 is NRST. Recovery became "hold S2, tap S3".
- **A debugger reset is a warm reset.** OpenOCD resets through SYSRESETREQ, which the bootloader reads as "restart the running image", so a fresh flash wasn't landing in bootloader mode. `flash.sh` now clears the active-image log on every flash.
- **`RSTCAUSE` clears when read.** It's read once at boot, and any cause not explicitly recognised is treated as power-on, the safe choice.
- **Each flash command needs its own unprotect.** `CMDWEPROTA`/`B` re-arm after every command, so the driver clears exactly the target sector each time. It also refuses to program words that aren't erased.
- **Stale UART bytes break the first command.** The host clears the port's input buffer on open, and the board drains the line before replying to a bad frame.
- **Brown-out levels 1–3 raise an NMI, not a reset.** The NMI handler performs the reset.
- **The panic handler never touches `PanicInfo`,** so LTO strips every file path and message from the binary. That was confirmed with `strings` on the flashed image.

## Status

**Done and verified on hardware:**
- upload, list and run
- restart on reset, and recovery with S2 + S3
- bootloader mode after flashing
- MPU escape blocked
- atomic updates under power cuts
- rollback, replay and tampered images refused
- glitch layers active without disturbing normal use

**Host tests:** `cargo test --workspace` runs about 100 tests:
- every byte of an image changed one at a time
- simulated glitches in either verification run
- power-cut sweeps over every install, log and compaction step
- the fault-counter policy
- every single-bit flip of the seal leaving the code area

**Left:**
1. A voltage-glitch campaign with a ChipWhisperer Husky.
2. Fresh keys, then `cargo clean` (`target/` holds the generated key constants).
3. Lock NONMAIN to disable SWD and the BSL. This is irreversible, which is why it's last.

## Keys

Create `~/.toybl-keys` with mode 700, then `host-tool keygen` writes `signing.key` and `ascon-master.key` into it (mode 600). `bootloader/build.rs` reads them at build time and generates the key constants into `target/`. The only keys in this repo are `TEST_ONLY` constants for unit tests, behind a feature the bootloader never enables.
