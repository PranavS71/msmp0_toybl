# toybl: a secure bootloader for the MSPM0L2228

toybl is a secure bootloader I wrote in Rust for the TI **MSPM0L2228** (Arm Cortex-M0+), running on the LP-MSPM0L2228 LaunchPad. Its job is simple to state: accept firmware images from a PC over UART, store up to eight of them in flash, and run one, but **only** if the image is genuine, unmodified, not an old version, and kept away from everything it shouldn't touch.

I built it as practice for the eCTF "toy bootloader" task. It is written `no_std`, directly on the chip's registers (no HAL), and nothing in the project uses a heap: no `Vec`, `Box` or `String`, not even in the PC tool.

**What it does:**
- Verifies every image with an **Ed25519 signature** and decrypts it with **Ascon-AEAD128**.
- **Atomic updates:** a power cut during an update never destroys the last good image.
- **Rollback protection:** per-image `u32` versions that can only go up.
- **Isolation:** images run unprivileged, fenced in by the MPU.
- **Resets:**
  - Pressing reset while an image runs restarts that image at its entry point.
  - A button combination returns to bootloader mode.
  - A freshly flashed board starts in bootloader mode.
- **Glitch hardening:** several layers of defence against voltage glitching.

---

## Project layout

The project is a Cargo workspace. All the security decisions live in three small `no_std` library crates, which I can test on my PC. The `bootloader` crate only connects them to the hardware.

```text
toybl/
├── toybl-format/        shared formats (used by the board and the PC tool)
│   ├── header.rs        image header layout and parser
│   └── protocol.rs      UART frame format, commands, statuses, CRC-16
├── toybl-verify/        image verification
│   ├── lib.rs           verifyImage: signature, version, decryption
│   ├── harden.rs        double verification, flow counter, seal
│   ├── secure.rs        glitch-resistant booleans
│   └── infective.rs     branch-free computation of the jump address
├── toybl-core/          storage and decision logic
│   ├── flash.rs         Flash trait (+ a mock flash for tests)
│   ├── slots.rs         the 9 image slots and their markers
│   ├── records.rs       append-only logs: version floors, active image, fault count
│   ├── install.rs       atomic install and repair
│   ├── boot.rs          what to do at reset
│   ├── commands.rs      handles Ping / List / Upload / Run
│   └── faults.rs        fault counter and penalty delay
├── bootloader/          the firmware itself
│   ├── main.rs          startup, boot path, command loop, fault handlers
│   ├── launch.rs        MPU setup and the unprivileged jump into an image
│   ├── board.rs         LED, recovery button, reset cause, TRNG, brown-out
│   ├── uart.rs          UART0 driver with timeouts
│   ├── flashDriver.rs   flash erase/program driver for the storage area
│   ├── mmio.rs          volatile register access, power-up, pin mux
│   ├── memory.x         linker memory map
│   └── flash.sh         build and program the board with OpenOCD
├── host-tool/           the PC side
│   ├── main.rs          command-line entry: keygen, sign, ping, list, upload, run
│   ├── sign.rs          builds, encrypts and signs an image, then self-checks it
│   ├── link.rs          sends frames and reads CRC-checked replies
│   └── commands.rs      the four UART commands
└── images/              example images in Thumb assembly
    ├── blink.S          blinks LED3
    ├── hello.S          prints a message over UART
    ├── escape.S         tries to read flash (must be stopped by the MPU)
    └── build.sh         assembles, signs and encrypts the examples
```

---

## The image format

Every image is exactly **1136 bytes**. A fixed size means there are no length fields for an attacker to play with.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | Magic `"TYBL"` |
| 4 | 2 | Format version |
| 6 | 2 | Entry offset (even, inside the code) |
| 8 | 4 | Image ID (0–7) |
| 12 | 4 | Version |
| 16 | 16 | Random nonce |
| 32 | 1024 | Encrypted code |
| 1056 | 16 | Ascon authentication tag |
| 1072 | 64 | Ed25519 signature over bytes 0–1071 |

The image's code is always 1 KB of Thumb machine code, which runs from a fixed address in SRAM (`0x20206000`).

---

## Encryption and signatures

Two algorithms protect each image, and they are checked in a fixed order.

**1. Ed25519 signature (authenticity).**
- The signature covers the header, the encrypted code and the tag: bytes 0–1071.
- Only someone with the signing key can produce a valid one; the bootloader holds just the public key.
- I use `verify_strict`, which also rejects weak public keys and alternative encodings of the same signature.
- This step answers "who made this image?"

**2. Ascon-AEAD128 (confidentiality and integrity).**
- Ascon is the NIST lightweight-cryptography standard, designed for small chips like this one.
- The code is encrypted, so the firmware can't be read off the UART wire.
- The 32-byte header is passed as *associated data*: it isn't encrypted, but any change to it breaks the tag.
- This step answers "is this exactly what was encrypted, for this device?"

**Per-image keys.** Each image is decrypted with its own key, derived from a device master key. The derived key is the Ascon tag of an empty message, computed with the image's random nonce and with `"TYBL-KDF"` plus the image ID as associated data. Two images therefore never share a key, even with the same master key.

**Why the signature comes first.** The bootloader never decrypts anything the signer didn't produce. An attacker can't feed chosen ciphertexts into Ascon, which is what fault attacks on a cipher (DFA) need.

**Wiping secrets.** If any check fails, the output buffer is wiped (`zeroize`), so no partly decrypted code is left behind.

**On the PC.** The host tool encrypts and signs with the same code, then runs the bootloader's own `verifyImage` on the result before saving it. If the PC accepts an image, the board will too.

---

## What happens when the board starts

This is the path through `bootloader/src/main.rs` from reset onwards.

```text
reset
  │
  ├─ Board::init          power GPIO, LED off, button with pull-up, brown-out level
  ├─ resetCause()         power-on or warm reset? (read once: the register clears)
  ├─ recoveryButtonHeld() S2 sampled 8 times, must be pressed every time
  ├─ Trng::init           hardware random generator, used for random delays
  ├─ Uart::init           115200 baud, 8N1
  │
  ├─ bootDecision()
  │    Run an image only if ALL of these hold:
  │      • it was a warm reset (reset button / software reset)
  │      • the recovery button is not held
  │      • an image was running before the reset
  │      • that image still exists and is not below its version floor
  │    otherwise → bootloader mode
  │
  ├─ Run path:   loadForLaunch → hardened verify into image RAM → launch()
  │              (if it no longer verifies: forget it, go to bootloader mode)
  │
  └─ Bootloader mode: LED3 on, commandLoop()
        receive frame → handleCommand → send reply → (launch if Run succeeded)
```

**Bootloader mode.** The loop reads one frame at a time:
- It waits for the sync byte, then reads the 4-byte header and checks the length *before* reading the payload, then checks the CRC.
- Timeouts drop half-received frames, so the loop always resynchronises.

**Upload** (`installImage` in `toybl-core/src/install.rs`):
1. Finish any interrupted earlier install (`repair`).
2. Parse the header. Refuse it if the version isn't above the stored floor.
3. Find the spare slot.
4. Run the hardened verification under the fault counter.
5. Write the image into the spare slot, then a `TBLDONE!` marker after it.
6. Raise the version floor.
7. Mark the old copy `TBLOLD!!`.

A power cut between any two steps leaves either the old image or the new one complete. The next install's `repair` step finishes the job.

**Run** (`handleCommand`):
1. Find the newest copy of the requested image.
2. Read it from flash and verify it again, because flash may have changed since the upload.
3. Check that the signed header names the image that was asked for.
4. Record it as the active image, so a reset comes back to it.
5. Reply `Ok`, then launch.

**Launch** (`bootloader/src/launch.rs`):
1. Compute the entry address from the verification seal (see glitch hardening).
2. Wipe the image's stack.
3. Program the MPU:

   | Region | Address | Size | The image may... |
   |---|---|---|---|
   | Code | `0x20206000` | 1 KB | read, execute |
   | Stack | `0x20207000` | 4 KB | read, write (no execute) |
   | GPIOA + GPIOB | `0x400A0000` | 16 KB | read, write (no execute) |
   | UART0 | `0x40108000` | 8 KB | read, write (no execute) |

4. Build a fake exception frame on the image's stack, with the entry address as the return PC.
5. Execute `svc`. The `SVCall` handler sets `CONTROL.nPRIV` (unprivileged), clears registers r4–r11, and *returns from the exception* onto the image's stack. The CPU pops the frame and starts the image, already unprivileged.

From its first instruction, the image can't see the bootloader, the keys, the other images, the flash controller or the system registers. If it tries, it faults. The `HardFault` handler then wipes image RAM, forgets the active image and resets into bootloader mode.

---

## Storage

Images and state are kept in flash bank 1, separate from the bootloader in bank 0.

| Area | Address | What it holds |
|---|---|---|
| Slots | `0x20000`–`0x247FF` | 9 slots × 2 KB: up to 8 images plus one spare, so an update never overwrites anything |
| Floor log | `0x24800`–`0x24FFF` | The lowest version allowed for each image (rollback protection) |
| Active log | `0x25000`–`0x257FF` | Which image is running, and the fault count |

**How the logs work** (`records.rs`):
- They are append-only. Each entry is one 8-byte flash word: a kind, an image ID, a 32-bit value and a 16-bit check.
- When a sector fills, the current state is copied into the other sector under a higher generation number, and only then is the old sector erased.
- Torn or half-written entries fail their check and are ignored, so the logs always hold the last complete state.
- Version floors only ever go up.

---

## Glitch hardening

A voltage glitch can make the CPU skip or corrupt a single instruction, for example the branch that says "signature bad, refuse". These are the measures I took against that:

1. **Double verification.** The full check (signature, version, decryption, tag) runs twice, and each run waits a random delay from the hardware TRNG first. One glitch can corrupt at most one run, and the random timing makes it hard to hit the same instruction twice.
2. **Cross-checking.** Both runs must agree on the result, the parsed header and every decrypted byte. Any disagreement is treated as an attack (`FaultDetected`).
3. **Flow counter.** Each stage of the verification adds its own random-looking constant to a counter. The final total proves that every stage ran exactly once. Skipping or repeating a stage gives the wrong total.
4. **Secure booleans.** Instead of 0/1, "true" and "false" are 32-bit patterns that differ in every bit. A single flipped bit, or a register cleared to zero, can't turn false into true.
5. **Branch-free result mixing.** The "both decryptions match" result is added into the counter arithmetically, with no `if` for a glitch to skip.
6. **Infective jump.** The counter's final value (the *seal*) is used to compute the image's entry address, with arithmetic only. A correct seal gives the real entry point. A wrong one adds 2 GB to the address, which lands outside every MPU region, so the first instruction fetch faults instead of running anything.
7. **Independent re-check.** `launch` also checks the entry offset with a normal `if`, on a separate copy. Getting past both this and the infective jump takes two precise glitches in the same boot.
8. **Fault counter with penalties.** A +1 is written to flash *before* each verification and removed only after a clean attempt, so cutting the power right after a glitch still counts it. After two free faults, each detected fault costs a delay: 1 second, doubling up to 10 minutes. If the counter can't be read or written, the bootloader refuses to verify at all. Bad signatures are not counted, so random junk on the UART can't lock the board.
9. **Brown-out detection.** The supply threshold is raised to its highest level, so a slow under-volt resets the chip instead of letting it run out of spec.
10. **Fail-safe handlers.** Every fault, NMI and panic wipes image RAM and resets, and never prints why. The panic handler ignores its message, so the binary contains no source paths or error strings.
11. **Checked compiler output.** I read the release assembly to confirm the optimiser kept both verification runs, the seal comparison and the branch-free jump.

---

## UART protocol

Every message is a frame: `[0xA5] [kind] [length, u16 LE] [payload] [CRC-16, LE]`, sent at 115200 baud, 8N1.

| Command | Kind | Payload | Reply |
|---|---|---|---|
| Ping | `P` | none | `"TYBL"` + format version |
| List | `L` | none | version of each of the 8 images, or empty |
| Upload | `U` | one 1136-byte image | status |
| Run | `R` | 1 byte: image ID | status, then the image starts |

| Status | Meaning |
|---|---|
| `K` | Ok |
| `F` | Bad frame (sync, unknown command, CRC) |
| `N` | Wrong length for the command |
| `M` | Header doesn't parse |
| `O` | Version not above the floor |
| `R` | Rejected (any failure once verification starts) |
| `W` | Flash operation failed |
| `S` | No free slot |
| `E` | No such image |

Once verification has started, every failure gives the same `R`, so the PC learns nothing about which check failed.

---

## Using it

You get a LaunchPad that already has toybl flashed on it, plus signed images (`.tbl` files). Your PC is treated as an **untrusted host**: it can upload and run the images it was given, but it can't create new ones or change them. Only the image signer holds the keys.

**Requirements:**
- Linux with Rust installed.
- The LaunchPad connected over USB. Its UART usually shows up as `/dev/ttyACM0`.

**Build the host tool:**

```sh
cargo build --release -p host-tool
H=./target/release/host-tool
```

**Commands:**

```sh
$H ping   /dev/ttyACM0              # is the bootloader there?
$H list   /dev/ttyACM0              # which images are installed, and their versions
$H upload /dev/ttyACM0 hello.tbl    # install or update an image
$H run    /dev/ttyACM0 1            # start image 1
```

**Example images:**

| Image | ID | What you should see |
|---|---|---|
| `blink.tbl` | 0 | LED3 blinks (jumper J2 fitted) |
| `hello.tbl` | 1 | `hello from a toybl image` printed on the UART about once a second |
| `escape.tbl` | 2 | Tries to read the bootloader's flash. The MPU stops it, and the board drops back to bootloader mode |

**Board buttons:**

| Action | Result |
|---|---|
| S3 (reset) while an image runs | The image is verified again and restarts at its entry point |
| Hold S2, press and release S3 | Back to bootloader mode |

While an image runs, the bootloader doesn't answer on the UART. Use S2 + S3 to get back to it.

**Things to try, and the reply to expect:**

| Try this | Board replies |
|---|---|
| Upload a newer version of an image | `Ok` |
| Upload an older version, or the same version again | `OldVersion` |
| Change any byte of a `.tbl` file, then upload it | `Rejected` (or `BadFormat` / `OldVersion` if you changed the header) |
| Upload a file that isn't exactly 1136 bytes | Refused by the host tool before sending |
| Run an image ID that isn't installed | `NoImage` |
| Pull the USB cable during an upload | The previous version is still installed afterwards |

---

## Status

Everything above is implemented and tested on the LaunchPad:
- upload, list and run
- restart on reset, recovery with the buttons, and bootloader mode after flashing
- the MPU stopping the escape image
- 37 timed power cuts during updates without ever losing an image
- old, replayed and tampered images refused
- the glitch defences active without getting in the way of normal use

Still to do:
- a voltage-glitch campaign against the board with a ChipWhisperer Husky
- permanently disabling the debug port and the ROM bootloader in the chip's NONMAIN configuration, kept for last because it can't be undone
