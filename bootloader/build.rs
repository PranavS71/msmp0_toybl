//! Runs on the PC before the bootloader is compiled. Reads the keys from
//! ~/.toybl-keys (outside the repo) and writes them into OUT_DIR/keys.rs,
//! which main.rs includes. So the keys are never in source code or git.
//!
//! What ends up on the chip:
//!   PUBLIC_KEY  derived here from signing.key; only the public half
//!   MASTER_KEY  the Ascon master key; secret, protected on the chip by the
//!               MPU (images can't read bank 0) and, on the last day, by the
//!               NONMAIN debug lock
//!
//! The signing key itself never leaves this script.
//!
//! Note: OUT_DIR is under target/, and the built ELF holds the master key
//! anyway. target/ is gitignored; run `cargo clean` after the final flash.
//! Nothing here ever prints a key byte, including in error messages.

#![allow(non_snake_case)]

use ed25519_dalek::SigningKey;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

/// Read a key file that must be exactly N bytes, without a Vec.
fn readKey<const N: usize>(path: &Path) -> [u8; N] {
    let mut file = File::open(path).unwrap_or_else(|_| {
        panic!("can't open {}: run `host-tool keygen` first", path.display())
    });
    let mut key = [0u8; N];
    file.read_exact(&mut key)
        .unwrap_or_else(|_| panic!("{} is shorter than {N} bytes", path.display()));
    let mut extra = [0u8; 1];
    if file.read(&mut extra).map(|n| n != 0).unwrap_or(true) {
        key.zeroize();
        panic!("{} is longer than {N} bytes", path.display());
    }
    key
}

fn writeArray(out: &mut impl Write, name: &str, bytes: &[u8]) {
    write!(out, "pub const {name}: [u8; {}] = [", bytes.len()).unwrap();
    for byte in bytes {
        write!(out, "{byte:#04x}, ").unwrap();
    }
    writeln!(out, "];").unwrap();
}

fn main() {
    let home = std::env::var("HOME").expect("HOME not set");
    let keyDir = PathBuf::from(home).join(".toybl-keys");
    let signingPath = keyDir.join("signing.key");
    let masterPath = keyDir.join("ascon-master.key");

    // Rebuild when a key changes, and when memory.x changes.
    println!("cargo:rerun-if-changed={}", signingPath.display());
    println!("cargo:rerun-if-changed={}", masterPath.display());
    println!("cargo:rerun-if-changed=memory.x");

    // cortex-m-rt's link.x looks for memory.x in the linker search path.
    let outDir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    std::fs::copy("memory.x", outDir.join("memory.x")).expect("copy memory.x");
    println!("cargo:rustc-link-search={}", outDir.display());

    let mut seed: [u8; 32] = readKey(&signingPath);
    let publicKey = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    seed.zeroize();
    let mut masterKey: [u8; 16] = readKey(&masterPath);

    let mut out = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600) // only you can read it, same as the key files
        .open(outDir.join("keys.rs"))
        .expect("can't write keys.rs");
    writeArray(&mut out, "PUBLIC_KEY", &publicKey);
    writeArray(&mut out, "MASTER_KEY", &masterKey);
    masterKey.zeroize();
}
