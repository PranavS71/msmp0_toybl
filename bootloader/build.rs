//! Reads keys from ~/.toybl-keys and writes PUBLIC_KEY (derived from
//! signing.key) and MASTER_KEY into OUT_DIR/keys.rs, so keys never enter git.
//! The signing key never leaves this script, and no key byte is ever printed.
//! target/ holds the master key: run `cargo clean` after the final flash.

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
