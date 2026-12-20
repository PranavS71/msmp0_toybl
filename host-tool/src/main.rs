#![allow(non_snake_case)]
mod sign;

use ed25519_dalek::SigningKey;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

fn keyDir() -> PathBuf {
    // Rust doesn't understand "~", so build the path from $HOME
    let home = std::env::var("HOME").expect("HOME not set");
    PathBuf::from(home).join(".toybl-keys")
}

fn writeNewSecret(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true) // fails if the file exists: never overwrite a key
        .mode(0o600) // only you can read it
        .open(path)?;
    file.write_all(bytes)
}

fn keygen() {
    // 1. Fill a [u8; 32] seed with getrandom::fill and make a SigningKey
    // 2. Fill a [u8; 16] Ascon master key
    // 3. Save both with writeNewSecret: signing.key and ascon-master.key
    // 4. Print the public key, from signingKey.verifying_key().to_bytes()
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("failed to get random bytes");

    let mut amkey = [0u8; 16];
    getrandom::fill(&mut amkey).expect("failed to get random bytes");

    writeNewSecret(&keyDir().join("signing.key"), &seed).expect("failed to write signing.key");
    writeNewSecret(&keyDir().join("ascon-master.key"), &amkey)
        .expect("failed to write ascon-master.key");
    let signingKey = SigningKey::from_bytes(&seed);
    let publicKey = signingKey.verifying_key().to_bytes();

    // Both are saved now, so wipe our copies from memory.
    // signingKey wipes itself when it goes out of scope.
    seed.zeroize();
    amkey.zeroize();

    print!("pub const PUBLIC_KEY: [u8; 32] = [");
    for byte in publicKey {
        print!("{:#04x}, ", byte);
    }
    println!("];");
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("keygen") => keygen(),
        Some("sign") => sign::run(),
        _ => eprintln!("usage: host-tool keygen"),
    }
}
