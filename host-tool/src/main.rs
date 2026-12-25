#![allow(non_snake_case)]
mod commands;
#[cfg(test)]
mod fakeBoard;
mod link;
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

/// Must match the bootloader's UART setup (uart.rs).
const BAUD_RATE: u32 = 115_200;
/// An upload makes the board check the signature twice and write flash:
/// give it time before deciding it's not answering.
const REPLY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

const USAGE: &str = "usage:
  host-tool keygen
  host-tool sign ...
  host-tool ping   <port>
  host-tool list   <port>
  host-tool upload <port> <image.img>
  host-tool run    <port> <imageId>";

fn openPort(path: &str) -> Box<dyn serialport::SerialPort> {
    serialport::new(path, BAUD_RATE)
        .timeout(REPLY_TIMEOUT)
        .open()
        .unwrap_or_else(|error| fail(&format!("can't open {path}: {error}")))
}

fn fail(message: &str) -> ! {
    eprintln!("error: {message}");
    std::process::exit(1)
}

/// Read a signed image file: exactly IMAGE_SIZE bytes, no Vec.
fn readImageFile(path: &str) -> [u8; toybl_format::IMAGE_SIZE] {
    use std::io::Read;
    let mut file = std::fs::File::open(path).unwrap_or_else(|error| fail(&format!("{path}: {error}")));
    let mut image = [0u8; toybl_format::IMAGE_SIZE];
    file.read_exact(&mut image)
        .unwrap_or_else(|_| fail(&format!("{path}: shorter than {} bytes", toybl_format::IMAGE_SIZE)));
    let mut extra = [0u8; 1];
    if file.read(&mut extra).unwrap_or(0) != 0 {
        fail(&format!("{path}: longer than {} bytes", toybl_format::IMAGE_SIZE));
    }
    image
}

/// ping / list / upload / run: open the port, do the command, print the answer.
fn talk(command: &str) {
    let mut args = std::env::args().skip(2);
    let portPath = args.next().unwrap_or_else(|| fail(USAGE));
    let extra = args.next();
    if args.next().is_some() {
        fail(USAGE);
    }
    let mut port = openPort(&portPath);

    match (command, extra.as_deref()) {
        ("ping", None) => match commands::ping(&mut port) {
            Ok(version) => println!("bootloader answered, format version {version}"),
            Err(error) => fail(&format!("{error:?}")),
        },
        ("list", None) => match commands::list(&mut port) {
            Ok(versions) => {
                for (imageId, version) in versions.iter().enumerate() {
                    match version {
                        Some(version) => println!("image {imageId}: version {version}"),
                        None => println!("image {imageId}: empty"),
                    }
                }
            }
            Err(error) => fail(&format!("{error:?}")),
        },
        ("upload", Some(path)) => match commands::upload(&mut port, &readImageFile(path)) {
            Ok(status) => println!("board says: {status:?}"),
            Err(error) => fail(&format!("{error:?}")),
        },
        ("run", Some(id)) => {
            let imageId: u8 = id.parse().unwrap_or_else(|_| fail("imageId must be 0-7"));
            match commands::run(&mut port, imageId) {
                Ok(status) => println!("board says: {status:?}"),
                Err(error) => fail(&format!("{error:?}")),
            }
        }
        _ => fail(USAGE),
    }
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("keygen") => keygen(),
        Some("sign") => sign::run(),
        Some(command @ ("ping" | "list" | "upload" | "run")) => talk(command),
        _ => fail(USAGE),
    }
}
