#![allow(non_snake_case)]
mod commands;
mod link;
mod sign;

use ed25519_dalek::SigningKey;
use std::fs::{DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

/// Print an error and exit.
macro_rules! fail {
    ($($message:tt)*) => {{
        eprintln!("error: {}", format_args!($($message)*));
        std::process::exit(1)
    }};
}

fn keyDir() -> PathBuf {
    // "~" isn't expanded, so build the path from $HOME.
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
    // Check both first, so a failure can't leave a mismatched pair.
    for name in ["signing.key", "ascon-master.key"] {
        if keyDir().join(name).exists() {
            fail!("{} already exists; refusing to overwrite keys", keyDir().join(name).display());
        }
    }
    if !keyDir().exists() {
        DirBuilder::new()
            .mode(0o700) // only you can enter it
            .create(keyDir())
            .unwrap_or_else(|error| fail!("can't create {}: {error}", keyDir().display()));
    }
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("failed to get random bytes");

    let mut masterKey = [0u8; 16];
    getrandom::fill(&mut masterKey).expect("failed to get random bytes");

    writeNewSecret(&keyDir().join("signing.key"), &seed).expect("failed to write signing.key");
    writeNewSecret(&keyDir().join("ascon-master.key"), &masterKey)
        .expect("failed to write ascon-master.key");
    let signingKey = SigningKey::from_bytes(&seed);
    let publicKey = signingKey.verifying_key().to_bytes();

    // Wipe our copies; signingKey wipes itself on drop. Only the public key is printed.
    seed.zeroize();
    masterKey.zeroize();

    print!("pub const PUBLIC_KEY: [u8; 32] = [");
    for byte in publicKey {
        print!("{:#04x}, ", byte);
    }
    println!("];");
}

/// Must match the bootloader's UART setup (uart.rs).
const BAUD_RATE: u32 = 115_200;
/// An upload verifies twice and writes flash, so allow plenty of time.
const REPLY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

const USAGE: &str = "usage:
  host-tool keygen
  host-tool sign ...
  host-tool ping   <port>
  host-tool list   <port>
  host-tool upload <port> <image.img>
  host-tool run    <port> <imageId>";

/// open_native gives the concrete port type, so no Box<dyn SerialPort>.
fn openPort(path: &str) -> serialport::TTYPort {
    let port = serialport::new(path, BAUD_RATE)
        .timeout(REPLY_TIMEOUT)
        .open_native()
        .unwrap_or_else(|error| fail!("can't open {path}: {error}"));
    // Drop bytes the OS buffered earlier (e.g. an image's output), or they'd
    // be read as the reply.
    serialport::SerialPort::clear(&port, serialport::ClearBuffer::Input)
        .unwrap_or_else(|error| fail!("can't clear {path}: {error}"));
    port
}

/// Read a signed image file: exactly IMAGE_SIZE bytes, no Vec.
fn readImageFile(path: &str) -> [u8; toybl_format::IMAGE_SIZE] {
    use std::io::Read;
    let mut file = std::fs::File::open(path).unwrap_or_else(|error| fail!("{path}: {error}"));
    let mut image = [0u8; toybl_format::IMAGE_SIZE];
    file.read_exact(&mut image)
        .unwrap_or_else(|_| fail!("{path}: shorter than {} bytes", toybl_format::IMAGE_SIZE));
    let mut extra = [0u8; 1];
    if file.read(&mut extra).unwrap_or(0) != 0 {
        fail!("{path}: longer than {} bytes", toybl_format::IMAGE_SIZE);
    }
    image
}

/// ping / list / upload / run: open the port, do the command, print the answer.
fn talk(command: &str) {
    let mut args = std::env::args().skip(2);
    let portPath = args.next().unwrap_or_else(|| fail!("{USAGE}"));
    let extra = args.next();
    if args.next().is_some() {
        fail!("{USAGE}");
    }
    let mut port = openPort(&portPath);

    match (command, extra.as_deref()) {
        ("ping", None) => match commands::ping(&mut port) {
            Ok(version) => println!("bootloader answered, format version {version}"),
            Err(error) => fail!("{error}"),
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
            Err(error) => fail!("{error}"),
        },
        ("upload", Some(path)) => match commands::upload(&mut port, &readImageFile(path)) {
            Ok(status) => println!("board says: {status:?}"),
            Err(error) => fail!("{error}"),
        },
        ("run", Some(id)) => {
            let imageId: u8 = id.parse().unwrap_or_else(|_| fail!("imageId must be 0-7"));
            match commands::run(&mut port, imageId) {
                Ok(status) => println!("board says: {status:?}"),
                Err(error) => fail!("{error}"),
            }
        }
        _ => fail!("{USAGE}"),
    }
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("keygen") => keygen(),
        Some("sign") => sign::run(),
        Some(command @ ("ping" | "list" | "upload" | "run")) => talk(command),
        _ => fail!("{USAGE}"),
    }
}
