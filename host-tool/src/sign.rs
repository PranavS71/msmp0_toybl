use std::io::Read;
use toybl_format::{header::Header, CODE_SIZE, FORMAT_VERSION, HEADER_SIZE, MAGIC};

/// Read the compiled ASM, reject bad sizes, and pad with UDF traps.
/// Returns the padded code and the real code length before padding.
fn readCode(path: &str) -> ([u8; CODE_SIZE], usize) {
    // Read into a fixed buffer, one byte bigger than allowed:
    // if that extra byte gets filled, the file is too big.
    let mut file = std::fs::File::open(path).expect("failed to open code file");
    let mut bytes = [0u8; CODE_SIZE + 1];
    let mut length = 0;
    loop {
        let n = file.read(&mut bytes[length..]).expect("failed to read code file");
        if n == 0 {
            break; // end of file, or buffer full
        }
        length += n;
    }
    if length > CODE_SIZE {
        panic!("code is over {CODE_SIZE} bytes");
    }
    if length == 0 || length % 2 != 0 {
        panic!("code is {length} bytes; must be 2..={CODE_SIZE} and even");
    }

    // Fill with UDF #0 so running past the real code faults instead of sliding on.
    let mut code = [0u8; CODE_SIZE];
    for pair in code.chunks_exact_mut(2) {
        pair.copy_from_slice(&[0x00, 0xDE]);
    }
    code[..length].copy_from_slice(&bytes[..length]);
    (code, length)
}

/// Build the 32-byte header with a fresh random nonce, checked with parse.
fn buildHeader(imageId: u32, version: u32, entryOffset: u16) -> [u8; HEADER_SIZE] {
    let mut header = [0u8; HEADER_SIZE];
    header[0..4].copy_from_slice(&MAGIC.to_le_bytes());
    header[4..6].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    header[6..8].copy_from_slice(&entryOffset.to_le_bytes());
    header[8..12].copy_from_slice(&imageId.to_le_bytes());
    header[12..16].copy_from_slice(&version.to_le_bytes());
    getrandom::fill(&mut header[16..32]).expect("failed to get random bytes");

    // If our own tool makes a header the device would reject, stop now.
    let parsed = Header::parse(&header).expect("built an invalid header");
    assert_eq!(parsed.entryOffset, entryOffset);
    assert_eq!(parsed.imageId, imageId);
    assert_eq!(parsed.version, version);
    header
}

// --- later, once we've settled the key derivation ---
// fn loadSecret(name: &str) -> ...            read a key from ~/.toybl-keys
// fn deriveImageKey(master, header) -> ...    master key -> this image's key
// fn encryptCode(key, header, code) -> ...    Ascon: ciphertext + tag
// fn signImage(signingKey, bytes) -> ...      Ed25519 over bytes 0..1072

/// Read the arguments, call the steps in order, write the image file.
pub fn run() {
    // Read the arguments one at a time instead of collecting them.
    // skip(2) jumps over "host-tool" and "sign".
    let mut args = std::env::args().skip(2);
    let mut nextArg = || args.next().unwrap_or_else(|| usage());

    let codePath = nextArg();
    let imageId: u32 = nextArg().parse().expect("imageId must be a number");
    let version: u32 = nextArg().parse().expect("version must be a number");
    let entryOffset: u16 = nextArg().parse().expect("entryOffset must be a number");
    let outPath = nextArg();
    if args.next().is_some() {
        usage(); // too many arguments
    }

    let (code, codeLength) = readCode(&codePath);
    if entryOffset as usize >= codeLength {
        panic!("entry offset {entryOffset} is past the end of the code ({codeLength} bytes)");
    }

    let header = buildHeader(imageId, version, entryOffset);

    // TEMPORARY: header + plain code only. Encryption, tag and signature come next,
    // so this file is for checking the layout, not for loading onto a board.
    let mut image = [0u8; HEADER_SIZE + CODE_SIZE];
    image[..HEADER_SIZE].copy_from_slice(&header);
    image[HEADER_SIZE..].copy_from_slice(&code);
    std::fs::write(&outPath, image).expect("failed to write output file");

    println!("wrote {} bytes to {outPath} (unsigned test layout)", image.len());
}

fn usage() -> ! {
    eprintln!("usage: host-tool sign <code.bin> <imageId> <version> <entryOffset> <out.tbl>");
    std::process::exit(1);
}
