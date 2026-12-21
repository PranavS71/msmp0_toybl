use std::io::Read;

use toybl_format::{
    header::Header, CODE_SIZE, FORMAT_VERSION, HEADER_SIZE, IMAGE_SIZE, MAGIC, SIGNATURE_SIZE,
    SIGNED_SIZE, TAG_SIZE,
};
use zeroize::Zeroize;

use ascon_aead::{AsconAead128, AsconAead128Key, AsconAead128Nonce};
use ascon_aead::aead::{AeadInOut, KeyInit};
use ed25519_dalek::{Signer, SigningKey};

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


/// Read a key from ~/.toybl-keys. The file must be exactly N bytes.
fn loadSecret<const N: usize>(name: &str) -> [u8; N] {
    let path = crate::keyDir().join(name);
    let mut file = std::fs::File::open(&path).expect("failed to open key file");

    let mut key = [0u8; N];
    if file.read_exact(&mut key).is_err() {
        key.zeroize();
        panic!("key file {name} is shorter than {N} bytes");
    }
    let mut extra = [0u8; 1];
    if file.read(&mut extra).expect("failed to read key file") != 0 {
        key.zeroize();
        panic!("key file {name} is longer than {N} bytes");
    }
    key
}

/// Master key -> this image's key: the Ascon tag of an empty message.
fn deriveImageKey(masterKey: &[u8; 16], header: &[u8; HEADER_SIZE]) -> [u8; 16] {
    let cipher = AsconAead128::new(&AsconAead128Key::from(*masterKey));
    let nonceBytes: [u8; 16] = header[16..32].try_into().unwrap();
    let nonce = AsconAead128Nonce::from(nonceBytes);

    let mut associatedData = [0u8; 12];
    associatedData[..8].copy_from_slice(b"TYBL-KDF");
    associatedData[8..].copy_from_slice(&header[8..12]); // imageId

    let mut empty: [u8; 0] = [];
    let tag = cipher
        .encrypt_inout_detached(&nonce, &associatedData, (&mut empty[..]).into())
        .expect("KDF failed");
    tag.into()
}

/// Encrypt the code in place with the image key; returns the tag.
fn encryptCode(imageKey: &[u8; 16], header: &[u8; HEADER_SIZE], code: &mut [u8; CODE_SIZE]) -> [u8; TAG_SIZE] {
    let cipher = AsconAead128::new(&AsconAead128Key::from(*imageKey));
    let nonceBytes: [u8; 16] = header[16..32].try_into().unwrap();
    let nonce = AsconAead128Nonce::from(nonceBytes);

    let tag = cipher
        .encrypt_inout_detached(&nonce, header, (&mut code[..]).into())
        .expect("encryption failed");
    tag.into()
}

/// Ed25519 signature over bytes 0-1071 of the image.
fn signImage(signingKey: &[u8; 32], signed: &[u8; SIGNED_SIZE]) -> [u8; SIGNATURE_SIZE] {
    SigningKey::from_bytes(signingKey).sign(signed).to_bytes()
}
/*
1. let mut code = ...                → code must be mut: it gets encrypted in place
2. masterKey  = loadSecret::<16>("ascon-master.key")
3. signingKey = loadSecret::<32>("signing.key")
4. imageKey   = deriveImageKey(&masterKey, &header)
5. tag        = encryptCode(&imageKey, &header, &mut code)
6. image      = [0u8; IMAGE_SIZE]
     image[0..32]      ← header
     image[32..1056]   ← code (encrypted now)
     image[1056..1072] ← tag
7. signature  = signImage(&signingKey, image[..SIGNED_SIZE] as an array)
     image[1072..1136] ← signature
8. wipe masterKey, signingKey and imageKey with .zeroize()
9. write the file and print "wrote 1136 bytes to ..."

Hints

- Choosing the key size: loadSecret::<16>(...) tells Rust which N to use. This syntax, ::<>, is called the turbofish.
- Use constants for the positions, not 32 or 1056. For example, image[HEADER_SIZE..HEADER_SIZE + CODE_SIZE].
- Passing the signed part as an array:
let signed: &[u8; SIGNED_SIZE] = image[..SIGNED_SIZE].try_into().unwrap();
- Wipe as soon as each key is done with. masterKey can be wiped right after deriveImageKey, so the most valuable key is in memory for as short a time as possible.
- Add IMAGE_SIZE to your use toybl_format::{...} line.

*/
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

    let mut code = code; // make it mutable so encryptCode can work in place
    let mut masterKey = loadSecret::<16>("ascon-master.key");
    let mut imageKey = deriveImageKey(&masterKey, &header);
    masterKey.zeroize(); // most valuable key: wipe it as soon as it's used

    let tag = encryptCode(&imageKey, &header, &mut code);
    imageKey.zeroize();

    let mut image = [0u8; IMAGE_SIZE];
    image[0..HEADER_SIZE].copy_from_slice(&header);
    image[HEADER_SIZE..HEADER_SIZE + CODE_SIZE].copy_from_slice(&code);
    image[HEADER_SIZE + CODE_SIZE..SIGNED_SIZE].copy_from_slice(&tag);

    let mut signingKey = loadSecret::<32>("signing.key");
    let signed: &[u8; SIGNED_SIZE] = image[..SIGNED_SIZE].try_into().unwrap();
    let signature = signImage(&signingKey, signed);
    signingKey.zeroize();
    image[SIGNED_SIZE..].copy_from_slice(&signature);

    // The image isn't secret, so a normal write is fine (and may replace an old one).
    std::fs::write(&outPath, image).expect("failed to write output file");
    println!("wrote {IMAGE_SIZE} bytes to {outPath}");
}

fn usage() -> ! {
    eprintln!("usage: host-tool sign <code.bin> <imageId> <version> <entryOffset> <out.tbl>");
    std::process::exit(1);
}

