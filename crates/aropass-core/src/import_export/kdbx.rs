//! Offline KeePass **KDBX 3.1** and **KDBX 4.0 / 4.1** database decryption.
//!
//! Everything is implemented with crates already present in `Cargo.lock`
//! (`aes`, `cbc`, `chacha20`, `argon2`, `hmac`, `sha2`, `flate2`) plus a small
//! pure-safe Salsa20 core, so the codec stays 100 % offline and
//! `#![forbid(unsafe_code)]` clean.
//!
//! Format references: <https://keepass.info/help/kb/kdbx.html> (normative
//! KDBX 4.1 container description and the KDBX 3.1 read path).
//!
//! Security posture:
//! * KDBX 4 header HMAC is verified **before** any ciphertext is decrypted.
//! * Every block HMAC is verified with a constant-time comparison.
//! * AES-KDF rounds, Argon2 memory/iterations/parallelism, header field sizes,
//!   block counts and decompressed sizes are all clamped so a hostile file can
//!   neither burn CPU forever nor exhaust memory.

use std::io::Read;

use aes::Aes256;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{
    BlockDecryptMut, BlockEncrypt, KeyInit, KeyIvInit, StreamCipher, block_padding::Pkcs7,
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use cbc::Decryptor;
use chacha20::ChaCha20;
use flate2::read::GzDecoder;
use hmac::{Hmac, Mac};
use quick_xml::Writer;
use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use quick_xml::reader::Reader;
use sha2::{Digest, Sha256, Sha512};

use super::ImportExportError;
use super::keepass_xml::{entity_to_string, has_protected_attr, import_keepass_xml, local_name};
use crate::VaultEntry;

/// Upper bound for AES-KDF transform rounds (KeePass AES-KDF DoS guard).
const MAX_AES_TRANSFORM_ROUNDS: u64 = 5_000_000;
/// Upper bound for Argon2 iterations.
const MAX_ARGON2_ITERATIONS: u64 = 10_000;
/// Upper bound for Argon2 memory usage (1 GiB, expressed in KiB).
const MAX_ARGON2_MEMORY_KIB: u64 = 1_048_576;
/// Upper bound for Argon2 parallelism (lanes).
const MAX_ARGON2_PARALLELISM: u32 = 64;
/// Upper bound for a single outer/inner header value.
const MAX_HEADER_FIELD_BYTES: usize = 16 * 1024 * 1024;
/// Upper bound for the decompressed inner payload (XML document).
const MAX_INNER_XML_BYTES: usize = 256 * 1024 * 1024;
/// Upper bound on the number of framed blocks read from one database.
const MAX_KDBX_BLOCKS: usize = 1 << 20;

const SIG1: [u8; 4] = [0x03, 0xD9, 0xA2, 0x9A];
const SIG2_KDBX3_PLUS: [u8; 4] = [0x67, 0xFB, 0x4B, 0xB5];
const SIG2_KDBX2: [u8; 4] = [0x66, 0xFB, 0x4B, 0xB5];
const SIG2_KDB: [u8; 4] = [0x65, 0xFB, 0x4B, 0xB5];

/// `31C1F2E6-BF71-4350-BE58-05216AFC5AFF` — AES-256-CBC outer cipher.
const UUID_CIPHER_AES256: [u8; 16] = [
    0x31, 0xC1, 0xF2, 0xE6, 0xBF, 0x71, 0x43, 0x50, 0xBE, 0x58, 0x05, 0x21, 0x6A, 0xFC, 0x5A, 0xFF,
];
/// `D6038A2B-8B6F-4CB5-A524-339A31DBB59A` — ChaCha20 outer cipher.
const UUID_CIPHER_CHACHA20: [u8; 16] = [
    0xD6, 0x03, 0x8A, 0x2B, 0x8B, 0x6F, 0x4C, 0xB5, 0xA5, 0x24, 0x33, 0x9A, 0x31, 0xDB, 0xB5, 0x9A,
];
/// Alternate ChaCha20 UUID spelling published in the sub-stage 3A brief.
const UUID_CIPHER_CHACHA20_ALT_WIRE: [u8; 16] = [
    0xD6, 0x03, 0x8A, 0x2B, 0x8B, 0x6F, 0x4C, 0x68, 0xA5, 0xC7, 0x2B, 0x5C, 0x4D, 0x2E, 0x8B, 0x01,
];
/// Alternate ChaCha20 UUID in Microsoft-GUID (little-endian) byte order.
const UUID_CIPHER_CHACHA20_ALT_LE: [u8; 16] = [
    0x2B, 0x8A, 0x03, 0xD6, 0x6F, 0x8B, 0x68, 0x4C, 0xA5, 0xC7, 0x2B, 0x5C, 0x4D, 0x2E, 0x8B, 0x01,
];

/// `C9D9F39A-628A-4460-BF74-0D08C18A4FEA` — AES-KDF.
const UUID_KDF_AES: [u8; 16] = [
    0xC9, 0xD9, 0xF3, 0x9A, 0x62, 0x8A, 0x44, 0x60, 0xBF, 0x74, 0x0D, 0x08, 0xC1, 0x8A, 0x4F, 0xEA,
];
/// `EF636DDF-8C29-444B-91F7-A9A403E30A0C` — Argon2d.
const UUID_KDF_ARGON2D: [u8; 16] = [
    0xEF, 0x63, 0x6D, 0xDF, 0x8C, 0x29, 0x44, 0x4B, 0x91, 0xF7, 0xA9, 0xA4, 0x03, 0xE3, 0x0A, 0x0C,
];
/// `9E298B19-56DB-4773-B23D-FC3EC6F0A1E6` — Argon2id.
const UUID_KDF_ARGON2ID: [u8; 16] = [
    0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73, 0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1, 0xE6,
];

/// Fixed 8-byte Salsa20 nonce mandated by the KDBX inner-stream spec.
const SALSA20_INNER_NONCE: [u8; 8] = [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A];

fn invalid(message: impl Into<String>) -> ImportExportError {
    ImportExportError::InvalidKdbx(message.into())
}

// ---------------------------------------------------------------------------
// Primitives
// ---------------------------------------------------------------------------

fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn sha512(data: &[u8]) -> [u8; 64] {
    let digest = Sha512::digest(data);
    let mut out = [0_u8; 64];
    out.copy_from_slice(&digest);
    out
}

/// Constant-time equality for authentication tags.
fn tags_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], ImportExportError> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
        .map_err(|e| invalid(format!("invalid HMAC-SHA-256 key: {e}")))?;
    for part in parts {
        mac.update(part);
    }
    let tag = mac.finalize().into_bytes();
    let mut out = [0_u8; 32];
    out.copy_from_slice(&tag);
    Ok(out)
}

/// A UUID header value, accepted in canonical or Microsoft-GUID byte order.
fn uuid_matches(raw: &[u8], canonical: &[u8; 16]) -> bool {
    if raw.len() != 16 {
        return false;
    }
    if tags_equal(raw, canonical) {
        return true;
    }
    let mut swapped = *canonical;
    swapped.swap(0, 3);
    swapped.swap(1, 2);
    swapped.swap(4, 5);
    swapped.swap(6, 7);
    tags_equal(raw, &swapped)
}

// ---------------------------------------------------------------------------
// Salsa20 (pure safe Rust, streaming)
// ---------------------------------------------------------------------------

#[inline]
fn salsa20_quarter(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    let y0 = state[a];
    let y1 = state[b];
    let y2 = state[c];
    let y3 = state[d];
    let z1 = y1 ^ y0.wrapping_add(y3).rotate_left(7);
    let z2 = y2 ^ z1.wrapping_add(y0).rotate_left(9);
    let z3 = y3 ^ z2.wrapping_add(z1).rotate_left(13);
    let z0 = y0 ^ z3.wrapping_add(z2).rotate_left(18);
    state[a] = z0;
    state[b] = z1;
    state[c] = z2;
    state[d] = z3;
}

/// One 64-byte Salsa20 keystream block for the given 64-bit block counter.
fn salsa20_block(key: &[u8; 32], nonce: &[u8; 8], counter: u64) -> [u8; 64] {
    let mut state = [0_u32; 16];
    // "expand 32-byte k"
    state[0] = 0x6170_7865;
    state[5] = 0x3320_646E;
    state[10] = 0x7962_2D32;
    state[15] = 0x6B20_6574;

    for (index, chunk) in key.as_chunks::<4>().0.iter().enumerate() {
        let word = u32::from_le_bytes(*chunk);
        if index < 4 {
            state[1 + index] = word;
        } else if index < 8 {
            state[11 + (index - 4)] = word;
        }
    }
    for (index, chunk) in nonce.as_chunks::<4>().0.iter().enumerate() {
        state[6 + index] = u32::from_le_bytes(*chunk);
    }
    state[8] = u32::from_le_bytes(
        counter
            .to_le_bytes()
            .get(..4)
            .and_then(|s| s.try_into().ok())
            .unwrap_or([0_u8; 4]),
    );
    state[9] = u32::from_le_bytes(
        counter
            .to_le_bytes()
            .get(4..)
            .and_then(|s| s.try_into().ok())
            .unwrap_or([0_u8; 4]),
    );

    let mut working = state;
    for _ in 0..10 {
        // column rounds
        salsa20_quarter(&mut working, 0, 4, 8, 12);
        salsa20_quarter(&mut working, 5, 9, 13, 1);
        salsa20_quarter(&mut working, 10, 14, 2, 6);
        salsa20_quarter(&mut working, 15, 3, 7, 11);
        // row rounds
        salsa20_quarter(&mut working, 0, 1, 2, 3);
        salsa20_quarter(&mut working, 5, 6, 7, 4);
        salsa20_quarter(&mut working, 10, 11, 8, 9);
        salsa20_quarter(&mut working, 15, 12, 13, 14);
    }
    for (word, original) in working.iter_mut().zip(state.iter()) {
        *word = word.wrapping_add(*original);
    }

    let mut out = [0_u8; 64];
    for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(working.iter()) {
        *chunk = word.to_le_bytes();
    }
    out
}

/// Stateful Salsa20 keystream consumer (KeePass never resets the stream).
struct Salsa20Stream {
    key: [u8; 32],
    nonce: [u8; 8],
    counter: u64,
    offset: usize,
    keystream: [u8; 64],
}

impl Salsa20Stream {
    fn new(key: [u8; 32], nonce: [u8; 8]) -> Self {
        Self {
            key,
            nonce,
            counter: 0,
            offset: 0,
            keystream: [0_u8; 64],
        }
    }

    fn apply(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            if self.offset == 0 {
                self.keystream = salsa20_block(&self.key, &self.nonce, self.counter);
                self.counter = self.counter.wrapping_add(1);
            }
            let mask = self.keystream.get(self.offset).copied().unwrap_or(0);
            *byte ^= mask;
            self.offset += 1;
            if self.offset >= 64 {
                self.offset = 0;
            }
        }
    }
}

/// Inner (XML value) stream cipher.
enum InnerStream {
    None,
    Salsa20(Salsa20Stream),
    ChaCha20(Box<ChaCha20>),
}

impl InnerStream {
    fn apply(&mut self, data: &mut [u8]) {
        match self {
            Self::None => {}
            Self::Salsa20(stream) => stream.apply(data),
            Self::ChaCha20(cipher) => cipher.apply_keystream(data),
        }
    }

    const fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }
}

fn new_inner_stream(id: u32, key: &[u8]) -> Result<InnerStream, ImportExportError> {
    match id {
        0 => Ok(InnerStream::None),
        2 => {
            let digest = sha256(key);
            let mut k = [0_u8; 32];
            k.copy_from_slice(&digest);
            Ok(InnerStream::Salsa20(Salsa20Stream::new(
                k,
                SALSA20_INNER_NONCE,
            )))
        }
        3 => {
            if key.is_empty() {
                return Err(invalid("KDBX inner stream key is empty"));
            }
            let hashed = sha512(key);
            let cipher = ChaCha20::new_from_slices(&hashed[..32], &hashed[32..44])
                .map_err(|e| invalid(format!("invalid ChaCha20 inner stream parameters: {e}")))?;
            Ok(InnerStream::ChaCha20(Box::new(cipher)))
        }
        1 => Err(invalid(
            "ArcFour inner random streams (KDBX 3.0) are not supported",
        )),
        other => Err(invalid(format!(
            "unsupported inner random stream algorithm id {other}"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Symmetric helpers
// ---------------------------------------------------------------------------

fn aes_kdf_transform(
    seed: &[u8],
    rounds: u64,
    composite: &[u8; 32],
) -> Result<[u8; 32], ImportExportError> {
    if seed.len() != 32 {
        return Err(invalid(format!(
            "AES-KDF seed must be 32 bytes, found {}",
            seed.len()
        )));
    }
    if rounds == 0 {
        return Err(invalid("AES-KDF rounds must be greater than zero"));
    }
    if rounds > MAX_AES_TRANSFORM_ROUNDS {
        return Err(invalid(format!(
            "AES-KDF rounds {rounds} exceed the {MAX_AES_TRANSFORM_ROUNDS} round safety cap"
        )));
    }
    let cipher = Aes256::new_from_slice(seed)
        .map_err(|e| invalid(format!("invalid AES-KDF seed: {e}")))?;

    let mut left = [0_u8; 16];
    left.copy_from_slice(composite.get(..16).unwrap_or(&[0_u8; 16]));
    let mut right = [0_u8; 16];
    right.copy_from_slice(composite.get(16..).unwrap_or(&[0_u8; 16]));

    for _ in 0..rounds {
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut left));
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut right));
    }

    let mut material = [0_u8; 32];
    material[..16].copy_from_slice(&left);
    material[16..].copy_from_slice(&right);
    Ok(sha256(&material))
}

fn aes_cbc_decrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>, ImportExportError> {
    if iv.len() != 16 {
        return Err(invalid(format!(
            "AES-256-CBC requires a 16-byte IV, found {}",
            iv.len()
        )));
    }
    let mut buffer = data.to_vec();
    let decryptor = Decryptor::<Aes256>::new_from_slices(key, iv)
        .map_err(|e| invalid(format!("invalid AES-256-CBC parameters: {e}")))?;
    let plain = decryptor
        .decrypt_padded_mut::<Pkcs7>(&mut buffer)
        .map_err(|e| {
            invalid(format!(
                "AES-256-CBC unpad failed (wrong master password or corrupt database): {e}"
            ))
        })?;
    Ok(plain.to_vec())
}

fn chacha20_apply(key: &[u8], nonce: &[u8], data: &[u8]) -> Result<Vec<u8>, ImportExportError> {
    if nonce.len() != 12 {
        return Err(invalid(format!(
            "ChaCha20 requires a 12-byte nonce, found {}",
            nonce.len()
        )));
    }
    let mut buffer = data.to_vec();
    let mut cipher = ChaCha20::new_from_slices(key, nonce)
        .map_err(|e| invalid(format!("invalid ChaCha20 parameters: {e}")))?;
    cipher.apply_keystream(&mut buffer);
    Ok(buffer)
}

fn gunzip(data: &[u8]) -> Result<Vec<u8>, ImportExportError> {
    let mut decoder = GzDecoder::new(data);
    let mut out = Vec::new();
    let cap = u64::try_from(MAX_INNER_XML_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
    decoder
        .by_ref()
        .take(cap)
        .read_to_end(&mut out)
        .map_err(|e| invalid(format!("gzip decompression failed: {e}")))?;
    if out.len() > MAX_INNER_XML_BYTES {
        return Err(invalid(format!(
            "decompressed KDBX payload exceeds the {MAX_INNER_XML_BYTES}-byte limit"
        )));
    }
    Ok(out)
}

fn decompress_if_needed(compression: u32, data: &[u8]) -> Result<Vec<u8>, ImportExportError> {
    match compression {
        0 => Ok(data.to_vec()),
        1 => gunzip(data),
        other => Err(invalid(format!(
            "unsupported KDBX compression flag {other} (only 0=none and 1=gzip)"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Outer header
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OuterCipher {
    Aes256Cbc,
    ChaCha20,
}

#[derive(Debug)]
struct OuterHeader {
    major: u16,
    cipher: OuterCipher,
    compression: u32,
    master_seed: Vec<u8>,
    encryption_iv: Vec<u8>,
    transform_seed: Vec<u8>,
    transform_rounds: u64,
    protected_stream_key: Vec<u8>,
    stream_start_bytes: Vec<u8>,
    inner_random_stream_id: u32,
    kdf_parameters: Option<Vec<u8>>,
    /// Byte offset just past the `EndOfHeader` value.
    end_offset: usize,
}

impl Default for OuterHeader {
    fn default() -> Self {
        Self {
            major: 0,
            cipher: OuterCipher::Aes256Cbc,
            compression: 0,
            master_seed: Vec::new(),
            encryption_iv: Vec::new(),
            transform_seed: Vec::new(),
            transform_rounds: 0,
            protected_stream_key: Vec::new(),
            stream_start_bytes: Vec::new(),
            inner_random_stream_id: 0,
            kdf_parameters: None,
            end_offset: 0,
        }
    }
}

fn read_u16(bytes: &[u8], pos: usize) -> Result<u16, ImportExportError> {
    bytes
        .get(pos..pos.saturating_add(2))
        .and_then(|slice| slice.try_into().ok())
        .map(u16::from_le_bytes)
        .ok_or_else(|| invalid("truncated KDBX header"))
}

fn read_u32(bytes: &[u8], pos: usize) -> Result<u32, ImportExportError> {
    bytes
        .get(pos..pos.saturating_add(4))
        .and_then(|slice| slice.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| invalid("truncated KDBX header"))
}

fn read_u64(bytes: &[u8], pos: usize) -> Result<u64, ImportExportError> {
    bytes
        .get(pos..pos.saturating_add(8))
        .and_then(|slice| slice.try_into().ok())
        .map(u64::from_le_bytes)
        .ok_or_else(|| invalid("truncated KDBX header"))
}

fn parse_outer_header(bytes: &[u8]) -> Result<OuterHeader, ImportExportError> {
    if bytes.len() < 12 {
        return Err(invalid("file is too small to be a KDBX database"));
    }
    if bytes.get(..4) != Some(SIG1.as_slice()) {
        return Err(invalid(
            "missing KeePass signature 0x9AA2D903 (not a KDBX/KDB file)",
        ));
    }
    let second = bytes.get(4..8).unwrap_or_default();
    if second == SIG2_KDB.as_slice() || second == SIG2_KDBX2.as_slice() {
        return Err(invalid(
            "this is a KeePass 2.x pre-KDBX-3 or KeePass 1.x database (second signature \
             0xB54BFB65/0xB54BFB66); only KDBX 3.1 and 4.x are supported",
        ));
    }
    if second != SIG2_KDBX3_PLUS.as_slice() {
        return Err(invalid(
            "unrecognised second signature; expected 0xB54BFB67 for KDBX 3.x/4.x",
        ));
    }

    let version = read_u32(bytes, 8)?;
    let minor = u16::try_from(version & 0xFFFF).unwrap_or(0);
    let major = u16::try_from(version >> 16).unwrap_or(0);
    if major < 3 {
        return Err(invalid(format!(
            "unsupported KDBX format version {major}.{minor} (KeePass 2.x KDBX 2.x is not supported)"
        )));
    }
    if major > 4 {
        return Err(invalid(format!(
            "unsupported KDBX format version {major}.{minor}; this build reads 3.1 and 4.x"
        )));
    }
    if major == 3 && minor == 0 {
        return Err(invalid(
            "KDBX 3.0 (ArcFour inner stream) is not supported",
        ));
    }

    let mut header = OuterHeader {
        major,
        ..OuterHeader::default()
    };

    // In KDBX 3.x each record length is UInt16-LE; in KDBX 4.x it is UInt32-LE.
    let length_width = if major >= 4 { 4 } else { 2 };
    let mut pos = 12_usize;

    loop {
        let id = *bytes
            .get(pos)
            .ok_or_else(|| invalid("KDBX header ended before EndOfHeader"))?;
        let length = if length_width == 4 {
            usize::try_from(read_u32(bytes, pos + 1)?).unwrap_or(usize::MAX)
        } else {
            usize::from(read_u16(bytes, pos + 1)?)
        };
        if length > MAX_HEADER_FIELD_BYTES {
            return Err(invalid(format!(
                "KDBX header field {id} declares {length} bytes, above the {MAX_HEADER_FIELD_BYTES}-byte limit"
            )));
        }
        let value_start = pos.saturating_add(1).saturating_add(length_width);
        let value_end = value_start
            .checked_add(length)
            .ok_or_else(|| invalid("KDBX header field length overflow"))?;
        let value = bytes
            .get(value_start..value_end)
            .ok_or_else(|| invalid("truncated KDBX header field value"))?;

        match id {
            0 => {
                header.end_offset = value_end;
                if value != [0x0D_u8, 0x0A, 0x0D, 0x0A].as_slice() {
                    return Err(invalid(
                        "KDBX EndOfHeader marker is not the required 0D 0A 0D 0A sequence",
                    ));
                }
                break;
            }
            1 => {}
            2 => {
                if uuid_matches(value, &UUID_CIPHER_AES256) {
                    header.cipher = OuterCipher::Aes256Cbc;
                } else if uuid_matches(value, &UUID_CIPHER_CHACHA20)
                    || tags_equal(value, &UUID_CIPHER_CHACHA20_ALT_WIRE)
                    || tags_equal(value, &UUID_CIPHER_CHACHA20_ALT_LE)
                {
                    header.cipher = OuterCipher::ChaCha20;
                } else {
                    return Err(invalid(format!(
                        "unsupported KDBX encryption algorithm UUID {value:02X?}"
                    )));
                }
            }
            3 => {
                header.compression =
                    read_u32(value, 0).map_err(|_| invalid("invalid CompressionFlags record"))?;
            }
            4 => header.master_seed = value.to_vec(),
            5 => header.transform_seed = value.to_vec(),
            6 => header.transform_rounds = read_u64(value, 0)?,
            7 => header.encryption_iv = value.to_vec(),
            8 => header.protected_stream_key = value.to_vec(),
            9 => header.stream_start_bytes = value.to_vec(),
            10 => {
                header.inner_random_stream_id =
                    read_u32(value, 0).map_err(|_| invalid("invalid InnerRandomStreamID record"))?;
            }
            11 => header.kdf_parameters = Some(value.to_vec()),
            12 => {}
            _ => {}
        }

        pos = value_end;
    }

    if header.master_seed.len() != 32 {
        return Err(invalid(format!(
            "KDBX master seed must be 32 bytes, found {}",
            header.master_seed.len()
        )));
    }
    match header.cipher {
        OuterCipher::Aes256Cbc if header.encryption_iv.len() != 16 => {
            return Err(invalid(format!(
                "AES-256-CBC requires a 16-byte IV, header has {}",
                header.encryption_iv.len()
            )));
        }
        OuterCipher::ChaCha20 if header.encryption_iv.len() != 12 => {
            return Err(invalid(format!(
                "ChaCha20 requires a 12-byte nonce, header has {}",
                header.encryption_iv.len()
            )));
        }
        _ => {}
    }
    if header.major == 3 {
        if header.transform_seed.len() != 32 {
            return Err(invalid("KDBX 3.x TransformSeed must be 32 bytes"));
        }
        if header.stream_start_bytes.len() != 32 {
            return Err(invalid("KDBX 3.x StreamStartBytes must be 32 bytes"));
        }
        if header.transform_rounds == 0 {
            return Err(invalid("KDBX 3.x TransformRounds must be greater than zero"));
        }
    } else if header.kdf_parameters.is_none() {
        return Err(invalid("KDBX 4.x database is missing KDFParameters"));
    }

    Ok(header)
}

fn outer_cipher_decrypt(
    cipher: OuterCipher,
    key: &[u8],
    iv: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, ImportExportError> {
    match cipher {
        OuterCipher::Aes256Cbc => aes_cbc_decrypt(key, iv, data),
        OuterCipher::ChaCha20 => chacha20_apply(key, iv, data),
    }
}

/// Composite key for a password-only database: `SHA-256(SHA-256(password))`.
fn composite_key(master_password: &str) -> [u8; 32] {
    sha256(&sha256(master_password.as_bytes()))
}

// ---------------------------------------------------------------------------
// KDBX 4 variant dictionary + KDF
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct VariantDict {
    uuid: Option<Vec<u8>>,
    u32_values: std::collections::BTreeMap<String, u32>,
    u64_values: std::collections::BTreeMap<String, u64>,
    bytes_values: std::collections::BTreeMap<String, Vec<u8>>,
}

impl VariantDict {
    fn u32_or(&self, key: &str, fallback: u32) -> u32 {
        self.u32_values.get(key).copied().unwrap_or(fallback)
    }

    fn u64_or(&self, key: &str, fallback: u64) -> u64 {
        self.u64_values.get(key).copied().unwrap_or(fallback)
    }

    fn bytes(&self, key: &str) -> Option<&[u8]> {
        self.bytes_values.get(key).map(Vec::as_slice)
    }
}

fn parse_variant_dict(raw: &[u8]) -> Result<VariantDict, ImportExportError> {
    let version = read_u16(raw, 0).map_err(|_| invalid("truncated variant dictionary"))?;
    if (version >> 8) != 1 {
        return Err(invalid(format!(
            "unsupported variant dictionary major version {}",
            version >> 8
        )));
    }

    let mut dict = VariantDict::default();
    let mut pos = 2_usize;
    loop {
        let tag = *raw
            .get(pos)
            .ok_or_else(|| invalid("variant dictionary is missing its null terminator"))?;
        pos += 1;
        if tag == 0 {
            break;
        }
        let key_len = usize::try_from(read_u32(raw, pos)?).unwrap_or(usize::MAX);
        pos = pos.saturating_add(4);
        let key_raw = raw
            .get(pos..pos.saturating_add(key_len))
            .ok_or_else(|| invalid("truncated variant dictionary key"))?;
        let key = String::from_utf8_lossy(key_raw).into_owned();
        pos = pos.saturating_add(key_len);

        let value_len = usize::try_from(read_u32(raw, pos)?).unwrap_or(usize::MAX);
        pos = pos.saturating_add(4);
        let value = raw
            .get(pos..pos.saturating_add(value_len))
            .ok_or_else(|| invalid("truncated variant dictionary value"))?;
        pos = pos.saturating_add(value_len);

        match tag {
            0x04 => {
                let parsed = read_u32(value, 0)?;
                dict.u32_values.insert(key, parsed);
            }
            0x05 => {
                let parsed = read_u64(value, 0)?;
                dict.u64_values.insert(key, parsed);
            }
            0x08 => {
                let parsed = u32::from(value.first().copied().unwrap_or(0) != 0);
                dict.u32_values.insert(key, parsed);
            }
            0x0C | 0x0D | 0x18 => {
                dict.bytes_values.insert(key, value.to_vec());
            }
            0x42 => {
                if key == "$UUID" {
                    dict.uuid = Some(value.to_vec());
                }
                dict.bytes_values.insert(key, value.to_vec());
            }
            other => {
                return Err(invalid(format!(
                    "unsupported variant dictionary value type 0x{other:02X} for key {key}"
                )));
            }
        }
    }
    Ok(dict)
}

fn argon2_transform(
    variant: Algorithm,
    version: u32,
    iterations: u64,
    memory_kib: u64,
    parallelism: u32,
    salt: &[u8],
    composite: &[u8; 32],
) -> Result<[u8; 32], ImportExportError> {
    if !(8..=MAX_ARGON2_MEMORY_KIB).contains(&memory_kib) {
        return Err(invalid(format!(
            "Argon2 memory {memory_kib} KiB is outside the accepted 8..={MAX_ARGON2_MEMORY_KIB} KiB range"
        )));
    }
    if !(1..=MAX_ARGON2_ITERATIONS).contains(&iterations) {
        return Err(invalid(format!(
            "Argon2 iterations {iterations} is outside the accepted 1..={MAX_ARGON2_ITERATIONS} range"
        )));
    }
    if !(1..=MAX_ARGON2_PARALLELISM).contains(&parallelism) {
        return Err(invalid(format!(
            "Argon2 parallelism {parallelism} is outside the accepted 1..={MAX_ARGON2_PARALLELISM} range"
        )));
    }
    if salt.len() < 8 {
        return Err(invalid("Argon2 salt must be at least 8 bytes"));
    }
    let argon_version = match version {
        0x10 => Version::V0x10,
        0x13 => Version::V0x13,
        other => {
            return Err(invalid(format!(
                "unsupported Argon2 version 0x{other:04X} (expected 0x10 or 0x13)"
            )));
        }
    };
    let params = Params::new(
        u32::try_from(memory_kib).unwrap_or(u32::MAX),
        u32::try_from(iterations).unwrap_or(u32::MAX),
        parallelism,
        Some(32),
    )
    .map_err(|e| invalid(format!("invalid Argon2 parameters: {e}")))?;
    let argon2 = Argon2::new(variant, argon_version, params);
    let mut out = [0_u8; 32];
    argon2
        .hash_password_into(composite, salt, &mut out)
        .map_err(|e| invalid(format!("Argon2 key derivation failed: {e}")))?;
    Ok(out)
}

fn kdbx4_transformed_key(
    composite: &[u8; 32],
    kdf_raw: &[u8],
) -> Result<[u8; 32], ImportExportError> {
    let dict = parse_variant_dict(kdf_raw)?;
    let uuid = dict
        .uuid
        .as_deref()
        .ok_or_else(|| invalid("KDFParameters is missing its $UUID entry"))?;

    if uuid_matches(uuid, &UUID_KDF_AES) {
        let seed = dict
            .bytes("S")
            .ok_or_else(|| invalid("AES-KDF parameters are missing the seed 'S'"))?;
        let rounds = dict.u64_or("R", 0);
        return aes_kdf_transform(seed, rounds, composite);
    }

    let variant = if uuid_matches(uuid, &UUID_KDF_ARGON2D) {
        Algorithm::Argon2d
    } else if uuid_matches(uuid, &UUID_KDF_ARGON2ID) {
        Algorithm::Argon2id
    } else {
        return Err(invalid(format!(
            "unsupported KDF UUID {uuid:02X?} (expected AES-KDF, Argon2d or Argon2id)"
        )));
    };

    let salt = dict
        .bytes("S")
        .ok_or_else(|| invalid("Argon2 parameters are missing the salt 'S'"))?;
    let iterations = dict.u64_or("I", 0);
    let memory_bytes = dict.u64_or("M", 0);
    let parallelism = dict.u32_or("P", 0);
    let version = dict.u32_or("V", 0x13);
    let memory_kib = memory_bytes / 1024;

    argon2_transform(
        variant,
        version,
        iterations,
        memory_kib,
        parallelism,
        salt,
        composite,
    )
}

// ---------------------------------------------------------------------------
// Inner payload / protected XML values
// ---------------------------------------------------------------------------

/// Replaces every `Protected="True"` value with its decrypted plaintext,
/// consuming the inner keystream in document order.
fn decrypt_protected_values(
    xml: &str,
    stream: &mut InnerStream,
) -> Result<String, ImportExportError> {
    let mut reader = Reader::from_str(xml);
    let mut writer = Writer::new(Vec::new());
    let mut inside_protected = false;
    let mut buffer = String::new();

    loop {
        let event = reader
            .read_event()
            .map_err(|e| invalid(format!("inner XML parse error: {e}")))?;

        if matches!(event, Event::Eof) {
            break;
        }

        if !inside_protected {
            if let Event::Start(ref start) = event
                && local_name(start.name()) == "value"
                && has_protected_attr(start)
            {
                inside_protected = true;
                buffer.clear();
                continue;
            }
        } else {
            match &event {
                Event::Text(text) => {
                    buffer.push_str(
                        &text
                            .xml10_content()
                            .map_err(|e| invalid(format!("inner XML text error: {e}")))?,
                    );
                    continue;
                }
                Event::CData(cdata) => {
                    buffer.push_str(
                        &cdata
                            .decode()
                            .map_err(|e| invalid(format!("inner XML CDATA error: {e}")))?,
                    );
                    continue;
                }
                Event::GeneralRef(reference) => {
                    buffer.push_str(&entity_to_string(reference)?);
                    continue;
                }
                Event::End(end) if local_name(end.name()) == "value" => {
                    inside_protected = false;
                    let encoded = buffer.trim().to_owned();
                    buffer.clear();
                    if stream.is_none() {
                        return Err(invalid(
                            "KDBX file carries protected values but declares no inner random stream",
                        ));
                    }
                    let mut raw = BASE64_STANDARD.decode(encoded.as_bytes()).map_err(|e| {
                        invalid(format!("protected value is not valid Base64: {e}"))
                    })?;
                    stream.apply(&mut raw);
                    let plain = String::from_utf8(raw).map_err(|_| {
                        invalid("decrypted protected value is not valid UTF-8")
                    })?;
                    writer
                        .write_event(Event::Start(BytesStart::new("Value")))
                        .and_then(|()| writer.write_event(Event::Text(BytesText::new(&plain))))
                        .and_then(|()| writer.write_event(Event::End(BytesEnd::new("Value"))))
                        .map_err(|e| invalid(format!("failed to rewrite inner XML: {e}")))?;
                    continue;
                }
                _ => {}
            }
        }

        writer
            .write_event(event)
            .map_err(|e| invalid(format!("failed to rewrite inner XML: {e}")))?;
    }

    if inside_protected {
        return Err(invalid("unterminated protected <Value> element in inner XML"));
    }

    String::from_utf8(writer.into_inner())
        .map_err(|e| invalid(format!("rewritten inner XML is not valid UTF-8: {e}")))
}

// ---------------------------------------------------------------------------
// KDBX 3.1
// ---------------------------------------------------------------------------

fn read_kdbx3_xml(
    bytes: &[u8],
    header: &OuterHeader,
    master_password: &str,
) -> Result<String, ImportExportError> {
    let composite = composite_key(master_password);
    let transformed = aes_kdf_transform(
        &header.transform_seed,
        header.transform_rounds,
        &composite,
    )?;

    let mut material = Vec::with_capacity(64);
    material.extend_from_slice(&header.master_seed);
    material.extend_from_slice(&transformed);
    let main_key = sha256(&material);

    let payload = bytes
        .get(header.end_offset..)
        .ok_or_else(|| invalid("KDBX 3.x database has no payload"))?;
    let plaintext = outer_cipher_decrypt(
        header.cipher,
        &main_key,
        &header.encryption_iv,
        payload,
    )?;

    if plaintext.len() < 32 {
        return Err(invalid("decrypted KDBX 3.x payload is too short"));
    }
    if !tags_equal(&plaintext[..32], &header.stream_start_bytes) {
        return Err(invalid(
            "KDBX 3.x stream start bytes do not match (wrong master password or corrupt database)",
        ));
    }

    let mut pos = 32_usize;
    let mut body = Vec::new();
    let mut blocks = 0_usize;
    loop {
        if blocks > MAX_KDBX_BLOCKS {
            return Err(invalid("KDBX 3.x hashed block stream is too long"));
        }
        blocks += 1;
        let _index = read_u32(&plaintext, pos)?;
        let stored_hash = plaintext
            .get(pos.saturating_add(4)..pos.saturating_add(36))
            .ok_or_else(|| invalid("truncated KDBX 3.x hashed block header"))?;
        let size = usize::try_from(read_u32(&plaintext, pos.saturating_add(36))?).unwrap_or(0);
        pos = pos.saturating_add(40);
        if size == 0 {
            break;
        }
        let data = plaintext
            .get(pos..pos.saturating_add(size))
            .ok_or_else(|| invalid("truncated KDBX 3.x hashed block payload"))?;
        pos = pos.saturating_add(size);
        if !tags_equal(&sha256(data), stored_hash) {
            return Err(invalid(
                "KDBX 3.x hashed block SHA-256 mismatch (corrupt database or tampered payload)",
            ));
        }
        body.extend_from_slice(data);
    }

    let inner = decompress_if_needed(header.compression, &body)?;
    let xml = String::from_utf8(inner)
        .map_err(|e| invalid(format!("KDBX 3.x inner XML is not valid UTF-8: {e}")))?;
    let mut stream = new_inner_stream(
        header.inner_random_stream_id,
        &header.protected_stream_key,
    )?;
    decrypt_protected_values(&xml, &mut stream)
}

// ---------------------------------------------------------------------------
// KDBX 4.x
// ---------------------------------------------------------------------------

fn read_kdbx4_xml(
    bytes: &[u8],
    header: &OuterHeader,
    master_password: &str,
) -> Result<String, ImportExportError> {
    let composite = composite_key(master_password);
    let kdf_raw = header
        .kdf_parameters
        .as_deref()
        .ok_or_else(|| invalid("KDBX 4.x database is missing KDFParameters"))?;
    let transformed = kdbx4_transformed_key(&composite, kdf_raw)?;

    let mut material = Vec::with_capacity(64);
    material.extend_from_slice(&header.master_seed);
    material.extend_from_slice(&transformed);
    let main_key = sha256(&material);

    let mut hmac_seed_material = Vec::with_capacity(65);
    hmac_seed_material.extend_from_slice(&material);
    hmac_seed_material.push(0x01);
    let hmac_seed = sha512(&hmac_seed_material);

    let header_bytes = bytes
        .get(..header.end_offset)
        .ok_or_else(|| invalid("truncated KDBX 4.x header"))?;

    let stored_hash = bytes
        .get(header.end_offset..header.end_offset.saturating_add(32))
        .ok_or_else(|| invalid("KDBX 4.x header SHA-256 is missing"))?;
    if !tags_equal(&sha256(header_bytes), stored_hash) {
        return Err(invalid(
            "KDBX 4.x header SHA-256 mismatch (the header is corrupt)",
        ));
    }

    let stored_hmac = bytes
        .get(
            header.end_offset.saturating_add(32)..header.end_offset.saturating_add(64),
        )
        .ok_or_else(|| invalid("KDBX 4.x header HMAC is missing"))?;

    let mut header_key_material = Vec::with_capacity(72);
    header_key_material.extend_from_slice(&u64::MAX.to_le_bytes());
    header_key_material.extend_from_slice(&hmac_seed);
    let header_key = sha512(&header_key_material);
    let expected_header_hmac = hmac_sha256(&header_key, &[header_bytes])?;
    if !tags_equal(&expected_header_hmac, stored_hmac) {
        return Err(invalid(
            "KDBX 4.x header HMAC mismatch (wrong master password or tampered header)",
        ));
    }

    let mut pos = header.end_offset.saturating_add(64);
    let mut ciphertext = Vec::new();
    let mut index: u64 = 0;

    loop {
        if usize::try_from(index).unwrap_or(usize::MAX) > MAX_KDBX_BLOCKS {
            return Err(invalid("KDBX 4.x block stream is too long"));
        }
        let block_hmac = bytes
            .get(pos..pos.saturating_add(32))
            .ok_or_else(|| invalid("truncated KDBX 4.x block HMAC"))?;
        let size = usize::try_from(read_u32(bytes, pos.saturating_add(32))?).unwrap_or(0);
        pos = pos.saturating_add(36);
        let data = bytes
            .get(pos..pos.saturating_add(size))
            .ok_or_else(|| invalid("truncated KDBX 4.x block payload"))?;
        pos = pos.saturating_add(size);

        let mut block_key_material = Vec::with_capacity(72);
        block_key_material.extend_from_slice(&index.to_le_bytes());
        block_key_material.extend_from_slice(&hmac_seed);
        let block_key = sha512(&block_key_material);
        let size_bytes = u32::try_from(size).unwrap_or(u32::MAX).to_le_bytes();
        let expected = hmac_sha256(
            &block_key,
            &[&index.to_le_bytes(), &size_bytes, data],
        )?;
        if !tags_equal(&expected, block_hmac) {
            return Err(invalid(format!(
                "KDBX 4.x block {index} HMAC mismatch (corrupt database or tampered payload)",
            )));
        }

        if size == 0 {
            break;
        }
        ciphertext.extend_from_slice(data);
        index = index.saturating_add(1);
    }

    let plaintext = outer_cipher_decrypt(
        header.cipher,
        &main_key,
        &header.encryption_iv,
        &ciphertext,
    )?;
    let inner = decompress_if_needed(header.compression, &plaintext)?;

    // Inner header: TLV with an Int32-LE length field.
    let mut pos = 0_usize;
    let mut inner_stream_id: u32 = 0;
    let mut inner_stream_key: Vec<u8> = Vec::new();
    loop {
        let id = *inner
            .get(pos)
            .ok_or_else(|| invalid("KDBX 4.x inner header is missing its terminator"))?;
        let length = usize::try_from(read_u32(&inner, pos.saturating_add(1))?).unwrap_or(usize::MAX);
        let value_start = pos.saturating_add(5);
        let value_end = value_start
            .checked_add(length)
            .ok_or_else(|| invalid("KDBX 4.x inner header overflow"))?;
        let value = inner
            .get(value_start..value_end)
            .ok_or_else(|| invalid("truncated KDBX 4.x inner header field"))?;
        pos = value_end;
        match id {
            0 => break,
            1 => inner_stream_id = read_u32(value, 0)?,
            2 => inner_stream_key = value.to_vec(),
            // 3 = binary attachment pool entry (inner-header binaries are not
            // imported into VaultAttachment; the XML `<Binary Ref="n"/>`
            // references are skipped by the XML codec).
            _ => {}
        }
    }

    let xml_bytes = inner
        .get(pos..)
        .ok_or_else(|| invalid("KDBX 4.x inner payload is missing"))?;
    let xml = String::from_utf8_lossy(xml_bytes).into_owned();
    if xml.trim().is_empty() {
        return Err(invalid("KDBX 4.x inner XML payload is empty"));
    }

    let mut stream = new_inner_stream(inner_stream_id, &inner_stream_key)?;
    decrypt_protected_values(&xml, &mut stream)
}

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

/// Imports every entry from a KeePass KDBX 3.1 or KDBX 4.0/4.1 database.
///
/// The master password is hashed as `SHA-256(SHA-256(pw_utf8))` (KeePass 2.x
/// "password only" composite key), the KDF from the header is applied, and both
/// header and per-block authentication tags are verified before any plaintext
/// is produced. A wrong password or a tampered file is therefore reported as a
/// clean [`ImportExportError::InvalidKdbx`] instead of yielding garbage.
pub fn import_keepass_kdbx(
    bytes: &[u8],
    master_password: &str,
    now_ms: u64,
) -> Result<Vec<VaultEntry>, ImportExportError> {
    let header = parse_outer_header(bytes)?;
    let xml = match header.major {
        3 => read_kdbx3_xml(bytes, &header, master_password)?,
        4 => read_kdbx4_xml(bytes, &header, master_password)?,
        other => {
            return Err(invalid(format!(
                "unsupported KDBX major version {other}"
            )));
        }
    };
    import_keepass_xml(&xml, now_ms)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::io::Write;

    use cbc::Encryptor;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;
    use aes::cipher::BlockEncryptMut;

    const PASSWORD: &str = "correct horse battery staple";
    const XML_BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<KeePassFile>
  <Meta><Generator>Aropass</Generator><DatabaseName>Aropass</DatabaseName></Meta>
  <Root>
    <Group>
      <Name>Database</Name>
      <Entry>
        <UUID>entry-1</UUID>
        <String><Key>Title</Key><Value>GitHub</Value></String>
        <String><Key>UserName</Key><Value>octocat</Value></String>
        <String><Key>Password</Key><Value Protected="True">{PROTECTED}</Value></String>
        <String><Key>URL</Key><Value>https://github.com/login</Value></String>
        <String><Key>Notes</Key><Value>line one</Value></String>
        <String><Key>otp</Key><Value>otpauth://totp/GitHub:octocat?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&amp;issuer=GitHub</Value></String>
      </Entry>
      <Group>
        <Name>Work</Name>
        <Entry>
          <UUID>entry-2</UUID>
          <String><Key>Title</Key><Value>Corp VPN</Value></String>
          <String><Key>UserName</Key><Value>alice</Value></String>
          <String><Key>Password</Key><Value>vpn-secret</Value></String>
        </Entry>
      </Group>
    </Group>
  </Root>
</KeePassFile>"#;
    const PROTECTED_PLAINTEXT: &[u8] = b"p@ssw0rd-<-&->-secret";

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn aes_cbc_encrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
        let mut buffer = data.to_vec();
        buffer.resize(data.len() + 16, 0);
        let encryptor = Encryptor::<Aes256>::new_from_slices(key, iv).unwrap();
        let encrypted = encryptor
            .encrypt_padded_mut::<Pkcs7>(&mut buffer, data.len())
            .unwrap();
        encrypted.to_vec()
    }

    fn protected_b64(stream: &mut InnerStream, plaintext: &[u8]) -> String {
        let mut buffer = plaintext.to_vec();
        stream.apply(&mut buffer);
        BASE64_STANDARD.encode(buffer)
    }

    fn push_field3(file: &mut Vec<u8>, id: u8, value: &[u8]) {
        file.push(id);
        file.extend_from_slice(&u16::try_from(value.len()).unwrap().to_le_bytes());
        file.extend_from_slice(value);
    }    fn push_field4(file: &mut Vec<u8>, id: u8, value: &[u8]) {
        file.push(id);
        file.extend_from_slice(&u32::try_from(value.len()).unwrap().to_le_bytes());
        file.extend_from_slice(value);
    }

    fn variant_u32(name: &str, value: u32) -> Vec<u8> {
        let mut out = vec![0x04];
        out.extend_from_slice(&u32::try_from(name.len()).unwrap().to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&4_u32.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
        out
    }

    fn variant_u64(name: &str, value: u64) -> Vec<u8> {
        let mut out = vec![0x05];
        out.extend_from_slice(&u32::try_from(name.len()).unwrap().to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&8_u32.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
        out
    }

    fn variant_bytes(name: &str, value: &[u8]) -> Vec<u8> {
        let mut out = vec![0x42];
        out.extend_from_slice(&u32::try_from(name.len()).unwrap().to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&u32::try_from(value.len()).unwrap().to_le_bytes());
        out.extend_from_slice(value);
        out
    }

    fn variant_dict(items: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0x00, 0x01];
        for item in items {
            out.extend_from_slice(item);
        }
        out.push(0x00);
        out
    }

    /// Walks the KDBX 3.x TLV header, returning `(value_offset, value_len)` for `wanted`.
    fn kdbx3_field(file: &[u8], wanted: u8) -> Option<(usize, usize)> {
        let mut pos = 12_usize;
        while pos + 3 <= file.len() {
            let id = file[pos];
            let len = usize::from(u16::from_le_bytes([file[pos + 1], file[pos + 2]]));
            if id == wanted {
                return Some((pos + 3, len));
            }
            pos += 3 + len;
        }
        None
    }

    /// Byte offset just past the `EndOfHeader` record of a KDBX 3.x file.
    fn kdbx3_payload_offset(file: &[u8]) -> usize {
        let (offset, len) = kdbx3_field(file, 0).unwrap();
        offset + len
    }

    /// Builds a synthetic KDBX 3.1 database: AES-256-CBC + GZip + Salsa20.
    fn build_kdbx3(password: &str) -> Vec<u8> {
        let sample_xml = XML_BODY.replace(
            "{PROTECTED}",
            &protected_b64(
                &mut new_inner_stream(2, &[0x44_u8; 32]).unwrap(),
                PROTECTED_PLAINTEXT,
            ),
        );

        let composite = composite_key(password);
        let transform_seed = [0x11_u8; 32];
        let rounds = 64_u64;
        let transformed = aes_kdf_transform(&transform_seed, rounds, &composite).unwrap();

        let master_seed = [0x22_u8; 32];
        let mut key_material = Vec::new();
        key_material.extend_from_slice(&master_seed);
        key_material.extend_from_slice(&transformed);
        let main_key = sha256(&key_material);

        let iv = [0x33_u8; 16];
        let protected_stream_key = [0x44_u8; 32];
        let stream_start = [0x55_u8; 32];

        let compressed = gzip(sample_xml.as_bytes());
        let mut block_stream = Vec::new();
        block_stream.extend_from_slice(&0_u32.to_le_bytes());
        block_stream.extend_from_slice(&sha256(&compressed));
        block_stream.extend_from_slice(&u32::try_from(compressed.len()).unwrap().to_le_bytes());
        block_stream.extend_from_slice(&compressed);
        block_stream.extend_from_slice(&1_u32.to_le_bytes());
        block_stream.extend_from_slice(&[0_u8; 32]);
        block_stream.extend_from_slice(&0_u32.to_le_bytes());

        let mut plaintext = Vec::new();
        plaintext.extend_from_slice(&stream_start);
        plaintext.extend_from_slice(&block_stream);
        let payload = aes_cbc_encrypt(&main_key, &iv, &plaintext);

        let mut file = Vec::new();
        file.extend_from_slice(&SIG1);
        file.extend_from_slice(&SIG2_KDBX3_PLUS);
        file.extend_from_slice(&0x0003_0001_u32.to_le_bytes());
        push_field3(&mut file, 2, &UUID_CIPHER_AES256);
        push_field3(&mut file, 3, &1_u32.to_le_bytes());
        push_field3(&mut file, 4, &master_seed);
        push_field3(&mut file, 5, &transform_seed);
        push_field3(&mut file, 6, &rounds.to_le_bytes());
        push_field3(&mut file, 7, &iv);
        push_field3(&mut file, 8, &protected_stream_key);
        push_field3(&mut file, 9, &stream_start);
        push_field3(&mut file, 10, &2_u32.to_le_bytes());
        push_field3(&mut file, 0, &[0x0D, 0x0A, 0x0D, 0x0A]);
        file.extend_from_slice(&payload);
        file
    }

    /// Builds a synthetic KDBX 4.0 database: Argon2id + HMAC + GZip + ChaCha20.
    fn build_kdbx4(password: &str) -> Vec<u8> {
        let inner_key = [0x99_u8; 64];
        let sample_xml = XML_BODY.replace(
            "{PROTECTED}",
            &protected_b64(
                &mut new_inner_stream(3, &inner_key).unwrap(),
                PROTECTED_PLAINTEXT,
            ),
        );

        let composite = composite_key(password);
        let argon_salt = [0x66_u8; 32];
        let iterations = 2_u64;
        let memory_bytes = 8_192_u64;
        let parallelism = 1_u32;
        let transformed = argon2_transform(
            Algorithm::Argon2id,
            0x13,
            iterations,
            memory_bytes / 1024,
            parallelism,
            &argon_salt,
            &composite,
        )
        .unwrap();

        let master_seed = [0x77_u8; 32];
        let mut material = Vec::new();
        material.extend_from_slice(&master_seed);
        material.extend_from_slice(&transformed);
        let main_key = sha256(&material);

        let mut seed_material = material.clone();
        seed_material.push(0x01);
        let hmac_seed = sha512(&seed_material);

        let nonce = [0x88_u8; 12];
        let kdf_parameters = variant_dict(&[
            variant_bytes("$UUID", &UUID_KDF_ARGON2ID),
            variant_u32("V", 0x13),
            variant_bytes("S", &argon_salt),
            variant_u64("I", iterations),
            variant_u64("M", memory_bytes),
            variant_u32("P", parallelism),
        ]);

        let inner_header = {
            let mut out = Vec::new();
            push_field4(&mut out, 1, &3_u32.to_le_bytes());
            push_field4(&mut out, 2, &inner_key);
            push_field4(&mut out, 0, &[]);
            out
        };
        let mut inner_plaintext = inner_header;
        inner_plaintext.extend_from_slice(sample_xml.as_bytes());
        let compressed = gzip(&inner_plaintext);
        let ciphertext = chacha20_apply(&main_key, &nonce, &compressed).unwrap();

        let mut file = Vec::new();
        file.extend_from_slice(&SIG1);
        file.extend_from_slice(&SIG2_KDBX3_PLUS);
        file.extend_from_slice(&0x0004_0000_u32.to_le_bytes());
        push_field4(&mut file, 2, &UUID_CIPHER_CHACHA20);
        push_field4(&mut file, 3, &1_u32.to_le_bytes());
        push_field4(&mut file, 4, &master_seed);
        push_field4(&mut file, 7, &nonce);
        push_field4(&mut file, 11, &kdf_parameters);
        push_field4(&mut file, 0, &[0x0D, 0x0A, 0x0D, 0x0A]);

        let header_bytes = file.clone();
        let header_hash = sha256(&header_bytes);
        let mut header_key_material = Vec::new();
        header_key_material.extend_from_slice(&u64::MAX.to_le_bytes());
        header_key_material.extend_from_slice(&hmac_seed);
        let header_key = sha512(&header_key_material);
        let header_hmac = hmac_sha256(&header_key, &[&header_bytes]).unwrap();

        let mut out = header_bytes;
        out.extend_from_slice(&header_hash);
        out.extend_from_slice(&header_hmac);

        // Block 0 carries the ciphertext, block 1 is the empty terminator.
        for (index, data) in [(0_u64, ciphertext.as_slice()), (1_u64, &[][..])] {
            let mut key_material = Vec::new();
            key_material.extend_from_slice(&index.to_le_bytes());
            key_material.extend_from_slice(&hmac_seed);
            let block_key = sha512(&key_material);
            let size_bytes = u32::try_from(data.len()).unwrap().to_le_bytes();
            let tag = hmac_sha256(
                &block_key,
                &[&index.to_le_bytes(), &size_bytes, data],
            )
            .unwrap();
            out.extend_from_slice(&tag);
            out.extend_from_slice(&size_bytes);
            out.extend_from_slice(data);
        }
        out
    }

    fn assert_matches_expectations(entries: &[VaultEntry]) {
        assert_eq!(entries.len(), 2);
        let github = entries.iter().find(|e| e.id == "entry-1").unwrap();
        assert_eq!(github.title, "GitHub");
        assert_eq!(github.username, "octocat");
        assert_eq!(
            github.password,
            String::from_utf8(PROTECTED_PLAINTEXT.to_vec()).unwrap()
        );
        assert_eq!(github.url.as_deref(), Some("https://github.com/login"));
        assert_eq!(github.notes, "line one");
        assert!(github.folder.is_none());
        assert_eq!(github.otp.as_ref().unwrap().digits, 6);

        let vpn = entries.iter().find(|e| e.id == "entry-2").unwrap();
        assert_eq!(vpn.title, "Corp VPN");
        assert_eq!(vpn.password, "vpn-secret");
        assert_eq!(vpn.folder.as_deref(), Some("Work"));
    }

    #[test]
    fn opens_synthetic_kdbx31_aes_gzip_salsa20() {
        let file = build_kdbx3(PASSWORD);
        let entries = import_keepass_kdbx(&file, PASSWORD, 1_000).unwrap();
        assert_matches_expectations(&entries);
    }

    #[test]
    fn opens_synthetic_kdbx40_argon2id_hmac_gzip_chacha20() {
        let file = build_kdbx4(PASSWORD);
        let entries = import_keepass_kdbx(&file, PASSWORD, 1_000).unwrap();
        assert_matches_expectations(&entries);
    }

    #[test]
    fn rejects_wrong_password_on_both_versions() {
        let kdbx3 = build_kdbx3(PASSWORD);
        let err = import_keepass_kdbx(&kdbx3, "not-the-password", 1).unwrap_err();
        assert!(matches!(err, ImportExportError::InvalidKdbx(_)), "{err}");

        let kdbx4 = build_kdbx4(PASSWORD);
        let err = import_keepass_kdbx(&kdbx4, "not-the-password", 1).unwrap_err();
        assert!(matches!(err, ImportExportError::InvalidKdbx(_)), "{err}");
        let err = import_keepass_kdbx(&kdbx4, "", 1).unwrap_err();
        assert!(matches!(err, ImportExportError::InvalidKdbx(_)), "{err}");
    }

    #[test]
    fn rejects_tampered_payloads_and_headers() {
        let kdbx4 = build_kdbx4(PASSWORD);

        // Any single-bit flip inside the framed ciphertext breaks the block HMAC.
        let mut tampered = kdbx4.clone();
        let middle = kdbx4.len() / 2;
        tampered[middle] ^= 0x01;
        assert!(matches!(
            import_keepass_kdbx(&tampered, PASSWORD, 1),
            Err(ImportExportError::InvalidKdbx(_))
        ));

        // A header byte flip is caught by the header SHA-256 / HMAC.
        let mut tampered_header = kdbx4.clone();
        tampered_header[60] ^= 0x01;
        assert!(matches!(
            import_keepass_kdbx(&tampered_header, PASSWORD, 1),
            Err(ImportExportError::InvalidKdbx(_))
        ));

        // A stored header HMAC byte flip is caught as well.
        let mut tampered_tag = kdbx4.clone();
        let last_header_tag = parse_outer_header(&kdbx4).unwrap().end_offset + 32;
        tampered_tag[last_header_tag] ^= 0x01;
        assert!(matches!(
            import_keepass_kdbx(&tampered_tag, PASSWORD, 1),
            Err(ImportExportError::InvalidKdbx(_))
        ));

        // KDBX 3.1: corrupting the first ciphertext byte garbles StreamStartBytes.
        let kdbx3 = build_kdbx3(PASSWORD);
        let mut tampered3 = kdbx3.clone();
        let payload = kdbx3_payload_offset(&kdbx3);
        tampered3[payload] ^= 0x80;
        assert!(matches!(
            import_keepass_kdbx(&tampered3, PASSWORD, 1),
            Err(ImportExportError::InvalidKdbx(_))
        ));

        // KDBX 3.1: corrupting StreamStartBytes in the header is detected too.
        let mut tampered_start = kdbx3.clone();
        let (start_offset, _) = kdbx3_field(&kdbx3, 9).unwrap();
        tampered_start[start_offset] ^= 0xFF;
        assert!(matches!(
            import_keepass_kdbx(&tampered_start, PASSWORD, 1),
            Err(ImportExportError::InvalidKdbx(_))
        ));
    }

    #[test]
    fn rejects_unsupported_and_malformed_containers() {
        assert!(import_keepass_kdbx(b"", PASSWORD, 1).is_err());
        assert!(import_keepass_kdbx(b"not a database", PASSWORD, 1).is_err());

        // KeePass 1.x / KDBX 2.x second signatures are refused explicitly.
        let mut legacy = Vec::new();
        legacy.extend_from_slice(&SIG1);
        legacy.extend_from_slice(&SIG2_KDBX2);
        legacy.extend_from_slice(&0x0002_0000_u32.to_le_bytes());
        assert!(import_keepass_kdbx(&legacy, PASSWORD, 1).is_err());

        // KDBX 3.0 (ArcFour inner stream) is refused at the version gate.
        let mut v30 = Vec::new();
        v30.extend_from_slice(&SIG1);
        v30.extend_from_slice(&SIG2_KDBX3_PLUS);
        v30.extend_from_slice(&0x0003_0000_u32.to_le_bytes());
        assert!(import_keepass_kdbx(&v30, PASSWORD, 1).is_err());

        // A KDBX 3.1 header with an absurd AES-KDF round count must fail fast.
        let mut file = build_kdbx3(PASSWORD);
        let (rounds_offset, _) = kdbx3_field(&file, 6).unwrap();
        file[rounds_offset..rounds_offset + 8]
            .copy_from_slice(&9_000_000_u64.to_le_bytes());
        let err = import_keepass_kdbx(&file, PASSWORD, 1).unwrap_err();
        match err {
            ImportExportError::InvalidKdbx(message) => {
                assert!(message.contains("safety cap"), "{message}");
            }
            other => panic!("unexpected error {other}"),
        }

        // Truncated variants must never panic.
        let kdbx4 = build_kdbx4(PASSWORD);
        for cut in 0..96 {
            let truncated = kdbx4
                .get(..kdbx4.len().saturating_sub(cut))
                .unwrap_or_default();
            let _ = import_keepass_kdbx(truncated, PASSWORD, 1);
        }
        let kdbx3 = build_kdbx3(PASSWORD);
        for cut in 0..96 {
            let truncated = kdbx3
                .get(..kdbx3.len().saturating_sub(cut))
                .unwrap_or_default();
            let _ = import_keepass_kdbx(truncated, PASSWORD, 1);
        }
    }
}
