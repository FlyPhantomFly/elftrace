//! Read the entries of an APK (or any zip) without unpacking the whole file.
//!
//! An APK is a zip whose interesting members are the native libraries under
//! `lib/<abi>/` and the `classes*.dex` bytecode. The app already streams the
//! zip on the device; this module is the same door for an MCP client, plus
//! the entry extraction it needs.
//!
//! Only the central directory is trusted, and every offset and size is
//! checked against the buffer, because a hostile package can claim anything.

use std::io::Read;

/// Refuse a single entry bigger than this: an APK that inflates to gigabytes
/// from a few kilobytes is a decompression bomb, not a library.
pub const MAX_ENTRY: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, serde::Serialize)]
pub struct Entry {
    pub name: String,
    pub size: u64,
    pub compressed_size: u64,
    /// `stored` or `deflate`.
    pub method: &'static str,
    /// What the entry is for: `native`, `dex` or `other`.
    pub kind: &'static str,
    #[serde(skip)]
    local_offset: usize,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Package {
    pub path: String,
    pub entries: Vec<Entry>,
    pub libraries: usize,
    pub dex_files: usize,
    /// ABI folders present, most specific first (`arm64-v8a`, `armeabi-v7a`, ...).
    pub abis: Vec<String>,
    /// Hermes bundles, identified by entry name only; no header is read here.
    pub hermes_files: usize,
}

fn read_u16(bytes: &[u8], at: usize) -> Option<u16> {
    let slice = bytes.get(at..at + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let slice = bytes.get(at..at + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Find the end-of-central-directory record by scanning backwards for its
/// signature; a comment of up to 64 KiB may follow it.
fn eocd(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 22 {
        return None;
    }
    let start = bytes.len().saturating_sub(22 + 0xFFFF);
    (start..=bytes.len() - 22)
        .rev()
        .find(|&pos| bytes[pos..pos + 4] == [0x50, 0x4B, 0x05, 0x06])
}

fn kind_of(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("lib/") && lower.ends_with(".so") {
        "native"
    } else if lower.starts_with("classes") && lower.ends_with(".dex") {
        "dex"
    } else if lower.ends_with(".hbc") || lower.ends_with("index.android.bundle") {
        "hermes"
    } else {
        "other"
    }
}

pub fn abi_of(name: &str) -> Option<String> {
    let rest = name.strip_prefix("lib/")?;
    let abi = rest.split('/').next()?;
    if abi.is_empty() {
        None
    } else {
        Some(abi.to_string())
    }
}

/// Parse the central directory. Returns an error only for a buffer that is
/// not a zip at all; a single broken entry is skipped.
pub fn open(path: &str, bytes: &[u8]) -> Result<Package, String> {
    let end = eocd(bytes).ok_or("not a zip archive (no end-of-central-directory record)")?;
    let count = read_u16(bytes, end + 10).ok_or("truncated central directory")? as usize;
    let start = read_u32(bytes, end + 16).ok_or("truncated central directory")? as usize;
    if start > bytes.len() {
        return Err("central directory points past the end of the file".to_string());
    }
    let mut entries = Vec::with_capacity(count.min(8192));
    let mut cursor = start;
    for _ in 0..count {
        if read_u32(bytes, cursor) != Some(0x0201_4B50) {
            break;
        }
        let (
            Some(method),
            Some(compressed),
            Some(size),
            Some(name_len),
            Some(extra_len),
            Some(comment_len),
            Some(local),
        ) = (
            read_u16(bytes, cursor + 10),
            read_u32(bytes, cursor + 20),
            read_u32(bytes, cursor + 24),
            read_u16(bytes, cursor + 28),
            read_u16(bytes, cursor + 30),
            read_u16(bytes, cursor + 32),
            read_u32(bytes, cursor + 42),
        )
        else {
            break;
        };
        let name_at = cursor + 46;
        let Some(name_bytes) = bytes.get(name_at..name_at + name_len as usize) else {
            break;
        };
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        if !name.ends_with('/') {
            entries.push(Entry {
                kind: kind_of(&name),
                name,
                size: size as u64,
                compressed_size: compressed as u64,
                method: if method == 0 { "stored" } else { "deflate" },
                local_offset: local as usize,
            });
        }
        cursor = name_at + name_len as usize + extra_len as usize + comment_len as usize;
        if cursor > bytes.len() {
            break;
        }
    }
    let libraries = entries.iter().filter(|e| e.kind == "native").count();
    let dex_files = entries.iter().filter(|e| e.kind == "dex").count();
    let hermes_files = entries.iter().filter(|e| e.kind == "hermes").count();
    let mut abis: Vec<String> = entries
        .iter()
        .filter(|e| e.kind == "native")
        .filter_map(|e| abi_of(&e.name))
        .collect();
    abis.sort();
    abis.dedup_by(|a, b| a == b);
    // 64-bit ABIs first: they are what a modern device actually runs.
    abis.sort_by_key(|abi| std::cmp::Reverse(abi.contains("64")));
    Ok(Package {
        path: path.to_string(),
        entries,
        libraries,
        dex_files,
        abis,
        hermes_files,
    })
}

/// The uncompressed bytes of one entry.
pub fn extract(bytes: &[u8], entry: &Entry) -> Result<Vec<u8>, String> {
    let header = entry.local_offset;
    if read_u32(bytes, header) != Some(0x0403_4B50) {
        return Err(format!("'{}' has no local header at {header}", entry.name));
    }
    let Some(name_len) = read_u16(bytes, header + 26) else {
        return Err(format!("'{}' has a truncated local header", entry.name));
    };
    let Some(extra_len) = read_u16(bytes, header + 28) else {
        return Err(format!("'{}' has a truncated local header", entry.name));
    };
    let data_at = header + 30 + name_len as usize + extra_len as usize;
    if entry.size > MAX_ENTRY {
        return Err(format!(
            "'{}' claims {} bytes; over the {} byte limit",
            entry.name, entry.size, MAX_ENTRY
        ));
    }
    if entry.method == "stored" {
        let end = data_at
            .checked_add(entry.size as usize)
            .ok_or("entry offset overflow")?;
        let slice = bytes
            .get(data_at..end)
            .ok_or_else(|| format!("'{}' runs past the end of the file", entry.name))?;
        return Ok(slice.to_vec());
    }
    let compressed = entry.compressed_size as usize;
    let end = data_at
        .checked_add(compressed)
        .ok_or("entry offset overflow")?;
    let slice = bytes
        .get(data_at..end)
        .ok_or_else(|| format!("'{}' runs past the end of the file", entry.name))?;
    // Do not trust the header's size for the allocation: a tiny hostile APK
    // can claim 512 MB. Grow from a small buffer as bytes actually inflate,
    // stop one byte past the cap, and reject a size that disagrees with the
    // header instead of returning truncated data.
    let mut out = Vec::with_capacity((entry.size as usize).min(1 << 20));
    flate2::read::DeflateDecoder::new(slice)
        .take(MAX_ENTRY + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("cannot inflate '{}': {e}", entry.name))?;
    if out.len() as u64 > MAX_ENTRY {
        return Err(format!(
            "'{}' inflates past the {} byte limit",
            entry.name, MAX_ENTRY
        ));
    }
    if out.len() as u64 != entry.size {
        return Err(format!(
            "'{}' inflates to {} bytes but the header claims {}",
            entry.name,
            out.len(),
            entry.size
        ));
    }
    Ok(out)
}

/// Pick an entry: an explicit `name` (a `.so` or `classes.dex`), otherwise a
/// native library for an ABI (`arm64-v8a` etc.), preferring arm64, then arm,
/// then anything native.
pub fn pick_library<'a>(
    package: &'a Package,
    abi: Option<&str>,
    name: Option<&str>,
) -> Option<&'a Entry> {
    let natives = || package.entries.iter().filter(|e| e.kind == "native");
    if let Some(name) = name {
        if let Some(entry) = package.entries.iter().find(|e| e.name == name) {
            return Some(entry);
        }
        return natives().find(|e| e.name.ends_with(&format!("/{name}")));
    }
    if let Some(abi) = abi {
        let needle = format!("lib/{abi}/");
        if let Some(hit) = natives().find(|e| e.name.starts_with(&needle)) {
            return Some(hit);
        }
    }
    for preferred in [
        "lib/arm64-v8a/",
        "lib/armeabi-v7a/",
        "lib/x86_64/",
        "lib/x86/",
    ] {
        if let Some(hit) = natives().find(|e| e.name.starts_with(preferred)) {
            return Some(hit);
        }
    }
    natives().next()
}

/// One native library member with the ABI folder it lives in.
#[derive(Debug, Clone, serde::Serialize)]
pub struct NativeLibrary {
    pub name: String,
    pub abi: String,
    pub size: u64,
}

/// Header-level facts about one `classes*.dex`. No bytecode is parsed, so
/// this stays cheap even for a 17k-class DEX.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DexInfo {
    pub name: String,
    pub size: u64,
    pub version: Option<String>,
    pub classes: u32,
    pub methods: u32,
    pub strings: u32,
}

/// Read the ID counts out of a DEX header; `None` for anything that is not
/// a DEX (version 035–041 store the magic as `dex\n0NN\0`).
pub fn dex_header(bytes: &[u8]) -> Option<DexInfo> {
    if bytes.len() < 0x70 || bytes.get(..4)? != b"dex\n" || bytes.get(7) != Some(&0) {
        return None;
    }
    let version = std::str::from_utf8(bytes.get(4..7)?)
        .ok()
        .map(|v| v.to_string());
    Some(DexInfo {
        name: String::new(),
        size: bytes.len() as u64,
        version,
        classes: read_u32(bytes, 0x60)?,
        methods: read_u32(bytes, 0x58)?,
        strings: read_u32(bytes, 0x38)?,
    })
}

/// An entry by exact member name.
pub fn find<'a>(package: &'a Package, name: &str) -> Option<&'a Entry> {
    package.entries.iter().find(|e| e.name == name)
}

/// The APK signing schemes present and the SHA-256 of the signer certificate.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Signing {
    /// `v2`, `v3`, `v3.1` (APK Signing Block) and/or `v1` (JAR signature).
    pub schemes: Vec<String>,
    /// Lowercase hex SHA-256 over the first signer certificate's DER encoding.
    pub signer_sha256: Option<String>,
    /// True only when the content digests match the file's bytes *and* the
    /// signature over the signed data verifies with the embedded public key.
    pub verified: bool,
    /// `verified`, `modified`, `bad-signature`, `unsupported` or `unsigned`.
    pub verdict: String,
    pub verification_error: Option<String>,
    pub error: Option<String>,
}

const APK_SIG_MAGIC: &[u8; 16] = b"APK Sig Block 42";
const SIG_V2: u32 = 0x7109_871a;
const SIG_V3: u32 = 0xf053_68c0;
const SIG_V3_1: u32 = 0x1b93_ad61;

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    let slice = bytes.get(at..at.checked_add(8)?)?;
    let mut raw = [0u8; 8];
    raw.copy_from_slice(slice);
    Some(u64::from_le_bytes(raw))
}

/// The pairs region of the APK Signing Block, which sits immediately before
/// the central directory and ends with its size and magic.
/// The signing block's pairs region and the offset where the block starts
/// (which the content digest uses in place of the central-directory offset).
fn signing_block_at(bytes: &[u8]) -> Option<(usize, &[u8])> {
    let end = eocd(bytes)?;
    let cd = read_u32(bytes, end + 16)? as usize;
    let magic_at = cd.checked_sub(16)?;
    if bytes.get(magic_at..cd)? != APK_SIG_MAGIC {
        return None;
    }
    let size = usize::try_from(u64_at(bytes, cd - 24)?).ok()?;
    let start = cd.checked_sub(size.checked_add(8)?)?;
    let declared = usize::try_from(u64_at(bytes, start)?).ok()?;
    if declared != size {
        return None;
    }
    Some((start, bytes.get(start + 8..cd - 24)?))
}

/// A length-prefixed byte range: `(content, offset after it)`.
fn lp(bytes: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let len = read_u32(bytes, at)? as usize;
    let start = at + 4;
    let end = start.checked_add(len)?;
    Some((bytes.get(start..end)?, end))
}

/// One signer of a v2/v3 scheme block.
struct Signer<'a> {
    signed_data: &'a [u8],
    signatures: &'a [u8],
    public_key: &'a [u8],
}

fn first_signer(value: &[u8]) -> Option<Signer<'_>> {
    let (signers, _) = lp(value, 0)?;
    let (signer, _) = lp(signers, 0)?;
    let (signed_data, rest) = lp(signer, 0)?;
    let (signatures, after) = lp(signer, rest)?;
    let (public_key, _) = lp(signer, after)?;
    Some(Signer {
        signed_data,
        signatures,
        public_key,
    })
}

/// Every `(algorithm, digest)` pair in the signed data's digest sequence.
/// The sequence is itself length-prefixed, and so is every record in it.
fn digests(signed_data: &[u8]) -> Option<Vec<(u32, &[u8])>> {
    let (sequence, _) = lp(signed_data, 0)?;
    let mut out = Vec::new();
    let mut offset = 0;
    while offset < sequence.len() {
        let (record, next) = lp(sequence, offset)?;
        offset = next;
        let algorithm = read_u32(record, 0)?;
        let (digest, _) = lp(record, 4)?;
        out.push((algorithm, digest));
    }
    Some(out)
}

const CHUNK: usize = 1024 * 1024;

/// The APK Signature Scheme content digest over three sections (everything
/// before the signing block, the central directory, the end-of-central-
/// directory with its CD offset replaced by the block's start). Each section
/// splits into 1 MiB chunks hashed as `0xa5 || len || chunk`; the answer is one
/// hash over `0x5a || chunk count || all chunk digests`, in section order.
fn content_digest<D: sha2::Digest>(sections: [&[u8]; 3]) -> Vec<u8> {
    let mut chunk_digests = Vec::new();
    let mut count = 0u32;
    for section in sections {
        for chunk in section.chunks(CHUNK) {
            let mut per_chunk = D::new();
            per_chunk.update([0xa5]);
            per_chunk.update((chunk.len() as u32).to_le_bytes());
            per_chunk.update(chunk);
            chunk_digests.extend_from_slice(&per_chunk.finalize());
            count += 1;
        }
    }
    let mut digest = D::new();
    digest.update([0x5a]);
    digest.update(count.to_le_bytes());
    digest.update(&chunk_digests);
    digest.finalize().to_vec()
}

fn apk_content_digest(
    algorithm: u32,
    bytes: &[u8],
    block_start: usize,
    cd: usize,
    eocd_at: usize,
) -> Option<Vec<u8>> {
    let comment =
        u16::from_le_bytes(bytes.get(eocd_at + 20..eocd_at + 22)?.try_into().ok()?) as usize;
    let eocd_end = (eocd_at + 22 + comment).min(bytes.len());
    let mut tail = bytes.get(eocd_at..eocd_end)?.to_vec();
    tail.get_mut(16..20)?
        .copy_from_slice(&(block_start as u32).to_le_bytes());
    let sections = [bytes.get(..block_start)?, bytes.get(cd..eocd_at)?, &tail];
    Some(match algorithm {
        0x0101 | 0x0103 | 0x0201 => content_digest::<sha2::Sha256>(sections),
        0x0102 | 0x0104 | 0x0202 => content_digest::<sha2::Sha512>(sections),
        _ => return None,
    })
}

fn verify_signature(
    public_key: &[u8],
    algorithm: u32,
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    use sha2::Digest;
    match algorithm {
        0x0101..=0x0104 => {
            use rsa::pkcs8::DecodePublicKey;
            use rsa::signature::Verifier;
            let key = rsa::RsaPublicKey::from_public_key_der(public_key)
                .map_err(|error| error.to_string())?;
            let ok = match algorithm {
                0x0101 => rsa::pss::VerifyingKey::<sha2::Sha256>::new(key)
                    .verify(
                        message,
                        &rsa::pss::Signature::try_from(signature)
                            .map_err(|error| error.to_string())?,
                    )
                    .is_ok(),
                0x0102 => rsa::pss::VerifyingKey::<sha2::Sha512>::new(key)
                    .verify(
                        message,
                        &rsa::pss::Signature::try_from(signature)
                            .map_err(|error| error.to_string())?,
                    )
                    .is_ok(),
                0x0103 => key
                    .verify(
                        rsa::Pkcs1v15Sign::new::<sha2::Sha256>(),
                        &sha2::Sha256::digest(message),
                        signature,
                    )
                    .is_ok(),
                _ => key
                    .verify(
                        rsa::Pkcs1v15Sign::new::<sha2::Sha512>(),
                        &sha2::Sha512::digest(message),
                        signature,
                    )
                    .is_ok(),
            };
            if ok {
                Ok(())
            } else {
                Err("signature does not verify with the embedded key".to_string())
            }
        }
        0x0201 | 0x0202 => {
            use p256::ecdsa::signature::hazmat::PrehashVerifier;
            use p256::ecdsa::signature::Verifier;
            use p256::pkcs8::DecodePublicKey;
            let key = p256::ecdsa::VerifyingKey::from_public_key_der(public_key)
                .map_err(|error| error.to_string())?;
            let signature: p256::ecdsa::Signature =
                p256::ecdsa::Signature::from_der(signature).map_err(|error| error.to_string())?;
            let outcome = if algorithm == 0x0201 {
                key.verify(message, &signature)
            } else {
                let digest = sha2::Sha512::digest(message);
                key.verify_prehash(&digest, &signature)
            };
            outcome.map_err(|_| "signature does not verify with the embedded key".to_string())
        }
        other => Err(format!("no verifier for algorithm 0x{other:04x}")),
    }
}

/// `(verified, verdict, error)` for one v2/v3 signer block.
fn verify_scheme(
    bytes: &[u8],
    block_start: usize,
    cd: usize,
    eocd_at: usize,
    value: &[u8],
) -> (Option<bool>, Option<String>) {
    let Some(signer) = first_signer(value) else {
        return (Some(false), Some("signer block is truncated".to_string()));
    };
    let Some(signed_digests) = digests(signer.signed_data) else {
        return (
            Some(false),
            Some("signed data has no digest sequence".to_string()),
        );
    };
    let sequence = signer.signatures;
    let mut offset = 0;
    let mut last_error = "no signature this build can verify".to_string();
    while offset < sequence.len() {
        let Some((record, next)) = lp(sequence, offset) else {
            break;
        };
        offset = next;
        let Some(algorithm) = read_u32(record, 0) else {
            break;
        };
        let Some((signature, _)) = lp(record, 4) else {
            break;
        };
        match verify_signature(signer.public_key, algorithm, signer.signed_data, signature) {
            Ok(()) => {}
            Err(error) => {
                last_error = error;
                continue;
            }
        }
        let Some((_, recorded)) = signed_digests
            .iter()
            .find(|(recorded_algorithm, _)| *recorded_algorithm == algorithm)
        else {
            return (
                Some(false),
                Some("signed data has no digest for its algorithm".to_string()),
            );
        };
        let Some(computed) = apk_content_digest(algorithm, bytes, block_start, cd, eocd_at) else {
            return (
                Some(false),
                Some(format!("no digest for algorithm 0x{algorithm:04x}")),
            );
        };
        if computed != *recorded {
            return (
                Some(false),
                Some("content digest does not match the signed digest".to_string()),
            );
        }
        return (Some(true), None);
    }
    (Some(false), Some(last_error))
}

/// Walk v2/v3 scheme block → signers → signer → signed data → certificates
/// and return the first certificate's DER bytes.
fn first_certificate(value: &[u8]) -> Option<&[u8]> {
    let (signers, _) = lp(value, 0)?;
    let (signer, _) = lp(signers, 0)?;
    let (signed_data, _) = lp(signer, 0)?;
    let (_, after_digests) = lp(signed_data, 0)?;
    let (certificates, _) = lp(signed_data, after_digests)?;
    let (certificate, _) = lp(certificates, 0)?;
    (!certificate.is_empty()).then_some(certificate)
}

/// One DER element: its tag, its whole encoding and its content bytes.
fn der_at(bytes: &[u8], at: usize) -> Option<(u8, &[u8], &[u8], usize)> {
    let tag = *bytes.get(at)?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let first = *bytes.get(at + 1)? as usize;
    let (len, start) = if first < 0x80 {
        (first, at + 2)
    } else {
        let count = first & 0x7f;
        if count == 0 || count > 4 {
            return None;
        }
        let mut len = 0usize;
        for index in 0..count {
            len = (len << 8) | *bytes.get(at + 2 + index)? as usize;
        }
        (len, at + 2 + count)
    };
    let end = start.checked_add(len)?;
    Some((tag, bytes.get(at..end)?, bytes.get(start..end)?, end))
}

/// Re-encode one DER element around `content` (the authenticated attributes
/// are stored with an implicit `[0]` tag but signed with the `SET OF` tag).
fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.extend_from_slice(&[0x81, len as u8]);
    } else {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    }
    out.extend_from_slice(content);
    out
}

/// Standard base64, padding and line breaks tolerated.
fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut value = 0u32;
    let mut bits = 0u32;
    for byte in text.bytes() {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\r' | b'\n' | b' ' | b'\t' => continue,
            _ => return None,
        } as u32;
        value = (value << 6) | digit;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((value >> bits) as u8);
        }
    }
    Some(out)
}

/// Standard base64 with padding, for handing image bytes over the JSON bridge.
fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let triple = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(ALPHABET[(triple >> 18) as usize & 0x3f] as char);
        out.push(ALPHABET[(triple >> 12) as usize & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(triple >> 6) as usize & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[triple as usize & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

fn digest_with(algorithm: &str, data: &[u8]) -> Option<Vec<u8>> {
    use sha2::Digest;
    match algorithm {
        "SHA-256" => Some(sha2::Sha256::digest(data).to_vec()),
        "SHA-512" => Some(sha2::Sha512::digest(data).to_vec()),
        _ => None,
    }
}

/// `manifest`-style sections: the main attributes first, then one section per
/// signed entry. Lines starting with a single space continue the previous one.
fn manifest_sections(bytes: &[u8]) -> Vec<Vec<(String, String)>> {
    let text = String::from_utf8_lossy(bytes);
    let mut joined: Vec<String> = Vec::new();
    for line in text.split('\n') {
        let line = line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix(' ') {
            if let Some(last) = joined.last_mut() {
                last.push_str(rest);
                continue;
            }
        }
        joined.push(line.to_string());
    }
    let mut sections: Vec<Vec<(String, String)>> = vec![Vec::new()];
    for line in joined {
        if line.trim().is_empty() {
            if sections.last().is_some_and(|section| !section.is_empty()) {
                sections.push(Vec::new());
            }
            continue;
        }
        if let Some((key, value)) = line.split_once(':') {
            if let Some(section) = sections.last_mut() {
                section.push((key.trim().to_string(), value.trim().to_string()));
            }
        }
    }
    sections.retain(|section| !section.is_empty());
    sections
}

fn section_value<'a>(section: &'a [(String, String)], key: &str) -> Option<&'a str> {
    section
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(key))
        .map(|(_, value)| value.as_str())
}

/// The digest a MANIFEST.MF entry section carries, as `(algorithm, value)`.
fn section_digest(section: &[(String, String)]) -> Option<(&'static str, &str)> {
    for algorithm in ["SHA-256", "SHA-512"] {
        let key = format!("{algorithm}-Digest");
        if let Some(value) = section_value(section, &key) {
            return Some((algorithm, value));
        }
    }
    None
}

/// The `subjectPublicKeyInfo` of a DER certificate, as it appears in the cert.
///
/// `TBSCertificate` is walked structurally: `Name` values are the only
/// sequences whose content is a `SET`, `Validity` is the only one that starts
/// with a `Time`, and the key is the next sequence after issuer, validity and
/// subject have all been seen.
fn public_key_from_certificate(certificate: &[u8]) -> Option<&[u8]> {
    let (tag, _, body, _) = der_at(certificate, 0)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, _, tbs, _) = der_at(body, 0)?;
    if tag != 0x30 {
        return None;
    }
    let (first, _, _, after_first) = der_at(tbs, 0)?;
    let mut at = if first == 0xa0 { after_first } else { 0 };
    let mut names = 0;
    let mut validity = false;
    while let Some((tag, encoded, content, next)) = der_at(tbs, at) {
        at = next;
        if tag != 0x30 {
            continue;
        }
        let Some((first, _, _, _)) = der_at(content, 0) else {
            continue;
        };
        match first {
            0x31 => names += 1,
            0x17 | 0x18 if names == 1 => validity = true,
            _ if names == 2 && validity => return Some(encoded),
            _ => {}
        }
    }
    None
}

/// Map a signature-algorithm OID to the verifier ids `verify_signature` uses.
fn signature_algorithm(oid: &[u8]) -> Option<u32> {
    match oid {
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b] => Some(0x0103),
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d] => Some(0x0104),
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02] => Some(0x0201),
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04] => Some(0x0202),
        _ => None,
    }
}

fn message_digest_attribute(attributes: &[u8]) -> Option<&[u8]> {
    const MESSAGE_DIGEST: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
    let mut at = 0;
    while let Some((tag, _, attribute, next)) = der_at(attributes, at) {
        at = next;
        if tag != 0x30 {
            continue;
        }
        let (oid_tag, _, oid, after_oid) = der_at(attribute, 0)?;
        if oid_tag != 0x06 || oid != MESSAGE_DIGEST {
            continue;
        }
        let (_, _, values, _) = der_at(attribute, after_oid)?;
        let (_, _, value, _) = der_at(values, 0)?;
        return Some(value);
    }
    None
}

/// Verify a PKCS#7 SignedData blob over `message`, returning the signer
/// certificate's DER on success.
fn verify_pkcs7<'a>(der: &'a [u8], message: &[u8]) -> Result<&'a [u8], String> {
    let (tag, _, body, _) =
        der_at(der, 0).ok_or_else(|| "signature block is not DER".to_string())?;
    if tag != 0x30 {
        return Err("signature block is not a SignedData sequence".to_string());
    }
    // The block is a ContentInfo { OID, [0] SignedData }; a bare SignedData
    // starts with an INTEGER and is used as is.
    let mut signed_data = body;
    if let Some((0x06, _, _, after_oid)) = der_at(body, 0) {
        if let Some((0xa0, _, inner, _)) = der_at(body, after_oid) {
            if let Some((0x30, _, content, _)) = der_at(inner, 0) {
                signed_data = content;
            }
        }
    }
    let mut at = 0;
    let mut sets: Vec<&[u8]> = Vec::new();
    let mut certificates: Option<&[u8]> = None;
    while let Some((tag, _, content, next)) = der_at(signed_data, at) {
        at = next;
        match tag {
            0xa0 => certificates = Some(content),
            0x31 => sets.push(content),
            _ => {}
        }
    }
    if sets.len() < 2 {
        return Err("SignedData has no signer infos".to_string());
    }
    let signer_infos = sets[sets.len() - 1];
    let certificates = certificates.ok_or_else(|| "SignedData has no certificates".to_string())?;
    let (_, certificate, _, _) =
        der_at(certificates, 0).ok_or_else(|| "SignedData certificate set is empty".to_string())?;
    let public_key = public_key_from_certificate(certificate)
        .ok_or_else(|| "signer certificate has no public key".to_string())?;

    let (_, _, signer, _) =
        der_at(signer_infos, 0).ok_or_else(|| "signer info is truncated".to_string())?;
    let mut elements: Vec<(u8, &[u8])> = Vec::new();
    let mut at = 0;
    while at < signer.len() {
        let Some((tag, _, content, next)) = der_at(signer, at) else {
            break;
        };
        at = next;
        elements.push((tag, content));
    }
    if elements.len() < 5 {
        return Err("signer info is truncated".to_string());
    }
    let (_, digest_algorithm) = elements[2];
    let (digest_oid_tag, _, digest_oid, _) = der_at(digest_algorithm, 0)
        .ok_or_else(|| "signer info has no digest algorithm".to_string())?;
    if digest_oid_tag != 0x06 {
        return Err("signer info has no digest algorithm".to_string());
    }
    let digest_algorithm = match digest_oid {
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01] => "SHA-256",
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03] => "SHA-512",
        _ => return Err("signer info uses a digest this build does not know".to_string()),
    };
    let mut index = 3;
    let mut authenticated = None;
    if elements[index].0 == 0xa0 {
        authenticated = Some(elements[index].1);
        index += 1;
    }
    if elements.len() < index + 2 {
        return Err("signer info has no signature".to_string());
    }
    let (_, algorithm) = elements[index];
    let (signature_tag, signature) = elements[index + 1];
    if signature_tag != 0x04 {
        return Err("signer info has no signature".to_string());
    }
    let (oid_tag, _, oid, _) =
        der_at(algorithm, 0).ok_or_else(|| "signer info has no signature algorithm".to_string())?;
    if oid_tag != 0x06 {
        return Err("signer info has no signature algorithm".to_string());
    }
    let algorithm = signature_algorithm(oid)
        .ok_or_else(|| "signature algorithm is not one this build verifies".to_string())?;

    let signed_bytes = match authenticated {
        Some(attributes) => {
            let recorded = message_digest_attribute(attributes)
                .ok_or_else(|| "authenticated attributes have no message digest".to_string())?;
            let expected = digest_with(digest_algorithm, message)
                .ok_or_else(|| "message digest algorithm is unknown".to_string())?;
            if expected != recorded {
                return Err("the signature does not cover this .SF file".to_string());
            }
            der_wrap(0x31, attributes)
        }
        None => message.to_vec(),
    };
    verify_signature(public_key, algorithm, &signed_bytes, signature)?;
    Ok(certificate)
}

/// Verify a JAR (v1) signature: every entry against MANIFEST.MF, that manifest
/// against the .SF file, and the .SF against the PKCS#7 block. Returns the
/// verdict, the reason and the signer certificate.
fn verify_v1(bytes: &[u8], package: &Package) -> (Option<bool>, Option<String>, Option<Vec<u8>>) {
    let find = |suffix: &str| -> Option<&Entry> {
        package.entries.iter().find(|entry| {
            let name = entry.name.to_ascii_uppercase();
            name.starts_with("META-INF/")
                && name.ends_with(suffix)
                && !name["META-INF/".len()..].contains('/')
        })
    };
    let (Some(manifest), Some(sf), Some(block)) = (
        find("MANIFEST.MF"),
        find(".SF"),
        find(".RSA")
            .or_else(|| find(".EC"))
            .or_else(|| find(".DSA")),
    ) else {
        return (
            Some(false),
            Some(
                "a JAR signature needs MANIFEST.MF, an .SF file and a signature block".to_string(),
            ),
            None,
        );
    };
    let unreadable = |entry: &Entry| {
        (
            Some(false),
            Some(format!("'{}' cannot be read", entry.name)),
            None,
        )
    };
    let manifest_bytes = match extract(bytes, manifest) {
        Ok(data) => data,
        Err(_) => return unreadable(manifest),
    };
    let sections = manifest_sections(&manifest_bytes);
    let mut named: Vec<&str> = Vec::new();
    for section in sections.iter().skip(1) {
        let Some(name) = section_value(section, "Name") else {
            continue;
        };
        let Some((algorithm, recorded)) = section_digest(section) else {
            return (
                Some(false),
                Some(format!("'{name}' has no supported digest in MANIFEST.MF")),
                None,
            );
        };
        let Some(entry) = package.entries.iter().find(|entry| entry.name == name) else {
            return (
                Some(false),
                Some(format!(
                    "MANIFEST.MF names '{name}', which is not in the package"
                )),
                None,
            );
        };
        let Ok(data) = extract(bytes, entry) else {
            return unreadable(entry);
        };
        let Some(recorded) = base64_decode(recorded) else {
            return (
                Some(false),
                Some(format!("'{name}' has an unreadable digest in MANIFEST.MF")),
                None,
            );
        };
        if digest_with(algorithm, &data).as_deref() != Some(recorded.as_slice()) {
            return (
                Some(false),
                Some(format!("'{name}' does not match its MANIFEST.MF digest")),
                None,
            );
        }
        named.push(name);
    }
    for entry in &package.entries {
        if entry.name.starts_with("META-INF/") || entry.name.ends_with('/') {
            continue;
        }
        if !named.contains(&entry.name.as_str()) {
            return (
                Some(false),
                Some(format!("'{}' is not covered by MANIFEST.MF", entry.name)),
                None,
            );
        }
    }

    let sf_bytes = match extract(bytes, sf) {
        Ok(data) => data,
        Err(_) => return unreadable(sf),
    };
    let sf_sections = manifest_sections(&sf_bytes);
    let Some(main) = sf_sections.first() else {
        return (Some(false), Some("the .SF file is empty".to_string()), None);
    };
    let whole = ["SHA-256", "SHA-512"].into_iter().find_map(|algorithm| {
        section_value(main, &format!("{algorithm}-Digest-Manifest")).map(|value| (algorithm, value))
    });
    let Some((algorithm, recorded)) = whole else {
        return (
            Some(false),
            Some("the .SF file does not cover MANIFEST.MF".to_string()),
            None,
        );
    };
    let Some(recorded) = base64_decode(recorded) else {
        return (
            Some(false),
            Some("the .SF manifest digest is unreadable".to_string()),
            None,
        );
    };
    if digest_with(algorithm, &manifest_bytes).as_deref() != Some(recorded.as_slice()) {
        return (
            Some(false),
            Some("MANIFEST.MF does not match the .SF signature file".to_string()),
            None,
        );
    }

    let block_bytes = match extract(bytes, block) {
        Ok(data) => data,
        Err(_) => return unreadable(block),
    };
    match verify_pkcs7(&block_bytes, &sf_bytes) {
        Ok(certificate) => (Some(true), None, Some(certificate.to_vec())),
        Err(error) => (Some(false), Some(error), None),
    }
}

/// Read the signing schemes and the signer certificate digest. Never fails:
/// an unsigned or malformed block is reported in the struct.
pub fn signing(bytes: &[u8], package: &Package) -> Signing {
    let mut signing = Signing::default();
    let has_v1 = package.entries.iter().any(|entry| {
        let name = entry.name.to_ascii_uppercase();
        name.starts_with("META-INF/")
            && (name.ends_with(".RSA") || name.ends_with(".DSA") || name.ends_with(".EC"))
    });

    let mut certificate: Option<&[u8]> = None;
    let mut v1_certificate: Option<Vec<u8>> = None;
    // v3 is checked in preference to v2: it is the scheme newer devices enforce.
    let mut v2_check: Option<(usize, usize, usize, &[u8])> = None;
    let mut v3_check: Option<(usize, usize, usize, &[u8])> = None;
    if let Some((block_start, pairs)) = signing_block_at(bytes) {
        let eocd_at = eocd(bytes).unwrap_or(0);
        let cd = read_u32(bytes, eocd_at + 16).unwrap_or(0) as usize;
        let mut offset = 0;
        while offset + 12 <= pairs.len() {
            let Some(len) = u64_at(pairs, offset) else {
                break;
            };
            let len = match usize::try_from(len) {
                Ok(len) if len >= 4 => len,
                _ => break,
            };
            let Some(id) = read_u32(pairs, offset + 8) else {
                break;
            };
            let Some(end) = (offset + 8).checked_add(len) else {
                break;
            };
            let Some(value) = pairs.get(offset + 12..end) else {
                break;
            };
            let scheme = match id {
                SIG_V2 => Some("v2"),
                SIG_V3 => Some("v3"),
                SIG_V3_1 => Some("v3.1"),
                _ => None,
            };
            if let Some(scheme) = scheme {
                if !signing.schemes.iter().any(|s| s == scheme) {
                    signing.schemes.push(scheme.to_string());
                }
                if certificate.is_none() {
                    certificate = first_certificate(value);
                }
                let slot = if id == SIG_V2 {
                    &mut v2_check
                } else {
                    &mut v3_check
                };
                if slot.is_none() {
                    *slot = Some((block_start, cd, eocd_at, value));
                }
            }
            offset = end;
        }
    }
    let check = v3_check.or(v2_check);
    if has_v1 {
        signing.schemes.push("v1".to_string());
    }
    if certificate.is_none()
        && signing
            .schemes
            .iter()
            .any(|s| s == "v2" || s == "v3" || s == "v3.1")
    {
        signing.error = Some("signing block has no readable signer certificate".to_string());
    }
    match check {
        Some((block_start, cd, eocd_at, value)) => {
            let (verified, error) = verify_scheme(bytes, block_start, cd, eocd_at, value);
            signing.verified = verified.unwrap_or(false);
            signing.verdict = if signing.verified {
                "verified"
            } else {
                "unverified"
            }
            .to_string();
            signing.verification_error = error;
        }
        None if has_v1 => {
            let (verified, error, der) = verify_v1(bytes, package);
            signing.verified = verified.unwrap_or(false);
            signing.verdict = if signing.verified {
                "verified"
            } else {
                "v1-unverified"
            }
            .to_string();
            signing.verification_error = error;
            v1_certificate = der;
        }
        None => signing.verdict = "unsigned".to_string(),
    }
    if certificate.is_none() {
        certificate = v1_certificate.as_deref();
    }
    if let Some(der) = certificate {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(der);
        signing.signer_sha256 = Some(digest.iter().map(|b| format!("{b:02x}")).collect());
    }
    signing
}

/// Everything phase one of APK support reports about a package.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Summary {
    pub path: String,
    pub package: Option<String>,
    pub version_name: Option<String>,
    pub version_code: Option<i64>,
    pub min_sdk: Option<i64>,
    pub target_sdk: Option<i64>,
    pub abis: Vec<String>,
    pub dex_files: Vec<String>,
    /// Hermes bundle members (`.hbc`/`.bundle`), listed by name only; no
    /// bytecode is parsed now that the Hermes engine is gone.
    pub hermes_files: Vec<String>,
    /// Per-DEX identity counts, read from each header.
    pub dex: Vec<DexInfo>,
    pub libraries: Vec<NativeLibrary>,
    pub signing: Signing,
    pub manifest: Option<crate::manifest::Manifest>,
    /// Why the manifest could not be read, when it could not.
    pub manifest_error: Option<String>,
    /// Named resources in `resources.arsc`, per type; absent without a table.
    pub resources: Option<ResourceSummary>,
    pub resources_error: Option<String>,
}

/// The parsed resource table of an APK. `resources.arsc` is optional in a
/// package, so a missing table is a plain error, not a parse failure.
pub fn resource_table(package: &Package, bytes: &[u8]) -> Result<crate::resources::Table, String> {
    let entry =
        find(package, "resources.arsc").ok_or("the package has no resources.arsc at its root")?;
    let data = extract(bytes, entry)?;
    crate::resources::parse(&data)
}

/// Counts of the named resources in an APK, per resource type.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ResourceSummary {
    pub total: usize,
    pub named: usize,
    pub types: std::collections::BTreeMap<String, usize>,
}

/// Read the manifest facts out of an APK buffer, resolving `android:label` and
/// `android:icon` through `resources.arsc` when the manifest references them.
pub fn manifest(package: &Package, bytes: &[u8]) -> Result<crate::manifest::Manifest, String> {
    let entry = find(package, "AndroidManifest.xml")
        .ok_or("the package has no AndroidManifest.xml at its root")?;
    let data = extract(bytes, entry)?;
    let mut facts = crate::manifest::parse(&data)?;
    if facts.label_ref.is_some() || facts.icon_ref.is_some() {
        let table = find(package, "resources.arsc")
            .and_then(|entry| extract(bytes, entry).ok())
            .and_then(|data| crate::resources::parse(&data).ok());
        if let Some(table) = table {
            if facts.label_ref.is_some() {
                facts.label = facts.label_ref.and_then(|id| table.text(id));
            }
            if facts.icon_ref.is_some() {
                facts.icon = facts.icon_ref.and_then(|id| table.text(id));
            }
        }
    }
    Ok(facts)
}

/// A launcher icon taken out of the package: the manifest's choice when it is
/// a raster, otherwise the best raster sharing its name (an `<adaptive-icon>`
/// points at an XML, and the launcher itself falls back to a bitmap).
#[derive(Debug, Clone, serde::Serialize)]
pub struct Icon {
    /// Zip member the bytes came from.
    pub path: String,
    pub mime: String,
    pub size: usize,
    pub density: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    /// The manifest names an adaptive-icon XML rather than this file.
    pub adaptive: bool,
    /// The manifest's own value, unresolved.
    pub declared: Option<String>,
    /// Every raster with the chosen name, highest density first.
    pub candidates: Vec<String>,
    /// Base64 image bytes; `None` when the file is above `MAX_ICON_BYTES`.
    pub data_base64: Option<String>,
}

/// Refuse to inline an icon bigger than this into a JSON reply.
pub const MAX_ICON_BYTES: usize = 1024 * 1024;

fn raster_mime(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".png") {
        Some("image/png")
    } else if lower.ends_with(".webp") {
        Some("image/webp")
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        Some("image/jpeg")
    } else {
        None
    }
}

fn file_stem(name: &str) -> &str {
    let base = name.rsplit('/').next().unwrap_or(name);
    base.rsplit_once('.').map(|(stem, _)| stem).unwrap_or(base)
}

/// The density bucket a resource folder names (`res/mipmap-xxhdpi-v4` → `xxhdpi`).
fn density_token(name: &str) -> Option<String> {
    let dir = name.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
    let segment = dir.rsplit_once('/').map(|(_, last)| last).unwrap_or(dir);
    let token = segment
        .split_once('-')
        .map(|(_, rest)| rest.split('-').next().unwrap_or(""))?;
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

fn density_rank(name: &str) -> u32 {
    match density_token(name).as_deref() {
        Some("xxxhdpi") => 640,
        Some("xxhdpi") => 480,
        Some("xhdpi") => 320,
        Some("hdpi") => 240,
        Some("mdpi") => 160,
        Some("ldpi") => 120,
        Some("nodpi") => 100,
        _ => 0,
    }
}

/// Intrinsic size of a PNG (IHDR) or a WebP (VP8X/VP8L header); `None` for
/// anything else or a truncated header.
fn image_size(data: &[u8]) -> (Option<u32>, Option<u32>) {
    let be32 = |at: usize| -> Option<u32> {
        data.get(at..at + 4)
            .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    };
    if data.starts_with(&[0x89, b'P', b'N', b'G']) && data.len() >= 24 {
        return (be32(16), be32(20));
    }
    if data.len() >= 30 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        let le24 = |at: usize| -> Option<u32> {
            let s = data.get(at..at + 3)?;
            Some(s[0] as u32 | (s[1] as u32) << 8 | (s[2] as u32) << 16)
        };
        match &data[12..16] {
            b"VP8X" => return (le24(24).map(|w| w + 1), le24(27).map(|h| h + 1)),
            b"VP8L" if data.len() >= 25 && data[20] == 0x2f => {
                let bits = u32::from_le_bytes([data[21], data[22], data[23], data[24]]);
                return (Some((bits & 0x3fff) + 1), Some(((bits >> 14) & 0x3fff) + 1));
            }
            _ => {}
        }
    }
    (None, None)
}

/// Find the launcher icon and read its bytes.
pub fn icon(package: &Package, bytes: &[u8]) -> Result<Icon, String> {
    // An unreadable manifest only costs us the declared name; the fallback
    // scan below still finds the conventional launcher rasters.
    let declared = manifest(package, bytes).ok().and_then(|facts| facts.icon);
    let adaptive = declared
        .as_deref()
        .map(|path| path.to_ascii_lowercase().ends_with(".xml"))
        .unwrap_or(false);
    let stem = declared
        .as_deref()
        .map(file_stem)
        .filter(|stem| !stem.is_empty());

    let rasters = || {
        package
            .entries
            .iter()
            .filter(|entry| entry.name.starts_with("res/") && raster_mime(&entry.name).is_some())
    };
    let mut candidates: Vec<&Entry> = match stem {
        Some(stem) => rasters().filter(|e| file_stem(&e.name) == stem).collect(),
        None => Vec::new(),
    };
    if candidates.is_empty() {
        candidates = rasters()
            .filter(|e| matches!(file_stem(&e.name), "ic_launcher" | "app_icon" | "icon"))
            .collect();
    }
    if candidates.is_empty() {
        return Err(match declared.as_deref() {
            Some(path) if adaptive => format!(
                "the launcher icon is an adaptive icon ({path}) with no raster layer; nothing to extract"
            ),
            Some(path) => format!(
                "the declared launcher icon ({path}) has no raster file in the package"
            ),
            None => "the package declares no launcher icon and ships no raster one".to_string(),
        });
    }

    candidates.sort_by(|a, b| {
        density_rank(&b.name)
            .cmp(&density_rank(&a.name))
            .then_with(|| a.name.cmp(&b.name))
    });
    let chosen = candidates[0];
    let data = extract(bytes, chosen)?;
    let (width, height) = image_size(&data);
    Ok(Icon {
        path: chosen.name.clone(),
        mime: raster_mime(&chosen.name)
            .unwrap_or("application/octet-stream")
            .to_string(),
        size: data.len(),
        density: density_token(&chosen.name),
        width,
        height,
        adaptive,
        declared,
        candidates: candidates.iter().take(8).map(|e| e.name.clone()).collect(),
        data_base64: (data.len() <= MAX_ICON_BYTES).then(|| base64_encode(&data)),
    })
}

/// Summarise an APK: identity and SDK range, native libraries, DEX list and
/// signing. A missing or unreadable manifest is reported, not fatal.
pub fn summarize(path: &str, bytes: &[u8]) -> Result<Summary, String> {
    let package = open(path, bytes)?;
    let (manifest, manifest_error) = match manifest(&package, bytes) {
        Ok(manifest) => (Some(manifest), None),
        Err(error) => (None, Some(error)),
    };
    let mut dex_files: Vec<String> = package
        .entries
        .iter()
        .filter(|e| e.kind == "dex")
        .map(|e| e.name.clone())
        .collect();
    dex_files.sort();
    let mut dex = Vec::new();
    for name in &dex_files {
        let Some(entry) = find(&package, name) else {
            continue;
        };
        let Ok(data) = extract(bytes, entry) else {
            continue;
        };
        let Some(mut info) = dex_header(&data) else {
            continue;
        };
        info.name = name.clone();
        dex.push(info);
    }
    let mut libraries: Vec<NativeLibrary> = package
        .entries
        .iter()
        .filter(|e| e.kind == "native")
        .map(|e| NativeLibrary {
            name: e.name.clone(),
            abi: abi_of(&e.name).unwrap_or_default(),
            size: e.size,
        })
        .collect();
    libraries.sort_by(|a, b| a.name.cmp(&b.name));
    let mut hermes_files: Vec<String> = package
        .entries
        .iter()
        .filter(|e| e.kind == "hermes")
        .map(|e| e.name.clone())
        .collect();
    hermes_files.sort();
    let signing = signing(bytes, &package);
    let (resources, resources_error) = match resource_table(&package, bytes) {
        Ok(table) => (
            Some(ResourceSummary {
                total: table.entry_count(),
                named: table.type_counts().values().sum(),
                types: table.type_counts(),
            }),
            None,
        ),
        Err(error) => (None, Some(error)),
    };
    let detail = manifest.as_ref();
    Ok(Summary {
        path: package.path.clone(),
        package: detail.and_then(|m| m.package.clone()),
        version_name: detail.and_then(|m| m.version_name.clone()),
        version_code: detail.and_then(|m| m.version_code),
        min_sdk: detail.and_then(|m| m.min_sdk),
        target_sdk: detail.and_then(|m| m.target_sdk),
        abis: package.abis.clone(),
        dex_files,
        dex,
        hermes_files,
        libraries,
        signing,
        manifest,
        manifest_error,
        resources,
        resources_error,
    })
}
