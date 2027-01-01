//! APK/zip reader: central-directory listing, stored and deflated entries,
//! ABI selection and hostile-input limits.

use elftrace::apk;
use std::io::Write;

struct ZipBuilder {
    body: Vec<u8>,
    central: Vec<u8>,
    count: u16,
}

impl ZipBuilder {
    fn new() -> Self {
        Self {
            body: Vec::new(),
            central: Vec::new(),
            count: 0,
        }
    }

    fn add(&mut self, name: &str, data: &[u8], deflate: bool) {
        let offset = self.body.len() as u32;
        let stored = if deflate {
            let mut encoder =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(data).unwrap();
            encoder.finish().unwrap()
        } else {
            data.to_vec()
        };
        let method: u16 = if deflate { 8 } else { 0 };
        let mut local = Vec::new();
        local.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        local.extend_from_slice(&20u16.to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(&method.to_le_bytes());
        local.extend_from_slice(&0u32.to_le_bytes());
        local.extend_from_slice(&0u32.to_le_bytes());
        local.extend_from_slice(&(stored.len() as u32).to_le_bytes());
        local.extend_from_slice(&(data.len() as u32).to_le_bytes());
        local.extend_from_slice(&(name.len() as u16).to_le_bytes());
        local.extend_from_slice(&0u16.to_le_bytes());
        local.extend_from_slice(name.as_bytes());
        local.extend_from_slice(&stored);
        self.body.extend(local);

        self.central
            .extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        self.central.extend_from_slice(&20u16.to_le_bytes());
        self.central.extend_from_slice(&20u16.to_le_bytes());
        self.central.extend_from_slice(&0u16.to_le_bytes());
        self.central.extend_from_slice(&method.to_le_bytes());
        self.central.extend_from_slice(&0u32.to_le_bytes());
        self.central.extend_from_slice(&0u32.to_le_bytes());
        self.central
            .extend_from_slice(&(stored.len() as u32).to_le_bytes());
        self.central
            .extend_from_slice(&(data.len() as u32).to_le_bytes());
        self.central
            .extend_from_slice(&(name.len() as u16).to_le_bytes());
        self.central.extend_from_slice(&0u16.to_le_bytes());
        self.central.extend_from_slice(&0u16.to_le_bytes());
        self.central.extend_from_slice(&0u16.to_le_bytes());
        self.central.extend_from_slice(&0u16.to_le_bytes());
        self.central.extend_from_slice(&0u32.to_le_bytes());
        self.central.extend_from_slice(&offset.to_le_bytes());
        self.central.extend_from_slice(name.as_bytes());
        self.count += 1;
    }

    fn finish(self) -> Vec<u8> {
        let start = self.body.len() as u32;
        let mut out = self.body;
        out.extend_from_slice(&self.central);
        out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&self.count.to_le_bytes());
        out.extend_from_slice(&self.count.to_le_bytes());
        out.extend_from_slice(&(self.central.len() as u32).to_le_bytes());
        out.extend_from_slice(&start.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }
}

fn sample() -> Vec<u8> {
    let mut zip = ZipBuilder::new();
    zip.add("lib/arm64-v8a/libnative.so", b"\x7fELF arm64 payload", true);
    zip.add("lib/armeabi-v7a/libnative.so", b"\x7fELF arm32", true);
    zip.add("classes.dex", b"dex\n035\0", false);
    zip.add("res/layout/main.xml", b"<xml/>", false);
    zip.finish()
}

#[test]
fn lists_native_libraries_and_dex_entries() {
    let bytes = sample();
    let package = apk::open("app.apk", &bytes).expect("zip parses");
    assert_eq!(package.libraries, 2);
    assert_eq!(package.dex_files, 1);
    assert_eq!(package.abis, vec!["arm64-v8a", "armeabi-v7a"]);
    assert_eq!(package.entries.len(), 4);
}

#[test]
fn extracts_stored_and_deflated_entries() {
    let bytes = sample();
    let package = apk::open("app.apk", &bytes).expect("zip parses");
    let native = apk::pick_library(&package, Some("armeabi-v7a"), None).expect("arm32 library");
    assert_eq!(native.name, "lib/armeabi-v7a/libnative.so");
    assert_eq!(apk::extract(&bytes, native).unwrap(), b"\x7fELF arm32");

    let dex = package
        .entries
        .iter()
        .find(|entry| entry.kind == "dex")
        .expect("dex entry");
    assert_eq!(apk::extract(&bytes, dex).unwrap(), b"dex\n035\0");
}

#[test]
fn picks_the_64_bit_library_by_default() {
    let bytes = sample();
    let package = apk::open("app.apk", &bytes).expect("zip parses");
    assert_eq!(package.abis[0], "arm64-v8a");
    let picked = apk::pick_library(&package, None, None).expect("a library");
    assert_eq!(picked.name, "lib/arm64-v8a/libnative.so");
}

#[test]
fn an_explicit_member_name_can_take_a_dex_file() {
    let bytes = sample();
    let package = apk::open("app.apk", &bytes).expect("zip parses");
    let picked = apk::pick_library(&package, None, Some("classes.dex")).expect("dex entry");
    assert_eq!(picked.kind, "dex");
    assert_eq!(apk::extract(&bytes, picked).unwrap(), b"dex\n035\0");
}

#[test]
fn a_deflated_entry_must_match_its_header_size() {
    let bytes = sample();
    let package = apk::open("app.apk", &bytes).expect("zip parses");
    let mut entry = package
        .entries
        .iter()
        .find(|entry| entry.method == "deflate")
        .expect("a deflated entry")
        .clone();
    // A small hostile header can claim a large size; inflating must not
    // allocate that size up front, and a mismatch is an error.
    entry.size = 256 * 1024 * 1024;
    let err = apk::extract(&bytes, &entry).expect_err("size mismatch must fail");
    assert!(err.contains("header claims"), "{err}");
}

#[test]
fn a_truncated_buffer_is_rejected_not_panicked() {
    let bytes = sample();
    assert!(apk::open("half.apk", &bytes[..bytes.len() / 2]).is_err());
    assert!(apk::open("empty.apk", &[]).is_err());
    assert!(apk::open("text.apk", b"not a zip at all, just some words").is_err());
}

#[test]
fn a_hostile_size_is_refused() {
    let bytes = sample();
    let package = apk::open("app.apk", &bytes).expect("zip parses");
    let mut entry = package.entries[0].clone();
    entry.size = apk::MAX_ENTRY + 1;
    let err = apk::extract(&bytes, &entry).expect_err("oversized entry must be refused");
    assert!(err.contains("limit"), "unexpected error: {err}");
}

/// Splice an APK Signing Block carrying one v2 signer before the central
/// directory, the way apksigner lays it out.
fn with_signing_block(zip: Vec<u8>, cert: &[u8]) -> Vec<u8> {
    let eocd = zip.len() - 22;
    let cd = u32::from_le_bytes(zip[eocd + 16..eocd + 20].try_into().unwrap()) as usize;

    let mut certificates = Vec::new();
    certificates.extend_from_slice(&(cert.len() as u32).to_le_bytes());
    certificates.extend_from_slice(cert);

    let mut signed_data = Vec::new();
    signed_data.extend_from_slice(&0u32.to_le_bytes()); // no digests
    signed_data.extend_from_slice(&(certificates.len() as u32).to_le_bytes());
    signed_data.extend_from_slice(&certificates);
    signed_data.extend_from_slice(&0u32.to_le_bytes()); // no attributes

    let mut signer = Vec::new();
    signer.extend_from_slice(&(signed_data.len() as u32).to_le_bytes());
    signer.extend_from_slice(&signed_data);
    signer.extend_from_slice(&0u32.to_le_bytes()); // signatures
    signer.extend_from_slice(&0u32.to_le_bytes()); // public key

    let mut signers = Vec::new();
    signers.extend_from_slice(&(signer.len() as u32).to_le_bytes());
    signers.extend_from_slice(&signer);

    let mut value = Vec::new();
    value.extend_from_slice(&(signers.len() as u32).to_le_bytes());
    value.extend_from_slice(&signers);

    let mut pair = Vec::new();
    pair.extend_from_slice(&((4 + value.len()) as u64).to_le_bytes());
    pair.extend_from_slice(&0x7109_871au32.to_le_bytes());
    pair.extend_from_slice(&value);

    // The trailing size counts the pairs plus its own 8 bytes and the magic.
    let size = (pair.len() + 8 + 16) as u64;
    let mut block = Vec::new();
    block.extend_from_slice(&size.to_le_bytes());
    block.extend_from_slice(&pair);
    block.extend_from_slice(&size.to_le_bytes());
    block.extend_from_slice(b"APK Sig Block 42");

    let new_cd = (cd + block.len()) as u32;
    let mut out = Vec::new();
    out.extend_from_slice(&zip[..cd]);
    out.extend_from_slice(&block);
    out.extend_from_slice(&zip[cd..]);
    let at = out.len() - 22 + 16;
    out[at..at + 4].copy_from_slice(&new_cd.to_le_bytes());
    out
}

#[test]
fn reads_the_v2_signer_certificate_digest() {
    let cert = b"FAKE CERT DER";
    let bytes = with_signing_block(sample(), cert);
    let package = apk::open("signed.apk", &bytes).expect("zip parses");
    let signing = apk::signing(&bytes, &package);
    assert_eq!(signing.schemes, vec!["v2"]);
    // SHA-256("FAKE CERT DER")
    assert_eq!(
        signing.signer_sha256.as_deref(),
        Some("87cb94b21a6d31739a9db16dc02f39f1720d7c90a664915afc2eb863b729b2ce")
    );
}

#[test]
fn an_unsigned_zip_reports_no_scheme() {
    let bytes = sample();
    let package = apk::open("app.apk", &bytes).expect("zip parses");
    let signing = apk::signing(&bytes, &package);
    assert!(signing.schemes.is_empty());
    assert!(signing.signer_sha256.is_none());
}

fn dex_header(version: &str, classes: u32, methods: u32, strings: u32) -> Vec<u8> {
    let mut out = vec![0u8; 0x70];
    out[..8].copy_from_slice(format!("dex\n{version}\0").as_bytes());
    out[0x38..0x3c].copy_from_slice(&strings.to_le_bytes());
    out[0x58..0x5c].copy_from_slice(&methods.to_le_bytes());
    out[0x60..0x64].copy_from_slice(&classes.to_le_bytes());
    out
}

#[test]
fn summarizes_the_dex_header_counts() {
    let mut zip = ZipBuilder::new();
    zip.add("classes.dex", &dex_header("035", 10, 200, 900), true);
    zip.add("classes2.dex", &dex_header("039", 5, 100, 400), true);
    zip.add("lib/arm64-v8a/libx.so", b"ELF", false);
    let bytes = zip.finish();
    let summary = apk::summarize("app.apk", &bytes).expect("summarizes");
    assert_eq!(summary.dex.len(), 2);
    assert_eq!(summary.dex[0].name, "classes.dex");
    assert_eq!(summary.dex[0].version.as_deref(), Some("035"));
    assert_eq!(summary.dex[0].classes, 10);
    assert_eq!(summary.dex[0].methods, 200);
    assert_eq!(summary.dex[0].strings, 900);
    assert_eq!(summary.dex[1].classes, 5);
    assert!(apk::dex_header(b"not a dex").is_none());
}

#[test]
fn a_dex_entry_that_is_not_a_dex_is_skipped() {
    let mut zip = ZipBuilder::new();
    zip.add("classes.dex", b"garbage in a dex name", false);
    let summary = apk::summarize("app.apk", &zip.finish()).expect("summarizes");
    assert!(summary.dex.is_empty());
    assert_eq!(summary.dex_files, vec!["classes.dex"]);
}

fn test_key() -> &'static rsa::PrivateKey {
    static KEY: std::sync::OnceLock<rsa::PrivateKey> = std::sync::OnceLock::new();
    KEY.get_or_init(|| rsa::PrivateKey::new(&mut rand::rng(), 2048).expect("test key"))
}

fn length_prefixed(bytes: &[u8]) -> Vec<u8> {
    let mut out = (bytes.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

/// The content digest of an unsigned APK, built independently of the crate:
/// the signing block starts where the central directory starts, so the EOCD
/// needs no CD-offset rewrite.
fn apk_content_digest(zip: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    let eocd = zip.len() - 22;
    let cd = u32::from_le_bytes(zip[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    let mut chunk_digests = Vec::new();
    for section in [&zip[..cd], &zip[cd..eocd], &zip[eocd..]] {
        for chunk in section.chunks(1024 * 1024) {
            let mut per_chunk = sha2::Sha256::new();
            per_chunk.update([0xa5]);
            per_chunk.update((chunk.len() as u32).to_le_bytes());
            per_chunk.update(chunk);
            chunk_digests.extend_from_slice(&per_chunk.finalize());
        }
    }
    let mut top = sha2::Sha256::new();
    top.update([0x5a]);
    top.update(((chunk_digests.len() / 32) as u32).to_le_bytes());
    top.update(&chunk_digests);
    top.finalize().to_vec()
}

const V2: u32 = 0x7109_871a;
const V3: u32 = 0xf053_68c0;

/// One DER element.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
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

fn seq(items: &[&[u8]]) -> Vec<u8> {
    der(0x30, &items.concat())
}

fn algorithm(oid: &[u8]) -> Vec<u8> {
    seq(&[&der(0x06, oid), &der(0x05, &[])])
}

/// A certificate shaped like an X.509 one: the verifier only walks to the
/// subjectPublicKeyInfo, so the signature and validity are not meaningful.
/// Issuer and subject are empty when `named` is false, which X.509 allows.
fn certificate_with(spki: &[u8], named: bool) -> Vec<u8> {
    const OID_SHA256_WITH_RSA: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    let common = der(
        0x31,
        &seq(&[
            &der(0x06, &[0x55, 0x04, 0x03]),
            &der(0x13, b"ELFTrace test"),
        ]),
    );
    let name = der(0x30, if named { &common } else { &[] });
    let signature_algorithm = algorithm(&OID_SHA256_WITH_RSA);
    let validity = seq(&[&der(0x17, b"250101000000Z"), &der(0x17, b"350101000000Z")]);
    let tbs = seq(&[
        &der(0xa0, &der(0x02, &[0x02])),
        &der(0x02, &[0x01]),
        &signature_algorithm,
        &name,
        &validity,
        &name,
        spki,
    ]);
    let signature = der(0x03, &[0x00]);
    seq(&[&tbs, &signature_algorithm, &signature])
}

fn certificate(spki: &[u8]) -> Vec<u8> {
    certificate_with(spki, true)
}

fn cert_of(key: &rsa::PrivateKey) -> Vec<u8> {
    use rsa::pkcs8::EncodePublicKey;
    certificate(key.to_public_key().to_public_key_der().unwrap().as_bytes())
}

/// Sign `zip` the way apksigner does for v2 with RSA PKCS#1 v1.5 / SHA-256
/// (algorithm 0x0103), using `cert` as the signer certificate.
fn signed_apk(zip: &[u8], key: &rsa::PrivateKey, cert: &[u8]) -> Vec<u8> {
    signed_apk_as(zip, key, cert, V2, &[])
}

/// [`signed_apk`] for either block scheme. `attributes` are the signed
/// `(id, value)` pairs that follow the certificates.
fn signed_apk_as(
    zip: &[u8],
    key: &rsa::PrivateKey,
    cert: &[u8],
    scheme: u32,
    attributes: &[(u32, u32)],
) -> Vec<u8> {
    let attributes: Vec<(u32, Vec<u8>)> = attributes
        .iter()
        .map(|(id, value)| (*id, value.to_le_bytes().to_vec()))
        .collect();
    signed_apk_with(zip, key, cert, scheme, &attributes)
}

fn signed_apk_with(
    zip: &[u8],
    key: &rsa::PrivateKey,
    cert: &[u8],
    scheme: u32,
    attributes: &[(u32, Vec<u8>)],
) -> Vec<u8> {
    use rsa::pkcs8::EncodePublicKey;
    use rsa::signature::{SignatureEncoding, Signer};
    let spki = key.to_public_key().to_public_key_der().expect("SPKI DER");
    let signing_key = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(key.clone());
    signed_apk_by(
        zip,
        (0x0103, spki.as_bytes(), cert),
        scheme,
        attributes,
        &|signed_data| signing_key.sign(signed_data).to_vec(),
    )
}

/// A signed package for any signer: its algorithm id, public key and
/// certificate, and what makes the signature. The digest is a SHA-256 one.
fn signed_apk_by(
    zip: &[u8],
    (algorithm, public_key, cert): (u32, &[u8], &[u8]),
    scheme: u32,
    attributes: &[(u32, Vec<u8>)],
    sign: &dyn Fn(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let eocd = zip.len() - 22;
    let cd = u32::from_le_bytes(zip[eocd + 16..eocd + 20].try_into().unwrap()) as usize;

    let mut digest_record = algorithm.to_le_bytes().to_vec();
    digest_record.extend_from_slice(&length_prefixed(&apk_content_digest(zip)));
    let mut signed_data = length_prefixed(&length_prefixed(&digest_record));
    signed_data.extend_from_slice(&length_prefixed(&length_prefixed(cert)));
    // v3 repeats the SDK range the signer covers inside and outside.
    let sdk_range = [28u32.to_le_bytes(), i32::MAX.to_le_bytes()].concat();
    if scheme == V3 {
        signed_data.extend_from_slice(&sdk_range);
    }
    let attributes: Vec<u8> = attributes
        .iter()
        .flat_map(|(id, value)| length_prefixed(&[&id.to_le_bytes()[..], value].concat()))
        .collect();
    signed_data.extend_from_slice(&length_prefixed(&attributes));

    let signature = sign(&signed_data);
    let mut signature_record = algorithm.to_le_bytes().to_vec();
    signature_record.extend_from_slice(&length_prefixed(&signature));

    let mut signer = length_prefixed(&signed_data);
    if scheme == V3 {
        signer.extend_from_slice(&sdk_range);
    }
    signer.extend_from_slice(&length_prefixed(&length_prefixed(&signature_record)));
    signer.extend_from_slice(&length_prefixed(public_key));

    let value = length_prefixed(&length_prefixed(&signer));

    let mut pair = (4 + value.len() as u64).to_le_bytes().to_vec();
    pair.extend_from_slice(&scheme.to_le_bytes());
    pair.extend_from_slice(&value);

    let size = (pair.len() + 8 + 16) as u64;
    let mut block = size.to_le_bytes().to_vec();
    block.extend_from_slice(&pair);
    block.extend_from_slice(&size.to_le_bytes());
    block.extend_from_slice(b"APK Sig Block 42");

    let mut out = zip[..cd].to_vec();
    out.extend_from_slice(&block);
    out.extend_from_slice(&zip[cd..]);
    let at = out.len() - 22 + 16;
    out[at..at + 4].copy_from_slice(&((cd + block.len()) as u32).to_le_bytes());
    out
}

#[test]
fn verifies_a_v2_signature_against_the_content_digest() {
    let cert = &cert_of(test_key());
    let bytes = signed_apk(&sample(), test_key(), cert);
    let package = apk::open("signed.apk", &bytes).expect("zip parses");
    let signing = apk::signing(&bytes, &package);
    assert_eq!(signing.schemes, vec!["v2"]);
    assert!(signing.verified, "{:?}", signing.verification_error);
    assert_eq!(signing.verdict, "verified");
    assert!(signing.verification_error.is_none());
    assert!(signing.signer_sha256.is_some());
}

#[test]
fn a_byte_flipped_after_signing_fails_verification() {
    let cert = &cert_of(test_key());
    let mut bytes = signed_apk(&sample(), test_key(), cert);
    let at = bytes
        .windows(8)
        .position(|window| window == b"dex\n035\0")
        .expect("stored dex entry");
    bytes[at + 7] = 1;
    let package = apk::open("tampered.apk", &bytes).expect("zip still parses");
    let signing = apk::signing(&bytes, &package);
    assert_eq!(signing.schemes, vec!["v2"], "the block itself is intact");
    assert!(!signing.verified);
    assert_eq!(signing.verdict, "unverified");
    let error = signing.verification_error.expect("says why");
    assert!(error.contains("content digest"), "{error}");
}

fn signing_of(bytes: &[u8]) -> apk::Signing {
    apk::signing(bytes, &apk::open("signed.apk", bytes).expect("zip parses"))
}

#[test]
fn verifies_a_v3_signature_with_its_sdk_range() {
    let key = test_key();
    let signing = signing_of(&signed_apk_as(&sample(), key, &cert_of(key), V3, &[]));
    assert_eq!(signing.schemes, vec!["v3"]);
    assert!(signing.verified, "{:?}", signing.verification_error);
}

/// The golden v3.2 package: apksigner 37 signed it with an RSA key and an
/// ML-DSA-65 key, both rotated from an older RSA certificate.
const V32_FIXTURE: &[u8] = include_bytes!("fixtures/signed_v32.apk");
const V32: u32 = 0x70e1_c89f;

/// The signing block pairs of an APK as `(id, value)` slices with offsets.
fn signing_pairs(bytes: &[u8]) -> Vec<(u32, usize, usize)> {
    let eocd = bytes.len() - 22;
    let cd = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    let size = u64::from_le_bytes(bytes[cd - 24..cd - 16].try_into().unwrap()) as usize;
    let start = cd - size - 8;
    let mut pairs = Vec::new();
    let mut at = start + 8;
    while at < cd - 24 {
        let len = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) as usize;
        let id = u32::from_le_bytes(bytes[at + 8..at + 12].try_into().unwrap());
        pairs.push((id, at + 12, at + 8 + len));
        at += 8 + len;
    }
    pairs
}

/// Rebuilds the signing block without the pair for `drop_id`.
fn without_scheme(bytes: &[u8], drop_id: u32) -> Vec<u8> {
    let eocd = bytes.len() - 22;
    let cd = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    let size = u64::from_le_bytes(bytes[cd - 24..cd - 16].try_into().unwrap()) as usize;
    let start = cd - size - 8;
    let mut pairs = Vec::new();
    for (id, from, to) in signing_pairs(bytes) {
        if id != drop_id {
            let mut pair = ((to - from + 4) as u64).to_le_bytes().to_vec();
            pair.extend_from_slice(&id.to_le_bytes());
            pair.extend_from_slice(&bytes[from..to]);
            pairs.extend_from_slice(&pair);
        }
    }
    let block_size = (pairs.len() + 8 + 16) as u64;
    let mut block = block_size.to_le_bytes().to_vec();
    block.extend_from_slice(&pairs);
    block.extend_from_slice(&block_size.to_le_bytes());
    block.extend_from_slice(b"APK Sig Block 42");
    let mut out = bytes[..start].to_vec();
    out.extend_from_slice(&block);
    out.extend_from_slice(&bytes[cd..]);
    let at = out.len() - 22 + 16;
    out[at..at + 4].copy_from_slice(&((start + block.len()) as u32).to_le_bytes());
    out
}

/// Changes one byte inside the ML-DSA signature of the v3.2 block.
fn flip_ml_dsa_signature(mut bytes: Vec<u8>) -> Vec<u8> {
    let (_, from, to) = signing_pairs(&bytes)
        .into_iter()
        .find(|(id, _, _)| *id == V32)
        .expect("v3.2 pair");
    let value = &bytes[from..to];
    let read_lp = |buf: &[u8], at: usize| -> (usize, usize) {
        let len = u32::from_le_bytes(buf[at..at + 4].try_into().unwrap()) as usize;
        (at + 4, at + 4 + len)
    };
    let (seq, _) = read_lp(value, 0);
    // Signer 0 is the classical key and signer 1 the ML-DSA key in this file.
    let first_len = u32::from_le_bytes(value[seq..seq + 4].try_into().unwrap()) as usize;
    let second_start = seq + 4 + first_len;
    let second_len =
        u32::from_le_bytes(value[second_start..second_start + 4].try_into().unwrap()) as usize;
    let signer_start = second_start + 4;
    let signer = &value[signer_start..signer_start + second_len];
    let (_, signed_end) = read_lp(signer, 0);
    // Skip the outer SDK range, then find the signature record.
    let (sig_seq, _) = read_lp(signer, signed_end + 8);
    let (record, _) = read_lp(signer, sig_seq);
    let (sig_at, sig_end) = read_lp(signer, record + 4);
    let absolute = from + signer_start + sig_at + (sig_end - sig_at) / 2;
    bytes[absolute] ^= 1;
    bytes
}

#[test]
fn reads_and_verifies_a_v32_hybrid_signature() {
    let signing = signing_of(V32_FIXTURE);
    assert_eq!(signing.schemes, vec!["v3", "v3.2"]);
    assert!(signing.verified, "{:?}", signing.verification_error);
    assert_eq!(
        signing.signer_sha256.as_deref(),
        Some("1be6d077275f838f4cf56338d16ed193e990281264d068ebdda7abba632d8b30")
    );
    assert_eq!(signing.lineage.len(), 2);
    assert_eq!(
        signing.lineage[1].sha256,
        signing.signer_sha256.clone().unwrap()
    );
}

#[test]
fn a_bad_ml_dsa_signature_makes_v32_unverified() {
    let signing = signing_of(&flip_ml_dsa_signature(V32_FIXTURE.to_vec()));
    assert_eq!(signing.schemes, vec!["v3", "v3.2"]);
    assert!(!signing.verified);
    assert_eq!(signing.verdict, "unverified");
    let error = signing.verification_error.expect("says why");
    assert!(error.contains("v3.2"), "{error}");
    assert!(error.contains("does not verify"), "{error}");
    assert!(signing.lineage.is_empty());
}

#[test]
fn stripping_the_v32_block_is_detected() {
    let bytes = without_scheme(V32_FIXTURE, V32);
    let signing = signing_of(&bytes);
    assert_eq!(signing.schemes, vec!["v3"]);
    assert!(!signing.verified);
    let error = signing.verification_error.expect("says why");
    assert!(error.contains("also signed with v3.2"), "{error}");
}

#[test]
fn a_certificate_without_names_still_yields_its_key() {
    use rsa::pkcs8::EncodePublicKey;
    let key = test_key();
    let spki = key.to_public_key().to_public_key_der().unwrap();
    let cert = certificate_with(spki.as_bytes(), false);
    let signing = signing_of(&signed_apk(&sample(), key, &cert));
    assert!(signing.verified, "{:?}", signing.verification_error);
}

#[test]
fn a_borrowed_certificate_does_not_verify() {
    // The attacker's key signs correctly but the certificate is the vendor's.
    let vendor = rsa::PrivateKey::new(&mut rand::rng(), 1024).unwrap();
    for scheme in [V2, V3] {
        let signing = signing_of(&signed_apk_as(
            &sample(),
            test_key(),
            &cert_of(&vendor),
            scheme,
            &[],
        ));
        assert!(!signing.verified);
        assert_eq!(signing.verdict, "unverified");
        let error = signing.verification_error.expect("says why");
        assert!(error.contains("not the key"), "{error}");
    }
}

/// A P-384 or P-521 key signs a SHA-256 digest that is shorter than the curve.
#[test]
fn verifies_keys_on_the_larger_curves() {
    use p256::pkcs8::EncodePublicKey;
    use sha2::Digest;
    macro_rules! check {
        ($curve:ident) => {{
            use $curve::ecdsa::signature::hazmat::PrehashSigner;
            use $curve::elliptic_curve::Generate;
            let secret = $curve::SecretKey::generate_from_rng(&mut rand::rng());
            let spki = secret.public_key().to_public_key_der().unwrap();
            let key = $curve::ecdsa::SigningKey::from_slice(&secret.to_bytes()).unwrap();
            let size = secret.to_bytes().len();
            let mut bytes = signed_apk_by(
                &sample(),
                (0x0201, spki.as_bytes(), &certificate(spki.as_bytes())),
                V2,
                &[],
                &|data| {
                    let mut digest = vec![0; size.saturating_sub(32)];
                    digest.extend_from_slice(&sha2::Sha256::digest(data));
                    let signature: $curve::ecdsa::Signature = key.sign_prehash(&digest).unwrap();
                    signature.to_der().as_bytes().to_vec()
                },
            );
            let signing = signing_of(&bytes);
            assert_eq!(
                signing.verdict, "verified",
                "{:?}",
                signing.verification_error
            );
            bytes[40] ^= 1;
            assert_eq!(signing_of(&bytes).verdict, "unverified");
        }};
    }
    check!(p256);
    check!(p384);
    check!(p521);
}

/// Not being able to check a signature is not the same as a wrong one.
#[test]
fn a_signature_this_build_cannot_check_is_not_called_wrong() {
    use rsa::pkcs8::EncodePublicKey;
    let key = test_key();
    let spki = key.to_public_key().to_public_key_der().unwrap();
    // RSA over a verity tree.
    let bytes = signed_apk_by(
        &sample(),
        (0x0421, spki.as_bytes(), &cert_of(key)),
        V2,
        &[],
        &|_| vec![0; 256],
    );
    let signing = signing_of(&bytes);
    assert!(!signing.verified);
    assert_eq!(signing.verdict, "unsupported");
    let error = signing.verification_error.expect("says why");
    assert!(error.contains("0x0421"), "{error}");

    // In a bundle it stays that, unless another split is really wrong.
    let pack = |second: &[u8]| {
        let mut zip = ZipBuilder::new();
        zip.add("base.apk", &bytes, false);
        zip.add("split_config.en.apk", second, false);
        signing_of(&zip.finish()).verdict
    };
    assert_eq!(pack(&bytes), "unsupported");
    assert_eq!(pack(&sample()), "unverified");
}

/// Android refuses a package with bytes after the archive, and no signature
/// covers them.
#[test]
fn bytes_after_the_archive_spoil_the_signature() {
    let key = test_key();
    let mut bytes = signed_apk(&sample(), key, &cert_of(key));
    bytes.extend_from_slice(b"extra");
    let package = apk::open("app.apk", &bytes).unwrap();
    assert_eq!(package.entries.len(), 4, "the content is still readable");
    assert!(
        package.anomalies[0].contains("5 bytes follow"),
        "{:?}",
        package.anomalies
    );
    let signing = apk::signing(&bytes, &package);
    assert_eq!(signing.verdict, "unverified");
    let error = signing.verification_error.expect("says why");
    assert!(error.contains("5 bytes follow"), "{error}");
}

#[test]
fn a_v2_block_that_names_a_missing_v3_signature_does_not_verify() {
    let key = test_key();
    let signing = signing_of(&signed_apk_as(
        &sample(),
        key,
        &cert_of(key),
        V2,
        &[(0xbeef_f00d, 3)],
    ));
    assert_eq!(signing.verdict, "unverified");
    let error = signing.verification_error.expect("says why");
    assert!(error.contains("v3"), "{error}");
}

/// A proof of rotation over `keys`, oldest first, as apksigner writes it.
fn rotation_proof(keys: &[&rsa::PrivateKey]) -> Vec<u8> {
    use rsa::signature::{SignatureEncoding, Signer};
    let algorithm = 0x0103u32.to_le_bytes();
    let mut proof = 1u32.to_le_bytes().to_vec();
    for (index, key) in keys.iter().enumerate() {
        let mut signed = length_prefixed(&cert_of(key));
        let mut signature = Vec::new();
        if index == 0 {
            signed.extend_from_slice(&0u32.to_le_bytes());
        } else {
            signed.extend_from_slice(&algorithm);
            let parent = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(keys[index - 1].clone());
            signature = parent.sign(&signed).to_vec();
        }
        let mut node = length_prefixed(&signed);
        // The older keys keep only the installed data and the permissions.
        let flags = if index + 1 == keys.len() { 23u32 } else { 5 };
        node.extend_from_slice(&flags.to_le_bytes());
        node.extend_from_slice(&algorithm);
        node.extend_from_slice(&length_prefixed(&signature));
        proof.extend_from_slice(&length_prefixed(&node));
    }
    proof
}

#[test]
fn a_rotated_key_reports_its_lineage() {
    const PROOF: u32 = 0x3ba0_6f8c;
    let old = &rsa::PrivateKey::new(&mut rand::rng(), 1024).unwrap();
    let key = test_key();
    let sign = |proof: Vec<u8>| {
        signing_of(&signed_apk_with(
            &sample(),
            key,
            &cert_of(key),
            V3,
            &[(PROOF, proof)],
        ))
    };

    let good = sign(rotation_proof(&[old, key]));
    assert!(good.verified, "{:?}", good.verification_error);
    assert_eq!(good.lineage.len(), 2);
    assert_eq!(good.signer_sha256.as_ref(), Some(&good.lineage[1].sha256));
    assert_ne!(good.lineage[0].sha256, good.lineage[1].sha256);
    assert_eq!(
        good.lineage[0].capabilities,
        ["installed_data", "permission"]
    );

    // The proof has to end in the certificate that signs the package ...
    let other = sign(rotation_proof(&[key, old]));
    assert!(!other.verified && other.lineage.is_empty());
    assert!(other
        .verification_error
        .unwrap()
        .contains("different certificate"));
    // ... and every step has to be signed by the key before it.
    let mut forged = rotation_proof(&[old, key]);
    *forged.last_mut().unwrap() ^= 1;
    let forged = sign(forged);
    assert!(!forged.verified && forged.lineage.is_empty());
    assert!(forged.verification_error.unwrap().contains("not valid"));
    // A cut proof is an error, not a panic.
    let whole = rotation_proof(&[old, key]);
    for cut in (0..whole.len()).step_by(41) {
        assert!(!sign(whole[..cut].to_vec()).verified, "cut at {cut}");
    }
}

#[test]
fn reads_the_lineage_apksigner_wrote_for_this_app() {
    let file = std::fs::read("../tools/signing/elftrace-lineage.bin").unwrap();
    // The file is the attribute value behind its own magic, version and size.
    let (signers, _) = elftrace::signing::lineage(&file[12..]).expect("lineage verifies");
    assert_eq!(signers.len(), 2);
    assert_eq!(
        signers[1].sha256,
        "0fc9755feb9af06162bb76f23a1bea6cc977f3e2f610d70fa66edfe3b6afa0b3"
    );
}

/// Split bundles, ZIP64 and the zip tricks packers use.
mod containers {
    use super::*;

    fn split(name: &str, data: &[u8]) -> Vec<u8> {
        let mut zip = ZipBuilder::new();
        zip.add("AndroidManifest.xml", b"not a manifest", true);
        zip.add(name, data, true);
        zip.finish()
    }

    fn bundle(deflate: bool) -> Vec<u8> {
        let mut zip = ZipBuilder::new();
        zip.add("info.json", b"{}", false);
        zip.add(
            "split_config.arm64_v8a.apk",
            &split("lib/arm64-v8a/libnative.so", b"\x7fELF arm64"),
            deflate,
        );
        zip.add("base.apk", &split("classes.dex", b"dex\n035\0"), deflate);
        zip.finish()
    }

    #[test]
    fn a_bundle_opens_its_splits_base_first() {
        for deflate in [false, true] {
            let bytes = bundle(deflate);
            let package = apk::open("app.apks", &bytes).expect("bundle parses");
            let names: Vec<&str> = package.entries.iter().map(|e| e.name.as_str()).collect();
            assert_eq!(
                names,
                vec![
                    "base.apk!/AndroidManifest.xml",
                    "base.apk!/classes.dex",
                    "split_config.arm64_v8a.apk!/AndroidManifest.xml",
                    "split_config.arm64_v8a.apk!/lib/arm64-v8a/libnative.so",
                    "info.json",
                ],
                "deflate {deflate}"
            );
            assert_eq!(package.parts.len(), 2);
            assert_eq!((package.libraries, package.dex_files), (1, 1));
            assert_eq!(package.abis, vec!["arm64-v8a"]);
            assert!(package.anomalies.is_empty(), "{:?}", package.anomalies);
            let library =
                apk::pick_library(&package, Some("arm64-v8a"), Some("libnative.so")).unwrap();
            assert_eq!(apk::extract(&bytes, library).unwrap(), b"\x7fELF arm64");
            let dex = apk::find(&package, "classes.dex").expect("found without its APK");
            assert_eq!(apk::extract(&bytes, dex).unwrap(), b"dex\n035\0");
        }
    }

    #[test]
    fn a_bundle_is_verified_only_when_every_split_has_the_same_signer() {
        let key = test_key();
        let cert = cert_of(key);
        let signed = |name: &str| signed_apk(&split(name, b"payload"), key, &cert);
        let pack = |second: &[u8]| {
            let mut zip = ZipBuilder::new();
            zip.add("base.apk", &signed("classes.dex"), true);
            zip.add("split_config.en.apk", second, false);
            zip.finish()
        };
        let good = signing_of(&pack(&signed("res/a.png")));
        assert!(good.verified, "{:?}", good.verification_error);

        let bad = signing_of(&pack(&split("res/a.png", b"payload")));
        assert_eq!(bad.verdict, "unverified");
        assert_eq!(bad.signer_sha256, good.signer_sha256, "the base's signer");
        let error = bad.verification_error.expect("names the split");
        assert!(error.contains("split_config.en.apk"), "{error}");
    }

    /// Splits that share their bytes multiply a small file into gigabytes.
    #[test]
    fn overlapping_splits_are_opened_once() {
        let inner = split("classes.dex", b"dex\n035\0");
        let mut zip = ZipBuilder::new();
        zip.add("base.apk", &inner, false);
        zip.add("split_a.apk", &inner, false);
        let mut bytes = zip.finish();
        // Point the second record at the first member.
        let second = bytes
            .windows(4)
            .rposition(|w| w == [0x50, 0x4b, 0x01, 0x02])
            .unwrap();
        bytes[second + 42..second + 46].copy_from_slice(&0u32.to_le_bytes());
        let package = apk::open("app.apks", &bytes).unwrap();
        assert_eq!(package.parts.len(), 1);
        let text = package.anomalies.join("\n");
        assert!(text.contains("overlaps another split"), "{text}");
    }

    /// 500,000 entries for all splits together, however well they compress.
    #[test]
    fn a_bundle_with_too_many_entries_stops_opening_splits() {
        let mut inner = ZipBuilder::new();
        for _ in 0..60_000 {
            inner.add("a", b"", false);
        }
        let inner = inner.finish();
        let mut zip = ZipBuilder::new();
        for index in 0..10 {
            zip.add(&format!("split{index}.apk"), &inner, true);
        }
        let bytes = zip.finish();
        let package = apk::open("app.apks", &bytes).unwrap();
        assert_eq!(package.parts.len(), 8);
        assert_eq!(package.entries.len(), 480_002);
        let text = package.anomalies.join("\n");
        assert!(
            text.contains("split8.apk") && text.contains("too many"),
            "{text}"
        );
    }

    #[test]
    fn an_abi_the_package_lacks_is_not_answered_with_another() {
        let bytes = sample();
        let package = apk::open("app.apk", &bytes).unwrap();
        assert!(apk::pick_library(&package, Some("x86_64"), None).is_none());
        let arm = apk::pick_library(&package, Some("armeabi-v7a"), Some("libnative.so")).unwrap();
        assert_eq!(arm.name, "lib/armeabi-v7a/libnative.so");
    }

    /// Rewrite the 16-bit field at `offset` of the first central record.
    fn poke_central(bytes: &mut [u8], offset: usize, value: u16) {
        let at = bytes
            .windows(4)
            .position(|w| w == [0x50, 0x4b, 0x01, 0x02])
            .unwrap();
        bytes[at + offset..at + offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn an_unknown_method_reads_as_stored_and_is_reported() {
        let mut zip = ZipBuilder::new();
        zip.add("AndroidManifest.xml", b"plain bytes", false);
        let mut bytes = zip.finish();
        poke_central(&mut bytes, 10, 0x4242);
        poke_central(&mut bytes, 8, 1);
        let package = apk::open("odd.apk", &bytes).unwrap();
        let entry = &package.entries[0];
        assert_eq!(entry.method, "unknown");
        assert_eq!(apk::extract(&bytes, entry).unwrap(), b"plain bytes");
        assert_eq!(package.anomalies.len(), 2, "{:?}", package.anomalies);
        assert!(package.anomalies[0].contains("encrypted"));
        assert!(package.anomalies[1].contains("method 16962"));
    }

    #[test]
    fn duplicates_escaping_names_and_missing_entries_are_reported() {
        let mut zip = ZipBuilder::new();
        zip.add("AndroidManifest.xml", b"one", false);
        zip.add("AndroidManifest.xml", b"two", false);
        zip.add("../evil", b"x", false);
        let mut bytes = zip.finish();
        let end = bytes.len() - 22;
        bytes[end + 10] = 9;
        let text = apk::open("odd.apk", &bytes).unwrap().anomalies.join("\n");
        assert!(text.contains("twice"), "{text}");
        assert!(text.contains("outside its folder"), "{text}");
        assert!(text.contains("promises 9 entries but 3"), "{text}");
    }

    #[test]
    fn a_zip64_directory_and_entry_are_followed() {
        let mut zip = ZipBuilder::new();
        zip.add("classes.dex", b"dex\n035\0", false);
        let plain = zip.finish();
        let end = plain.len() - 22;
        let cd = u32::from_le_bytes(plain[end + 16..end + 20].try_into().unwrap()) as usize;
        let mut bytes = plain[..cd].to_vec();
        // The central record with saturated sizes and a ZIP64 extra field.
        let mut record = plain[cd..end].to_vec();
        record[20..28].copy_from_slice(&[0xFF; 8]);
        record[30..32].copy_from_slice(&20u16.to_le_bytes());
        record.extend_from_slice(&1u16.to_le_bytes());
        record.extend_from_slice(&16u16.to_le_bytes());
        record.extend_from_slice(&8u64.to_le_bytes());
        record.extend_from_slice(&8u64.to_le_bytes());
        bytes.extend_from_slice(&record);
        let end64 = bytes.len() as u64;
        bytes.extend_from_slice(&0x0606_4B50u32.to_le_bytes());
        bytes.extend_from_slice(&44u64.to_le_bytes());
        bytes.extend_from_slice(&[0; 12]);
        bytes.extend_from_slice(&1u64.to_le_bytes());
        bytes.extend_from_slice(&1u64.to_le_bytes());
        bytes.extend_from_slice(&(record.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&(cd as u64).to_le_bytes());
        bytes.extend_from_slice(&0x0706_4B50u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&end64.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
        bytes.extend_from_slice(&[0; 4]);
        bytes.extend_from_slice(&[0xFF; 12]);
        bytes.extend_from_slice(&0u16.to_le_bytes());

        let package = apk::open("big.apk", &bytes).expect("zip64 parses");
        assert_eq!(package.entries.len(), 1);
        assert_eq!(
            apk::extract(&bytes, &package.entries[0]).unwrap(),
            b"dex\n035\0"
        );
    }
}

#[test]
fn an_unsigned_apk_reports_unsigned() {
    let bytes = sample();
    let package = apk::open("app.apk", &bytes).expect("zip parses");
    let signing = apk::signing(&bytes, &package);
    assert!(!signing.verified);
    assert_eq!(signing.verdict, "unsigned");
}

fn apk_fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(path).expect("fixture is committed")
}

#[test]
fn lists_hermes_bundles_beside_dex_files() {
    let mut builder = ZipBuilder::new();
    builder.add("classes.dex", &dex_header("035", 1, 1, 1), true);
    builder.add(
        "assets/index.android.bundle",
        &apk_fixture("sample.hbc"),
        true,
    );
    builder.add("assets/unrelated.bin", b"nothing", true);
    let bytes = builder.finish();
    let package = apk::open("rn.apk", &bytes).expect("zip parses");
    assert_eq!(package.hermes_files, 1);
    let summary = apk::summarize("rn.apk", &bytes).expect("summarizes");
    assert_eq!(summary.dex_files, vec!["classes.dex".to_string()]);
    assert_eq!(
        summary.hermes_files,
        vec!["assets/index.android.bundle".to_string()]
    );
}

mod v1_jar {
    use super::{algorithm, certificate, der, seq, test_key, ZipBuilder};
    use elftrace::apk;
    use rsa::pkcs8::EncodePublicKey;
    use rsa::signature::{SignatureEncoding, Signer};
    use sha2::Digest;

    const OID_SIGNED_DATA: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    const OID_DATA: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
    const OID_SHA256: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    const OID_SHA256_WITH_RSA: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];

    fn base64(data: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let triple = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let value = ((triple[0] as u32) << 16) | ((triple[1] as u32) << 8) | triple[2] as u32;
            for index in 0..4 {
                if index <= chunk.len() {
                    out.push(ALPHABET[((value >> (18 - 6 * index)) & 0x3f) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    fn sha256_base64(data: &[u8]) -> String {
        base64(&sha2::Sha256::digest(data))
    }

    fn signed_data(key: &rsa::PrivateKey, cert: &[u8], message: &[u8]) -> Vec<u8> {
        signed_data_as(key, cert, message, &OID_SHA256_WITH_RSA)
    }

    fn signed_data_as(
        key: &rsa::PrivateKey,
        cert: &[u8],
        message: &[u8],
        signature_oid: &[u8],
    ) -> Vec<u8> {
        let signing_key = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(key.clone());
        let signature = signing_key.sign(message).to_vec();
        let signer_info = seq(&[
            &der(0x02, &[0x01]),
            &der(0x30, &[]),
            &algorithm(&OID_SHA256),
            &algorithm(signature_oid),
            &der(0x04, &signature),
        ]);
        let content = seq(&[&der(0x06, &OID_DATA), &der(0xa0, &der(0x04, message))]);
        let body = seq(&[
            &der(0x02, &[0x01]),
            &der(0x31, &algorithm(&OID_SHA256)),
            &content,
            &der(0xa0, cert),
            &der(0x31, &signer_info),
        ]);
        seq(&[&der(0x06, &OID_SIGNED_DATA), &der(0xa0, &body)])
    }

    fn manifest(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = b"Manifest-Version: 1.0\r\nCreated-By: ELFTrace\r\n\r\n".to_vec();
        for (name, data) in entries {
            out.extend_from_slice(
                format!(
                    "Name: {name}\r\nSHA-256-Digest: {}\r\n\r\n",
                    sha256_base64(data)
                )
                .as_bytes(),
            );
        }
        out
    }

    fn signature_file(manifest: &[u8]) -> Vec<u8> {
        format!(
            "Signature-Version: 1.0\r\nSHA-256-Digest-Manifest: {}\r\n\r\n",
            sha256_base64(manifest)
        )
        .into_bytes()
    }

    fn jar_signed_apk(manifest: &[u8]) -> Vec<u8> {
        let sf = signature_file(manifest);
        let key = test_key();
        let spki = key.to_public_key().to_public_key_der().expect("SPKI DER");
        let cert = certificate(spki.as_bytes());
        let block = signed_data(key, &cert, &sf);
        let mut zip = ZipBuilder::new();
        zip.add("AndroidManifest.xml", b"manifest bytes", true);
        zip.add("classes.dex", b"dex bytes", true);
        zip.add("META-INF/MANIFEST.MF", manifest, true);
        zip.add("META-INF/CERT.SF", &sf, false);
        zip.add("META-INF/CERT.RSA", &block, false);
        zip.finish()
    }

    #[test]
    fn a_v1_only_apk_is_verified() {
        let manifest = manifest(&[
            ("AndroidManifest.xml", b"manifest bytes"),
            ("classes.dex", b"dex bytes"),
        ]);
        let bytes = jar_signed_apk(&manifest);
        let package = apk::open("signed.apk", &bytes).expect("zip parses");
        let signing = apk::signing(&bytes, &package);
        assert_eq!(signing.schemes, vec!["v1"]);
        assert_eq!(
            signing.verdict, "verified",
            "{:?}",
            signing.verification_error
        );
        assert!(signing.verified);
        assert!(signing.signer_sha256.is_some());
    }

    fn packed(manifest: &[u8], sf: &[u8], block: &[u8]) -> Vec<u8> {
        let mut zip = ZipBuilder::new();
        zip.add("AndroidManifest.xml", b"manifest bytes", true);
        zip.add("classes.dex", b"dex bytes", true);
        zip.add("META-INF/MANIFEST.MF", manifest, true);
        zip.add("META-INF/CERT.SF", sf, false);
        zip.add("META-INF/CERT.RSA", block, false);
        zip.finish()
    }

    fn check(bytes: &[u8]) -> apk::Signing {
        apk::signing(bytes, &apk::open("signed.apk", bytes).expect("zip parses"))
    }

    #[test]
    fn the_plain_rsa_oid_and_a_certificate_chain_verify() {
        // apksigner names `rsaEncryption`, not `sha256WithRSAEncryption`, and
        // a store's block can hold the chain before the signer.
        const OID_RSA: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
        let manifest = manifest(&[
            ("AndroidManifest.xml", b"manifest bytes"),
            ("classes.dex", b"dex bytes"),
        ]);
        let sf = signature_file(&manifest);
        let key = test_key();
        let other = rsa::PrivateKey::new(&mut rand::rng(), 1024).unwrap();
        let chain = [super::cert_of(&other), super::cert_of(key)].concat();
        let signing = check(&packed(
            &manifest,
            &sf,
            &signed_data_as(key, &chain, &sf, &OID_RSA),
        ));
        assert!(signing.verified, "{:?}", signing.verification_error);
        let expected: String = sha2::Sha256::digest(super::cert_of(key))
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(signing.signer_sha256, Some(expected));
    }

    #[test]
    fn a_v1_signature_left_after_the_v2_block_was_removed_does_not_verify() {
        let manifest = manifest(&[
            ("AndroidManifest.xml", b"manifest bytes"),
            ("classes.dex", b"dex bytes"),
        ]);
        let sf = format!(
            "Signature-Version: 1.0\r\nX-Android-APK-Signed: 2, 3\r\nSHA-256-Digest-Manifest: {}\r\n\r\n",
            sha256_base64(&manifest)
        )
        .into_bytes();
        let key = test_key();
        let signing = check(&packed(
            &manifest,
            &sf,
            &signed_data(key, &super::cert_of(key), &sf),
        ));
        assert_eq!(signing.verdict, "v1-unverified");
        let error = signing.verification_error.expect("a reason");
        assert!(error.contains("scheme 2, 3"), "{error}");
    }

    #[test]
    fn a_v1_apk_with_a_tampered_entry_is_not_verified() {
        let manifest = manifest(&[
            ("AndroidManifest.xml", b"manifest bytes"),
            ("classes.dex", b"dex bytes"),
        ]);
        let mut zip = ZipBuilder::new();
        zip.add("AndroidManifest.xml", b"manifest bytes", true);
        zip.add("classes.dex", b"patched dex!", true);
        zip.add("META-INF/MANIFEST.MF", &manifest, true);
        let sf = signature_file(&manifest);
        let key = test_key();
        let spki = key.to_public_key().to_public_key_der().expect("SPKI DER");
        let cert = certificate(spki.as_bytes());
        zip.add("META-INF/CERT.SF", &sf, false);
        zip.add("META-INF/CERT.RSA", &signed_data(key, &cert, &sf), false);
        let bytes = zip.finish();
        let package = apk::open("tampered.apk", &bytes).expect("zip parses");
        let signing = apk::signing(&bytes, &package);
        assert_eq!(signing.verdict, "v1-unverified");
        assert!(!signing.verified);
        let error = signing.verification_error.clone().expect("a reason");
        assert!(error.contains("classes.dex"), "{error}");
    }

    #[test]
    fn a_v1_apk_with_an_altered_sf_signature_is_not_verified() {
        let manifest = manifest(&[
            ("AndroidManifest.xml", b"manifest bytes"),
            ("classes.dex", b"dex bytes"),
        ]);
        let sf = signature_file(&manifest);
        let key = test_key();
        let spki = key.to_public_key().to_public_key_der().expect("SPKI DER");
        let cert = certificate(spki.as_bytes());
        let mut block = signed_data(key, &cert, &sf);
        let last = block.len() - 20;
        block[last] ^= 0x40;
        let mut zip = ZipBuilder::new();
        zip.add("AndroidManifest.xml", b"manifest bytes", true);
        zip.add("classes.dex", b"dex bytes", true);
        zip.add("META-INF/MANIFEST.MF", &manifest, true);
        zip.add("META-INF/CERT.SF", &sf, false);
        zip.add("META-INF/CERT.RSA", &block, false);
        let bytes = zip.finish();
        let package = apk::open("bad.apk", &bytes).expect("zip parses");
        let signing = apk::signing(&bytes, &package);
        assert_eq!(signing.verdict, "v1-unverified");
        assert!(signing.verification_error.is_some());
    }
}

/// The launcher icon: density choice, size, inlining and the honest failure
/// when a package ships only an adaptive-icon XML.
mod launcher_icon {
    use super::*;

    fn png(width: u32, height: u32) -> Vec<u8> {
        let mut out = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        out.extend_from_slice(&13u32.to_be_bytes());
        out.extend_from_slice(b"IHDR");
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&[8, 6, 0, 0, 0]);
        out.extend_from_slice(&[0u8; 4]);
        out
    }

    fn bundled(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut zip = ZipBuilder::new();
        for (name, data) in entries {
            zip.add(name, data, true);
        }
        zip.finish()
    }

    #[test]
    fn picks_the_highest_density_raster_and_reports_its_size() {
        let xx = png(144, 144);
        let md = png(48, 48);
        let bytes = bundled(&[
            ("res/mipmap-mdpi/ic_launcher.png", md.as_slice()),
            ("res/mipmap-xxhdpi/ic_launcher.png", xx.as_slice()),
        ]);
        let package = apk::open("icon.apk", &bytes).expect("zip parses");
        let icon = apk::icon(&package, &bytes).expect("an icon");
        assert_eq!(icon.path, "res/mipmap-xxhdpi/ic_launcher.png");
        assert_eq!(icon.density.as_deref(), Some("xxhdpi"));
        assert_eq!((icon.width, icon.height), (Some(144), Some(144)));
        assert_eq!(icon.mime, "image/png");
        assert_eq!(icon.size, xx.len());
        assert_eq!(icon.candidates.len(), 2);
        assert!(!icon.adaptive);
        let encoded = icon.data_base64.expect("small enough to inline");
        assert!(encoded.starts_with("iVBOR"), "{encoded}");
    }

    #[test]
    fn an_icon_larger_than_the_cap_is_named_but_not_inlined() {
        let mut big = png(4, 4);
        big.resize(apk::MAX_ICON_BYTES + 1, 0);
        let bytes = bundled(&[("res/mipmap-hdpi/ic_launcher.png", big.as_slice())]);
        let package = apk::open("big.apk", &bytes).expect("zip parses");
        let icon = apk::icon(&package, &bytes).expect("an icon");
        assert_eq!(icon.path, "res/mipmap-hdpi/ic_launcher.png");
        assert!(icon.size > apk::MAX_ICON_BYTES);
        assert!(icon.data_base64.is_none());
    }

    #[test]
    fn a_package_without_a_raster_icon_says_so() {
        let bytes = bundled(&[("res/mipmap-anydpi-v26/ic_launcher.xml", b"<adaptive-icon/>")]);
        let package = apk::open("noicon.apk", &bytes).expect("zip parses");
        let error = apk::icon(&package, &bytes).expect_err("no raster to show");
        assert!(error.contains("raster"), "{error}");
    }
}
