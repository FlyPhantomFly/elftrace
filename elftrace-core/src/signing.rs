//! APK signatures: which schemes a package carries, whose certificate signed
//! it, and whether the signature really covers these bytes.
//!
//! v2, v3, v3.1 and v3.2 live in the APK Signing Block before the central
//! directory; v1 is the JAR signature under `META-INF/`. A package is `verified`
//! only when every signer of every block scheme it carries checks out: the
//! certificate's key is the signing key, the signature covers the signed data
//! and the signed digest matches the file. A v3.2 block must pair one classical
//! signer with one ML-DSA signer that share an SDK range and signing history.
//! The v1 signature is checked only when there is no signing block, as Android
//! does.

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};

use crate::apk::{central_directory, end_problem, extract, open, read_u32, Entry, Package};

/// The APK signing schemes present and the SHA-256 of the signer certificate.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Signing {
    /// `v2`, `v3`, `v3.1`, `v3.2` (APK Signing Block) and/or `v1` (JAR signature).
    pub schemes: Vec<String>,
    /// Lowercase hex SHA-256 over the first signer certificate's DER encoding.
    /// Proven to be the signer only when `verified` is true.
    pub signer_sha256: Option<String>,
    /// Certificates of a rotated key, oldest first and the current one last;
    /// each is signed by the key before it. Empty without a proven rotation.
    pub lineage: Vec<LineageSigner>,
    /// True only when the content digests match the file's bytes *and* every
    /// signature verifies with the key inside its certificate.
    pub verified: bool,
    /// `verified`, `unverified` (a signing block that does not check out),
    /// `v1-unverified` (a JAR signature that does not), `unsupported` (signed
    /// in a way this build cannot check, which says nothing about the content)
    /// or `unsigned`.
    pub verdict: String,
    pub verification_error: Option<String>,
    pub error: Option<String>,
}

/// One certificate of a signing key rotation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LineageSigner {
    pub sha256: String,
    /// What Android still grants an app signed with this certificate:
    /// `installed_data`, `shared_uid`, `permission`, `rollback`, `auth`.
    pub capabilities: Vec<&'static str>,
}

/// How an error starts when the check could not be made, as opposed to one that
/// failed. Compared with the start only: later text can quote the package.
const UNSUPPORTED: &str = "this build cannot check";

const APK_SIG_MAGIC: &[u8; 16] = b"APK Sig Block 42";
const SIG_V2: u32 = 0x7109_871a;
const SIG_V3: u32 = 0xf053_68c0;
const SIG_V3_1: u32 = 0x1b93_ad61;
const SIG_V3_2: u32 = 0x70e1_c89f;
/// v2 attribute naming the newer scheme the package was also signed with, so
/// removing that scheme's block is detectable.
const STRIPPING_PROTECTION: u32 = 0xbeef_f00d;
/// v3 attribute carrying the proof that an older key handed over to this one.
const PROOF_OF_ROTATION: u32 = 0x3ba0_6f8c;
/// v3 attribute naming the first SDK a v3.2 hybrid block covers; without the
/// block itself the signature has been stripped.
const HYBRID_MIN_SDK_VERSION: u32 = 0xbf94_0529;
/// APK Signature Scheme v3.2 signs with a classical key and an ML-DSA key.
const ML_DSA: u32 = 0x0501;

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    let slice = bytes.get(at..at.checked_add(8)?)?;
    let mut raw = [0u8; 8];
    raw.copy_from_slice(slice);
    Some(u64::from_le_bytes(raw))
}

/// The signing block's pairs region and the offset where the block starts
/// (which the content digest uses in place of the central-directory offset).
fn signing_block_at(bytes: &[u8]) -> Option<(usize, &[u8])> {
    let cd = central_directory(bytes)?.offset;
    let magic_at = cd.checked_sub(16)?;
    if bytes.get(magic_at..cd)? != APK_SIG_MAGIC {
        return None;
    }
    let size_at = cd.checked_sub(24)?;
    let size = usize::try_from(u64_at(bytes, size_at)?).ok()?;
    let start = cd.checked_sub(size.checked_add(8)?)?;
    let declared = usize::try_from(u64_at(bytes, start)?).ok()?;
    if declared != size {
        return None;
    }
    Some((start, bytes.get(start + 8..size_at)?))
}

/// A length-prefixed byte range: `(content, offset after it)`.
fn lp(bytes: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let len = read_u32(bytes, at)? as usize;
    let start = at + 4;
    let end = start.checked_add(len)?;
    Some((bytes.get(start..end)?, end))
}

/// Every length-prefixed record in a sequence, or `None` when one is cut short.
fn records(sequence: &[u8]) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    let mut offset = 0;
    while offset < sequence.len() {
        let (record, next) = lp(sequence, offset)?;
        offset = next;
        out.push(record);
    }
    Some(out)
}

/// One signer of a v2/v3 scheme block.
struct Signer<'a> {
    signed_data: &'a [u8],
    signatures: &'a [u8],
    public_key: &'a [u8],
    /// The SDK range in the v3 signer record, outside the signed data.
    sdk: Option<(i32, i32)>,
}

/// Every signer of one scheme block. A v3 signer carries its SDK range (two
/// plain words) between the signed data and the signatures; v2 does not.
fn signers(value: &[u8], v3: bool) -> Option<Vec<Signer<'_>>> {
    let (sequence, _) = lp(value, 0)?;
    records(sequence)?
        .into_iter()
        .map(|signer| {
            let (signed_data, mut at) = lp(signer, 0)?;
            let mut sdk = None;
            if v3 {
                let min = read_u32(signer, at)? as i32;
                let max = read_u32(signer, at.checked_add(4)?)? as i32;
                sdk = Some((min, max));
                at = at.checked_add(8)?;
            }
            let (signatures, at) = lp(signer, at)?;
            let (public_key, _) = lp(signer, at)?;
            Some(Signer {
                signed_data,
                signatures,
                public_key,
                sdk,
            })
        })
        .collect()
}

/// An attribute in a v3 signed-data record, after its SDK range.
fn v3_attribute(signed_data: &[u8], id: u32) -> Option<&[u8]> {
    let (_, at) = lp(signed_data, 0)?;
    let (_, at) = lp(signed_data, at)?;
    let (attributes, _) = lp(signed_data, at.checked_add(8)?)?;
    records(attributes)?
        .into_iter()
        .find(|record| read_u32(record, 0) == Some(id))
        .and_then(|record| record.get(4..))
}

/// The SDK range carried inside a v3 signed-data record.
fn signed_sdk_range(signed_data: &[u8]) -> Option<(i32, i32)> {
    let (_, at) = lp(signed_data, 0)?;
    let (_, at) = lp(signed_data, at)?;
    let min = read_u32(signed_data, at)? as i32;
    let max = read_u32(signed_data, at.checked_add(4)?)? as i32;
    Some((min, max))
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
            // The caller drops the result of a canceled request.
            if crate::request::stopped() {
                return Vec::new();
            }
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

/// The signed parts of one file, with each hash of them computed once however
/// many signatures name it.
struct Content<'a> {
    bytes: &'a [u8],
    block_start: usize,
    cd: usize,
    eocd: usize,
    sha256: OnceCell<Option<Vec<u8>>>,
    sha512: OnceCell<Option<Vec<u8>>>,
}

impl<'a> Content<'a> {
    fn new(bytes: &'a [u8], (block_start, cd, eocd): (usize, usize, usize)) -> Self {
        Self {
            bytes,
            block_start,
            cd,
            eocd,
            sha256: OnceCell::new(),
            sha512: OnceCell::new(),
        }
    }

    /// The content digest that goes with a signature algorithm.
    fn digest(&self, algorithm: u32) -> Option<&[u8]> {
        let sha256 = match algorithm {
            0x0101 | 0x0103 | 0x0201 => true,
            0x0102 | 0x0104 | 0x0202 | ML_DSA => false,
            // 0x0421/0x0423 sign a verity tree, which this build does not compute.
            _ => return None,
        };
        let cell = if sha256 { &self.sha256 } else { &self.sha512 };
        cell.get_or_init(|| {
            // The signer saw the end record point at the signing block. Bytes
            // after its comment never get here: `signing_of` refuses them.
            let mut tail = self.bytes.get(self.eocd..)?.to_vec();
            tail.get_mut(16..20)?
                .copy_from_slice(&(self.block_start as u32).to_le_bytes());
            let sections = [
                self.bytes.get(..self.block_start)?,
                self.bytes.get(self.cd..self.eocd)?,
                &tail,
            ];
            Some(if sha256 {
                content_digest::<sha2::Sha256>(sections)
            } else {
                content_digest::<sha2::Sha512>(sections)
            })
        })
        .as_deref()
    }
}

/// RSA key sizes a signature is checked with, in bits. The `rsa` crate's own
/// limits (1024 to 8192) are for keys worth trusting; here an old or an unusual
/// key must still tell whether its signature is right.
const RSA_KEY_BITS: std::ops::RangeInclusive<usize> = 512..=16384;

/// An RSA key of a size in [`RSA_KEY_BITS`].
fn rsa_key(spki: &[u8]) -> Option<rsa::PublicKey> {
    const RSA_ENCRYPTION: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    let (0x30, _, body, _) = der_at(spki, 0)? else {
        return None;
    };
    let (0x30, _, algorithm, after) = der_at(body, 0)? else {
        return None;
    };
    let (0x06, _, oid, _) = der_at(algorithm, 0)? else {
        return None;
    };
    let (0x03, _, bits, _) = der_at(body, after)? else {
        return None;
    };
    if oid != RSA_ENCRYPTION {
        return None;
    }
    let (0x30, _, numbers, _) = der_at(bits.strip_prefix(&[0])?, 0)? else {
        return None;
    };
    let (0x02, _, modulus, next) = der_at(numbers, 0)? else {
        return None;
    };
    let (0x02, _, exponent, _) = der_at(numbers, next)? else {
        return None;
    };
    rsa::PublicKey::new_with_size_limits(
        rsa::BoxedUint::from_be_slice_vartime(modulus),
        rsa::BoxedUint::from_be_slice_vartime(exponent),
        RSA_KEY_BITS,
    )
    .ok()
}

/// Check an RSASSA-PSS signature whose salt is as long as the digest.
fn verify_pss<D: sha2::Digest + sha2::digest::FixedOutputReset>(
    key: rsa::PublicKey,
    message: &[u8],
    signature: &[u8],
) -> bool {
    use rsa::signature::Verifier;
    rsa::pss::Signature::from_bytes_with_max_len(signature, RSA_KEY_BITS.end() / 8).is_ok_and(
        |signature| {
            rsa::pss::VerifyingKey::<D>::new(key)
                .verify(message, &signature)
                .is_ok()
        },
    )
}

/// Check an ECDSA signature over `digest` on whichever NIST curve the key is
/// on. `None` when the key is not one of theirs.
fn verify_ecdsa(spki: &[u8], digest: &[u8], signature: &[u8]) -> Option<bool> {
    macro_rules! curve {
        ($curve:ident, $bytes:literal) => {{
            use $curve::ecdsa::signature::hazmat::PrehashVerifier;
            if let Ok(key) = $curve::PublicKey::from_public_key_der(spki) {
                let key = $curve::ecdsa::VerifyingKey::from_sec1_bytes(
                    key.to_sec1_point(false).as_bytes(),
                );
                let signature = $curve::ecdsa::Signature::from_der(signature);
                // A curve takes the leftmost bytes of a digest and rejects a
                // short one, which is left-padded to the number it stands for.
                let mut padded = vec![0u8; ($bytes as usize).saturating_sub(digest.len())];
                padded.extend_from_slice(digest);
                return Some(match (key, signature) {
                    (Ok(key), Ok(signature)) => key.verify_prehash(&padded, &signature).is_ok(),
                    _ => false,
                });
            }
        }};
    }
    use p256::elliptic_curve::sec1::ToSec1Point;
    use p256::pkcs8::DecodePublicKey;
    curve!(p256, 32);
    curve!(p384, 48);
    curve!(p521, 66);
    None
}

/// Verify a FIPS 204 ML-DSA signature over `message` with the SPKI in the
/// package. Only the two levels Android signing allows are accepted.
fn verify_ml_dsa(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<bool, String> {
    use ml_dsa::pkcs8::DecodePublicKey;
    use ml_dsa::signature::Verifier;
    use ml_dsa::{MlDsa65, MlDsa87, Signature, VerifyingKey};
    if let Ok(key) = VerifyingKey::<MlDsa65>::from_public_key_der(public_key) {
        let Ok(signature) = Signature::<MlDsa65>::try_from(signature) else {
            return Ok(false);
        };
        return Ok(key.verify(message, &signature).is_ok());
    }
    if let Ok(key) = VerifyingKey::<MlDsa87>::from_public_key_der(public_key) {
        let Ok(signature) = Signature::<MlDsa87>::try_from(signature) else {
            return Ok(false);
        };
        return Ok(key.verify(message, &signature).is_ok());
    }
    Err(format!("{UNSUPPORTED} this kind of ML-DSA key"))
}

/// Whether a public key carries an ML-DSA-65 or ML-DSA-87 algorithm OID.
fn is_pqc_public_key(spki: &[u8]) -> bool {
    const ML_DSA_65: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
    const ML_DSA_87: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];
    let oid = (|| {
        let (0x30, _, body, _) = der_at(spki, 0)? else {
            return None;
        };
        let (0x30, _, algorithm, _) = der_at(body, 0)? else {
            return None;
        };
        let (0x06, _, oid, _) = der_at(algorithm, 0)? else {
            return None;
        };
        Some(oid)
    })();
    matches!(oid, Some(oid) if oid == ML_DSA_65 || oid == ML_DSA_87)
}

fn verify_signature(
    public_key: &[u8],
    algorithm: u32,
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    use sha2::Digest;
    let unsupported = |what: &str| format!("{UNSUPPORTED} {what} (algorithm 0x{algorithm:04x})");
    let ok = match algorithm {
        0x0101..=0x0104 => {
            let key = rsa_key(public_key).ok_or_else(|| unsupported("this RSA key"))?;
            match algorithm {
                0x0101 => verify_pss::<sha2::Sha256>(key, message, signature),
                0x0102 => verify_pss::<sha2::Sha512>(key, message, signature),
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
            }
        }
        0x0201 | 0x0202 => {
            let digest = if algorithm == 0x0201 {
                sha2::Sha256::digest(message).to_vec()
            } else {
                sha2::Sha512::digest(message).to_vec()
            };
            verify_ecdsa(public_key, &digest, signature)
                .ok_or_else(|| unsupported("this elliptic curve key"))?
        }
        ML_DSA => verify_ml_dsa(public_key, message, signature)?,
        _ => return Err(unsupported("this kind of signature")),
    };
    if ok {
        Ok(())
    } else {
        Err("signature does not verify with the embedded key".to_string())
    }
}

/// Check one signer completely; the error says which step failed.
fn verify_signer(content: &Content, signer: &Signer) -> Result<(), String> {
    let certificate = first_certificate_of(signer.signed_data)
        .ok_or("signing block has no readable signer certificate")?;
    let certified = public_key_from_certificate(certificate)
        .ok_or("the signer certificate has no readable public key")?;
    // Without this check anyone could sign with their own key and embed
    // somebody else's certificate, whose digest is what gets reported.
    if certified != signer.public_key {
        return Err("the signing key is not the key in the signer certificate".to_string());
    }
    let signed_digests = digests(signer.signed_data).ok_or("signed data has no digest sequence")?;
    let mut last_error = "the signer has no signature".to_string();
    let mut checked = 0;
    for record in records(signer.signatures).ok_or("signer block is truncated")? {
        let (Some(algorithm), Some((signature, _))) = (read_u32(record, 0), lp(record, 4)) else {
            return Err("signer block is truncated".to_string());
        };
        if !matches!(algorithm, 0x0101..=0x0104 | 0x0201 | 0x0202 | ML_DSA) {
            last_error =
                format!("{UNSUPPORTED} this kind of signature (algorithm 0x{algorithm:04x})");
            continue;
        }
        verify_signature(signer.public_key, algorithm, signer.signed_data, signature)?;
        let Some((_, recorded)) = signed_digests
            .iter()
            .find(|(recorded_algorithm, _)| *recorded_algorithm == algorithm)
        else {
            return Err("signed data has no digest for its algorithm".to_string());
        };
        let computed = content
            .digest(algorithm)
            .ok_or_else(|| format!("no digest for algorithm 0x{algorithm:04x}"))?;
        if computed != *recorded {
            return Err("content digest does not match the signed digest".to_string());
        }
        checked += 1;
    }
    if checked == 0 {
        return Err(last_error);
    }
    Ok(())
}

/// The first certificate in a signer's signed data, as DER.
fn first_certificate_of(signed_data: &[u8]) -> Option<&[u8]> {
    let (_, after_digests) = lp(signed_data, 0)?;
    let (certificates, _) = lp(signed_data, after_digests)?;
    let (certificate, _) = lp(certificates, 0)?;
    (!certificate.is_empty()).then_some(certificate)
}

/// The scheme number a v2 signer says the package was also signed with.
fn stripping_protection(signed_data: &[u8]) -> Option<u32> {
    let (_, at) = lp(signed_data, 0)?;
    let (_, at) = lp(signed_data, at)?;
    let (attributes, _) = lp(signed_data, at)?;
    records(attributes)?
        .into_iter()
        .find(|record| read_u32(record, 0) == Some(STRIPPING_PROTECTION))
        .and_then(|record| read_u32(record, 4))
}

pub(crate) fn sha256_hex(der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(der)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The rotation proof in a v3 signer's attributes, when it has one.
fn proof_of_rotation(signed_data: &[u8]) -> Result<Option<&[u8]>, String> {
    let present = {
        let (_, at) = lp(signed_data, 0).ok_or("signed data has no readable attributes")?;
        let (_, at) = lp(signed_data, at).ok_or("signed data has no readable attributes")?;
        // The SDK range sits between the certificates and the attributes.
        let (attributes, _) = lp(
            signed_data,
            at.checked_add(8).ok_or("signed data is too long")?,
        )
        .ok_or("signed data has no readable attributes")?;
        records(attributes).ok_or("signed data has no readable attributes")?
    };
    Ok(present
        .into_iter()
        .find(|record| read_u32(record, 0) == Some(PROOF_OF_ROTATION))
        .and_then(|record| record.get(4..)))
}

/// Check the two signers of a v3.2 hybrid block: one classical key and one
/// ML-DSA key, the same SDK range, and the same signing history up to their
/// current certificates. Returns the classical signer's index and lineage.
fn verify_hybrid_pair(signers: &[Signer]) -> Result<(usize, Vec<LineageSigner>), String> {
    if signers.len() != 2 {
        return Err(format!(
            "the hybrid block must hold two signers, it holds {}",
            signers.len()
        ));
    }
    let pqc: Vec<bool> = signers
        .iter()
        .map(|signer| is_pqc_public_key(signer.public_key))
        .collect();
    if pqc[0] == pqc[1] {
        return Err(format!(
            "the hybrid block must hold one classical and one ML-DSA signer, it holds two {}",
            if pqc[0] { "ML-DSA" } else { "classical" }
        )
        .to_string());
    }
    let classical = if pqc[0] { 1 } else { 0 };
    let classical_signer = &signers[classical];
    let pqc_signer = &signers[1 - classical];
    let range = classical_signer
        .sdk
        .ok_or("the classical signer has no SDK range")?;
    let pqc_range = pqc_signer.sdk.ok_or("the ML-DSA signer has no SDK range")?;
    if range != pqc_range {
        return Err(format!(
            "the signers target different SDK versions ({}..{} and {}..{})",
            range.0, range.1, pqc_range.0, pqc_range.1
        ));
    }
    if range.0 > range.1 || range.0 < 0 {
        return Err("the signers have an invalid SDK range".to_string());
    }
    for signer in signers {
        let signed = signed_sdk_range(signer.signed_data)
            .ok_or("the hybrid signed data has no SDK range")?;
        if signed != range {
            return Err("a signer's SDK range differs from its signed data".to_string());
        }
    }
    let classical_proof = proof_of_rotation(classical_signer.signed_data)?;
    let pqc_proof = proof_of_rotation(pqc_signer.signed_data)?;
    if classical_proof.is_some() != pqc_proof.is_some() {
        return Err("the signers do not have the same signing history".to_string());
    }
    if classical_proof.is_none() {
        return Ok((classical, Vec::new()));
    }
    let classical_lineage = signer_lineage(classical_signer)?;
    let pqc_lineage = signer_lineage(pqc_signer)?;
    if classical_lineage.len() != pqc_lineage.len() {
        return Err("the signers' histories have a different number of certificates".to_string());
    }
    for (index, (classical_cert, pqc_cert)) in classical_lineage
        .iter()
        .zip(&pqc_lineage)
        .take(classical_lineage.len().saturating_sub(1))
        .enumerate()
    {
        if classical_cert.sha256 != pqc_cert.sha256 {
            return Err(format!(
                "the signers' histories differ at certificate {}",
                index + 1
            ));
        }
        if classical_cert.capabilities != pqc_cert.capabilities {
            return Err(format!(
                "the signers' histories grant different capabilities to certificate {}",
                index + 1
            ));
        }
    }
    Ok((classical, classical_lineage))
}

/// Read and check a proof of rotation: a version word, then one node per
/// certificate, oldest first. Every certificate after the first is signed by
/// the key of the one before it. Also returns the last certificate, which has
/// to be the one the package is signed with.
pub fn lineage(proof: &[u8]) -> Result<(Vec<LineageSigner>, &[u8]), String> {
    const TRUNCATED: &str = "the key rotation proof is truncated";
    if read_u32(proof, 0) != Some(1) {
        return Err("the key rotation proof has an unknown version".to_string());
    }
    let mut signers: Vec<LineageSigner> = Vec::new();
    // The certificate before the current node and the algorithm it signs with.
    let mut parent: Option<(&[u8], u32)> = None;
    for node in records(&proof[4..]).ok_or(TRUNCATED)? {
        crate::request::check()?;
        let fields = || {
            let (signed_data, at) = lp(node, 0)?;
            let (certificate, after) = lp(signed_data, 0)?;
            let (signature, _) = lp(node, at + 8)?;
            Some((
                signed_data,
                certificate,
                read_u32(signed_data, after)?,
                read_u32(node, at)?,
                read_u32(node, at + 4)?,
                signature,
            ))
        };
        let (signed_data, certificate, signed_algorithm, flags, algorithm, signature) =
            fields().ok_or(TRUNCATED)?;
        if let Some((parent, algorithm)) = parent {
            if signed_algorithm != algorithm {
                return Err("the key rotation proof names two algorithms for one key".to_string());
            }
            let key = public_key_from_certificate(parent)
                .ok_or("a certificate in the key rotation proof has no readable public key")?;
            verify_signature(key, algorithm, signed_data, signature).map_err(|error| {
                if error.starts_with(UNSUPPORTED) {
                    error
                } else {
                    format!("the key rotation proof is not valid: {error}")
                }
            })?;
        }
        let sha256 = sha256_hex(certificate);
        if signers.iter().any(|known| known.sha256 == sha256) {
            return Err("the key rotation proof names a certificate twice".to_string());
        }
        signers.push(LineageSigner {
            sha256,
            capabilities: [
                (1, "installed_data"),
                (2, "shared_uid"),
                (4, "permission"),
                (8, "rollback"),
                (16, "auth"),
            ]
            .into_iter()
            .filter(|(bit, _)| flags & bit != 0)
            .map(|(_, name)| name)
            .collect(),
        });
        parent = Some((certificate, algorithm));
    }
    let (last, _) = parent.ok_or("the key rotation proof names no certificate")?;
    Ok((signers, last))
}

/// The lineage of one v3 signer; empty when its key was never rotated.
fn signer_lineage(signer: &Signer) -> Result<Vec<LineageSigner>, String> {
    let Some(proof) = proof_of_rotation(signer.signed_data)? else {
        return Ok(Vec::new());
    };
    let (signers, last) = lineage(proof)?;
    if first_certificate_of(signer.signed_data) != Some(last) {
        return Err("the key rotation proof ends in a different certificate".to_string());
    }
    Ok(signers)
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
    } else {
        let raw = (len as u32).to_be_bytes();
        let skip = raw.iter().take_while(|byte| **byte == 0).count();
        out.push(0x80 | (raw.len() - skip) as u8);
        out.extend_from_slice(&raw[skip..]);
    }
    out.extend_from_slice(content);
    out
}

/// Standard base64, padding and line breaks tolerated.
pub(crate) fn base64_decode(text: &str) -> Option<Vec<u8>> {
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

fn digest_with(algorithm: &str, data: &[u8]) -> Option<Vec<u8>> {
    use sha2::Digest;
    match algorithm {
        "SHA-512" => Some(sha2::Sha512::digest(data).to_vec()),
        "SHA-384" => Some(sha2::Sha384::digest(data).to_vec()),
        "SHA-256" => Some(sha2::Sha256::digest(data).to_vec()),
        "SHA1" => Some(sha1::Sha1::digest(data).to_vec()),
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

/// The digest a section carries under `<algorithm><suffix>`, strongest first.
fn section_digest<'a>(
    section: &'a [(String, String)],
    suffix: &str,
) -> Option<(&'static str, &'a str)> {
    [
        ("SHA-512", "SHA-512"),
        ("SHA-384", "SHA-384"),
        ("SHA-256", "SHA-256"),
        ("SHA1", "SHA1"),
        ("SHA1", "SHA-1"),
    ]
    .into_iter()
    .find_map(|(algorithm, spelling)| {
        section_value(section, &format!("{spelling}{suffix}")).map(|value| (algorithm, value))
    })
}

/// The `subjectPublicKeyInfo` of a DER certificate, as it appears in the cert.
///
/// `TBSCertificate` is positional: an optional `[0]` version, the serial
/// number, then the signature algorithm, issuer, validity, subject and key as
/// five sequences.
fn public_key_from_certificate(certificate: &[u8]) -> Option<&[u8]> {
    let (0x30, _, body, _) = der_at(certificate, 0)? else {
        return None;
    };
    let (0x30, _, tbs, _) = der_at(body, 0)? else {
        return None;
    };
    let (first, _, _, after_first) = der_at(tbs, 0)?;
    let mut at = if first == 0xa0 { after_first } else { 0 };
    let (0x02, _, _, after_serial) = der_at(tbs, at)? else {
        return None;
    };
    at = after_serial;
    for index in 0..5 {
        let (0x30, encoded, _, next) = der_at(tbs, at)? else {
            return None;
        };
        if index == 4 {
            return Some(encoded);
        }
        at = next;
    }
    None
}

/// The hash a PKCS#7 signature algorithm uses: named by the OID itself, or
/// `digest` for the plain key OIDs (`rsaEncryption`, `ecPublicKey`) apksigner
/// and jarsigner write. `None` for DSA, PSS and anything else.
fn signature_hash(oid: &[u8], digest: &'static str) -> Option<&'static str> {
    const PKCS1: [u8; 8] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01];
    const X9: [u8; 5] = [0x2a, 0x86, 0x48, 0xce, 0x3d];
    if let Some(rest) = oid.strip_prefix(&PKCS1[..]) {
        return match rest {
            [0x01] => Some(digest),
            [0x05] => Some("SHA1"),
            [0x0b] => Some("SHA-256"),
            [0x0c] => Some("SHA-384"),
            [0x0d] => Some("SHA-512"),
            _ => None,
        };
    }
    match oid.strip_prefix(&X9[..])? {
        [0x02, 0x01] => Some(digest),
        [0x04, 0x01] => Some("SHA1"),
        [0x04, 0x03, 0x02] => Some("SHA-256"),
        [0x04, 0x03, 0x03] => Some("SHA-384"),
        [0x04, 0x03, 0x04] => Some("SHA-512"),
        _ => None,
    }
}

/// Verify a JAR signature with whatever kind of key the certificate holds.
fn verify_with_hash(
    public_key: &[u8],
    hash: &str,
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let digest = digest_with(hash, message).ok_or("unknown digest")?;
    let ok = if let Some(key) = rsa_key(public_key) {
        let padding = match hash {
            "SHA-512" => rsa::Pkcs1v15Sign::new::<sha2::Sha512>(),
            "SHA-384" => rsa::Pkcs1v15Sign::new::<sha2::Sha384>(),
            "SHA-256" => rsa::Pkcs1v15Sign::new::<sha2::Sha256>(),
            _ => rsa::Pkcs1v15Sign::new::<sha1::Sha1>(),
        };
        key.verify(padding, &digest, signature).is_ok()
    } else {
        verify_ecdsa(public_key, &digest, signature)
            .ok_or_else(|| format!("{UNSUPPORTED} this kind of certificate key"))?
    };
    if ok {
        Ok(())
    } else {
        Err("signature does not verify with the certificate key".to_string())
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
    let (tag, _, body, _) = der_at(der, 0).ok_or("signature block is not DER")?;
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
    let mut certificates: Option<&'a [u8]> = None;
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
    let certificates = certificates.ok_or("SignedData has no certificates")?;

    let (_, _, signer, _) = der_at(signer_infos, 0).ok_or("signer info is truncated")?;
    let mut elements: Vec<(u8, &[u8])> = Vec::new();
    let mut at = 0;
    while let Some((tag, _, content, next)) = der_at(signer, at) {
        at = next;
        elements.push((tag, content));
    }
    if elements.len() < 5 {
        return Err("signer info is truncated".to_string());
    }
    let Some((0x06, _, digest_oid, _)) = der_at(elements[2].1, 0) else {
        return Err("signer info has no digest algorithm".to_string());
    };
    let digest_algorithm = match digest_oid {
        [0x2b, 0x0e, 0x03, 0x02, 0x1a] => "SHA1",
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01] => "SHA-256",
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02] => "SHA-384",
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03] => "SHA-512",
        _ => return Err(format!("{UNSUPPORTED} this digest algorithm")),
    };
    let mut index = 3;
    let mut authenticated = None;
    if elements[index].0 == 0xa0 {
        authenticated = Some(elements[index].1);
        index += 1;
    }
    let (Some((_, algorithm)), Some((0x04, signature))) =
        (elements.get(index), elements.get(index + 1))
    else {
        return Err("signer info has no signature".to_string());
    };
    let Some((0x06, _, oid, _)) = der_at(algorithm, 0) else {
        return Err("signer info has no signature algorithm".to_string());
    };
    let hash = signature_hash(oid, digest_algorithm)
        .ok_or_else(|| format!("{UNSUPPORTED} this signature algorithm"))?;

    let signed_bytes = match authenticated {
        Some(attributes) => {
            let recorded = message_digest_attribute(attributes)
                .ok_or("authenticated attributes have no message digest")?;
            if digest_with(digest_algorithm, message).as_deref() != Some(recorded) {
                return Err("the signature does not cover this .SF file".to_string());
            }
            der_wrap(0x31, attributes)
        }
        None => message.to_vec(),
    };
    // The set can hold a whole chain in any order; the signer is the
    // certificate whose key verifies the signature.
    let mut error = "SignedData certificate set is empty".to_string();
    let mut at = 0;
    while let Some((_, certificate, _, next)) = der_at(certificates, at) {
        at = next;
        let Some(public_key) = public_key_from_certificate(certificate) else {
            error = "signer certificate has no public key".to_string();
            continue;
        };
        match verify_with_hash(public_key, hash, &signed_bytes, signature) {
            Ok(()) => return Ok(certificate),
            Err(reason) => error = reason,
        }
    }
    Err(error)
}

/// The upper-case file name of an entry directly under `META-INF/`.
fn meta_inf_name(entry: &Entry) -> Option<String> {
    let name = entry.name.to_ascii_uppercase();
    let rest = name.strip_prefix("META-INF/")?;
    (!rest.is_empty() && !rest.contains('/')).then(|| rest.to_string())
}

/// Verify a JAR (v1) signature: every entry against MANIFEST.MF, that manifest
/// against each .SF file, and each .SF against its PKCS#7 block. Returns the
/// first signer's certificate.
fn verify_v1(bytes: &[u8], package: &Package) -> Result<Vec<u8>, String> {
    let read = |entry: &Entry| -> Result<Vec<u8>, String> {
        extract(bytes, entry).map_err(|_| format!("'{}' cannot be read", entry.name))
    };
    let meta: Vec<(String, &Entry)> = package
        .entries
        .iter()
        .filter_map(|entry| meta_inf_name(entry).map(|name| (name, entry)))
        .collect();
    let manifest = meta.iter().find(|(name, _)| name == "MANIFEST.MF");
    let signature_files: Vec<&(String, &Entry)> = meta
        .iter()
        .filter(|(name, _)| name.ends_with(".SF"))
        .collect();
    let (Some((_, manifest)), false) = (manifest, signature_files.is_empty()) else {
        return Err(
            "a JAR signature needs MANIFEST.MF, an .SF file and a signature block".to_string(),
        );
    };

    // Check the signatures first: they are cheap next to hashing every entry.
    let manifest_bytes = read(manifest)?;
    let mut signer = None;
    for (name, entry) in signature_files {
        let stem = name.trim_end_matches(".SF");
        let block = meta
            .iter()
            .find(|(name, _)| {
                name.rsplit_once('.').is_some_and(|(base, extension)| {
                    base == stem && matches!(extension, "RSA" | "EC" | "DSA")
                })
            })
            .map(|(_, entry)| *entry)
            .ok_or_else(|| format!("'{}' has no signature block", entry.name))?;
        let sf_bytes = read(entry)?;
        let sections = manifest_sections(&sf_bytes);
        let main = sections.first().ok_or("the .SF file is empty")?;
        if let Some(schemes) = section_value(main, "X-Android-APK-Signed") {
            return Err(format!(
                "the .SF file says the package was also signed with scheme {schemes}, but that signature is gone"
            ));
        }
        let (algorithm, recorded) = section_digest(main, "-Digest-Manifest")
            .ok_or("the .SF file does not cover MANIFEST.MF")?;
        let recorded = base64_decode(recorded).ok_or("the .SF manifest digest is unreadable")?;
        if digest_with(algorithm, &manifest_bytes) != Some(recorded) {
            return Err("MANIFEST.MF does not match the .SF signature file".to_string());
        }
        let block_bytes = read(block)?;
        let certificate = verify_pkcs7(&block_bytes, &sf_bytes)?.to_vec();
        signer.get_or_insert(certificate);
    }

    let mut by_name: HashMap<&str, &Entry> = HashMap::with_capacity(package.entries.len());
    for entry in &package.entries {
        if by_name.insert(entry.name.as_str(), entry).is_some() {
            return Err(format!("'{}' is in the package twice", entry.name));
        }
    }
    let sections = manifest_sections(&manifest_bytes);
    let mut named: HashSet<&str> = HashSet::with_capacity(sections.len());
    for section in &sections {
        let Some(name) = section_value(section, "Name") else {
            continue;
        };
        crate::request::check()?;
        let (algorithm, recorded) = section_digest(section, "-Digest")
            .ok_or_else(|| format!("'{name}' has no supported digest in MANIFEST.MF"))?;
        let entry = by_name
            .get(name)
            .ok_or_else(|| format!("MANIFEST.MF names '{name}', which is not in the package"))?;
        let recorded = base64_decode(recorded)
            .ok_or_else(|| format!("'{name}' has an unreadable digest in MANIFEST.MF"))?;
        if digest_with(algorithm, &read(entry)?) != Some(recorded) {
            return Err(format!("'{name}' does not match its MANIFEST.MF digest"));
        }
        named.insert(name);
    }
    if let Some(entry) = package
        .entries
        .iter()
        .find(|entry| !entry.name.starts_with("META-INF/") && !named.contains(entry.name.as_str()))
    {
        return Err(format!("'{}' is not covered by MANIFEST.MF", entry.name));
    }
    signer.ok_or_else(|| "the package has no signer".to_string())
}

/// Read the signing schemes and the signer certificate digest. Never fails:
/// an unsigned or malformed block is reported in the struct. A split bundle is
/// signed part by part: the base answers for it, and a part that does not
/// verify or has another signer makes the bundle unverified.
pub fn signing(bytes: &[u8], package: &Package) -> Signing {
    if package.parts.is_empty() {
        return signing_of(bytes, package);
    }
    let mut result: Option<Signing> = None;
    let mut problem = None;
    // Every part that is not verified only could not be checked.
    let mut unchecked = true;
    for part in &package.parts {
        let data = part.bytes(bytes);
        let found = match open(&part.name, data) {
            Ok(inner) => signing_of(data, &inner),
            Err(error) => {
                problem.get_or_insert(format!("{}: {error}", part.name));
                unchecked = false;
                continue;
            }
        };
        if !found.verified {
            unchecked &= found.verdict == "unsupported";
            let reason = found
                .verification_error
                .clone()
                .unwrap_or_else(|| found.verdict.clone());
            problem.get_or_insert(format!("{}: {reason}", part.name));
        }
        match &result {
            None => result = Some(found),
            Some(base) if base.signer_sha256 != found.signer_sha256 => {
                unchecked = false;
                problem.get_or_insert(format!(
                    "{}: signed with a different certificate than the base",
                    part.name
                ));
            }
            Some(_) => {}
        }
    }
    let mut result = result.unwrap_or_default();
    if let Some(problem) = problem {
        if unchecked {
            result.verdict = "unsupported".to_string();
        } else if matches!(result.verdict.as_str(), "" | "verified" | "unsupported") {
            result.verdict = "unverified".to_string();
        }
        result.verified = false;
        result.lineage.clear();
        result.verification_error = Some(problem);
    }
    result
}

fn signing_of(bytes: &[u8], package: &Package) -> Signing {
    let mut signing = Signing::default();
    let has_v1 = package.entries.iter().any(|entry| {
        meta_inf_name(entry).is_some_and(|name| {
            name.ends_with(".RSA") || name.ends_with(".DSA") || name.ends_with(".EC")
        })
    });

    let mut certificate: Option<Vec<u8>> = None;
    let mut blocks: Vec<(u32, &[u8])> = Vec::new();
    let mut place = None;
    if let (Some(directory), Some((block_start, pairs))) =
        (central_directory(bytes), signing_block_at(bytes))
    {
        place = Some((block_start, directory.offset, directory.end));
        let mut offset = 0;
        while let (Some(len), Some(id)) = (u64_at(pairs, offset), read_u32(pairs, offset + 8)) {
            let Some(end) = usize::try_from(len)
                .ok()
                .filter(|len| *len >= 4)
                .and_then(|len| (offset + 8).checked_add(len))
            else {
                break;
            };
            let Some(value) = pairs.get(offset + 12..end) else {
                break;
            };
            offset = end;
            if matches!(id, SIG_V2 | SIG_V3 | SIG_V3_1 | SIG_V3_2)
                && !blocks.iter().any(|(known, _)| *known == id)
            {
                blocks.push((id, value));
            }
        }
    }
    blocks.sort_by_key(|(id, _)| match *id {
        SIG_V3_2 => 0,
        SIG_V3_1 => 1,
        SIG_V3 => 2,
        _ => 3,
    });
    let label = |id: u32| match id {
        SIG_V2 => "v2",
        SIG_V3 => "v3",
        SIG_V3_1 => "v3.1",
        _ => "v3.2",
    };
    signing.schemes = blocks
        .iter()
        .map(|(id, _)| label(*id).to_string())
        .collect();
    signing.schemes.sort();
    if has_v1 {
        signing.schemes.push("v1".to_string());
    }

    // Android and apksigner refuse such a file; no signature covers the excess.
    let end = end_problem(bytes);
    if let (false, Some(place)) = (blocks.is_empty(), place) {
        let content = Content::new(bytes, place);
        let mut failure = end;
        let mut unsupported: Option<String> = None;
        // The highest scheme block names the certificate the package shows now.
        let mut report_block = true;
        let hybrid_block = blocks
            .iter()
            .find(|(id, _)| *id == SIG_V3_2)
            .map(|(_, value)| *value);
        for (id, value) in &blocks {
            let outcome = match signers(value, *id != SIG_V2) {
                None => Err("signer block is truncated".to_string()),
                Some(list) if list.is_empty() => Err("the block names no signer".to_string()),
                Some(list) => {
                    let report_cert = if *id == SIG_V3_2 {
                        let pqc: Vec<bool> = list
                            .iter()
                            .map(|signer| is_pqc_public_key(signer.public_key))
                            .collect();
                        if pqc.len() == 2 && pqc[0] != pqc[1] {
                            Some(if pqc[0] { 1 } else { 0 })
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                    .unwrap_or(0);
                    if certificate.is_none() {
                        certificate = list
                            .get(report_cert)
                            .and_then(|signer| first_certificate_of(signer.signed_data))
                            .map(<[u8]>::to_vec);
                    }
                    let stripped = *id == SIG_V2
                        && !blocks.iter().any(|(id, _)| *id == SIG_V3)
                        && list
                            .iter()
                            .any(|signer| stripping_protection(signer.signed_data) == Some(3));
                    let hybrid_declared = if *id == SIG_V2 || *id == SIG_V3_2 {
                        None
                    } else {
                        list.iter().find_map(|signer| {
                            v3_attribute(signer.signed_data, HYBRID_MIN_SDK_VERSION)
                                .and_then(|value| read_u32(value, 0))
                        })
                    };
                    let hybrid_error = hybrid_declared.and_then(|declared| {
                        let Some(block) = hybrid_block else {
                            return Some(
                                "the package was also signed with v3.2, but that signature is gone"
                                    .to_string(),
                            );
                        };
                        let start = signers(block, true)
                            .and_then(|list| list.first().and_then(|signer| signer.sdk))
                            .map(|(min, _)| min);
                        match start {
                            Some(min) if min.max(0) as u32 == declared => None,
                            Some(min) => Some(format!(
                                "the v3.2 block starts at SDK {min}, not {declared} as this signer says"
                            )),
                            None => Some("the v3.2 block has no readable SDK range".to_string()),
                        }
                    });
                    if stripped {
                        Err(
                            "the package was also signed with v3, but that signature is gone"
                                .to_string(),
                        )
                    } else if let Some(error) = hybrid_error {
                        Err(error)
                    } else {
                        (|| -> Result<(), String> {
                            list.iter()
                                .try_for_each(|signer| verify_signer(&content, signer))?;
                            let mut verified_lineage = Vec::new();
                            if *id == SIG_V3_2 {
                                let (_, found) = verify_hybrid_pair(&list)?;
                                verified_lineage = found;
                            } else if *id != SIG_V2 {
                                for signer in &list {
                                    let found = signer_lineage(signer)?;
                                    if !found.is_empty() {
                                        verified_lineage = found;
                                    }
                                }
                            }
                            if report_block && certificate.is_some() && !verified_lineage.is_empty()
                            {
                                signing.lineage = verified_lineage;
                            }
                            Ok(())
                        })()
                    }
                }
            };
            if report_block && certificate.is_some() {
                report_block = false;
            }
            if let Err(error) = outcome {
                // A check that failed says more than one that was not made.
                if error.starts_with(UNSUPPORTED) {
                    unsupported.get_or_insert(format!("{}: {error}", label(*id)));
                } else {
                    failure.get_or_insert(format!("{}: {error}", label(*id)));
                }
            }
        }
        if certificate.is_none() {
            signing.error = Some("signing block has no readable signer certificate".to_string());
        }
        signing.verified = failure.is_none() && unsupported.is_none();
        if !signing.verified {
            signing.lineage.clear();
        }
        signing.verdict = match (&failure, &unsupported) {
            (Some(_), _) => "unverified",
            (None, Some(_)) => "unsupported",
            (None, None) => "verified",
        }
        .to_string();
        signing.verification_error = failure.or(unsupported);
    } else if has_v1 {
        let outcome = match end {
            Some(problem) => Err(problem),
            None => verify_v1(bytes, package),
        };
        match outcome {
            Ok(der) => {
                signing.verified = true;
                signing.verdict = "verified".to_string();
                certificate = Some(der);
            }
            Err(error) => {
                signing.verdict = if error.starts_with(UNSUPPORTED) {
                    "unsupported"
                } else {
                    "v1-unverified"
                }
                .to_string();
                signing.verification_error = Some(error);
            }
        }
    } else {
        signing.verdict = "unsigned".to_string();
    }
    signing.signer_sha256 = certificate.map(|der| sha256_hex(&der));
    signing
}

#[cfg(test)]
mod tests {
    use super::{verify_ml_dsa, verify_signature};

    #[test]
    fn ml_dsa_signatures_are_checked() {
        use ml_dsa::pkcs8::EncodePublicKey;
        use ml_dsa::signature::Signer;
        use ml_dsa::{Generate, Keypair, MlDsa65, MlDsa87, SigningKey};
        const MESSAGE: &[u8] = b"ELFTrace ML-DSA check";
        let message = MESSAGE;
        macro_rules! roundtrip {
            ($level:ty) => {{
                let key = SigningKey::<$level>::generate();
                let public = key.verifying_key().to_public_key_der().unwrap();
                let signature = key.sign(MESSAGE);
                let encoded = signature.encode();
                assert_eq!(
                    verify_ml_dsa(public.as_bytes(), message, &encoded).unwrap(),
                    true
                );
                assert_eq!(
                    verify_ml_dsa(public.as_bytes(), b"another message", &encoded).unwrap(),
                    false
                );
                let mut changed = encoded.to_vec();
                changed[0] ^= 1;
                assert_eq!(
                    verify_ml_dsa(public.as_bytes(), message, &changed).unwrap(),
                    false
                );
                assert!(verify_ml_dsa(&public.as_bytes()[..32], message, &encoded)
                    .unwrap_err()
                    .contains("cannot check"));
            }};
        }
        roundtrip!(MlDsa65);
        roundtrip!(MlDsa87);
    }

    /// Signatures made with OpenSSL (tests/fixtures/rsa/README.md) by a key
    /// below and one above the sizes the `rsa` crate takes by default.
    #[test]
    fn rsa_keys_of_unusual_sizes_are_checked() {
        const MESSAGE: &[u8] = b"ELFTrace signature check";
        const SMALL: &[u8] = include_bytes!("../tests/fixtures/rsa/512.spki");
        const LARGE: &[u8] = include_bytes!("../tests/fixtures/rsa/16384.spki");
        let cases: [(&[u8], u32, &[u8]); 4] = [
            (
                SMALL,
                0x0103,
                include_bytes!("../tests/fixtures/rsa/512.pkcs1"),
            ),
            (
                LARGE,
                0x0103,
                include_bytes!("../tests/fixtures/rsa/16384.pkcs1"),
            ),
            (
                LARGE,
                0x0101,
                include_bytes!("../tests/fixtures/rsa/16384.pss"),
            ),
            (
                LARGE,
                0x0102,
                include_bytes!("../tests/fixtures/rsa/16384.pss512"),
            ),
        ];
        for (key, algorithm, signature) in cases {
            let name = format!("{} byte signature, 0x{algorithm:04x}", signature.len());
            assert_eq!(
                verify_signature(key, algorithm, MESSAGE, signature),
                Ok(()),
                "{name}"
            );
            let error = verify_signature(key, algorithm, b"another message", signature)
                .expect_err("the message was changed");
            assert!(error.contains("does not verify"), "{name}: {error}");
        }
    }
}
