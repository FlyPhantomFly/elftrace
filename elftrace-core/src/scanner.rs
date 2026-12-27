use crate::elf_parser::ElfContext;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityFinding {
    pub category: String,
    pub name: String,
    pub address: u64,
    pub offset: u64,
    pub matched_value: String,
    pub severity: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub total_findings: usize,
    pub findings: Vec<SecurityFinding>,
    /// 0-100 aggregate of the anti-analysis findings (root/emulator/anti-debug/
    /// hook/packer/obfuscation/entropy/crypto).
    pub radar_score: u32,
}

/// Weight per category for the radar score, capped at 100 overall.
fn category_weight(category: &str, severity: &str) -> u32 {
    let base = match category {
        "Packer Detection" => 35,
        "Anti-Debug" => 25,
        "Hook Detection" => 20,
        "Root Detection" => 15,
        "Obfuscation" => 25,
        "Cryptography" => 5,
        "Entropy" => 10,
        _ => 5,
    };
    match severity {
        "High" => base,
        "Medium" => base * 2 / 3,
        _ => base / 3,
    }
}

// Signatures are stored XOR-masked with 0x5A so the scanner does NOT match its own .rodata table
const XOR_KEY: u8 = 0x5A;

/// `(name, severity, description, first 16 bytes masked)` of the tables and
/// constants a cipher or hash keeps in memory. Multi-byte words are stored the
/// little-endian way, as every Android ABI does.
const CRYPTO: &[(&str, &str, &str, [u8; 16])] = &[
    (
        "AES S-Box Substitution Table",
        "Medium",
        "Standard AES encryption table found",
        [
            57, 38, 45, 33, 168, 49, 53, 159, 106, 91, 61, 113, 164, 141, 241, 44,
        ],
    ),
    (
        "AES Inverse S-Box Table",
        "Medium",
        "Standard AES decryption table found",
        [
            8, 83, 48, 143, 106, 108, 255, 98, 229, 26, 249, 196, 219, 169, 141, 161,
        ],
    ),
    (
        "AES T-Table (Te0)",
        "Medium",
        "Table-driven AES encryption rounds found",
        [
            255, 57, 57, 156, 222, 38, 38, 162, 195, 45, 45, 180, 215, 33, 33, 172,
        ],
    ),
    (
        "SM4 S-Box Substitution Table",
        "Medium",
        "SM4 (GB/T 32907) block cipher table found",
        [
            140, 202, 179, 164, 150, 187, 103, 237, 76, 236, 78, 152, 114, 161, 118, 95,
        ],
    ),
    (
        "SM4 System Parameters (FK)",
        "Medium",
        "SM4 (GB/T 32907) key schedule constants found",
        [
            156, 224, 235, 249, 10, 105, 240, 12, 205, 203, 39, 61, 134, 120, 42, 232,
        ],
    ),
    (
        "ChaCha20 / Salsa20 Constant (256-bit key)",
        "Medium",
        "ChaCha or Salsa stream cipher constant found",
        [
            63, 34, 42, 59, 52, 62, 122, 105, 104, 119, 56, 35, 46, 63, 122, 49,
        ],
    ),
    (
        "ChaCha20 / Salsa20 Constant (128-bit key)",
        "Medium",
        "ChaCha or Salsa stream cipher constant found",
        [
            63, 34, 42, 59, 52, 62, 122, 107, 108, 119, 56, 35, 46, 63, 122, 49,
        ],
    ),
    (
        "Blowfish P-Array",
        "Medium",
        "Blowfish (or bcrypt) key schedule constants found",
        [
            210, 48, 101, 126, 137, 82, 249, 223, 116, 208, 67, 73, 30, 41, 42, 89,
        ],
    ),
    (
        "SHA-256 Round Constants",
        "Low",
        "Standard SHA-256 hashing algorithm constants found",
        [
            194, 117, 208, 24, 203, 30, 109, 43, 149, 161, 154, 239, 255, 129, 239, 179,
        ],
    ),
    (
        "SHA-256 Initialization Constants",
        "Low",
        "Standard SHA-256 initial hash value found",
        [
            61, 188, 83, 48, 223, 244, 61, 225, 40, 169, 52, 102, 96, 175, 21, 255,
        ],
    ),
    (
        "SHA-512 Round Constants",
        "Low",
        "Standard SHA-384/SHA-512 hashing algorithm constants found",
        [
            120, 244, 114, 141, 194, 117, 208, 24, 151, 63, 181, 121, 203, 30, 109, 43,
        ],
    ),
    (
        "SHA-512 Initialization Constants",
        "Low",
        "Standard SHA-512 initial hash value found",
        [
            82, 147, 230, 169, 61, 188, 83, 48, 97, 253, 144, 222, 223, 244, 61, 225,
        ],
    ),
    (
        "MD5 Round Constants",
        "Low",
        "Standard MD5 hashing algorithm constants found",
        [
            34, 254, 48, 141, 12, 237, 157, 178, 129, 42, 122, 126, 180, 148, 231, 155,
        ],
    ),
    (
        "MD5 Initialization Constants",
        "Low",
        "Standard MD5 hashing algorithm initialization vector found",
        [
            91, 121, 31, 61, 211, 241, 151, 181, 164, 134, 224, 194, 44, 14, 104, 74,
        ],
    ),
    (
        "CRC-32 Table",
        "Low",
        "Standard CRC-32 checksum table found (zlib, integrity checks)",
        [
            90, 90, 90, 90, 204, 106, 93, 45, 118, 59, 84, 180, 224, 11, 83, 195,
        ],
    ),
];

/// SHA-1 starts from the four MD5 words plus this one.
const SHA1_FIFTH_WORD: u32 = 0xc3d2_e1f0;

/// Every crypto constant in `raw`, as `(offset, name, severity, description,
/// matched bytes)`, in file order.
fn crypto_constants(raw: &[u8]) -> Vec<(usize, &'static str, &'static str, &'static str, String)> {
    let mut found = Vec::new();
    for (name, severity, description, masked) in CRYPTO {
        if crate::request::stopped() {
            break;
        }
        // Unmasked only in memory; see XOR_KEY.
        let pattern = unmask(masked);
        for offset in memchr::memmem::find_iter(raw, &pattern) {
            let fifth = raw
                .get(offset + 16..offset + 20)
                .map(|word| u32::from_le_bytes(word.try_into().expect("four bytes")));
            let sha1 = *name == "MD5 Initialization Constants" && fifth == Some(SHA1_FIFTH_WORD);
            let (name, description) = if sha1 {
                (
                    "SHA-1 Initialization Constants",
                    "Standard SHA-1 hashing algorithm initialization vector found",
                )
            } else {
                (*name, *description)
            };
            let shown = format!("{:02X?}", &pattern[..8]);
            found.push((offset, name, *severity, description, shown));
        }
    }
    found.sort_by_key(|(offset, ..)| *offset);
    found
}

/// Every position of `needle`, also where two matches overlap.
pub fn find_overlapping<'a>(
    haystack: &'a [u8],
    needle: &'a [u8],
) -> impl Iterator<Item = usize> + 'a {
    let finder = memchr::memmem::Finder::new(needle);
    let mut from = 0;
    std::iter::from_fn(move || {
        let hit = from + finder.find(haystack.get(from..)?)?;
        from = hit + 1;
        Some(hit)
    })
}

fn unmask(masked: &[u8]) -> Vec<u8> {
    masked.iter().map(|b| b ^ XOR_KEY).collect()
}

/// The findings of a scan by category, the heaviest first: what each adds to
/// the score, how many there are and which.
pub fn radar(report: &ScanReport) -> serde_json::Value {
    let mut grouped: std::collections::BTreeMap<&str, (u32, Vec<&SecurityFinding>)> =
        Default::default();
    for finding in &report.findings {
        let group = grouped.entry(finding.category.as_str()).or_default();
        group.0 += category_weight(&finding.category, &finding.severity);
        group.1.push(finding);
    }
    let mut categories: Vec<_> = grouped.into_iter().collect();
    categories.sort_by(|a, b| b.1 .0.cmp(&a.1 .0).then(a.0.cmp(b.0)));
    serde_json::json!({
        "radar_score": report.radar_score,
        "total_findings": report.total_findings,
        "categories": categories
            .into_iter()
            .map(|(category, (weight, findings))| serde_json::json!({
                "category": category,
                "weight": weight.min(100),
                "count": findings.len(),
                "findings": findings,
            }))
            .collect::<Vec<_>>(),
    })
}

pub fn scan_security(ctx: &ElfContext) -> ScanReport {
    let mut findings = Vec::new();
    let raw = &ctx.raw;

    for (offset, name, severity, description, matched_value) in crypto_constants(raw) {
        let offset = offset as u64;
        let address = offset_to_vaddr(ctx, offset).unwrap_or(0);
        let section = ctx
            .get_section_name_for_vaddr(address)
            .filter(|section| address != 0 && !section.is_empty());
        findings.push(SecurityFinding {
            category: "Cryptography".to_string(),
            name: name.to_string(),
            address,
            offset,
            matched_value,
            severity: severity.to_string(),
            description: match section {
                Some(section) => format!("{description} (in {section})"),
                None => description.to_string(),
            },
        });
    }

    // String signatures (anti-debug, root, tamper, packers), XOR masked.
    let string_rules: [(&[u8], &str, &str, &str, &str); 14] = [
        (
            &[14, 40, 59, 57, 63, 40, 10, 51, 62],
            "Anti-Debug",
            "TracerPid Check",
            "High",
            "Process status check used to detect attach of debuggers (GDB/LLDB)",
        ),
        (
            &[
                117, 42, 40, 53, 57, 117, 41, 63, 54, 60, 117, 41, 46, 59, 46, 47, 41,
            ],
            "Anti-Debug",
            "/proc/self/status Check",
            "Medium",
            "Inspection of own Linux process status for debug/sandbox flags",
        ),
        (
            &[42, 46, 40, 59, 57, 63],
            "Anti-Debug",
            "ptrace() API Call",
            "High",
            "Direct call or string referencing ptrace (often used with PTRACE_TRACEME)",
        ),
        (
            &[117, 41, 35, 41, 46, 63, 55, 117, 56, 51, 52, 117, 41, 47],
            "Root Detection",
            "SuperUser Binary Check",
            "Medium",
            "Standard Android root verification path",
        ),
        (
            &[
                117, 41, 35, 41, 46, 63, 55, 117, 34, 56, 51, 52, 117, 41, 47,
            ],
            "Root Detection",
            "SuperUser Binary Check",
            "Medium",
            "Standard Android root verification path",
        ),
        (
            &[55, 59, 61, 51, 41, 49],
            "Root Detection",
            "Magisk Root Detection",
            "High",
            "Searches for Magisk root manager files or sockets",
        ),
        (
            &[60, 40, 51, 62, 59, 119, 41, 63, 40, 44, 63, 40],
            "Hook Detection",
            "Frida Instrumentation Check",
            "High",
            "Detection of Frida dynamic instrumentation toolkit",
        ),
        (
            &[34, 42, 53, 41, 63, 62],
            "Hook Detection",
            "Xposed Framework Check",
            "Medium",
            "Detection of Xposed hooking bridge",
        ),
        (
            &[54, 51, 56, 48, 51, 59, 61, 47],
            "Packer Detection",
            "Qihoo 360 Jiagu Protection",
            "High",
            "ELF is protected with Qihoo 360 Jiagu packer",
        ),
        (
            &[54, 51, 56, 41, 63, 57, 55, 59, 51, 52],
            "Packer Detection",
            "Bangcle Protection",
            "High",
            "ELF is protected with Bangcle packer/protector",
        ),
        (
            &[54, 51, 56, 41, 50, 63, 34],
            "Packer Detection",
            "Tencent Legu Protection",
            "High",
            "ELF is protected with Tencent Legu packer",
        ),
        (
            &[54, 51, 56, 30, 63, 34, 18, 63, 54, 42, 63, 40],
            "Packer Detection",
            "SecNeo Protection",
            "High",
            "ELF is protected with SecNeo packer/encryption",
        ),
        (
            &[54, 51, 56, 56, 59, 51, 62, 47, 42, 40, 53, 46, 63, 57, 46],
            "Packer Detection",
            "Baidu Protect",
            "High",
            "ELF is protected with Baidu enterprise protector",
        ),
        (
            &[53, 54, 54, 44, 55],
            "Obfuscation",
            "Obfuscator-LLVM (OLLVM)",
            "Medium",
            "Contains Obfuscator-LLVM string encryption or flattening markers",
        ),
    ];

    if let Ok(sdata) = ctx.extract_strings() {
        for item in sdata.data {
            let s_lower = item.string.to_lowercase();
            for (masked_kw, cat, name, sev, desc) in string_rules {
                let kw_vec = unmask(masked_kw);
                if let Ok(kw_str) = std::str::from_utf8(&kw_vec) {
                    if s_lower.contains(&kw_str.to_lowercase()) {
                        findings.push(SecurityFinding {
                            category: cat.to_string(),
                            name: name.to_string(),
                            address: item.vaddr,
                            offset: item.paddr,
                            matched_value: item.string.clone(),
                            severity: sev.to_string(),
                            description: desc.to_string(),
                        });
                        break;
                    }
                }
            }
        }
    }

    // Section Shannon entropy analysis.
    if let Ok(obj_file) = object::File::parse(&*ctx.raw) {
        use object::{Object, ObjectSection};
        for section in obj_file.sections() {
            let name = section.name().unwrap_or("").to_string();
            if let Ok(data) = section.data() {
                if data.len() >= 1024 {
                    let ent = calculate_entropy(data);
                    if ent > 7.45 {
                        findings.push(SecurityFinding {
                            category: "Entropy".to_string(),
                            name: format!("High Entropy: {}", name),
                            address: section.address(),
                            offset: section.file_range().map(|(o, _)| o).unwrap_or(0),
                            matched_value: format!("{:.2} / 8.0", ent),
                            severity: "Medium".to_string(),
                            description: format!("Section {} has high Shannon entropy ({:.2}/8.0), suggesting encryption or compressed payload.", name, ent),
                        });
                    }
                }
            }
        }
    }

    let radar_score = findings
        .iter()
        .map(|f| category_weight(&f.category, &f.severity))
        .sum::<u32>()
        .min(100);
    ScanReport {
        total_findings: findings.len(),
        findings,
        radar_score,
    }
}

fn calculate_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let total = data.len() as f64;
    let mut ent = 0.0;
    for &count in &freq {
        if count > 0 {
            let p = count as f64 / total;
            ent -= p * p.log2();
        }
    }
    ent
}

fn offset_to_vaddr(ctx: &ElfContext, offset: u64) -> Option<u64> {
    ctx.offset_to_vaddr(offset)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectionEntropy {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub entropy: f64,
    pub is_executable: bool,
    pub is_high_entropy: bool,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntropyReport {
    pub overall_entropy: f64,
    pub overall_verdict: String,
    pub is_likely_packed: bool,
    pub sections: Vec<SectionEntropy>,
}

pub fn calculate_entropy_report(ctx: &ElfContext) -> EntropyReport {
    let overall_ent = calculate_entropy(&ctx.raw);
    let mut sections = Vec::new();

    if let Ok(obj_file) = object::File::parse(&*ctx.raw) {
        use object::{Object, ObjectSection};
        for sec in obj_file.sections() {
            let name = sec.name().unwrap_or("").to_string();
            if name.is_empty() || sec.size() == 0 {
                continue;
            }
            if let Ok(data) = sec.data() {
                let ent = calculate_entropy(data);
                let is_exec = sec.kind() == object::SectionKind::Text
                    || name == ".text"
                    || name.starts_with(".text.");
                let is_high = ent > 7.1;
                let status = if is_high {
                    if is_exec {
                        "Encrypted Code / Packed"
                    } else {
                        "Compressed / Encrypted Data"
                    }
                } else if is_exec {
                    "Standard Executable Code"
                } else {
                    "Plain Data / Constants"
                };

                sections.push(SectionEntropy {
                    name,
                    address: sec.address(),
                    size: sec.size(),
                    entropy: (ent * 100.0).round() / 100.0,
                    is_executable: is_exec,
                    is_high_entropy: is_high,
                    status: status.to_string(),
                });
            }
        }

        // Fallback to PT_LOAD segments when section headers are stripped/corrupted (e.g. LIAPP)
        if sections.is_empty() || sections.iter().all(|s| s.size <= 16) {
            sections.clear();
            use object::ObjectSegment;
            for (idx, seg) in obj_file.segments().enumerate() {
                if let Ok(data) = seg.data() {
                    if data.is_empty() {
                        continue;
                    }
                    let ent = calculate_entropy(data);
                    let is_exec = matches!(
                        seg.flags(),
                        object::SegmentFlags::Elf { p_flags, .. } if (p_flags.0 & 1) != 0
                    );
                    let is_high = ent > 7.1;
                    let status = if is_high {
                        if is_exec {
                            "Encrypted Code / Packed"
                        } else {
                            "Compressed / Encrypted Data"
                        }
                    } else if is_exec {
                        "Standard Executable Code"
                    } else {
                        "Plain Data / Constants"
                    };
                    sections.push(SectionEntropy {
                        name: format!("PT_LOAD[{}]", idx),
                        address: seg.address(),
                        size: data.len() as u64,
                        entropy: (ent * 100.0).round() / 100.0,
                        is_executable: is_exec,
                        is_high_entropy: is_high,
                        status: status.to_string(),
                    });
                }
            }
        }
    }

    let is_likely_packed = overall_ent > 7.1
        || sections
            .iter()
            .any(|s| s.is_executable && s.is_high_entropy);
    let overall_verdict = if is_likely_packed {
        "High Entropy • Likely Packed".to_string()
    } else if overall_ent > 6.4 {
        "Moderate Entropy • Standard".to_string()
    } else {
        "Low Entropy • Normal".to_string()
    };

    EntropyReport {
        overall_entropy: (overall_ent * 100.0).round() / 100.0,
        overall_verdict,
        is_likely_packed,
        sections,
    }
}

// Binary facts shown in the Files tab.
const DT_RUNPATH: u64 = 29;
const DT_RPATH: u64 = 15;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryFacts {
    /// Value of DT_RUNPATH / DT_RPATH, if present.
    pub rpath: Option<String>,
    /// Number of entries in .init_array.
    pub init_constructors: usize,
}

pub fn build_binary_facts(ctx: &ElfContext) -> BinaryFacts {
    let mut rpath: Option<String> = None;
    let mut init_constructors = 0usize;

    if let Ok(obj_file) = object::File::parse(&*ctx.raw) {
        let is64 = obj_file.is_64();
        use object::{Object, ObjectSection};
        for sec in obj_file.sections() {
            if let Ok(data) = sec.data() {
                let name = sec.name().unwrap_or("");
                if name == ".dynamic" && data.len() >= 8 {
                    let esz = if is64 { 16 } else { 8 };
                    for i in 0..(data.len() / esz) {
                        let c = &data[i * esz..(i + 1) * esz];
                        let (tag, val): (u64, u64) = if is64 {
                            (
                                u64::from_le_bytes(c[0..8].try_into().unwrap()),
                                u64::from_le_bytes(c[8..16].try_into().unwrap()),
                            )
                        } else {
                            (
                                u32::from_le_bytes(c[0..4].try_into().unwrap()) as u64,
                                u32::from_le_bytes(c[4..8].try_into().unwrap()) as u64,
                            )
                        };
                        if (tag == DT_RUNPATH || tag == DT_RPATH) && rpath.is_none() {
                            rpath = dynstr_at(ctx, val);
                        }
                    }
                }
                if name == ".init_array" {
                    let esz = if is64 { 8 } else { 4 };
                    init_constructors = data.len() / esz;
                }
            }
        }
    }

    BinaryFacts {
        rpath,
        init_constructors,
    }
}

/// Resolve an offset into .dynstr.
fn dynstr_at(ctx: &ElfContext, off: u64) -> Option<String> {
    let obj_file = object::File::parse(&*ctx.raw).ok()?;
    use object::{Object, ObjectSection};
    for sec in obj_file.sections() {
        if sec.name().unwrap_or("") == ".dynstr" {
            let data = sec.data().ok()?;
            let start = off as usize;
            if start >= data.len() {
                return None;
            }
            let end = data[start..].iter().position(|&b| b == 0)? + start;
            return Some(String::from_utf8_lossy(&data[start..end]).into_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_is_not_reported_as_md5() {
        let words =
            |list: &[u32]| -> Vec<u8> { list.iter().flat_map(|word| word.to_le_bytes()).collect() };
        let md5 = words(&[0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476]);
        let mut raw = vec![0xffu8; 3];
        raw.extend(&md5);
        raw.extend(words(&[SHA1_FIFTH_WORD]));
        raw.extend(&md5);
        let names: Vec<(usize, &str)> = crypto_constants(&raw)
            .into_iter()
            .map(|(offset, name, ..)| (offset, name))
            .collect();
        assert_eq!(
            names,
            vec![
                (3, "SHA-1 Initialization Constants"),
                (23, "MD5 Initialization Constants")
            ]
        );
    }

    #[test]
    fn every_signature_is_found_once() {
        for (name, _, _, masked) in CRYPTO {
            let raw: Vec<u8> = masked.iter().map(|byte| byte ^ XOR_KEY).collect();
            let found = crypto_constants(&raw);
            assert_eq!(found.len(), 1, "{name}");
            assert_eq!(found[0].1, *name);
        }
    }

    /// The constants are recomputed here rather than copied, so a typo in the
    /// table cannot hide.
    #[test]
    fn derived_constants_match_their_definitions() {
        let of = |name: &str| -> Vec<u8> {
            let row = CRYPTO.iter().find(|row| row.0 == name).expect(name);
            row.3.iter().map(|byte| byte ^ XOR_KEY).collect()
        };
        let word = |bytes: &[u8], at: usize| {
            u32::from_le_bytes(bytes[at * 4..at * 4 + 4].try_into().unwrap())
        };
        let crc = of("CRC-32 Table");
        let md5 = of("MD5 Round Constants");
        for index in 0..4u32 {
            let mut value = index;
            for _ in 0..8 {
                value = (value >> 1) ^ (0xedb8_8320 * (value & 1));
            }
            assert_eq!(word(&crc, index as usize), value);
            let sine = ((index + 1) as f64).sin().abs() * 4_294_967_296.0;
            assert_eq!(word(&md5, index as usize), sine as u32);
        }
        let sbox = of("AES S-Box Substitution Table");
        let te0 = of("AES T-Table (Te0)");
        for (index, &s) in sbox.iter().take(4).enumerate() {
            let twice = (s << 1) ^ (0x1b * (s >> 7));
            assert_eq!(
                word(&te0, index),
                u32::from_be_bytes([twice, s, s, twice ^ s])
            );
        }
        let fraction =
            |prime: f64, root: fn(f64) -> f64| (root(prime).fract() * 4_294_967_296.0) as u32;
        for (index, prime) in [2.0, 3.0, 5.0, 7.0].into_iter().enumerate() {
            assert_eq!(
                word(&of("SHA-256 Initialization Constants"), index),
                fraction(prime, f64::sqrt)
            );
            assert_eq!(
                word(&of("SHA-256 Round Constants"), index),
                fraction(prime, f64::cbrt)
            );
        }
    }
}
