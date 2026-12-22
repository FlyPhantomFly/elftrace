use crate::elf_parser::ElfContext;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchResult {
    pub address: u64,
    pub original_bytes: Vec<u8>,
    pub patched_bytes: Vec<u8>,
    pub patch_type: String,
    pub success: bool,
    pub error: Option<String>,
}

pub enum QuickPatchType {
    Nop,
    ReturnTrue,
    ReturnFalse,
    ReturnVoid,
}

/// Return the raw byte encoding for a quick-patch type on the given machine,
/// WITHOUT writing anything. Shared by `apply_quick_patch` and the propagation
/// engine (`propagation::resolve_seed_patch`) so both use one byte table.
pub fn quick_patch_bytes(
    e_machine: u32,
    patch_type: QuickPatchType,
    is_thumb: bool,
) -> Option<Vec<u8>> {
    match patch_type {
        QuickPatchType::Nop => match e_machine {
            183 => Some(vec![0x1f, 0x20, 0x03, 0xd5]), // ARM64: nop
            40 if is_thumb => Some(vec![0x00, 0xbf]),  // Thumb: nop
            40 => Some(vec![0x00, 0xf0, 0x20, 0xe3]),  // ARM32: nop
            62 | 3 => Some(vec![0x90]),                // x86/x64: nop
            _ => None,
        },
        QuickPatchType::ReturnTrue => match e_machine {
            183 => Some(vec![0x20, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6]),
            40 if is_thumb => Some(vec![0x01, 0x20, 0x70, 0x47]),
            40 => Some(vec![0x01, 0x00, 0xa0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1]),
            62 | 3 => Some(vec![0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]),
            _ => None,
        },
        QuickPatchType::ReturnFalse => match e_machine {
            183 => Some(vec![0x00, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6]),
            40 if is_thumb => Some(vec![0x00, 0x20, 0x70, 0x47]),
            40 => Some(vec![0x00, 0x00, 0xa0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1]),
            62 | 3 => Some(vec![0x31, 0xc0, 0xc3]),
            _ => None,
        },
        QuickPatchType::ReturnVoid => match e_machine {
            183 => Some(vec![0xc0, 0x03, 0x5f, 0xd6]),
            40 if is_thumb => Some(vec![0x70, 0x47]),
            40 => Some(vec![0x1e, 0xff, 0x2f, 0xe1]),
            62 | 3 => Some(vec![0xc3]),
            _ => None,
        },
    }
}

/// Length of the instruction at `address`, on any architecture.
pub fn instruction_length(ctx: &ElfContext, address: u64, is_thumb: bool) -> Option<usize> {
    let e_machine = ctx.get_info().ok()?.e_machine;
    let offset = usize::try_from(ctx.vaddr_to_offset(address)?).ok()?;
    let code = ctx.raw.get(offset..)?;
    match e_machine {
        40 if is_thumb => {
            let half = u16::from_le_bytes(code.get(..2)?.try_into().ok()?);
            Some(if half >> 11 >= 0b11101 { 4 } else { 2 })
        }
        40 | 183 => Some(4),
        3 | 62 => {
            let code = &code[..code.len().min(16)];
            let decoded = crate::disasm::disassemble(code, address, 16, e_machine, false).ok()?;
            decoded.data.first().map(|first| first.bytes.len())
        }
        _ => None,
    }
}

/// The bytes that turn the whole instruction at `address` into no operation:
/// one `nop` over a longer instruction (an x86 `call`, a Thumb `bl`) would leave
/// its tail behind as code.
pub fn nop_bytes_at(ctx: &ElfContext, address: u64, is_thumb: bool) -> Option<Vec<u8>> {
    let e_machine = ctx.get_info().ok()?.e_machine;
    let nop = quick_patch_bytes(e_machine, QuickPatchType::Nop, is_thumb)?;
    let length = instruction_length(ctx, address, is_thumb).unwrap_or(nop.len());
    Some(nop.repeat(length.div_ceil(nop.len())))
}

/// Public wrapper around the private `validate_patch_target` so the propagation
/// engine can pre-validate candidate addresses (for an accurate review dialog)
/// using the exact same rules as a direct patch.
pub fn validate_patch_target_public(
    ctx: &ElfContext,
    vaddr: u64,
    file_offset: usize,
    patch_bytes: &[u8],
) -> Result<(), String> {
    validate_patch_target(ctx, vaddr, file_offset, patch_bytes)
}

pub fn apply_quick_patch(
    ctx: &mut ElfContext,
    address: u64,
    patch_type: QuickPatchType,
    is_thumb: bool,
) -> PatchResult {
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
    // A Thumb function's address carries bit 0 (symbol values, `function_at`
    // replies); the instruction itself starts one byte lower. Unmasked, the
    // odd address mapped to an odd file offset and failed the alignment check.
    let address = if e_machine == 40 && is_thumb {
        address & !1
    } else {
        address
    };

    let type_name = match patch_type {
        QuickPatchType::Nop => "NOP",
        QuickPatchType::ReturnTrue => "Force Return True",
        QuickPatchType::ReturnFalse => "Force Return False",
        QuickPatchType::ReturnVoid => "Return Void (Skip)",
    };

    let encoded = match patch_type {
        QuickPatchType::Nop => nop_bytes_at(ctx, address, is_thumb),
        other => quick_patch_bytes(e_machine, other, is_thumb),
    };
    let patch_bytes = match encoded {
        Some(b) => b,
        None => {
            return PatchResult {
                address,
                original_bytes: vec![],
                patched_bytes: vec![],
                patch_type: type_name.to_string(),
                success: false,
                error: Some(format!("Unsupported e_machine: {}", e_machine)),
            };
        }
    };

    let offset = match ctx.vaddr_to_offset(address) {
        Some(off) => off as usize,
        None => {
            return PatchResult {
                address,
                original_bytes: vec![],
                patched_bytes: patch_bytes,
                patch_type: type_name.to_string(),
                success: false,
                error: Some(format!("Address 0x{:08x} not mapped in ELF", address)),
            }
        }
    };

    // Reject misaligned / non-executable targets before writing a single byte.
    if let Err(msg) = validate_patch_target(ctx, address, offset, &patch_bytes) {
        return PatchResult {
            address,
            original_bytes: vec![],
            patched_bytes: patch_bytes,
            patch_type: type_name.to_string(),
            success: false,
            error: Some(msg),
        };
    }

    let patch_len = patch_bytes.len();
    if offset + patch_len > ctx.raw.len() {
        return PatchResult {
            address,
            original_bytes: vec![],
            patched_bytes: patch_bytes,
            patch_type: type_name.to_string(),
            success: false,
            error: Some("Patch exceeds file size".to_string()),
        };
    }

    let original = ctx.raw[offset..offset + patch_len].to_vec();
    ctx.push_undo(address, original.clone(), patch_bytes.to_vec());
    ctx.raw[offset..offset + patch_len].copy_from_slice(&patch_bytes);

    PatchResult {
        address,
        original_bytes: original,
        patched_bytes: patch_bytes,
        patch_type: type_name.to_string(),
        success: true,
        error: None,
    }
}

pub fn assemble_and_patch(ctx: &mut ElfContext, address: u64, text: &str) -> PatchResult {
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
    let patch_bytes = match assemble_instruction_for(e_machine, text, address) {
        Ok(b) => b,
        Err(e) => {
            return PatchResult {
                address,
                original_bytes: vec![],
                patched_bytes: vec![],
                patch_type: "Assemble".to_string(),
                success: false,
                error: Some(e),
            }
        }
    };

    let offset = match ctx.vaddr_to_offset(address) {
        Some(off) => off as usize,
        None => {
            return PatchResult {
                address,
                original_bytes: vec![],
                patched_bytes: patch_bytes,
                patch_type: "Assemble".to_string(),
                success: false,
                error: Some(format!("Address 0x{:08x} not mapped in ELF", address)),
            }
        }
    };

    if let Err(msg) = validate_patch_target(ctx, address, offset, &patch_bytes) {
        return PatchResult {
            address,
            original_bytes: vec![],
            patched_bytes: patch_bytes,
            patch_type: "Assemble".to_string(),
            success: false,
            error: Some(msg),
        };
    }

    let patch_len = patch_bytes.len();
    if offset + patch_len > ctx.raw.len() {
        return PatchResult {
            address,
            original_bytes: vec![],
            patched_bytes: patch_bytes,
            patch_type: "Assemble".to_string(),
            success: false,
            error: Some("Patch exceeds file size".to_string()),
        };
    }

    let original = ctx.raw[offset..offset + patch_len].to_vec();
    ctx.push_undo(address, original.clone(), patch_bytes.to_vec());
    ctx.raw[offset..offset + patch_len].copy_from_slice(&patch_bytes);

    PatchResult {
        address,
        original_bytes: original,
        patched_bytes: patch_bytes,
        patch_type: format!("Assemble: {}", text.trim()),
        success: true,
        error: None,
    }
}

/// Reject writes that would misalign ARM instructions or land outside an
/// executable segment. A misaligned 4-byte write silently corrupts the
/// instruction stream, so we fail fast with a clear error instead.
fn validate_patch_target(
    ctx: &ElfContext,
    vaddr: u64,
    file_offset: usize,
    patch_bytes: &[u8],
) -> Result<(), String> {
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
    let align = match e_machine {
        183 => 4usize, // AArch64: fixed 32-bit instructions
        40 => 2,       // ARM/Thumb: 2-byte minimum
        62 | 3 => 1,   // x86/x64: byte-addressable
        _ => 1,
    };
    if align > 1 && !file_offset.is_multiple_of(align) {
        return Err(format!(
            "Misaligned patch: address 0x{:08x} (file offset 0x{:x}) is not {}-byte aligned",
            vaddr, file_offset, align
        ));
    }
    if !ctx.is_executable_address(vaddr) {
        return Err(format!(
            "Target 0x{:08x} is not in an executable segment",
            vaddr
        ));
    }
    if align > 1 && !patch_bytes.len().is_multiple_of(align) {
        return Err(format!(
            "Patch length {} is not a multiple of {} (would split an instruction)",
            patch_bytes.len(),
            align
        ));
    }
    Ok(())
}

/// Assemble an AArch64 mnemonic (or raw hex bytes) for an AArch64 image.
pub fn assemble_instruction(text: &str, address: u64) -> Result<Vec<u8>, String> {
    assemble_instruction_for(183, text, address)
}

/// Assemble assembly text for the image architecture. Raw hex bytes work on
/// every architecture; mnemonics are encoded only for AArch64, so an ARM32 or
/// x86 image gets an error instead of four bytes of AArch64 that would patch
/// the wrong instruction.
pub fn assemble_instruction_for(
    e_machine: u32,
    text: &str,
    address: u64,
) -> Result<Vec<u8>, String> {
    let t = text.trim();

    // Raw hex bytes: e.g. "C4 26 00 14" or "C4260014".
    let clean_hex: String = t
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ',')
        .collect();
    let clean_hex = clean_hex.trim_start_matches("0x").trim_start_matches("0X");
    if clean_hex.len() >= 4
        && clean_hex.len().is_multiple_of(2)
        && clean_hex.chars().all(|c| c.is_ascii_hexdigit())
    {
        let mut bytes = Vec::new();
        for i in (0..clean_hex.len()).step_by(2) {
            if let Ok(b) = u8::from_str_radix(&clean_hex[i..i + 2], 16) {
                bytes.push(b);
            }
        }
        if !bytes.is_empty() {
            return Ok(bytes);
        }
    }

    // Parse the mnemonic and operands.
    let mut parts = t.splitn(2, char::is_whitespace);
    let mnem = parts.next().unwrap_or("").to_lowercase();
    let ops = parts.next().unwrap_or("").trim();
    if e_machine != 183 {
        return Err(format!(
            "assembling '{mnem}' is only supported for AArch64 images; this image is {} — pass raw hex bytes instead",
            crate::elf_parser::arch_name(e_machine)
        ));
    }

    match mnem.as_str() {
        "nop" => Ok(vec![0x1f, 0x20, 0x03, 0xd5]),
        "ret" => Ok(vec![0xc0, 0x03, 0x5f, 0xd6]),

        "b" | "bl" => {
            let imm26 = branch_words(parse_imm(ops)?, address, 26)?;
            let op_base = if mnem == "bl" {
                0x9400_0000
            } else {
                0x1400_0000
            };
            let code = op_base | imm26;
            Ok(code.to_le_bytes().to_vec())
        }

        "b.eq" | "b.ne" | "b.cs" | "b.cc" | "b.mi" | "b.pl" | "b.vs" | "b.vc" | "b.hi" | "b.ls"
        | "b.ge" | "b.lt" | "b.gt" | "b.le" => {
            let cond_code: u32 = match mnem.as_str() {
                "b.eq" => 0,
                "b.ne" => 1,
                "b.cs" => 2,
                "b.cc" => 3,
                "b.mi" => 4,
                "b.pl" => 5,
                "b.vs" => 6,
                "b.vc" => 7,
                "b.hi" => 8,
                "b.ls" => 9,
                "b.ge" => 10,
                "b.lt" => 11,
                "b.gt" => 12,
                "b.le" => 13,
                _ => 0,
            };
            let imm19 = branch_words(parse_imm(ops)?, address, 19)? << 5;
            let code = 0x5400_0000 | imm19 | cond_code;
            Ok(code.to_le_bytes().to_vec())
        }

        "cbz" | "cbnz" => {
            let op_parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
            if op_parts.len() != 2 {
                return Err("Format: cbz <reg>, <target>".to_string());
            }
            let (reg_num, is_64) = parse_reg(op_parts[0])?;
            let imm19 = branch_words(parse_imm(op_parts[1])?, address, 19)? << 5;
            let op_base = match (is_64, mnem.as_str()) {
                (true, "cbz") => 0xB400_0000,
                (true, "cbnz") => 0xB500_0000,
                (false, "cbz") => 0x3400_0000,
                (false, "cbnz") => 0x3500_0000,
                _ => 0x3400_0000,
            };
            let code = op_base | imm19 | reg_num;
            Ok(code.to_le_bytes().to_vec())
        }

        "mov" | "movz" => {
            let op_parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
            if op_parts.len() != 2 {
                return Err("Format: mov <reg>, #<imm>".to_string());
            }
            let (reg_num, is_64) = parse_reg(op_parts[0])?;
            let imm = parse_imm(op_parts[1])?;
            if imm > 0xFFFF {
                return Err(format!(
                    "Immediate 0x{imm:x} does not fit in the 16 bits of one mov"
                ));
            }
            let imm16 = (imm as u32) << 5;
            let op_base = if is_64 { 0xD280_0000 } else { 0x5280_0000 };
            let code = op_base | imm16 | reg_num;
            Ok(code.to_le_bytes().to_vec())
        }

        _ => Err(format!(
            "Instruction '{}' not directly assembleable. You can enter 4 raw hex bytes instead.",
            mnem
        )),
    }
}

/// The distance from `address` to `target` in instructions, as the `bits`-wide
/// field of an AArch64 branch.
fn branch_words(target: u64, address: u64, bits: u32) -> Result<u32, String> {
    let distance = target.wrapping_sub(address) as i64;
    if distance % 4 != 0 {
        return Err(format!(
            "Branch target 0x{target:x} is not a multiple of 4 bytes away"
        ));
    }
    let limit = 1i64 << (bits - 1);
    if !(-limit..limit).contains(&(distance / 4)) {
        return Err(format!(
            "Branch target 0x{target:x} is out of range (+/- {} MB max for this branch)",
            (limit * 4) >> 20
        ));
    }
    Ok((distance / 4) as u32 & ((1 << bits) - 1))
}

fn parse_imm(s: &str) -> Result<u64, String> {
    let t = s.trim().trim_start_matches('#');
    if t.starts_with("0x") || t.starts_with("0X") {
        u64::from_str_radix(&t[2..], 16).map_err(|_| format!("Invalid hex: {}", s))
    } else {
        t.parse::<u64>()
            .map_err(|_| format!("Invalid number: {}", s))
    }
}

fn parse_reg(s: &str) -> Result<(u32, bool), String> {
    let t = s.trim().to_lowercase();
    if let Some(num_str) = t.strip_prefix('x') {
        let num: u32 = num_str
            .parse()
            .map_err(|_| format!("Invalid register: {}", s))?;
        if num < 31 {
            Ok((num, true))
        } else {
            Err("Register X must be 0-30".to_string())
        }
    } else if let Some(num_str) = t.strip_prefix('w') {
        let num: u32 = num_str
            .parse()
            .map_err(|_| format!("Invalid register: {}", s))?;
        if num < 31 {
            Ok((num, false))
        } else {
            Err("Register W must be 0-30".to_string())
        }
    } else {
        Err(format!("Expected register X0-X30 or W0-W30, got: {}", s))
    }
}
