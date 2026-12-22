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

/// True when the code at `address` is Thumb: the address carries the Thumb bit or
/// lies in a Thumb function.
pub fn is_thumb_at(ctx: &ElfContext, address: u64) -> bool {
    ctx.get_info().is_ok_and(|info| info.e_machine == 40)
        && (address & 1 != 0
            || crate::decompiler::find_function_range(ctx, ctx.code_address(address)).thumb)
}

/// What a patch would do, before anything is written.
#[derive(Debug, Clone, Serialize)]
pub struct PatchPlan {
    pub address: u64,
    pub bytes: Vec<u8>,
    /// The new code as the listing will show it.
    pub text: Vec<String>,
    /// The instructions it covers, now.
    pub replaces: Vec<String>,
    /// Bytes at the end that only fill up the last covered instruction.
    pub padding: usize,
}

/// The instructions from `address` on that `length` bytes touch, and the bytes
/// they have together. Empty when the place holds no code.
fn covered(ctx: &ElfContext, address: u64, thumb: bool, length: usize) -> (Vec<String>, usize) {
    let window = || {
        let e_machine = ctx.get_info().ok()?.e_machine;
        let offset = usize::try_from(ctx.vaddr_to_offset(address)?).ok()?;
        let code = ctx.raw.get(offset..)?;
        let code = &code[..code.len().min(length + 16)];
        let size = code.len() as u64;
        crate::disasm::disassemble(code, address, size, e_machine, thumb).ok()
    };
    let (mut texts, mut bytes) = (Vec::new(), 0);
    for ins in window().map(|code| code.data).unwrap_or_default() {
        if bytes >= length {
            break;
        }
        texts.push(
            format!("{} {}", ins.mnemonic, ins.op_str)
                .trim()
                .to_string(),
        );
        bytes += ins.bytes.len();
    }
    if bytes < length {
        return (Vec::new(), 0);
    }
    (texts, bytes)
}

/// Assemble `text` for `address` and see what it replaces. Shorter code gets
/// `nop` up to the end of the last instruction it touches, so nothing of that is
/// left behind; raw bytes are taken as they are.
pub fn plan_patch(ctx: &ElfContext, address: u64, text: &str) -> Result<PatchPlan, String> {
    let e_machine = ctx.get_info().map_err(|e| e.to_string())?.e_machine;
    let thumb = is_thumb_at(ctx, address);
    let address = if ctx.is_executable_address(address) {
        ctx.code_address(address)
    } else {
        address
    };
    let mut bytes = assemble_text(e_machine, thumb, text, address)?;
    let offset = ctx
        .vaddr_to_offset(address)
        .and_then(|offset| usize::try_from(offset).ok())
        .ok_or_else(|| format!("Address 0x{address:08x} not mapped in ELF"))?;
    validate_patch_target(ctx, address, offset, &bytes)?;
    let (replaces, length) = covered(ctx, address, thumb, bytes.len());
    let mut padding = 0;
    if !parts(text).any(|part| raw_bytes(part).is_some()) && length > bytes.len() {
        let nop = quick_patch_bytes(e_machine, QuickPatchType::Nop, thumb).unwrap_or_default();
        while !nop.is_empty() && bytes.len() + nop.len() <= length {
            bytes.extend(&nop);
            padding += nop.len();
        }
    }
    if offset
        .checked_add(bytes.len())
        .is_none_or(|end| end > ctx.raw.len())
    {
        return Err("Patch exceeds file size".to_string());
    }
    let size = bytes.len() as u64;
    let text = crate::disasm::disassemble(&bytes, address, size, e_machine, thumb)
        .map(|code| code.data)
        .unwrap_or_default()
        .iter()
        .map(|ins| {
            format!("{} {}", ins.mnemonic, ins.op_str)
                .trim()
                .to_string()
        })
        .collect();
    Ok(PatchPlan {
        address,
        bytes,
        text,
        replaces,
        padding,
    })
}

pub fn assemble_and_patch(ctx: &mut ElfContext, address: u64, text: &str) -> PatchResult {
    let plan = match plan_patch(ctx, address, text) {
        Ok(plan) => plan,
        Err(error) => {
            return PatchResult {
                address,
                original_bytes: vec![],
                patched_bytes: vec![],
                patch_type: "Assemble".to_string(),
                success: false,
                error: Some(error),
            }
        }
    };
    let original = ctx
        .vaddr_to_offset(plan.address)
        .and_then(|offset| {
            ctx.raw
                .get(offset as usize..offset as usize + plan.bytes.len())
        })
        .map(<[u8]>::to_vec)
        .unwrap_or_default();
    let written = ctx.patch_bytes(plan.address, &plan.bytes);
    PatchResult {
        address: plan.address,
        original_bytes: original,
        patched_bytes: plan.bytes,
        patch_type: format!("Assemble: {}", text.trim()),
        success: written.is_ok(),
        error: written.err(),
    }
}

/// A change that makes sense for one particular instruction.
#[derive(Debug, Clone, Serialize)]
pub struct PatchIdea {
    pub kind: &'static str,
    /// What to assemble in its place.
    pub instruction: String,
}

/// `b.eq` for `b.ne`, `jle` for `jg`, `cbz` for `cbnz`.
fn inverted(e_machine: u32, mnemonic: &str) -> Option<String> {
    const ARM: [(&str, &str); 9] = [
        ("eq", "ne"),
        ("hs", "lo"),
        ("cs", "cc"),
        ("mi", "pl"),
        ("vs", "vc"),
        ("hi", "ls"),
        ("ge", "lt"),
        ("gt", "le"),
        ("z", "nz"),
    ];
    const X86: [(&str, &str); 8] = [
        ("o", "no"),
        ("b", "ae"),
        ("e", "ne"),
        ("be", "a"),
        ("s", "ns"),
        ("p", "np"),
        ("l", "ge"),
        ("le", "g"),
    ];
    let other = |pairs: &[(&str, &'static str)], cond: &str| {
        let pair = pairs.iter().find(|(a, b)| *a == cond || *b == cond)?;
        Some(if pair.0 == cond {
            pair.1.to_string()
        } else {
            pair.0.to_string()
        })
    };
    match e_machine {
        3 | 62 => Some(format!("j{}", other(&X86, mnemonic.strip_prefix('j')?)?)),
        _ => {
            let (name, wide) = match mnemonic.strip_suffix(".w") {
                Some(name) => (name, ".w"),
                None => (mnemonic, ""),
            };
            let prefix = ["b.", "cb", "tb", "b"]
                .into_iter()
                .find(|p| name.starts_with(p) && name.len() > p.len())?;
            let cond = other(&ARM, &name[prefix.len()..])?;
            Some(format!("{prefix}{cond}{wide}"))
        }
    }
}

/// The changes that suit the instruction at `address`: which way a conditional
/// branch goes, and what a call that is left out returns. Each fits into the
/// instruction.
pub fn patch_ideas(ctx: &ElfContext, address: u64) -> Vec<PatchIdea> {
    let Ok(info) = ctx.get_info() else {
        return Vec::new();
    };
    let thumb = is_thumb_at(ctx, address);
    let address = ctx.code_address(address);
    let Some(length) = instruction_length(ctx, address, thumb) else {
        return Vec::new();
    };
    let (now, _) = covered(ctx, address, thumb, length);
    let [now] = now.as_slice() else {
        return Vec::new();
    };
    let (mnemonic, operands) = now.split_once(' ').unwrap_or((now, ""));
    let x86 = matches!(info.e_machine, 3 | 62);
    let mut ideas = Vec::new();
    if let Some(inverted) = inverted(info.e_machine, mnemonic) {
        let target = operands.rsplit(',').next().unwrap_or("").trim();
        let jump = if x86 { "jmp" } else { "b" };
        ideas.push(("always", format!("{jump} {target}")));
        ideas.push(("never", "nop".to_string()));
        ideas.push(("invert", format!("{inverted} {operands}")));
    } else if matches!(mnemonic, "bl" | "blx" | "blr" | "call") {
        let (zero, one) = match info.e_machine {
            183 => ("mov w0, #0", "mov w0, #1"),
            40 if thumb => ("movs r0, #0", "movs r0, #1"),
            40 => ("mov r0, #0", "mov r0, #1"),
            // Three bytes instead of five, for a call through a register.
            62 if length < 5 => ("xor eax, eax", "push 1; pop rax"),
            3 if length < 5 => ("xor eax, eax", "push 1; pop eax"),
            _ => ("xor eax, eax", "mov eax, 1"),
        };
        ideas.push(("skip", "nop".to_string()));
        ideas.push(("skip_false", zero.to_string()));
        ideas.push(("skip_true", one.to_string()));
    }
    ideas
        .into_iter()
        .map(|(kind, instruction)| PatchIdea { kind, instruction })
        .filter(|idea| {
            plan_patch(ctx, address, &idea.instruction).is_ok_and(|p| p.bytes.len() == length)
        })
        .collect()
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
    assemble_text(183, false, text, address)
}

fn parts(text: &str) -> impl Iterator<Item = &str> {
    text.split([';', '\n'])
        .map(str::trim)
        .filter(|part| !part.is_empty())
}

/// Bytes written as hex: `C4 26 00 14`, `C4260014`.
fn raw_bytes(text: &str) -> Option<Vec<u8>> {
    // Whole bytes in every group: `b 100` is a branch.
    let groups: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|group| !group.is_empty())
        .map(|group| group.trim_start_matches("0x").trim_start_matches("0X"))
        .collect();
    let whole = |group: &&str| {
        !group.is_empty()
            && group.len().is_multiple_of(2)
            && group.bytes().all(|c| c.is_ascii_hexdigit())
    };
    if groups.is_empty() || !groups.iter().all(whole) {
        return None;
    }
    let digits = groups.concat();
    (0..digits.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&digits[at..at + 2], 16).ok())
        .collect()
}

/// Assemble instructions separated by `;`, or raw hex bytes, for one place in an
/// image. Raw bytes work on every architecture.
pub fn assemble_text(
    e_machine: u32,
    thumb: bool,
    text: &str,
    address: u64,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for part in parts(text) {
        if let Some(bytes) = raw_bytes(part) {
            out.extend(bytes);
            continue;
        }
        let mode = crate::assembler::Mode::of(e_machine, thumb).ok_or_else(|| {
            format!(
                "assembling '{part}' is not supported for {}; pass raw hex bytes instead",
                crate::elf_parser::arch_name(e_machine)
            )
        })?;
        let at = address.wrapping_add(out.len() as u64);
        out.extend(crate::assembler::assemble(mode, part, at)?);
    }
    if out.is_empty() {
        return Err("Enter an instruction or raw hex bytes".to_string());
    }
    Ok(out)
}
