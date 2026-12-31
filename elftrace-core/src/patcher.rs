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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    // Two 2-byte `nop`s are two instructions, and an `it` block counts them.
    if e_machine == 40 && is_thumb && length == 4 {
        return Some(THUMB_NOP_W.to_vec());
    }
    Some(nop.repeat(length.div_ceil(nop.len())))
}

/// `nop.w`
pub const THUMB_NOP_W: [u8; 4] = [0xaf, 0xf3, 0x00, 0x80];

/// The ARM conditions by their number.
const CONDITIONS: [&str; 15] = [
    "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al",
];

/// A place inside a Thumb `it` block.
#[derive(Debug, Clone, Copy)]
struct ItSlot {
    /// Where the `it` instruction is.
    start: u64,
    /// The condition the processor applies to the instruction here.
    condition: &'static str,
    /// Nothing of the block follows it.
    last: bool,
}

fn halfword(ctx: &ElfContext, address: u64) -> Option<u16> {
    let offset = usize::try_from(ctx.vaddr_to_offset(address)?).ok()?;
    let bytes = ctx.raw.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

/// The bytes of the Thumb instruction that begins with `half`.
fn thumb_length(half: u16) -> u64 {
    if half >> 11 >= 0b11101 {
        4
    } else {
        2
    }
}

/// The places the `it` instruction at `address` covers, each with its condition.
fn it_block(ctx: &ElfContext, address: u64) -> Option<Vec<(u64, &'static str)>> {
    let half = halfword(ctx, address)?;
    let mask = half & 0xf;
    if half & 0xff00 != 0xbf00 || mask == 0 {
        return None;
    }
    let first = usize::from(half >> 4 & 0xf);
    let mut at = address + 2;
    let mut block = Vec::new();
    for number in 1..=4 - mask.trailing_zeros() {
        let condition = if number == 1 {
            first
        } else {
            first & !1 | usize::from(mask >> (5 - number) & 1)
        };
        block.push((at, *CONDITIONS.get(condition)?));
        at += thumb_length(halfword(ctx, at)?);
    }
    Some(block)
}

/// Whether an instruction begins at `address`, reading on from the start of its
/// function: the second half of a 4-byte instruction can look like an `it`.
fn begins_instruction(ctx: &ElfContext, address: u64) -> bool {
    let mut at = crate::decompiler::find_function_range(ctx, address).start;
    if at > address {
        return true;
    }
    while at < address {
        let Some(half) = halfword(ctx, at) else {
            return false;
        };
        at += thumb_length(half);
    }
    at == address
}

/// The `it` block the Thumb instruction at `address` belongs to, if any.
fn it_slot(ctx: &ElfContext, address: u64) -> Option<ItSlot> {
    // Four instructions of four bytes is the longest block.
    (1..=8u64).find_map(|back| {
        let start = address.checked_sub(back * 2)?;
        let block = it_block(ctx, start)?;
        let number = block.iter().position(|(at, _)| *at == address)?;
        begins_instruction(ctx, start).then(|| ItSlot {
            start,
            condition: block[number].1,
            last: number + 1 == block.len(),
        })
    })
}

/// A listed mnemonic without the condition its `it` block gives it.
fn without_condition<'a>(name: &'a str, condition: &str) -> Option<&'a str> {
    let alias = match condition {
        "hs" => "cs",
        "lo" => "cc",
        other => other,
    };
    name.strip_suffix(condition)
        .or_else(|| name.strip_suffix(alias))
        .filter(|plain| !plain.is_empty())
}

/// What the Thumb bytes of one instruction do to the flow of the program.
enum Flow {
    ConditionalBranch,
    Jump,
    Other,
}

fn flow_of(bytes: &[u8], address: u64) -> Flow {
    let size = bytes.len() as u64;
    let Some(ins) = crate::disasm::disassemble(bytes, address, size, 40, true)
        .ok()
        .and_then(|code| code.data.into_iter().next())
    else {
        return Flow::Other;
    };
    let name = ins.mnemonic.strip_suffix(".w").unwrap_or(&ins.mnemonic);
    let conditional = name
        .strip_prefix('b')
        .is_some_and(|condition| condition != "al" && CONDITIONS.contains(&condition))
        || matches!(name, "bcs" | "bcc" | "cbz" | "cbnz");
    if conditional {
        Flow::ConditionalBranch
    } else if matches!(name, "b" | "bl" | "blx" | "bx" | "tbb" | "tbh")
        || ins.op_str.starts_with("pc,")
        || ((name == "pop" || name.starts_with("ldm")) && ins.op_str.contains("pc}"))
    {
        Flow::Jump
    } else {
        Flow::Other
    }
}

/// One instruction for a place inside an `it` block. The block counts
/// instructions, so it has to have the size of the one it replaces.
fn assemble_in_block(
    ctx: &ElfContext,
    part: &str,
    address: u64,
    slot: ItSlot,
) -> Result<Vec<u8>, String> {
    let size = halfword(ctx, address).map_or(2, thumb_length) as usize;
    let part = part.trim();
    let (mnemonic, rest) = part.split_once(char::is_whitespace).unwrap_or((part, ""));
    let mnemonic = mnemonic.to_ascii_lowercase();
    let (name, width) = match mnemonic.strip_suffix(".w") {
        Some(name) => (name, ".w"),
        None => (mnemonic.as_str(), ""),
    };
    if name.len() <= 5
        && name.starts_with("it")
        && name[2..].bytes().all(|c| c == b't' || c == b'e')
    {
        return Err("an `it` cannot stand inside another `it` block".to_string());
    }
    let mut names = Vec::new();
    // The listing writes the block's condition on each of its instructions.
    if let Some(plain) = without_condition(name, slot.condition) {
        names.push(format!("{plain}{width}"));
        // Inside a block the 2-byte arithmetic leaves the flags alone.
        if width.is_empty() {
            names.push(format!("{plain}s"));
            names.push(format!("{plain}.w"));
        }
    }
    names.push(format!("{name}{width}"));
    if width.is_empty() {
        if name == "movs" {
            names.push("mov".to_string());
        }
        // The 4-byte form that, like the 2-byte one here, sets no flags.
        if let Some(quiet) = name.strip_suffix('s').filter(|_| size == 4) {
            names.push(format!("{quiet}.w"));
        }
        names.push(format!("{name}.w"));
    }
    let mut first_error = None;
    let mut other_size = false;
    for candidate in names {
        match assemble_text(40, true, &format!("{candidate} {rest}"), address) {
            // `movs r0, r1` has no meaning inside a block.
            Ok(bytes) if bytes.len() == 2 && bytes[1] == 0 && bytes[0] < 0x40 => {}
            Ok(bytes) if bytes.len() == size => {
                return match flow_of(&bytes, address) {
                    Flow::ConditionalBranch => Err(
                        "a conditional branch cannot stand inside an `it` block; write `b` and the \
                         block's condition applies"
                            .to_string(),
                    ),
                    Flow::Jump if !slot.last => Err(
                        "a branch can only be the last instruction of an `it` block".to_string()
                    ),
                    _ => Ok(bytes),
                };
            }
            Ok(_) => other_size = true,
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }
    Err(match first_error.filter(|_| !other_size) {
        Some(error) => format!(
            "{error} (this place is in an `it` block and runs when `{}`)",
            slot.condition
        ),
        None => format!(
            "this instruction is inside an `it` block, so it can only be replaced by one \
             instruction of {size} bytes; `nop` and `mov` have both sizes, or replace the `it` \
             and its whole block"
        ),
    })
}

/// Thumb instructions, one after another, each minding the block it lands in.
fn assemble_thumb(ctx: &ElfContext, text: &str, address: u64) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut raw = false;
    for part in parts(text) {
        if let Some(bytes) = raw_bytes(part) {
            out.extend(bytes);
            raw = true;
            continue;
        }
        let at = address.wrapping_add(out.len() as u64);
        // A block whose `it` is being written over is no longer one.
        match it_slot(ctx, at).filter(|slot| slot.start < address) {
            Some(slot) => out.extend(assemble_in_block(ctx, part, at, slot)?),
            None => out.extend(assemble_text(40, true, part, at)?),
        }
    }
    if out.is_empty() {
        return Err("Enter an instruction or raw hex bytes".to_string());
    }
    // Writing over an `it` and only a part of its block would leave the rest
    // running every time. Replacing the `it` alone says as much by itself.
    let written = address.wrapping_add(out.len() as u64);
    let mut blocks = Vec::new();
    let mut at = address;
    while !raw && at < written {
        let Some(half) = halfword(ctx, at) else {
            break;
        };
        if let Some(block_end) = it_block(ctx, at)
            .and_then(|block| block.last().map(|(last, _)| *last))
            .and_then(|last| Some(last + thumb_length(halfword(ctx, last)?)))
        {
            blocks.push((at, block_end));
        }
        at += thumb_length(half);
    }
    // Shorter code is filled with `nop` up to here, the end of what it touches.
    let touched = at;
    if let Some((start, _)) = blocks
        .into_iter()
        .find(|(start, end)| touched > start + 2 && touched < *end)
    {
        return Err(format!(
            "this would replace the `it` at 0x{start:x} and only part of its block, so the rest \
             would always run; replace the whole block"
        ));
    }
    Ok(out)
}

/// The function that begins after `address` but before `address + length`.
fn next_function(ctx: &ElfContext, address: u64, length: usize) -> Option<(u64, String)> {
    let functions = ctx.function_addresses();
    let start = (address + 1..address.saturating_add(length as u64)).find(|at| {
        functions.contains(at)
            || crate::discovery::fde_bounds_for(ctx, *at).is_some_and(|(start, _)| start == *at)
    })?;
    let name = ctx.syms_map.get(&start).map_or_else(
        || format!("sub_{start:08x}"),
        |symbol| {
            symbol
                .demangled
                .clone()
                .unwrap_or_else(|| symbol.sym.clone())
        },
    );
    Some((start, name))
}

/// Refuse a forced return that does not fit where it is put: it would overwrite
/// the next function, or run only when an `it` block lets it.
pub(crate) fn check_forced_return(
    ctx: &ElfContext,
    address: u64,
    thumb: bool,
    length: usize,
) -> Result<(), String> {
    if let Some((start, name)) = next_function(ctx, address, length) {
        return Err(format!(
            "this needs {length} bytes, but only {} are left before {name} at 0x{start:x}, which \
             it would overwrite",
            start - address
        ));
    }
    if thumb && it_slot(ctx, address).is_some() {
        return Err(
            "this is inside an `it` block, where a return would only happen under its condition"
                .to_string(),
        );
    }
    Ok(())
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
    let fits =
        validate_patch_target(ctx, address, offset, &patch_bytes).and_then(|()| match patch_type {
            QuickPatchType::Nop => Ok(()),
            _ => check_forced_return(ctx, address, e_machine == 40 && is_thumb, patch_bytes.len()),
        });
    if let Err(msg) = fits {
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

/// Where reading has to begin for the instruction at `address` to decode as the
/// processor runs it.
fn read_from(ctx: &ElfContext, address: u64, thumb: bool) -> u64 {
    thumb
        .then(|| it_slot(ctx, address))
        .flatten()
        .map_or(address, |slot| slot.start)
}

/// The instructions from `address` on that `length` bytes touch, and the bytes
/// they have together. Empty when the place holds no code.
fn covered(ctx: &ElfContext, address: u64, thumb: bool, length: usize) -> (Vec<String>, usize) {
    let window = || {
        let e_machine = ctx.get_info().ok()?.e_machine;
        // Read from the `it`, so that its block shows its conditions.
        let from = read_from(ctx, address, thumb);
        let offset = usize::try_from(ctx.vaddr_to_offset(from)?).ok()?;
        let code = ctx.raw.get(offset..)?;
        let code = &code[..code.len().min(length + 32)];
        let size = code.len() as u64;
        crate::disasm::disassemble(code, from, size, e_machine, thumb).ok()
    };
    let (mut texts, mut bytes) = (Vec::new(), 0);
    let listed = window().map(|code| code.data).unwrap_or_default();
    for ins in listed.into_iter().filter(|ins| ins.address >= address) {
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
    let mut bytes = if thumb {
        assemble_thumb(ctx, text, address)?
    } else {
        assemble_text(e_machine, thumb, text, address)?
    };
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
    // As the listing will show it, which in an `it` block has its conditions.
    let from = read_from(ctx, address, thumb);
    let mut listed = ctx
        .vaddr_to_offset(from)
        .and_then(|at| usize::try_from(at).ok())
        .and_then(|at| ctx.raw.get(at..at + usize::try_from(address - from).ok()?))
        .map(<[u8]>::to_vec)
        .unwrap_or_default();
    let from = address - listed.len() as u64;
    listed.extend(&bytes);
    let size = listed.len() as u64;
    let text = crate::disasm::disassemble(&listed, from, size, e_machine, thumb)
        .map(|code| code.data)
        .unwrap_or_default()
        .iter()
        .filter(|ins| ins.address >= address)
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
    // In an `it` block every instruction carries the block's condition. A branch
    // there can be left out; which way it goes is decided by the `it`.
    let slot = thumb.then(|| it_slot(ctx, address)).flatten();
    let mnemonic = match slot {
        Some(slot) => {
            let name = mnemonic.strip_suffix(".w").unwrap_or(mnemonic);
            without_condition(name, slot.condition).unwrap_or(name)
        }
        None => mnemonic,
    };
    if slot.is_some() && matches!(mnemonic, "b" | "bx") {
        ideas.push(("never", "nop".to_string()));
    } else if let Some(inverted) = inverted(info.e_machine, mnemonic).filter(|_| slot.is_none()) {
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
