use crate::model::{CodeIns, CodeInsItem};
use capstone::prelude::*;
use capstone::Insn;
use std::collections::HashMap;

/// Map an AArch64 syscall number to its name, marking the ones commonly used
/// for anti-debugging.
///
/// ```
/// use elftrace::disasm::resolve_aarch64_syscall;
///
/// assert_eq!(resolve_aarch64_syscall(56), Some("openat"));
/// assert_eq!(resolve_aarch64_syscall(117), Some("ptrace [Anti-Debug]"));
/// assert_eq!(resolve_aarch64_syscall(9_999), None);
/// ```
pub fn resolve_aarch64_syscall(num: u64) -> Option<&'static str> {
    match num {
        56 => Some("openat"),
        63 => Some("read"),
        64 => Some("write"),
        57 => Some("close"),
        78 => Some("readlinkat"),
        79 => Some("newfstatat"),
        93 => Some("exit"),
        94 => Some("exit_group"),
        117 => Some("ptrace [Anti-Debug]"),
        129 => Some("kill"),
        134 => Some("rt_sigaction"),
        135 => Some("rt_sigprocmask"),
        172 => Some("getpid"),
        173 => Some("getppid"),
        215 => Some("munmap"),
        220 => Some("clone"),
        221 => Some("execve"),
        222 => Some("mmap"),
        226 => Some("mprotect [Memory Hook/Unpack]"),
        260 => Some("wait4"),
        29 => Some("ioctl"),
        _ => crate::emulator::syscall_name(183, num),
    }
}

pub fn disassemble(
    code_bytes: &[u8],
    address: u64,
    size: u64,
    e_machine: u32,
    thumb: bool,
) -> Result<CodeIns, String> {
    disassemble_with_resolver(code_bytes, address, size, e_machine, thumb, None, false)
}

/// Build a reusable Capstone engine for an ELF `e_machine` / Thumb state.
/// Detail is enabled for exact branch targets; skipdata emits `.byte 0xNN` for
/// undecodable words instead of aborting the whole function listing.
pub fn build_capstone(e_machine: u32, thumb: bool) -> Result<Capstone, String> {
    let mut cs = match e_machine {
        183 => Capstone::new()
            .arm64()
            .mode(arch::arm64::ArchMode::Arm)
            .build()
            .map_err(|e| format!("Failed to create ARM64 Capstone: {}", e))?,
        40 => {
            if thumb {
                Capstone::new()
                    .arm()
                    .mode(arch::arm::ArchMode::Thumb)
                    .extra_mode([arch::arm::ArchExtraMode::V8].iter().copied())
                    .build()
                    .map_err(|e| format!("Failed to create Thumb Capstone: {}", e))?
            } else {
                Capstone::new()
                    .arm()
                    .mode(arch::arm::ArchMode::Arm)
                    .extra_mode([arch::arm::ArchExtraMode::V8].iter().copied())
                    .build()
                    .map_err(|e| format!("Failed to create ARM Capstone: {}", e))?
            }
        }
        62 => Capstone::new()
            .x86()
            .mode(arch::x86::ArchMode::Mode64)
            .build()
            .map_err(|e| format!("Failed to create X86_64 Capstone: {}", e))?,
        3 => Capstone::new()
            .x86()
            .mode(arch::x86::ArchMode::Mode32)
            .build()
            .map_err(|e| format!("Failed to create X86 Capstone: {}", e))?,
        other => {
            return Err(format!(
                "Unsupported architecture: {} (e_machine = {}); the disassembler supports AArch64 (183), ARM (40), x86-64 (62), i386 (3)",
                crate::elf_parser::arch_name(other),
                other
            ))
        }
    };

    cs.set_detail(true)
        .map_err(|e| format!("Failed to enable Capstone detail: {}", e))?;
    let _ = cs.set_skipdata(true);
    Ok(cs)
}

pub fn disassemble_with_resolver(
    code_bytes: &[u8],
    address: u64,
    size: u64,
    e_machine: u32,
    thumb: bool,
    resolver: Option<&dyn Fn(u64) -> Option<String>>,
    is_jni_function: bool,
) -> Result<CodeIns, String> {
    let cs = build_capstone(e_machine, thumb)?;
    disassemble_with_cs(&cs, e_machine, code_bytes, address, size, resolver, is_jni_function)
}

/// Decode using a caller-owned Capstone engine, so a full listing over
/// thousands of functions does not rebuild the engine for every function.
pub fn disassemble_with_cs(
    cs: &Capstone,
    e_machine: u32,
    code_bytes: &[u8],
    address: u64,
    size: u64,
    resolver: Option<&dyn Fn(u64) -> Option<String>>,
    is_jni_function: bool,
) -> Result<CodeIns, String> {
    // Clamp the requested size to what we actually have. If the caller asks for
    // more than is available, disassemble everything remaining (up to a hard
    // cap) rather than silently truncating to a small fixed size.
    const HARD_CAP: usize = 1 << 20; // 1 MiB of code is plenty for one view
    let max_len = if size > 0 {
        (size as usize).min(code_bytes.len()).min(HARD_CAP)
    } else {
        code_bytes.len().min(HARD_CAP)
    };

    let slice = &code_bytes[..max_len];
    let insns = cs
        .disasm_all(slice, address)
        .map_err(|e| format!("Disassembly error: {}", e))?;

    let mut items: Vec<CodeInsItem> = Vec::with_capacity(insns.len());

    // Tracking registers for in-line string annotations & syscall resolution
    let mut adrp_regs: HashMap<String, u64> = HashMap::new();
    // Index of the ADRP item that loaded each page register, so it can be
    // retroactively labelled `#sym@PAGE` once ADD/LDR resolves the page.
    let mut adrp_items: HashMap<String, usize> = HashMap::new();
    let mut last_w8_val: Option<u64> = None;
    // x86-64 syscall number: `mov eax, <num>` immediately before `syscall`.
    let mut last_rax_val: Option<u64> = None;
    // Register → (index of the instruction that loaded the slot, JNI table
    // entry). The index lets a later call relabel the load when the slot turns
    // out to be on the JavaVM table (`GetEnv` shares its offset with
    // `JNIEnv::FindClass`).
    let mut jni_regs: HashMap<String, (usize, &'static str)> = HashMap::new();
    // JNI version requested in argument 3 of `JavaVM->GetEnv(vm, &env, version)`
    // (`w2`/`x2`, `r2`, `edx`/`rdx`). That constant is what tells the shared
    // vtable offset 0x30 (64-bit) / 0x18 (32-bit) apart from `FindClass`.
    let mut jni_version_arg: Option<u64> = None;
    let mut tls_regs: std::collections::HashSet<String> = std::collections::HashSet::new();

    for insn in insns.iter() {
        let mnem = insn.mnemonic().unwrap_or("").to_string();
        let ops = insn.op_str().unwrap_or("").to_string();
        let mut comment: Option<String> = None;
        // IDA-style operand text; `op_str` remains numeric for the lifters.
        let mut display: Option<String> = None;
        // Exact target from Capstone's operand detail, falling back to operand
        // text for architectures/forms where no immediate operand is exposed.
        let target_of = || detail_branch_target(&cs, insn).or_else(|| parse_imm_target(&ops));

        if let Some(state) = jni_version_arg_write(e_machine, &mnem, &ops, jni_version_arg) {
            jni_version_arg = state;
        }

        // Thread Local Storage (Stack Canary tracking)
        if mnem == "mrs" && ops.contains("tpidr_el0") {
            let reg = ops.split(',').next().unwrap_or("").trim().to_lowercase();
            tls_regs.insert(reg);
        }

        // Syscall resolution: mov w8, #num followed by svc #0.
        if mnem == "mov" || mnem == "movz" {
            let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
            if parts.len() == 2 && (parts[0] == "w8" || parts[0] == "x8") {
                let imm_str = parts[1].trim_start_matches('#');
                if imm_str.starts_with("0x") || imm_str.starts_with("0X") {
                    last_w8_val = u64::from_str_radix(&imm_str[2..], 16).ok();
                } else {
                    last_w8_val = imm_str.parse::<u64>().ok();
                }
            } else {
                last_w8_val = None;
            }
        } else if mnem == "svc" {
            if let Some(sys_num) = last_w8_val {
                if let Some(name) = resolve_aarch64_syscall(sys_num) {
                    comment = Some(format!("; syscall: {}", name));
                }
            }
            last_w8_val = None;
        } else {
            last_w8_val = None;
        }

        // 1b. x86-64 syscall resolution (`mov eax, <num>` then `syscall`).
        //     Only the 64-bit numbering: i386 uses `int 0x80` with its own table.
        if e_machine == 62 && comment.is_none() {
            let sets_nr = (mnem == "mov" || mnem == "movabs")
                && matches!(
                    ops.split(',').next().map(str::trim),
                    Some("eax") | Some("rax")
                );
            if sets_nr {
                last_rax_val = ops.split_once(',').and_then(|(_, nr)| parse_imm(nr));
            } else if mnem == "syscall" {
                if let Some(nr) = last_rax_val {
                    if let Some(name) = resolve_x86_64_syscall(nr) {
                        comment = Some(format!("; syscall: {}", name));
                    }
                }
                last_rax_val = None;
            } else {
                last_rax_val = None;
            }
        }

        // In-line string resolution (ADRP + ADD / LDR).
        if mnem == "adrp" {
            let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
            if parts.len() == 2 {
                let reg = parts[0].to_string();
                let imm_str = parts[1].trim_start_matches('#');
                let target = if imm_str.starts_with("0x") || imm_str.starts_with("0X") {
                    u64::from_str_radix(&imm_str[2..], 16).ok()
                } else {
                    imm_str.parse::<u64>().ok()
                };
                if let Some(page) = target {
                    adrp_regs.insert(reg.clone(), page);
                    adrp_items.insert(reg, items.len());
                }
            }
        } else if mnem == "add" {
            let parts: Vec<&str> = ops.split(',').map(|s| s.trim()).collect();
            if parts.len() == 3 {
                let src_reg = parts[1];
                if let Some(&page) = adrp_regs.get(src_reg) {
                    let imm_str = parts[2].trim_start_matches('#');
                    let off_opt = if imm_str.starts_with("0x") || imm_str.starts_with("0X") {
                        u64::from_str_radix(&imm_str[2..], 16).ok()
                    } else {
                        imm_str.parse::<u64>().ok()
                    };
                    if let Some(off) = off_opt {
                        let target_vaddr = page + off;
                        if let Some(res) = resolver {
                            if let Some(s) = res(target_vaddr) {
                                comment = Some(format!("; {}", s));
                            }
                        }
                    }
                }
            }
        } else if mnem.starts_with("ldr") {
            if let Some(start_bracket) = ops.find('[') {
                if let Some(end_bracket) = ops.find(']') {
                    let inside = &ops[start_bracket + 1..end_bracket];
                    let parts: Vec<&str> = inside.split(',').map(|s| s.trim()).collect();
                    if parts.len() == 2 {
                        let base_reg = parts[0];
                        let imm_str = parts[1].trim_start_matches('#');
                        if !imm_str.starts_with('-') {
                            let off_opt = if imm_str.starts_with("0x") || imm_str.starts_with("0X")
                            {
                                u64::from_str_radix(&imm_str[2..], 16).ok()
                            } else {
                                imm_str.parse::<u64>().ok()
                            };

                            if let Some(&page) = adrp_regs.get(base_reg) {
                                if let Some(off) = off_opt {
                                    let target_vaddr = page + off;
                                    if let Some(res) = resolver {
                                        if let Some(s) = res(target_vaddr) {
                                            comment = Some(format!("; {}", s));
                                        }
                                    }
                                }
                            } else if tls_regs.contains(&base_reg.to_lowercase()) {
                                if off_opt == Some(0x28) {
                                    comment =
                                        Some("; Stack Canary (__stack_chk_guard)".to_string());
                                }
                            } else if let Some(off) = off_opt {
                                let base_lower = base_reg.to_lowercase();
                                if mnem == "ldr"
                                    && base_lower != "sp"
                                    && base_lower != "x29"
                                    && is_jni_function
                                {
                                    let is_64 = e_machine == 183;
                                    if let Some(jni_fn) =
                                        crate::jni_resolver::resolve_jni_offset(off, is_64)
                                    {
                                        comment = Some(format!("; JNI: {}", jni_fn));
                                        let dst_reg = ops
                                            .split(',')
                                            .next()
                                            .unwrap_or("")
                                            .trim()
                                            .to_lowercase();
                                        jni_regs.insert(dst_reg, (items.len(), jni_fn));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else if matches!(mnem.as_str(), "blr" | "br" | "blx") && comment.is_none() {
            let call_reg = ops.trim().to_lowercase();
            if let Some(&(load_idx, jni_fn)) = jni_regs.get(&call_reg) {
                if jni_fn == "FindClass" && jni_version_arg.is_some_and(is_jni_version) {
                    // `ldr <reg>, [vm, #0x30]` (0x18 on 32-bit) followed by a
                    // call with a JNI version in argument 3 is
                    // `JavaVM->GetEnv(vm, &env, version)`, not FindClass.
                    comment = Some("; call JavaVM: GetEnv".to_string());
                    if let Some(load) = items.get_mut(load_idx) {
                        load.comment = Some("; JavaVM: GetEnv".to_string());
                    }
                } else {
                    comment = Some(format!("; call JNI: {}", jni_fn));
                }
            }
        }

        // Resolved address annotation: an `adrp` page plus a following `add`/
        // `ldr` immediate names the target, so the listing shows the symbol a
        // register is built from, not just the arithmetic.
        if comment.is_none() && matches!(mnem.as_str(), "add" | "ldr" | "adr") {
            if let Some(base) = ops.split(',').next() {
                let base = base.trim().trim_start_matches('[');
                if let Some(page) = adrp_regs.get(base) {
                    for part in ops.split(',').skip(1) {
                        let imm = part.trim().trim_start_matches('#');
                        let value = if let Some(hex) = imm.strip_prefix("0x") {
                            u64::from_str_radix(hex, 16).ok()
                        } else {
                            imm.parse::<u64>().ok()
                        };
                        if let Some(value) = value {
                            let target = page.wrapping_add(value);
                            if let Some(name) = resolver.and_then(|res| res(target)) {
                                comment = Some(format!("; {name}"));
                                if display.is_none() {
                                    display = symbolic_adrp_add(
                                        &ops, &name, &adrp_items, &mut items, &adrp_regs,
                                    );
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }

        // PC-relative `adr` can name its target directly.
        if mnem == "adr" && display.is_none() {
            if let Some(target) = parse_imm_target(&ops) {
                if let Some(name) = resolver.and_then(|res| res(target)) {
                    if is_symbolic_name(&name) {
                        let dst = ops.split(',').next().unwrap_or("").trim();
                        display = Some(format!("{}, #{}", dst, name));
                    }
                }
            }
        }

        // Function call and branch symbol annotation (bl, blx, call).
        if (mnem == "bl" || mnem == "blx" || mnem == "call") && comment.is_none() {
            if let Some(target) = target_of() {
                if let Some(name) = resolver.and_then(|res| res(target)) {
                    comment = Some(format!("; {}", name));
                    display = symbolic_operand(&ops, target, &name);
                }
            }
        }
        // Conditional / unconditional branches get symbolic targets too.
        if display.is_none() && is_direct_branch(&mnem) && comment.is_none() {
            if let Some(target) = target_of() {
                if let Some(name) = resolver.and_then(|res| res(target)) {
                    comment = Some(format!("; {}", name));
                    display = symbolic_operand(&ops, target, &name);
                }
            }
        }

        // Loop back-edges: a direct branch back to an address at or below
        //    itself inside this listing. The target is already visible in
        //    op_str; what this adds is that the branch closes a loop.
        if comment.is_none() && is_direct_branch(&mnem) {
            if let Some(target) = target_of() {
                let end = address.saturating_add(max_len as u64);
                if target >= address && target <= insn.address() && target < end {
                    comment = Some(format!("; loop -> 0x{:x}", target));
                }
            }
        }

        // A register stops holding its ADRP page the moment any other
        // instruction writes it (mov, ldr, add …). Dropping the entry keeps a
        // later `add` on the reused register from resolving a page address the
        // code never builds.
        if mnem != "adrp" && writes_first_operand(&mnem) {
            if let Some(dst) = ops.split(',').next() {
                let dst = dst.trim().trim_start_matches('[');
                if !dst.is_empty() {
                    adrp_regs.remove(dst);
                    adrp_items.remove(dst);
                }
            }
        }

        // Argument registers are caller-saved: a JNI version seen before one
        // call says nothing about the next, so it is dropped here.
        if matches!(mnem.as_str(), "bl" | "blr" | "blx" | "call" | "svc") {
            jni_version_arg = None;
        }

        // A branch's numeric target, kept beside the operand text so the IDA
        // view can show both without re-parsing the mnemonic in Kotlin.
        let target = if is_direct_branch(&mnem) || matches!(mnem.as_str(), "bl" | "blx" | "call") {
            target_of()
        } else {
            None
        };
        items.push(CodeInsItem {
            address: insn.address(),
            bytes: insn.bytes().to_vec(),
            mnemonic: mnem,
            op_str: ops,
            display_op_str: display,
            section: None,
            comment,
            target,
            json: None,
        });
    }

    Ok(CodeIns { data: items })
}

/// Only identifier-like names can be substituted into operand text; quoted
/// string literals stay as `; "..."` comments.
fn is_symbolic_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '.')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$' | '@' | ':'))
}

/// Replace the immediate whose value equals [target] with a resolved symbol
/// name, so `bl #0x401020` becomes `bl malloc` in the IDA listing.
fn symbolic_operand(ops: &str, target: u64, name: &str) -> Option<String> {
    if !is_symbolic_name(name) {
        return None;
    }
    let mut parts: Vec<String> = ops.split(',').map(str::to_string).collect();
    let idx = parts.iter().position(|part| {
        parse_imm(part.trim().trim_start_matches('#')) == Some(target)
    })?;
    parts[idx] = name.to_string();
    Some(parts.join(", "))
}

/// Label an ADRP + ADD (or ADRP + LDR) pair IDA-style:
/// `x0, #sym@PAGE` / `x0, x0, #sym@PAGEOFF`.
fn symbolic_adrp_add(
    ops: &str,
    name: &str,
    adrp_items: &HashMap<String, usize>,
    items: &mut [CodeInsItem],
    adrp_regs: &HashMap<String, u64>,
) -> Option<String> {
    if !is_symbolic_name(name) {
        return None;
    }
    let dst_and_base = ops.split(',').next()?.trim().trim_start_matches('[').to_string();
    let base = if ops.contains('[') {
        dst_and_base.clone()
    } else {
        ops.split(',').nth(1)?.trim().to_string()
    };
    let adrp_idx = *adrp_items.get(&base)?;
    let adrp_dst = items[adrp_idx].op_str.split(',').next()?.trim().to_string();
    if adrp_regs.get(&base).is_none() {
        return None;
    }
    // Retroactively name the ADRP line too, so the pair reads as one symbol.
    if items[adrp_idx].display_op_str.is_none() {
        items[adrp_idx].display_op_str =
            Some(format!("{}, #{}@PAGE", adrp_dst, name));
    }
    if ops.contains('[') {
        Some(format!("{}, [{}@PAGEOFF]", dst_and_base, name))
    } else {
        Some(format!("{}, {}, #{}@PAGEOFF", dst_and_base, base, name))
    }
}

fn parse_imm_target(ops: &str) -> Option<u64> {
    for part in ops.split(',') {
        let trimmed = part.trim().trim_start_matches('#');
        if trimmed.starts_with("0x") || trimmed.starts_with("0X") {
            if let Ok(addr) = u64::from_str_radix(&trimmed[2..], 16) {
                return Some(addr);
            }
        } else if let Ok(addr) = u64::from_str_radix(trimmed, 16) {
            if addr > 0x1000 {
                return Some(addr);
            }
        }
    }
    None
}

/// `bl`/`blx` with any condition. `ble`, `blt`, `bls` and `blo` share the
/// prefix but are branches inside a function.
pub(crate) fn is_arm_call(mnemonic: &str) -> bool {
    let base = mnemonic.split('.').next().unwrap_or("");
    base == "bl" || base == "blx" || (base.starts_with("bl") && base.len() > 3)
}

/// Immediate target of a direct branch or call, taken from Capstone's operand
/// detail. Register-indirect forms (`br x8`, `jmp rax`) carry no immediate and
/// return `None`, as do architectures whose detail exposes no immediate here.
pub(crate) fn detail_branch_target(cs: &Capstone, insn: &Insn) -> Option<u64> {
    let detail = cs.insn_detail(insn).ok()?;
    for op in detail.arch_detail().operands() {
        match op {
            capstone::arch::ArchOperand::Arm64Operand(o) => {
                if let capstone::arch::arm64::Arm64OperandType::Imm(v) = o.op_type {
                    return Some(v as u64);
                }
            }
            capstone::arch::ArchOperand::ArmOperand(o) => {
                if let capstone::arch::arm::ArmOperandType::Imm(v) = o.op_type {
                    return u64::try_from(v).ok();
                }
            }
            capstone::arch::ArchOperand::X86Operand(o) => {
                if let capstone::arch::x86::X86OperandType::Imm(v) = o.op_type {
                    return Some(v as u64);
                }
            }
        }
    }
    None
}

/// Parse one immediate operand written as decimal or `0x`-hex.
fn parse_imm(s: &str) -> Option<u64> {
    let s = s.trim().trim_start_matches('#');
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

/// JNI versions a `JNI_OnLoad` can ask `JavaVM->GetEnv` for: 1.1, 1.2, 1.4, 1.6.
pub(crate) fn is_jni_version(v: u64) -> bool {
    matches!(v, 0x1_0001 | 0x1_0002 | 0x1_0004 | 0x1_0006)
}

/// Tracks argument 3 of `JavaVM->GetEnv(vm, &env, version)`: `w2`/`x2` on
/// AArch64, `r2` on ARM, `edx`/`rdx` on x86.
///
/// `Some(state)` means the instruction writes that register — `Some(Some(v))`
/// with the constant it now holds, `Some(None)` once it holds something else.
/// `None` means the register is untouched and the caller keeps its state.
pub(crate) fn jni_version_arg_write(
    e_machine: u32,
    mnem: &str,
    ops: &str,
    current: Option<u64>,
) -> Option<Option<u64>> {
    let (reg64, reg32) = match e_machine {
        183 => ("x2", "w2"),
        40 => ("r2", "r2"),
        62 => ("rdx", "edx"),
        3 => ("edx", "edx"),
        _ => return None,
    };
    let mut operands = ops.split(',').map(str::trim);
    let dst = operands.next()?.to_lowercase();
    if dst != reg64 && dst != reg32 {
        return None;
    }
    let imm = operands.next().and_then(parse_imm);
    let shift_text = operands.next();
    let shift_bits = |op: &str| op.rsplit_once('#').and_then(|(_, bits)| parse_imm(bits));
    match (e_machine, mnem) {
        // `mov`/`movz`/`movw` load a 16-bit immediate, optionally shifted.
        (183, "mov" | "movz") | (40, "mov" | "movs" | "movw") | (62 | 3, "mov" | "movabs") => {
            let shift = shift_text.and_then(shift_bits).unwrap_or(0);
            Some(imm.map(|v| (v << shift) & 0xffff_ffff))
        }
        // `movk` inserts a 16-bit halfword at `lsl #0` unless it says otherwise;
        // `movt` has no shift syntax because it always writes bits 16..31.
        (183, "movk") | (40, "movt") => {
            let default_shift = if mnem == "movt" { 16 } else { 0 };
            let shift = shift_text.and_then(shift_bits).unwrap_or(default_shift);
            Some(imm.map(|v| {
                let mask = 0xffff_u64 << shift;
                (current.unwrap_or(0) & !mask) | ((v & 0xffff) << shift)
            }))
        }
        _ => Some(None),
    }
}

/// Direct (immediate-target) branches. Register-indirect forms (`br`, `blr`,
/// `jmp rax`) yield no target, so the caller's range check rejects them.
fn is_direct_branch(mnem: &str) -> bool {
    matches!(mnem, "b" | "cbz" | "cbnz" | "tbz" | "tbnz")
        || mnem.starts_with("b.")
        || mnem.starts_with('j')
}

/// Does this instruction overwrite its first operand instead of reading it?
/// Used to invalidate `adrp` page tracking when a register is reused.
fn writes_first_operand(mnem: &str) -> bool {
    !(mnem.starts_with("st")
        || mnem.starts_with("cmp")
        || matches!(
            mnem,
            "cmn" | "tst" | "nop" | "ret" | "br" | "blr" | "bl" | "blx" | "svc"
        )
        || is_direct_branch(mnem))
}

/// Map an x86-64 syscall number (rax) to its name, marking anti-debug calls.
fn resolve_x86_64_syscall(nr: u64) -> Option<&'static str> {
    Some(match nr {
        0 => "read",
        1 => "write",
        2 => "open",
        3 => "close",
        5 => "fstat",
        9 => "mmap",
        10 => "mprotect",
        11 => "munmap",
        16 => "ioctl",
        39 => "getpid",
        41 => "socket",
        42 => "connect",
        56 => "clone",
        57 => "fork",
        59 => "execve",
        80 => "chdir",
        87 => "unlink",
        89 => "readlink",
        101 => "ptrace [Anti-Debug]",
        157 => "prctl",
        231 => "exit_group",
        257 => "openat",
        322 => "execveat",
        _ => return None,
    })
}

/// A jump, conditional or not, on any architecture; calls are not jumps, and
/// neither are `bic`, `bfi` and the other data instructions that start with `b`.
pub(crate) fn is_jump(mnemonic: &str) -> bool {
    let name = mnemonic.trim_end_matches(".w").trim_end_matches(".n");
    match name {
        "b" | "br" | "bx" | "bxj" | "braa" | "brab" | "braaz" | "brabz" => true,
        "cbz" | "cbnz" | "tbz" | "tbnz" | "tbb" | "tbh" => true,
        "loop" | "loope" | "loopne" => true,
        _ if name.starts_with('j') => true,
        _ => name.strip_prefix('b').is_some_and(|condition| {
            matches!(
                condition.trim_start_matches('.'),
                "eq" | "ne"
                    | "cs"
                    | "hs"
                    | "cc"
                    | "lo"
                    | "mi"
                    | "pl"
                    | "vs"
                    | "vc"
                    | "hi"
                    | "ls"
                    | "ge"
                    | "lt"
                    | "gt"
                    | "le"
            )
        }),
    }
}

/// An instruction that returns to the caller.
pub(crate) fn is_return(mnemonic: &str, operands: &str) -> bool {
    match mnemonic {
        "ret" | "retaa" | "retab" | "retf" => true,
        "bx" => operands == "lr",
        "pop" | "pop.w" => operands.contains("pc"),
        "ldm" | "ldm.w" => operands.contains("sp") && operands.contains("pc"),
        "ldr" | "ldr.w" => operands.starts_with("pc, [sp"),
        _ => false,
    }
}

/// The address a direct jump goes to: its last operand, which matters for
/// `tbz w0, #0x1f, #0x4000`.
pub(crate) fn jump_target(operands: &str) -> Option<u64> {
    let last = operands.rsplit(',').next()?.trim().trim_start_matches('#');
    u64::from_str_radix(last.strip_prefix("0x")?, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a64(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    #[test]
    fn stale_adrp_page_is_not_reused() {
        // adrp x1, #0x5000 ; mov x1, #0 ; add x0, x1, #0x10 ; ldr x2, [x1, #0x10]
        let code = a64(&[0x9000_0021, 0xd280_0001, 0x9100_4020, 0xf940_4022]);
        let any = |_: u64| Some("str_here".to_string());
        let out = disassemble_with_resolver(
            &code,
            0x1000,
            code.len() as u64,
            183,
            false,
            Some(&any),
            false,
        )
        .expect("disassemble");
        assert_eq!(out.data.len(), 4);
        assert!(
            out.data[2].comment.is_none(),
            "add on a reused register kept a stale page: {:?}",
            out.data[2].comment
        );
        assert!(
            out.data[3].comment.is_none(),
            "ldr on a reused register kept a stale page: {:?}",
            out.data[3].comment
        );
    }

    #[test]
    fn adrp_add_still_resolves_strings() {
        // adrp x1, #0x5000 ; add x0, x1, #0x10
        let code = a64(&[0x9000_0021, 0x9100_4020]);
        // The resolver returns display-ready text: `c_string_literal` already
        // carries the quotes, so the listing must not add a second pair.
        let any = |_: u64| Some("\"str_here\"".to_string());
        let out = disassemble_with_resolver(
            &code,
            0x1000,
            code.len() as u64,
            183,
            false,
            Some(&any),
            false,
        )
        .expect("disassemble");
        assert_eq!(out.data[1].comment.as_deref(), Some("; \"str_here\""));
    }

    #[test]
    fn string_comment_is_quoted_once() {
        // adrp x1, #0x59000 ; add x1, x1, #0x8e1  →  "(core)jni_onload.c"
        let code = a64(&[0x90ff_f281, 0x9123_8421]);
        let literal = crate::decompiler::c_string_literal("(core)jni_onload.c");
        let resolver = move |target: u64| {
            assert_eq!(target, 0x598e1);
            Some(literal.clone())
        };
        let out = disassemble_with_resolver(
            &code,
            0x209_52c,
            code.len() as u64,
            183,
            false,
            Some(&resolver),
            false,
        )
        .expect("disassemble");
        assert_eq!(
            out.data[1].comment.as_deref(),
            Some("; \"(core)jni_onload.c\"")
        );
    }

    #[test]
    fn jni_version_argument_is_assembled_per_architecture() {
        // AArch64 mov/movk pair, ARM movw/movt pair, one move on x86.
        assert_eq!(
            jni_version_arg_write(183, "mov", "w2, #6", None),
            Some(Some(6))
        );
        assert_eq!(
            jni_version_arg_write(183, "movk", "w2, #1, lsl #16", Some(6)),
            Some(Some(0x1_0006))
        );
        assert_eq!(
            jni_version_arg_write(40, "movw", "r2, #6", None),
            Some(Some(6))
        );
        assert_eq!(
            jni_version_arg_write(40, "movt", "r2, #1", Some(6)),
            Some(Some(0x1_0006))
        );
        assert_eq!(
            jni_version_arg_write(62, "mov", "edx, 0x10006", None),
            Some(Some(0x1_0006))
        );
        assert_eq!(
            jni_version_arg_write(3, "mov", "edx, 0x10004", None),
            Some(Some(0x1_0004))
        );
        // Any other write to the argument register drops the constant.
        assert_eq!(
            jni_version_arg_write(183, "ldr", "w2, [sp, #8]", None),
            Some(None)
        );
        // Unrelated registers are not tracked at all.
        assert_eq!(jni_version_arg_write(183, "mov", "w3, #6", None), None);
    }

    #[test]
    fn java_vm_get_env_is_not_labelled_find_class() {
        // JNI_OnLoad: ldr x8, [x20] ; ldr x8, [x8, #0x30] ; mov x1, sp ;
        // mov x0, x20 ; mov w2, #6 ; movk w2, #1, lsl #16 ; blr x8
        let code = a64(&[
            0xf940_0288,
            0xf940_1908,
            0x9100_03e1,
            0xaa14_03e0,
            0x5280_00c2,
            0x72a0_0022,
            0xd63f_0100,
        ]);
        let out =
            disassemble_with_resolver(&code, 0x1000, code.len() as u64, 183, false, None, true)
                .expect("disassemble");
        assert_eq!(out.data[1].comment.as_deref(), Some("; JavaVM: GetEnv"));
        assert_eq!(
            out.data[6].comment.as_deref(),
            Some("; call JavaVM: GetEnv")
        );
    }

    #[test]
    fn find_class_without_a_version_argument_stays_find_class() {
        // ldr x8, [x0, #0x30] ; blr x8
        let code = a64(&[0xf940_1808, 0xd63f_0100]);
        let out =
            disassemble_with_resolver(&code, 0x1000, code.len() as u64, 183, false, None, true)
                .expect("disassemble");
        assert_eq!(out.data[0].comment.as_deref(), Some("; JNI: FindClass"));
        assert_eq!(
            out.data[1].comment.as_deref(),
            Some("; call JNI: FindClass")
        );
    }

    #[test]
    fn arm32_get_env_is_not_labelled_find_class() {
        // ldr r8, [r0, #0x18] ; mov r2, #6 ; movt r2, #1 ; blx r8
        let code = a64(&[0xe590_8018, 0xe3a0_2006, 0xe340_2001, 0xe12f_ff38]);
        let out =
            disassemble_with_resolver(&code, 0x1000, code.len() as u64, 40, false, None, true)
                .expect("disassemble");
        assert_eq!(out.data[0].comment.as_deref(), Some("; JavaVM: GetEnv"));
        assert_eq!(
            out.data[3].comment.as_deref(),
            Some("; call JavaVM: GetEnv")
        );
    }

    #[test]
    fn loop_back_edges_are_marked() {
        // nop ×4 (0x1000-0x100c) ; b.eq #0x1000 (0x1010) ; b #0x1020 ; nop
        let code = a64(&[
            0xd503_201f,
            0xd503_201f,
            0xd503_201f,
            0xd503_201f,
            0x54ff_ff80,
            0x1400_0003,
            0xd503_201f,
        ]);
        let out = disassemble(&code, 0x1000, code.len() as u64, 183, false).expect("disassemble");
        assert_eq!(out.data[4].comment.as_deref(), Some("; loop -> 0x1000"));
        assert!(
            out.data[5].comment.is_none(),
            "branch leaving the listing was annotated: {:?}",
            out.data[5].comment
        );
    }

    #[test]
    fn unsupported_architecture_is_named() {
        // A RISC-V file is reported as such instead of a bare e_machine number.
        let err = disassemble(&[0u8; 4], 0x1000, 4, 243, false).expect_err("riscv must be refused");
        assert!(err.contains("riscv"), "error did not name the arch: {err}");
        assert!(
            err.contains("AArch64 (183)"),
            "error lost the supported list: {err}"
        );
    }

    #[test]
    fn x86_64_syscall_number_is_resolved() {
        // mov eax, 101 ; syscall  (ptrace)
        let code = [0xb8u8, 0x65, 0, 0, 0, 0x0f, 0x05];
        let out = disassemble(&code, 0x1000, code.len() as u64, 62, false).expect("disassemble");
        assert_eq!(
            out.data[1].comment.as_deref(),
            Some("; syscall: ptrace [Anti-Debug]")
        );
    }

    #[test]
    fn jumps_returns_and_their_targets_are_told_apart() {
        for name in [
            "b", "b.eq", "beq", "bls", "b.w", "bne.w", "cbz", "tbnz", "jmp", "jne", "br",
        ] {
            assert!(super::is_jump(name), "{name}");
        }
        for name in [
            "bl", "blx", "blr", "bic", "bics", "bfi", "bfxil", "bsr", "bswap", "brk", "bkpt",
        ] {
            assert!(!super::is_jump(name), "{name}");
        }
        assert!(super::is_return("pop", "{r4, pc}"));
        assert!(!super::is_return("ldr", "r0, [pc, #0x10]"));
        assert!(!super::is_return("leave", ""));
        assert_eq!(super::jump_target("w0, #0x1f, #0x4000"), Some(0x4000));
        assert_eq!(super::jump_target("0x1234"), Some(0x1234));
        assert_eq!(super::jump_target("x8"), None);
    }

    #[test]
    fn direct_calls_get_symbolic_display_operands() {
        // bl #0x1000 (offset 0 from PC 0x1000)
        let code = a64(&[0x9400_0000, 0xd65f_03c0]);
        let only_malloc = |addr: u64| (addr == 0x1000).then(|| "malloc".to_string());
        let out = disassemble_with_resolver(
            &code,
            0x1000,
            code.len() as u64,
            183,
            false,
            Some(&only_malloc),
            false,
        )
        .expect("disassemble");
        assert_eq!(out.data[0].op_str, "#0x1000", "numeric op_str must stay intact");
        assert_eq!(out.data[0].display_op_str.as_deref(), Some("malloc"));
        assert_eq!(out.data[0].comment.as_deref(), Some("; malloc"));
    }

    #[test]
    fn adrp_add_pair_gets_page_and_pageoff_display() {
        // adrp x1, #0x5000 ; add x0, x1, #0x10
        let code = a64(&[0x9000_0021, 0x9100_4020]);
        let only_sym = |addr: u64| (addr == 0x5010).then(|| "my_data".to_string());
        let out = disassemble_with_resolver(
            &code,
            0x1000,
            code.len() as u64,
            183,
            false,
            Some(&only_sym),
            false,
        )
        .expect("disassemble");
        assert_eq!(out.data[0].display_op_str.as_deref(), Some("x1, #my_data@PAGE"));
        assert_eq!(
            out.data[1].display_op_str.as_deref(),
            Some("x0, x1, #my_data@PAGEOFF")
        );
        assert_eq!(out.data[1].op_str, "x0, x1, #0x10");
    }

    #[test]
    fn quoted_string_literals_keep_comments_only() {
        let code = a64(&[0x9000_0021, 0x9100_4020]);
        let any = |_: u64| Some("\"str_here\"".to_string());
        let out = disassemble_with_resolver(
            &code,
            0x1000,
            code.len() as u64,
            183,
            false,
            Some(&any),
            false,
        )
        .expect("disassemble");
        assert!(out.data[0].display_op_str.is_none());
        assert_eq!(out.data[1].comment.as_deref(), Some("; \"str_here\""));
    }

    #[test]
    fn skipdata_keeps_listing_complete_on_invalid_words() {
        // 0xffffffff is not a valid AArch64 instruction; the following `ret`
        // must still be decoded rather than losing the rest of the function.
        let code = a64(&[0xffff_ffff, 0xd65f_03c0]);
        let out = disassemble(&code, 0x1000, code.len() as u64, 183, false).expect("disassemble");
        assert_eq!(out.data.len(), 2, "skipdata should emit a .byte row");
        assert_eq!(out.data[0].mnemonic, ".byte");
        assert_eq!(out.data[1].mnemonic, "ret");
    }

}
