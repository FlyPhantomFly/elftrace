//! Java fields the emulated code reads and writes through the JNI table.
//!
//! There is no JVM, so a field holds what the run itself stored there. One it
//! never stored reads as Java's default (0, false, null), and the report says
//! that the value is assumed.

use super::*;

/// Field types in jni.h's order, with their width in bytes and whether a
/// narrow value is sign-extended.
const TYPES: [(&str, u32, bool); 9] = [
    ("Object", 0, false),
    ("Boolean", 1, false),
    ("Byte", 1, true),
    ("Char", 2, false),
    ("Short", 2, true),
    ("Int", 4, true),
    ("Long", 8, false),
    ("Float", 4, false),
    ("Double", 8, false),
];

/// One of the 36 `Get`/`Set` `[Static]<Type>Field` entries.
#[derive(Clone, Copy)]
pub(super) struct FieldCall {
    set: bool,
    is_static: bool,
    kind: usize,
}

impl FieldCall {
    pub(super) fn from_slot(slot: u64) -> Option<FieldCall> {
        let (base, set, is_static) = match slot {
            95..=103 => (95, false, false),
            104..=112 => (104, true, false),
            145..=153 => (145, false, true),
            154..=162 => (154, true, true),
            _ => return None,
        };
        Some(FieldCall {
            set,
            is_static,
            kind: (slot - base) as usize,
        })
    }

    pub(super) fn name(self) -> String {
        format!(
            "{}{}{}Field",
            if self.set { "Set" } else { "Get" },
            if self.is_static { "Static" } else { "" },
            TYPES[self.kind].0
        )
    }

    fn is_float(self) -> bool {
        matches!(TYPES[self.kind].0, "Float" | "Double")
    }
}

/// Answer a field access: the name to report, or why it cannot be answered.
/// `None` for a read of a field this run never stored, which the caller may
/// know a documented value for.
pub(super) fn serve(
    uc: &mut Unicorn<'_, ()>,
    guest: Guest,
    call: FieldCall,
    calls: &mut JniCalls,
) -> Result<Option<String>, String> {
    let owner = call_arg(uc, guest, 1);
    let id = call_arg(uc, guest, 2);
    let (class, field, signature) = jni_member(calls, id).ok_or_else(|| {
        format!(
            "JNI {} is not available: {id:#x} is not a field id this run handed out",
            call.name()
        )
    })?;
    let holder = if call.is_static {
        class.clone()
    } else {
        format!("{owner:#x}")
    };
    let key = (holder, format!("{field} {signature}"));
    let label = format!("{} ({class}.{field})", call.name());
    if call.set {
        let value = argument(uc, guest, call);
        calls.fields.insert(key, value);
        set_return(uc, guest, 0);
        return Ok(Some(label));
    }
    let Some(value) = calls.fields.get(&key).copied() else {
        return Ok(None);
    };
    give(uc, guest, call, value)?;
    Ok(Some(label))
}

/// Java's default for a field the run never stored.
pub(super) fn default(
    uc: &mut Unicorn<'_, ()>,
    guest: Guest,
    call: FieldCall,
    calls: &mut JniCalls,
) -> Result<String, String> {
    let (class, field, _) = jni_member(calls, call_arg(uc, guest, 2)).unwrap_or_default();
    give(uc, guest, call, 0)?;
    let text = match TYPES[call.kind].0 {
        "Object" => "null",
        _ => "0",
    };
    system::note(
        &mut calls.notes,
        format!(
            "{} {class}.{field} -> {text} (never stored in this run; Java's default assumed)",
            call.name()
        ),
    );
    Ok(format!("{} ({class}.{field})", call.name()))
}

/// The value a `Set` call passes as its fourth argument.
fn argument(uc: &Unicorn<'_, ()>, guest: Guest, call: FieldCall) -> u64 {
    let width = TYPES[call.kind].1;
    let raw = match guest {
        Guest::Arm64 if call.is_float() => uc.reg_read(RegisterARM64::D0).unwrap_or(0),
        Guest::X86_64 if call.is_float() => fp_reg(uc, RegisterX86::XMM0 as i32),
        // A 64-bit value takes an even register pair; r3 alone is no pair, so
        // it goes to the stack.
        Guest::Arm32 { .. } if width == 8 => call_arg(uc, guest, 4) | call_arg(uc, guest, 5) << 32,
        Guest::X86_32 if width == 8 => call_arg(uc, guest, 3) | call_arg(uc, guest, 4) << 32,
        _ => call_arg(uc, guest, 3),
    };
    match width {
        1 => raw & 0xff,
        2 => raw & 0xffff,
        4 => raw & 0xffff_ffff,
        _ => raw,
    }
}

/// Return a stored value the way the ABI returns its type.
fn give(uc: &mut Unicorn<'_, ()>, guest: Guest, call: FieldCall, value: u64) -> Result<(), String> {
    let (_, width, signed) = TYPES[call.kind];
    let value = match (width, signed) {
        (1, true) => value as u8 as i8 as i64 as u64,
        (2, true) => value as u16 as i16 as i64 as u64,
        (4, true) => value as u32 as i32 as i64 as u64,
        _ => value,
    };
    if call.is_float() {
        let written = match guest {
            Guest::Arm64 => uc.reg_write(RegisterARM64::D0, value),
            Guest::X86_64 => {
                let mut wide = [0u8; 16];
                wide[..8].copy_from_slice(&value.to_le_bytes());
                uc.reg_write_long(RegisterX86::XMM0, &wide)
            }
            Guest::X86_32 => {
                return Err(format!(
                    "JNI {} is not available on i386: the x87 return register cannot be set",
                    call.name()
                ))
            }
            // The Android ARM ABI returns floating point in core registers.
            Guest::Arm32 { .. } => Ok(()),
        };
        written.map_err(|e| format!("JNI {}: {e}", call.name()))?;
        if !matches!(guest, Guest::Arm32 { .. }) {
            return Ok(());
        }
    }
    set_return(uc, guest, value);
    if width == 8 && guest.kind().is_32bit() {
        let _ = match guest {
            Guest::X86_32 => uc.reg_write(RegisterX86::EDX, value >> 32),
            _ => uc.reg_write(RegisterARM::R1, value >> 32),
        };
    }
    Ok(())
}
