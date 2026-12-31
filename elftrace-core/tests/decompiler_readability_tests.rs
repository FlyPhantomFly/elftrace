//! Readability of the decompiler's C output: `.rodata` string literals, JNI
//! vtable-slot comments and the fixed `jni.h` signatures for JNI entry points.

mod common;

use elftrace::decompiler::arch::ArchKind;
use elftrace::decompiler::codegen::CodeGenerator;
use elftrace::decompiler::ir::{IrBlock, IrExpr, IrFunction, IrStmt, IrType, ParamInfo};
use elftrace::ElfContext;
use std::collections::HashMap;

fn jni_fixture() -> ElfContext {
    ElfContext::open(&common::fixture("jni_sample.so")).unwrap()
}

/// Virtual address of `needle` when its NUL-terminated form appears verbatim in
/// the image (the fixture has one `.rodata` copy of each literal).
fn string_vaddr(ctx: &ElfContext, needle: &str) -> Option<u64> {
    let mut pattern = needle.as_bytes().to_vec();
    pattern.push(0);
    let pos = ctx.raw.windows(pattern.len()).position(|w| w == pattern)?;
    ctx.offset_to_vaddr(pos as u64)
}

#[test]
fn rodata_string_assignment_prints_as_literal() {
    let ctx = jni_fixture();
    let Some(vaddr) = string_vaddr(&ctx, "java/lang/Object") else {
        panic!("fixture lost its java/lang/Object literal");
    };
    let cg = CodeGenerator::new(&ctx, ArchKind::AArch64);
    let mut func = synthetic("probe", 2, IrType::Int64);
    func.blocks[0].stmts.push(IrStmt::Assign {
        dst: IrExpr::reg("x1", IrType::Int64),
        src: IrExpr::Const(vaddr),
    });
    func.blocks[0].stmts.push(IrStmt::Assign {
        dst: IrExpr::reg("x2", IrType::Int64),
        src: IrExpr::Const(0x539),
    });
    let c = cg.generate_c_pseudocode(&func);
    assert!(
        c.contains("(int64_t)(uintptr_t)(\"java/lang/Object\")"),
        "a .rodata address must print as the string it points at:\n{c}"
    );
    assert!(
        c.contains("= 0x539;"),
        "a number that is not a .rodata address stays a number:\n{c}"
    );
    let empty = HashMap::new();
    assert_eq!(
        cg.format_expr(&IrExpr::Const(0x10006), &empty, 0, 2),
        "0x10006 /* JNI_VERSION_1_6 */"
    );
}

#[test]
fn jni_vtable_loads_are_named() {
    let ctx = jni_fixture();
    let info = ctx.get_info().unwrap();
    let sym = info
        .syms
        .iter()
        .find(|s| s.sym == "Java_elftrace_probe_findClass")
        .expect("fixture entry point");
    let c = elftrace::decompiler::decompile_to_c_in_house(&ctx, sym.value);
    assert!(
        c.contains("/* JNI: FindClass */"),
        "the 0x30 slot of the JNIEnv table must be named:\n{c}"
    );
    assert!(
        c.contains("\"java/lang/Object\""),
        "the class name argument must print as a literal:\n{c}"
    );
}

fn synthetic(name: &str, params: usize, ret_type: IrType) -> IrFunction {
    IrFunction {
        jump_tables: Default::default(),
        name: name.to_string(),
        start_address: 0x1000,
        size: 4,
        blocks: vec![IrBlock {
            id: 0,
            start_address: 0x1000,
            end_address: 0x1004,
            stmts: Vec::new(),
        }],
        ret_type,
        ret_reg: "x0".to_string(),
        base_stack_offset: 0,
        inferred_params: (0..params)
            .map(|i| ParamInfo {
                name: format!("a{i}"),
                ty: IrType::Int64,
                is_ptr: false,
                is_fn_ptr: false,
            })
            .collect(),
    }
}

#[test]
fn jni_entry_points_use_the_jni_h_signature() {
    let ctx = ElfContext::stub();
    let cg = CodeGenerator::new(&ctx, ArchKind::AArch64);

    let on_load = cg.generate_c_pseudocode(&synthetic("JNI_OnLoad", 2, IrType::Int64));
    assert!(
        on_load.contains("jint JNI_OnLoad(JavaVM *vm, void *reserved)"),
        "JNI_OnLoad must carry its jni.h signature:\n{on_load}"
    );
    assert!(
        on_load.contains("int64_t vm_ = (int64_t)(uintptr_t)vm;"),
        "the body must work on an integer view of vm:\n{on_load}"
    );

    // Registers inferred past the two `jni.h` arguments must still be declared.
    let extra = cg.generate_c_pseudocode(&synthetic("JNI_OnLoad", 4, IrType::Int64));
    for local in ["int64_t a2 = 0;", "int64_t a3 = 0;"] {
        assert!(extra.contains(local), "missing `{local}`:\n{extra}");
    }

    let on_unload = cg.generate_c_pseudocode(&synthetic("JNI_OnUnload", 2, IrType::Int64));
    assert!(
        on_unload.contains("void JNI_OnUnload(JavaVM *vm, void *reserved)"),
        "JNI_OnUnload must return void with its jni.h signature:\n{on_unload}"
    );
}

#[test]
fn header_counts_agree_with_their_nouns() {
    let ctx = ElfContext::stub();
    let cg = CodeGenerator::new(&ctx, ArchKind::AArch64);

    let mut one = synthetic("one_byte", 0, IrType::Int32);
    one.size = 1;
    one.blocks[0].end_address = 0x1001;
    let single = cg.generate_c_pseudocode(&one);
    assert!(
        single.contains("(1 byte)"),
        "a one-byte function must not read \"1 bytes\":\n{single}"
    );

    let mut many = synthetic("many_bytes", 0, IrType::Int32);
    many.size = 172;
    many.blocks[0].end_address = 0x1000 + 172;
    let plural = cg.generate_c_pseudocode(&many);
    assert!(
        plural.contains("(172 bytes)"),
        "a 172-byte function keeps the plural:\n{plural}"
    );
}

#[test]
fn plural_labels_agree_with_count() {
    assert_eq!(elftrace::plural(1, "block", "blocks"), "1 block");
    assert_eq!(elftrace::plural(8, "block", "blocks"), "8 blocks");
    assert_eq!(elftrace::plural(0, "goto", "gotos"), "0 gotos");
}
