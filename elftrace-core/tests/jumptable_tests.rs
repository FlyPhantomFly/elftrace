//! AArch64 `br xN` jump-table recovery.
//!
//! The fixtures are hand-written assembly so both table families are
//! independent of what a compiler happens to emit today: a relative-offset
//! table (Clang/GCC `switch`) and an absolute-pointer table. They are linked
//! `-no-pie` so the `.quad` entries are real link-time addresses.

use elftrace::decompiler::analysis::DecompilerPipeline;
use elftrace::decompiler::arch::ArchKind;
use elftrace::decompiler::decompile_to_c_structured_in_house;
use elftrace::decompiler::generate_flowchart_text;
use elftrace::decompiler::ir::IrStmt;
use elftrace::decompiler::structuring::cfgraph::CfGraph;
use elftrace::decompiler::structuring::jumptable::{recover, JumpTable, MAX_CASES};
use elftrace::disasm::disassemble;
use elftrace::elf_parser::ElfContext;
use elftrace::xref::path_to_offset;
use std::path::PathBuf;
use std::process::Command;

const CC: &str = "aarch64-linux-gnu-gcc";

const RELATIVE: &str = r#"
    .text
    .globl jump_relative
    .type jump_relative, %function
jump_relative:
    cmp w0, #2
    b.hi .Lrel_default
    adrp x9, .Lrel_table
    add x9, x9, :lo12:.Lrel_table
    ldrsw x10, [x9, w0, sxtw #2]
    add x10, x9, x10
    br x10
.Lrel_case0:
    mov w0, #10
    ret
.Lrel_case1:
    mov w0, #11
    ret
.Lrel_case2:
    mov w0, #12
    ret
.Lrel_default:
    mov w0, #99
    ret
    .size jump_relative, .-jump_relative
    .p2align 2
.Lrel_table:
    .word .Lrel_case0 - .Lrel_table
    .word .Lrel_case1 - .Lrel_table
    .word .Lrel_case2 - .Lrel_table
"#;

const ABSOLUTE: &str = r#"
    .text
    .globl jump_absolute
    .type jump_absolute, %function
jump_absolute:
    cmp w0, #2
    b.hi .Labs_default
    adrp x9, .Labs_table
    add x9, x9, :lo12:.Labs_table
    ldr x10, [x9, x0, lsl #3]
    br x10
.Labs_case0:
    mov w0, #20
    ret
.Labs_case1:
    mov w0, #21
    ret
.Labs_case2:
    mov w0, #22
    ret
.Labs_default:
    mov w0, #98
    ret
    .size jump_absolute, .-jump_absolute
    .p2align 3
.Labs_table:
    .quad .Labs_case0
    .quad .Labs_case1
    .quad .Labs_case2
"#;

/// Absolute table whose entries point outside the function: recovery must
/// reject it rather than invent a switch.
const BAD_ABSOLUTE: &str = r#"
    .text
    .globl jump_bad
    .type jump_bad, %function
jump_bad:
    cmp w0, #2
    b.hi .Lbad_default
    adrp x9, .Lbad_table
    add x9, x9, :lo12:.Lbad_table
    ldr x10, [x9, x0, lsl #3]
    br x10
.Lbad_default:
    mov w0, #97
    ret
    .size jump_bad, .-jump_bad
    .p2align 3
.Lbad_table:
    .quad 0x1000
    .quad 0x2000
    .quad 0x3000
"#;

struct Fixture {
    dir: PathBuf,
    file: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn assemble(name: &str, asm: &str) -> Fixture {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "elftrace-jt-{}-{}-{}",
        std::process::id(),
        seq,
        name
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join(format!("{name}.s"));
    let file = dir.join(format!("{name}.elf"));
    std::fs::write(&src, asm).unwrap();
    let output = Command::new(CC)
        .args([
            "-nostdlib",
            "-nostartfiles",
            "-no-pie",
            "-Wl,--build-id=none",
            "-Wl,-e",
            name,
            "-o",
        ])
        .arg(&file)
        .arg(&src)
        .output()
        .unwrap_or_else(|e| panic!("{CC} not runnable: {e}"));
    assert!(
        output.status.success(),
        "{CC} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Fixture { dir, file }
}

fn symbol(ctx: &ElfContext, name: &str) -> (u64, u64) {
    let sym = ctx
        .syms_map
        .values()
        .find(|s| s.sym == name)
        .unwrap_or_else(|| panic!("symbol {name} missing"));
    (sym.value, sym.size)
}

/// Address range of the indirect-branch block in the analyzed function.
fn dispatch_block(ctx: &ElfContext, addr: u64, size: u64) -> (u64, u64, JumpTable) {
    let pipeline = DecompilerPipeline::new(ArchKind::AArch64);
    let func = pipeline
        .analyze_function(ctx, "jump".to_string(), addr, size, false)
        .expect("analyze function");
    let block = func
        .blocks
        .iter()
        .find(|b| matches!(b.stmts.last(), Some(IrStmt::IndirectBranch { .. })))
        .expect("function must end a block in an indirect branch");
    let jt = recover(
        ctx,
        block.start_address,
        block.end_address,
        addr,
        addr + size,
    )
    .expect("jump table must be recovered");
    (block.start_address, block.end_address, jt)
}

#[test]
fn relative_offset_table_yields_all_cases() {
    let fixture = assemble("jump_relative", RELATIVE);
    let ctx = ElfContext::open(fixture.file.to_str().unwrap()).unwrap();
    let (addr, size) = symbol(&ctx, "jump_relative");
    let (block_start, block_end, jt) = dispatch_block(&ctx, addr, size);

    assert_eq!(jt.block_start, block_start);
    assert!(block_end > block_start);
    assert_eq!(
        jt.cases.iter().map(|(v, _)| *v).collect::<Vec<i64>>(),
        vec![0, 1, 2]
    );
    let mut targets: Vec<u64> = jt.cases.iter().map(|(_, t)| *t).collect();
    let len = targets.len();
    targets.sort_unstable();
    targets.dedup();
    assert_eq!(targets.len(), len, "cases must be distinct blocks");
    for t in &targets {
        assert!(*t >= addr && *t < addr + size, "case outside function");
    }
    assert!(jt.default_target.is_some(), "b.hi default edge recovered");
}

#[test]
fn absolute_pointer_table_yields_all_cases() {
    let fixture = assemble("jump_absolute", ABSOLUTE);
    let ctx = ElfContext::open(fixture.file.to_str().unwrap()).unwrap();
    let (addr, size) = symbol(&ctx, "jump_absolute");
    let (_, _, jt) = dispatch_block(&ctx, addr, size);

    assert_eq!(
        jt.cases.iter().map(|(v, _)| *v).collect::<Vec<i64>>(),
        vec![0, 1, 2]
    );
    for (_, t) in &jt.cases {
        assert!(*t >= addr && *t < addr + size);
    }
}

#[test]
fn cfg_gets_an_edge_to_every_case_block() {
    let fixture = assemble("jump_relative", RELATIVE);
    let ctx = ElfContext::open(fixture.file.to_str().unwrap()).unwrap();
    let (addr, size) = symbol(&ctx, "jump_relative");
    let (block_start, block_end, jt) = dispatch_block(&ctx, addr, size);

    let pipeline = DecompilerPipeline::new(ArchKind::AArch64);
    let func = pipeline
        .analyze_function(&ctx, "jump_relative".to_string(), addr, size, false)
        .unwrap();
    assert_eq!(
        func.blocks
            .iter()
            .filter(|b| matches!(b.stmts.last(), Some(IrStmt::IndirectBranch { .. })))
            .count(),
        1
    );
    let mut graph = CfGraph::from_blocks(func.blocks.clone());
    let from = graph.address_to_idx[&block_start];
    let before = graph.succ[from].len();
    graph.connect_indirect_targets(block_start, &jt.targets());
    for (_, target) in &jt.cases {
        let idx = graph.address_to_idx[target];
        assert!(
            graph.succ[from].contains(&idx),
            "case block 0x{target:x} missing from succ"
        );
        assert!(graph.pred[idx].contains(&from));
    }
    assert!(graph.succ[from].len() > before);
    let _ = block_end;
}

#[test]
fn switch_is_emitted_for_decompile_and_flowchart() {
    let fixture = assemble("jump_absolute", ABSOLUTE);
    let ctx = ElfContext::open(fixture.file.to_str().unwrap()).unwrap();
    let (addr, _) = symbol(&ctx, "jump_absolute");

    // The in-house listing is the one that prints `case N: goto loc_`; the
    // Ghidra backend, when it loads, inlines the case bodies instead.
    let code = decompile_to_c_structured_in_house(&ctx, addr);
    assert!(
        code.contains("switch ("),
        "no switch in decompiled C:\n{code}"
    );
    for case in 0..3 {
        assert!(
            code.contains(&format!("case {case}: goto loc_")),
            "case {case} missing:\n{code}"
        );
    }

    let flow = generate_flowchart_text(&ctx, addr);
    assert!(
        flow.contains("[SWITCH] 3 cases"),
        "flowchart has no switch edges:\n{flow}"
    );
    for case in 0..3 {
        assert!(
            flow.contains(&format!("case {case} ->")),
            "flowchart case {case} missing:\n{flow}"
        );
    }
}

#[test]
fn table_outside_the_function_is_rejected() {
    let fixture = assemble("jump_bad", BAD_ABSOLUTE);
    let ctx = ElfContext::open(fixture.file.to_str().unwrap()).unwrap();
    let (addr, size) = symbol(&ctx, "jump_bad");
    let pipeline = DecompilerPipeline::new(ArchKind::AArch64);
    let func = pipeline
        .analyze_function(&ctx, "jump_bad".to_string(), addr, size, false)
        .unwrap();
    let block = func
        .blocks
        .iter()
        .find(|b| matches!(b.stmts.last(), Some(IrStmt::IndirectBranch { .. })))
        .unwrap();
    assert!(
        recover(
            &ctx,
            block.start_address,
            block.end_address,
            addr,
            addr + size
        )
        .is_none(),
        "out-of-function pointers must not become a switch"
    );
}

#[test]
fn oversized_table_is_capped() {
    let mut asm = String::from(
        r#"
    .text
    .globl jump_huge
    .type jump_huge, %function
jump_huge:
"#,
    );
    asm.push_str(&format!("    cmp w0, #{}\n", MAX_CASES + 8));
    asm.push_str("    b.hi .Lhuge_default\n");
    asm.push_str("    adrp x9, .Lhuge_table\n");
    asm.push_str("    add x9, x9, :lo12:.Lhuge_table\n");
    asm.push_str("    ldrsw x10, [x9, w0, sxtw #2]\n");
    asm.push_str("    add x10, x9, x10\n");
    asm.push_str("    br x10\n");
    asm.push_str(".Lhuge_default:\n    mov w0, #0\n    ret\n");
    asm.push_str("    .size jump_huge, .-jump_huge\n    .p2align 2\n.Lhuge_table:\n");
    for _ in 0..(MAX_CASES + 9) {
        asm.push_str("    .word .Lhuge_default - .Lhuge_table\n");
    }

    let fixture = assemble("jump_huge", &asm);
    let ctx = ElfContext::open(fixture.file.to_str().unwrap()).unwrap();
    let (addr, size) = symbol(&ctx, "jump_huge");
    let pipeline = DecompilerPipeline::new(ArchKind::AArch64);
    let func = pipeline
        .analyze_function(&ctx, "jump_huge".to_string(), addr, size, false)
        .unwrap();
    let block = func
        .blocks
        .iter()
        .find(|b| matches!(b.stmts.last(), Some(IrStmt::IndirectBranch { .. })))
        .unwrap();
    assert!(
        recover(
            &ctx,
            block.start_address,
            block.end_address,
            addr,
            addr + size
        )
        .is_none(),
        "more than MAX_CASES entries must be rejected"
    );
}

const BRANCHING: &str = r#"
    .text
    .globl path_branch
    .type path_branch, %function
path_branch:
    cmp w0, #1
    b.eq .Lpb_one
    cmp w0, #2
    b.eq .Lpb_two
    mov w0, #0
    ret
.Lpb_one:
    mov w0, #1
    ret
.Lpb_two:
    mov w0, #2
    ret
    .size path_branch, .-path_branch
"#;

fn instruction_address(
    ctx: &ElfContext,
    addr: u64,
    size: u64,
    mnemonic: &str,
    op_prefix: &str,
) -> u64 {
    let off = ctx.vaddr_to_offset(addr).expect("function offset") as usize;
    let e_machine = ctx.get_info().unwrap().e_machine;
    let code = disassemble(&ctx.raw[off..], addr, size, e_machine, false).expect("disassemble");
    code.data
        .iter()
        .find(|i| i.mnemonic == mnemonic && i.op_str.trim().starts_with(op_prefix))
        .unwrap_or_else(|| panic!("no `{mnemonic} {op_prefix}` instruction"))
        .address
}

#[test]
fn path_to_offset_reports_true_and_false_branch_decisions() {
    let fixture = assemble("path_branch", BRANCHING);
    let ctx = ElfContext::open(fixture.file.to_str().unwrap()).unwrap();
    let (addr, size) = symbol(&ctx, "path_branch");
    let target = instruction_address(&ctx, addr, size, "mov", "w0, #2");

    let found = path_to_offset(&ctx, target);
    assert_eq!(found.error, None);
    assert_eq!(found.function_address, addr);
    assert_eq!(found.block_address, target);
    assert_eq!(found.function_offset, target - addr);
    assert_eq!(
        found
            .decision_points
            .iter()
            .map(|d| d.edge.as_str())
            .collect::<Vec<_>>(),
        vec!["FALSE", "TRUE"]
    );
    assert!(
        found.decision_points[0].instruction.contains("cmp w0, #1"),
        "{:?}",
        found.decision_points[0]
    );
    assert!(
        found.decision_points[0].instruction.contains("b.eq"),
        "{:?}",
        found.decision_points[0]
    );
    assert!(
        found.decision_points[1].instruction.contains("cmp w0, #2"),
        "{:?}",
        found.decision_points[1]
    );
    for dp in &found.decision_points {
        assert!(dp.address >= addr && dp.address < addr + size);
        assert!(dp.target_address >= addr && dp.target_address < addr + size);
    }
    assert_eq!(found.decision_points[1].target_address, target);
}

#[test]
fn path_to_offset_reports_a_recovered_jump_table_case() {
    let fixture = assemble("jump_relative", RELATIVE);
    let ctx = ElfContext::open(fixture.file.to_str().unwrap()).unwrap();
    let (addr, size) = symbol(&ctx, "jump_relative");
    let (_, _, jt) = dispatch_block(&ctx, addr, size);
    let (_, case_one) = jt
        .cases
        .iter()
        .find(|(value, _)| *value == 1)
        .expect("case 1");

    let found = path_to_offset(&ctx, *case_one);
    assert_eq!(found.error, None);
    let decision = found
        .decision_points
        .iter()
        .find(|d| d.edge == "case 1")
        .unwrap_or_else(|| panic!("no case 1 decision: {:?}", found.decision_points));
    assert_eq!(decision.target_address, *case_one);
    assert!(
        found.decision_points.iter().any(|d| d.edge == "FALSE"),
        "the bounds check must be reported: {:?}",
        found.decision_points
    );
}
