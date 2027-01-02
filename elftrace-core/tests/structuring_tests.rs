mod common;

use common::{fixture, function, functions, skip};
use elftrace::decompiler::decompile_to_c;
use elftrace::decompiler::decompile_to_c_structured;
use elftrace::decompiler::generate_flowchart_text;
use elftrace::decompiler::ir::{IrBlock, IrExpr, IrStmt};
use elftrace::decompiler::structuring::cfgraph::CfGraph;
use elftrace::decompiler::structuring::dominators::{dominators, idom, ipost_dom};
use elftrace::decompiler::structuring::loops::detect_loops;
use elftrace::elf_parser::ElfContext;
use std::collections::HashSet;

fn assert_compiles(c_code: &str, label: &str) {
    let tu = format!("#include <stdint.h>\n#include <stddef.h>\n{}\n", c_code);
    let path = std::env::temp_dir().join(format!("elftrace_struct_{}.c", label));
    std::fs::write(&path, tu).unwrap();
    for cc in ["gcc", "clang"] {
        let out = std::process::Command::new(cc)
            .args([
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-pedantic",
                // What a called function takes is unknown: no prototype.
                "-Wno-strict-prototypes",
                "-Wno-deprecated-non-prototype",
                "-c",
                path.to_str().unwrap(),
                "-o",
                "/dev/null",
            ])
            .output()
            .unwrap_or_else(|_| panic!("{cc} not runnable"));
        assert!(
            out.status.success(),
            "{} FAILED on {}:\n{}",
            cc,
            label,
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

// Phase A: dominators and post-dominators

#[test]
fn test_structuring_dominators_diamond() {
    // Graph: 0 -> 1, 2 ; 1 -> 3 ; 2 -> 3 ; 3 -> exit
    let blocks = vec![
        IrBlock {
            id: 0,
            start_address: 0x1000,
            end_address: 0x1004,
            stmts: vec![IrStmt::Branch {
                cond: Some(IrExpr::Const(1)),
                target: 0x1010,
            }],
        },
        IrBlock {
            id: 1,
            start_address: 0x1008,
            end_address: 0x100c,
            stmts: vec![IrStmt::Branch {
                cond: None,
                target: 0x1018,
            }],
        },
        IrBlock {
            id: 2,
            start_address: 0x1010,
            end_address: 0x1014,
            stmts: vec![IrStmt::Branch {
                cond: None,
                target: 0x1018,
            }],
        },
        IrBlock {
            id: 3,
            start_address: 0x1018,
            end_address: 0x101c,
            stmts: vec![IrStmt::Return(None)],
        },
    ];

    let g = CfGraph::from_blocks(blocks);
    assert_eq!(g.succ[0], vec![2, 1]);
    assert_eq!(g.succ[1], vec![3]);
    assert_eq!(g.succ[2], vec![3]);
    assert_eq!(g.succ[3], Vec::<usize>::new());

    let idoms = idom(&g);
    assert_eq!(idoms[1], Some(0));
    assert_eq!(idoms[2], Some(0));
    assert_eq!(idoms[3], Some(0));

    let ipdoms = ipost_dom(&g);
    assert_eq!(ipdoms[0], Some(3));
    assert_eq!(ipdoms[1], Some(3));
    assert_eq!(ipdoms[2], Some(3));
}

#[test]
fn test_structuring_dominators_loop() {
    // Graph: 0 -> 1 ; 1 -> 2, 4 ; 2 -> 3 ; 3 -> 1 ; 4 -> exit
    let blocks = vec![
        IrBlock {
            id: 0,
            start_address: 0x1000,
            end_address: 0x1004,
            stmts: vec![IrStmt::Branch {
                cond: None,
                target: 0x1008,
            }],
        },
        IrBlock {
            id: 1,
            start_address: 0x1008,
            end_address: 0x100c,
            stmts: vec![IrStmt::Branch {
                cond: Some(IrExpr::Const(1)),
                target: 0x1020,
            }],
        },
        IrBlock {
            id: 2,
            start_address: 0x1010,
            end_address: 0x1014,
            stmts: vec![],
        },
        IrBlock {
            id: 3,
            start_address: 0x1018,
            end_address: 0x101c,
            stmts: vec![IrStmt::Branch {
                cond: None,
                target: 0x1008,
            }],
        },
        IrBlock {
            id: 4,
            start_address: 0x1020,
            end_address: 0x1024,
            stmts: vec![IrStmt::Return(None)],
        },
    ];

    let g = CfGraph::from_blocks(blocks);
    let dom = dominators(&g);
    assert!(dom.dominates(0, 1));
    assert!(dom.dominates(1, 1));
    assert!(dom.dominates(1, 2));
    assert!(dom.dominates(1, 3));
    assert!(!dom.dominates(2, 4));

    let loops = detect_loops(&g);
    assert_eq!(loops.loops.len(), 1);
    assert_eq!(loops.loops[0].header, 1);
    assert_eq!(loops.loops[0].back_edges, vec![(3, 1)]);
    assert!(loops.is_reducible);
}

// Phase B: natural loop detection and reducibility

#[test]
fn test_structuring_loop_simple_while() {
    // 0 -> 1 ; 1 -> 2, 5 ; 2 -> 3 ; 3 -> 4 ; 4 -> 1 ; 5 -> exit
    let blocks = vec![
        IrBlock {
            id: 0,
            start_address: 0x1000,
            end_address: 0x1004,
            stmts: vec![],
        },
        IrBlock {
            id: 1,
            start_address: 0x1008,
            end_address: 0x100c,
            stmts: vec![IrStmt::Branch {
                cond: Some(IrExpr::Const(1)),
                target: 0x1028,
            }],
        },
        IrBlock {
            id: 2,
            start_address: 0x1010,
            end_address: 0x1014,
            stmts: vec![],
        },
        IrBlock {
            id: 3,
            start_address: 0x1018,
            end_address: 0x101c,
            stmts: vec![],
        },
        IrBlock {
            id: 4,
            start_address: 0x1020,
            end_address: 0x1024,
            stmts: vec![IrStmt::Branch {
                cond: None,
                target: 0x1008,
            }],
        },
        IrBlock {
            id: 5,
            start_address: 0x1028,
            end_address: 0x102c,
            stmts: vec![IrStmt::Return(None)],
        },
    ];
    let g = CfGraph::from_blocks(blocks);
    let l_info = detect_loops(&g);
    assert_eq!(l_info.loops.len(), 1);
    let lp = &l_info.loops[0];
    assert_eq!(lp.header, 1);
    let expected_nodes: HashSet<usize> = [1, 2, 3, 4].iter().copied().collect();
    assert_eq!(lp.nodes, expected_nodes);
    assert_eq!(lp.back_edges, vec![(4, 1)]);
    assert_eq!(lp.exit_blocks, vec![1]);
    assert!(l_info.is_reducible);
}

#[test]
fn test_structuring_loop_do_while() {
    // 0 -> 1 ; 1 -> 2 ; 2 -> 3, 1 ; 3 -> exit
    let blocks = vec![
        IrBlock {
            id: 0,
            start_address: 0x1000,
            end_address: 0x1004,
            stmts: vec![],
        },
        IrBlock {
            id: 1,
            start_address: 0x1008,
            end_address: 0x100c,
            stmts: vec![],
        },
        IrBlock {
            id: 2,
            start_address: 0x1010,
            end_address: 0x1014,
            stmts: vec![IrStmt::Branch {
                cond: Some(IrExpr::Const(1)),
                target: 0x1008,
            }],
        },
        IrBlock {
            id: 3,
            start_address: 0x1018,
            end_address: 0x101c,
            stmts: vec![IrStmt::Return(None)],
        },
    ];
    let g = CfGraph::from_blocks(blocks);
    let l_info = detect_loops(&g);
    assert_eq!(l_info.loops.len(), 1);
    let lp = &l_info.loops[0];
    assert_eq!(lp.header, 1);
    let expected_nodes: HashSet<usize> = [1, 2].iter().copied().collect();
    assert_eq!(lp.nodes, expected_nodes);
    assert_eq!(lp.back_edges, vec![(2, 1)]);
    assert_eq!(lp.exit_blocks, vec![2]);
    assert!(l_info.is_reducible);
}

#[test]
fn test_structuring_loop_nested() {
    // Outer loop 1..4, inner loop 2..3
    let blocks = vec![
        IrBlock {
            id: 0,
            start_address: 0x1000,
            end_address: 0x1004,
            stmts: vec![],
        },
        IrBlock {
            id: 1,
            start_address: 0x1008,
            end_address: 0x100c,
            stmts: vec![IrStmt::Branch {
                cond: Some(IrExpr::Const(1)),
                target: 0x1028,
            }],
        },
        IrBlock {
            id: 2,
            start_address: 0x1010,
            end_address: 0x1014,
            stmts: vec![IrStmt::Branch {
                cond: Some(IrExpr::Const(1)),
                target: 0x1020,
            }],
        },
        IrBlock {
            id: 3,
            start_address: 0x1018,
            end_address: 0x101c,
            stmts: vec![IrStmt::Branch {
                cond: None,
                target: 0x1010,
            }],
        },
        IrBlock {
            id: 4,
            start_address: 0x1020,
            end_address: 0x1024,
            stmts: vec![IrStmt::Branch {
                cond: None,
                target: 0x1008,
            }],
        },
        IrBlock {
            id: 5,
            start_address: 0x1028,
            end_address: 0x102c,
            stmts: vec![IrStmt::Return(None)],
        },
    ];
    let g = CfGraph::from_blocks(blocks);
    let l_info = detect_loops(&g);
    assert_eq!(l_info.loops.len(), 2);
    assert_eq!(l_info.loops[0].header, 2); // Inner loop first
    assert_eq!(l_info.loops[1].header, 1); // Outer loop second
    assert!(l_info.is_reducible);
}

#[test]
fn test_structuring_irreducible_rejected() {
    // Two-entry loop: 0 -> 1, 2 ; 1 -> 2 ; 2 -> 1
    let blocks = vec![
        IrBlock {
            id: 0,
            start_address: 0x1000,
            end_address: 0x1004,
            stmts: vec![IrStmt::Branch {
                cond: Some(IrExpr::Const(1)),
                target: 0x1010,
            }],
        },
        IrBlock {
            id: 1,
            start_address: 0x1008,
            end_address: 0x100c,
            stmts: vec![IrStmt::Branch {
                cond: None,
                target: 0x1010,
            }],
        },
        IrBlock {
            id: 2,
            start_address: 0x1010,
            end_address: 0x1014,
            stmts: vec![IrStmt::Branch {
                cond: None,
                target: 0x1008,
            }],
        },
    ];
    let g = CfGraph::from_blocks(blocks);
    let l_info = detect_loops(&g);
    assert!(
        !l_info.is_reducible,
        "Two-entry loop must be marked irreducible!"
    );
}

// Phase C & D: structured statements on real compiled binaries

#[test]
fn test_structuring_if_simple() {
    let (ctx, address) = function("structuring_aarch64.so", "f_if");
    let c_code = decompile_to_c_structured(&ctx, address);
    println!("=== f_if Structured ===\n{}", c_code);
    assert!(c_code.contains("if (") || c_code.contains("?"));
    assert_compiles(&c_code, "f_if");
}

#[test]
fn test_structuring_if_else() {
    let (ctx, address) = function("structuring_aarch64.so", "f_ifelse");
    let c_code = decompile_to_c_structured(&ctx, address);
    println!("=== f_ifelse Structured ===\n{}", c_code);
    assert!(c_code.contains("if (") && c_code.contains("} else {"));
    assert_compiles(&c_code, "f_ifelse");
}

#[test]
fn test_structuring_while_loop() {
    let (ctx, address) = function("structuring_aarch64.so", "f_while");
    let c_code = decompile_to_c_structured(&ctx, address);
    println!("=== f_while Structured ===\n{}", c_code);
    assert!(c_code.contains("while ("));
    assert_compiles(&c_code, "f_while");
}

#[test]
fn test_structuring_do_while() {
    let (ctx, address) = function("structuring_aarch64.so", "f_dowhile");
    let c_code = decompile_to_c_structured(&ctx, address);
    println!("=== f_dowhile Structured ===\n{}", c_code);
    assert_compiles(&c_code, "f_dowhile");
}

#[test]
fn test_structuring_for_loop() {
    let (ctx, address) = function("structuring_aarch64.so", "f_for");
    let c_code = decompile_to_c_structured(&ctx, address);
    println!("=== f_for Structured ===\n{}", c_code);
    assert!(c_code.contains("while ("));
    assert_compiles(&c_code, "f_for");
}

#[test]
fn test_structuring_while_break() {
    let (ctx, address) = function("structuring_aarch64.so", "f_break");
    let c_code = decompile_to_c_structured(&ctx, address);
    println!("=== f_break Structured ===\n{}", c_code);
    assert_compiles(&c_code, "f_break");
}

#[test]
fn test_structuring_while_continue() {
    let (ctx, address) = function("structuring_aarch64.so", "f_continue");
    let c_code = decompile_to_c_structured(&ctx, address);
    println!("=== f_continue Structured ===\n{}", c_code);
    assert_compiles(&c_code, "f_continue");
}

// Phase F: fallback verification and differential equivalence

#[test]
fn test_structuring_irreducible_falls_back_to_goto() {
    let (ctx, address) = function("structuring_aarch64.so", "f_irreducible");
    let c_code = decompile_to_c_structured(&ctx, address);
    println!("=== f_irreducible Structured Fallback ===\n{}", c_code);
    assert!(c_code.contains("goto loc_") || c_code.contains("partial structure"));
    assert_compiles(&c_code, "f_irreducible");
}

#[test]
fn test_structuring_indirect_branch_falls_back_to_goto() {
    let (ctx, address) = function("structuring_aarch64.so", "f_indirect");
    let c_code = decompile_to_c_structured(&ctx, address);
    println!("=== f_indirect Structured Fallback ===\n{}", c_code);
    assert_compiles(&c_code, "f_indirect");
}

fn assert_behaviorally_equivalent(fixture_path: &str, sym_name: &str, tests: &[(&str, &str)]) {
    let ctx = ElfContext::open(fixture_path).unwrap();
    let info = ctx.get_info().unwrap();
    let sym = info
        .syms
        .iter()
        .find(|s| s.sym == sym_name)
        .expect("find symbol");
    let structured = decompile_to_c_structured(&ctx, sym.value);
    let unstructured = decompile_to_c(&ctx, sym.value);

    for (i, (a1, a2)) in tests.iter().enumerate() {
        let make_tu = |code: &str, fn_name: &str| -> String {
            format!(
                r#"#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

struct Node {{
    int id;
    int flags;
    double weight;
    struct Node* next;
}};

static struct Node node3 = {{ 3, 1, 10.0, NULL }};
static struct Node node2 = {{ 2, 0, 5.0, &node3 }};
static struct Node node1 = {{ 1, 1, 2.5, &node2 }};

{}

int main(void) {{
    // The parameter types are guesses.
    double res = ((double (*)(uintptr_t, int)){})({}, {});
    printf("%.4f\n", res);
    return 0;
}}
"#,
                code.replace(
                    "double traverse_linked_list(",
                    &format!("double {}(", fn_name)
                ),
                fn_name,
                a1,
                a2
            )
        };

        let s_out = compile_and_run(&make_tu(&structured, "f_struct"), &format!("s_{}", i));
        let u_out = compile_and_run(&make_tu(&unstructured, "f_unstruct"), &format!("u_{}", i));
        println!(
            "Input ({}, {}):\n  structured:   {}\n  unstructured: {}",
            a1,
            a2,
            s_out.trim(),
            u_out.trim()
        );
        assert_eq!(
            s_out.trim(),
            u_out.trim(),
            "Behavioral mismatch on input ({}, {}):\n  structured:   {}\n  unstructured: {}",
            a1,
            a2,
            s_out,
            u_out
        );
    }
}

fn compile_and_run(c_tu: &str, label: &str) -> String {
    let src_path = std::env::temp_dir().join(format!("equiv_{}.c", label));
    let bin_path = std::env::temp_dir().join(format!("equiv_{}.bin", label));
    std::fs::write(&src_path, c_tu).expect("write c file");

    let cc_status = std::process::Command::new("gcc")
        .args([
            "-O0",
            src_path.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .output()
        .expect("run gcc");
    assert!(
        cc_status.status.success(),
        "GCC compilation failed for {}:\n{}",
        label,
        String::from_utf8_lossy(&cc_status.stderr)
    );

    let run_status = std::process::Command::new(&bin_path)
        .output()
        .expect("run binary");
    assert!(
        run_status.status.success(),
        "Binary execution failed for {}:\n{}",
        label,
        String::from_utf8_lossy(&run_status.stderr)
    );

    String::from_utf8_lossy(&run_status.stdout).to_string()
}

#[test]
fn test_structural_equivalence_traverse_linked_list() {
    let path = fixture("accuracy_aarch64_O2.so");
    assert_behaviorally_equivalent(
        &path,
        "traverse_linked_list",
        &[
            ("0", "0"),
            ("(uintptr_t)&node3", "3"),
            ("(uintptr_t)&node1", "2"),
            ("(uintptr_t)&node1", "99"),
        ],
    );
}

/// The generated C of a function that adds doubles must return the same
/// fraction as the original, not a value truncated through int64.
#[test]
fn test_traverse_linked_list_keeps_double_fraction() {
    for name in ["accuracy_aarch64_O0.so", "accuracy_aarch64_O2.so"] {
        let path = fixture(name);
        let ctx = ElfContext::open(&path).unwrap();
        let info = ctx.get_info().unwrap();
        let sym = info
            .syms
            .iter()
            .find(|s| s.sym == "traverse_linked_list")
            .expect("find symbol");
        for (style, code) in [
            ("structured", decompile_to_c_structured(&ctx, sym.value)),
            ("linear", decompile_to_c(&ctx, sym.value)),
        ] {
            let tu = format!(
                r#"#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

struct Node {{
    int id;
    int flags;
    double weight;
    struct Node* next;
}};

static struct Node node3 = {{ 3, 1, 10.0, NULL }};
static struct Node node2 = {{ 2, 0, 5.0, &node3 }};
static struct Node node1 = {{ 1, 1, 2.5, &node2 }};
static struct Node node4 = {{ 4, 1, 0.25, &node3 }};

{code}

int main(void) {{
    double a = traverse_linked_list((int64_t)(uintptr_t)&node1, 2);
    double b = traverse_linked_list((int64_t)(uintptr_t)&node4, 1);
    printf("%.4f %.4f\n", a, b);
    return 0;
}}
"#
            );
            let out = compile_and_run(&tu, &format!("float_{name}_{style}"));
            assert_eq!(out.trim(), "2.5000 0.2500", "{name} {style}: {out}\n{code}");
        }
    }
}

#[test]
fn test_shared_join_error_ladder_has_no_gotos() {
    chained_join_ladder_gotos(5, "ladder", 4);
}

/// The JNI_OnLoad shape: N validation arms all jumping to a shared log join,
/// whose labels form a fall-through *chain* of `chain_len` labels before the
/// epilogue. The splice recursion must follow the whole chain.
fn chained_join_ladder_gotos(n_arms: usize, name: &str, chain_len: usize) {
    use elftrace::decompiler::arch::ArchKind;
    use elftrace::decompiler::codegen::CodeGenerator;
    use elftrace::decompiler::ir::*;
    use elftrace::decompiler::structuring::cfgraph::CfGraph;
    use elftrace::decompiler::structuring::emit::emit_structured_c;
    use elftrace::decompiler::structuring::{structure, StructuredNode};
    use elftrace::elf_parser::ElfContext;

    // Blocks 0..N: arms; then `chain_len` join labels falling through to each
    // other; final block: Return.
    let join_base = 0x50u64;
    let join_addrs: Vec<u64> = (0..chain_len)
        .map(|k| join_base + k as u64 * 0x10)
        .collect();
    let epilogue = join_base + chain_len as u64 * 0x10;

    let mut blocks: Vec<IrBlock> = (0..n_arms)
        .map(|i| IrBlock {
            id: i,
            start_address: i as u64 * 0x10,
            end_address: i as u64 * 0x10 + 4,
            stmts: vec![
                IrStmt::Call {
                    target: IrExpr::Const(0),
                    name: Some(format!("check_{}", i)),
                    args: vec![],
                    ret_dst: None,
                },
                IrStmt::Branch {
                    cond: Some(IrExpr::Reg(format!("w{}", i), IrType::Int32)),
                    target: join_addrs[0],
                },
            ],
        })
        .collect();
    for (k, &addr) in join_addrs.iter().enumerate() {
        let mut stmts = vec![IrStmt::Call {
            target: IrExpr::Const(0),
            name: Some(format!("log_{}", k)),
            args: vec![],
            ret_dst: None,
        }];
        if k == 1 {
            // One join contains a nested If jumping forward (real output has
            // `if (...) goto loc_002097f8;` inside the join chain).
            stmts.push(IrStmt::Branch {
                cond: Some(IrExpr::Reg("w9".to_string(), IrType::Int32)),
                target: join_addrs[(chain_len - 1).min(join_addrs.len() - 1)],
            });
        }
        stmts.push(IrStmt::Branch {
            cond: None,
            target: if k + 1 < join_addrs.len() {
                join_addrs[k + 1]
            } else {
                epilogue
            },
        });
        blocks.push(IrBlock {
            id: n_arms + k,
            start_address: addr,
            end_address: addr + 4,
            stmts,
        });
    }
    blocks.push(IrBlock {
        id: n_arms + chain_len,
        start_address: epilogue,
        end_address: epilogue + 4,
        stmts: vec![IrStmt::Return(Some(IrExpr::Const(0)))],
    });

    let func = IrFunction {
        jump_tables: Default::default(),
        name: name.to_string(),
        start_address: 0,
        size: epilogue + 4,
        blocks,
        ret_type: IrType::Int64,
        ret_reg: "x0".to_string(),
        base_stack_offset: 0,
        inferred_params: vec![],
    };
    let ctx = ElfContext::stub();
    let graph = CfGraph::from_blocks(func.blocks.clone());
    let nodes: Vec<StructuredNode> = structure(&func, &graph);
    let codegen = CodeGenerator::new(&ctx, ArchKind::AArch64);
    let rendered = emit_structured_c(&func, &nodes, &codegen, &[]);
    eprintln!("--- rendered (chain_len={chain_len}) ---\n{rendered}");
    // The log join must be inlined at every ladder arm.
    assert!(
        !rendered.contains(&format!("goto loc_{:08x}", join_addrs[0])),
        "shared log join must be inlined at every arm, got:\n{}",
        rendered
    );
    // The join body stays reachable: labels present, log calls present.
    for k in 0..chain_len {
        assert!(
            rendered.contains(&format!("log_{}", k)),
            "join body log_{} must remain in output",
            k
        );
    }
}

#[test]
fn most_functions_structure_without_a_goto() {
    let mut structured = 0;
    let mut total = 0;
    for name in ["structuring_aarch64.so", "accuracy_aarch64_O2.so"] {
        let ctx = ElfContext::open(&fixture(name)).unwrap();
        for (symbol, address) in functions(&ctx) {
            total += 1;
            let code = decompile_to_c_structured(&ctx, address);
            assert_compiles(&code, &format!("suite_{symbol}"));
            if !code.contains("goto loc_") {
                structured += 1;
            }
        }
    }
    println!("{structured} of {total} functions have no goto");
    assert!(total >= 18, "{total}");
    assert!(structured * 100 >= total * 80, "{structured} of {total}");
}

#[test]
fn test_inline_shared_joins_unit() {
    use elftrace::decompiler::ir::*;
    use elftrace::decompiler::structuring::regions::inline_shared_joins;
    use elftrace::decompiler::structuring::StructuredNode;
    let g = |t: u64| StructuredNode::Goto(t);
    let blk = |name: &str| {
        StructuredNode::Block(IrBlock {
            id: 0,
            start_address: 0,
            end_address: 0,
            stmts: vec![IrStmt::Call {
                target: IrExpr::Const(0),
                name: Some(name.to_string()),
                args: vec![],
                ret_dst: None,
            }],
        })
    };
    // flat: blk(arm0), goto(0x50), blk(arm1), goto(0x50), Label(0x50), blk(log), Return
    let nodes = vec![
        blk("arm0"),
        g(0x50),
        blk("arm1"),
        g(0x50),
        StructuredNode::Label(0x50),
        blk("log"),
        StructuredNode::Return(None),
    ];
    let out = inline_shared_joins(nodes);
    let count_gotos = |ns: &[StructuredNode]| {
        ns.iter()
            .filter(|n| matches!(n, StructuredNode::Goto(0x50)))
            .count()
    };
    assert_eq!(count_gotos(&out), 1, "one kept goto; nodes: {:?}", out);
    // refs=2 -> 1 inlined copy + 1 kept goto: arm0, arm1, log, copy(log).
    assert_eq!(
        out.iter()
            .filter(|n| matches!(n, StructuredNode::Block(_)))
            .count(),
        4,
        "arm0, arm1, log, one inlined copy"
    );
}

/// An exit many places jump to and that is too long to copy to each becomes a
/// `static` function. It has to be given what it reads, the return register
/// included, so the program is run.
#[test]
fn a_long_shared_exit_becomes_a_function() {
    use elftrace::decompiler::arch::ArchKind;
    use elftrace::decompiler::codegen::CodeGenerator;
    use elftrace::decompiler::ir::*;
    use elftrace::decompiler::structuring::cfgraph::CfGraph;
    use elftrace::decompiler::structuring::emit::emit_structured_c;
    use elftrace::decompiler::structuring::{regions::extract_tail_helpers, structure};

    let reg = |name: &str| IrExpr::reg(name, IrType::Int64);
    let set = |name: &str, src: IrExpr| IrStmt::Assign {
        dst: reg(name),
        src,
    };
    let block = |id: usize, stmts: Vec<IrStmt>| IrBlock {
        id,
        start_address: id as u64 * 0x10,
        end_address: id as u64 * 0x10 + 0x10,
        stmts,
    };
    // f(x) { x0 = 100 + i; if (x == i) goto exit[i % 2]; ... return 7;
    //        exit[0]: x9++ 20 times; return x0; exit[1]: the same }
    let exits = [6, 7];
    let mut blocks: Vec<IrBlock> = (0..5)
        .map(|i| {
            let equal = IrExpr::Binary(
                BinaryOp::Eq,
                Box::new(reg("x9")),
                Box::new(IrExpr::Const(i as u64)),
                IrType::Int64,
            );
            let mut stmts = Vec::new();
            if i == 0 {
                stmts.push(set("x9", reg("x0")));
            }
            stmts.push(set("x0", IrExpr::Const(100 + i as u64)));
            stmts.push(IrStmt::Branch {
                cond: Some(equal),
                target: exits[i % 2] * 0x10,
            });
            block(i, stmts)
        })
        .collect();
    blocks.push(block(
        5,
        vec![set("x0", IrExpr::Const(7)), IrStmt::Return(None)],
    ));
    let add_one = |to: &str| {
        let sum = IrExpr::Binary(
            BinaryOp::Add,
            Box::new(reg(to)),
            Box::new(IrExpr::Const(1)),
            IrType::Int64,
        );
        set(to, sum)
    };
    for exit in exits {
        let mut last: Vec<IrStmt> = (0..20).map(|_| add_one("x9")).collect();
        last.push(IrStmt::Return(None));
        blocks.push(block(exit as usize, last));
    }

    let func = IrFunction {
        jump_tables: Default::default(),
        name: "f".to_string(),
        start_address: 0,
        size: 0x80,
        blocks,
        ret_type: IrType::Int64,
        ret_reg: "x0".to_string(),
        base_stack_offset: 0,
        inferred_params: vec![ParamInfo {
            name: "a0".to_string(),
            ty: IrType::Int64,
            is_ptr: false,
            is_fn_ptr: false,
        }],
    };
    let ctx = ElfContext::stub();
    let graph = CfGraph::from_blocks(func.blocks.clone());
    let (nodes, helpers) = extract_tail_helpers(structure(&func, &graph), &func);
    let codegen = CodeGenerator::new(&ctx, ArchKind::AArch64);
    let code = emit_structured_c(&func, &nodes, &codegen, &helpers);
    assert!(code.contains("static int64_t tail_"), "{code}");
    assert!(code.contains("return tail_"), "{code}");
    assert!(!code.contains("goto "), "{code}");
    assert_compiles(&code, "tail_helper");
    let program = format!(
        "#include <stdint.h>\n#include <stddef.h>\n#include <stdio.h>\n{code}\n\
         int main(void) {{ for (int i = 0; i < 6; i++) printf(\"%d \", (int)f(i)); return 0; }}\n"
    );
    assert_eq!(
        compile_and_run(&program, "tail_helper"),
        "100 101 102 103 104 7 "
    );
}

/// The Flowchart card is a message surface, not C: a data symbol must get a plain
/// sentence, without the `/* ... */` the C panes use.
#[test]
fn flowchart_note_for_a_data_symbol_is_plain_text() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/heap_sample_x64.so");
    let ctx = ElfContext::open(path.to_str().unwrap()).expect("open heap_sample_x64.so");
    let text = generate_flowchart_text(&ctx, 0x2010);
    assert_eq!(
        text, "Control Flow Graph unavailable: 'emu_text' is data, not code (.rodata).\n",
        "the flowchart note must be one plain line, got:\n{}",
        text
    );
    assert!(!text.contains("/*"), "no C comment markers, got:\n{}", text);
}

/// IDA prints what a `ret` hands back beside the exit; the flowchart text
/// carries the same hint so the card can badge an exit block.
#[test]
fn flowchart_names_the_return_value_of_an_exit_block() {
    const ASM: &str = r#"
    .text
    .globl ret_hints
    .type ret_hints, %function
ret_hints:
    cbz x0, .Lzero
    mov w0, #1
    ret
.Lzero:
    mov w0, #0
    ret
    .size ret_hints, .-ret_hints
"#;
    let dir = std::env::temp_dir().join(format!("elftrace-ret-hints-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("ret_hints.s");
    let elf = dir.join("ret_hints.elf");
    std::fs::write(&src, ASM).unwrap();
    let out = std::process::Command::new("aarch64-linux-gnu-gcc")
        .args([
            "-nostdlib",
            "-nostartfiles",
            "-no-pie",
            "-Wl,--build-id=none",
            "-Wl,-e",
            "ret_hints",
            "-o",
        ])
        .arg(&elf)
        .arg(&src)
        .output();
    let out = match out {
        Ok(o) => o,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dir);
            skip(&format!("no AArch64 cross-compiler ({e})"));
            return;
        }
    };
    assert!(
        out.status.success(),
        "cross-compiler failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let ctx = ElfContext::open(elf.to_str().unwrap()).expect("open ret_hints.elf");
    let start = ctx
        .syms_map
        .values()
        .find(|s| s.sym == "ret_hints")
        .expect("ret_hints symbol")
        .value;
    let text = generate_flowchart_text(&ctx, start);
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        text.contains("; returns 0 (false / NULL)"),
        "the zero exit must be named, got:\n{}",
        text
    );
    assert!(
        text.contains("; returns 1 (true)"),
        "the one exit must be named, got:\n{}",
        text
    );
}
