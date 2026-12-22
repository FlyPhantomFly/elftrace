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
    let tu = format!(
        "#include <stdint.h>\n#include <stddef.h>\nextern void dummy_callee(void);\n{}\n",
        c_code
    );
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

fn fixture(rel: &str) -> Option<String> {
    if let Ok(dir) = std::env::var("ELFTRACE_FIXTURES_DIR") {
        let p = format!("{}/{}", dir.trim_end_matches('/'), rel);
        if std::path::Path::new(&p).exists() {
            return Some(p);
        }
    }
    let candidates = [
        format!("../{}", rel),
        format!("./{}", rel),
        format!("../../{}", rel),
    ];
    for p in &candidates {
        if std::path::Path::new(p).exists() {
            return Some(p.clone());
        }
    }
    eprintln!("SKIP: fixture not found: {}", rel);
    None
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
    let path = match fixture("test_fixtures/accuracy/structuring/fx_struct_a64_O2.so") {
        Some(p) => p,
        None => return,
    };
    let ctx = ElfContext::open(&path).unwrap();
    let info = ctx.get_info().unwrap();
    let sym = info
        .syms
        .iter()
        .find(|s| s.sym == "f_if")
        .expect("find f_if");
    let c_code = decompile_to_c_structured(&ctx, sym.value);
    println!("=== f_if Structured ===\n{}", c_code);
    assert!(c_code.contains("if (") || c_code.contains("?"));
    assert_compiles(&c_code, "f_if");
}

#[test]
fn test_structuring_if_else() {
    let path = match fixture("test_fixtures/accuracy/structuring/fx_struct_a64_O2.so") {
        Some(p) => p,
        None => return,
    };
    let ctx = ElfContext::open(&path).unwrap();
    let info = ctx.get_info().unwrap();
    let sym = info
        .syms
        .iter()
        .find(|s| s.sym == "f_ifelse")
        .expect("find f_ifelse");
    let c_code = decompile_to_c_structured(&ctx, sym.value);
    println!("=== f_ifelse Structured ===\n{}", c_code);
    assert!(c_code.contains("if (") && c_code.contains("} else {"));
    assert_compiles(&c_code, "f_ifelse");
}

#[test]
fn test_structuring_while_loop() {
    let path = match fixture("test_fixtures/accuracy/structuring/fx_struct_a64_O2.so") {
        Some(p) => p,
        None => return,
    };
    let ctx = ElfContext::open(&path).unwrap();
    let info = ctx.get_info().unwrap();
    let sym = info
        .syms
        .iter()
        .find(|s| s.sym == "f_while")
        .expect("find f_while");
    let c_code = decompile_to_c_structured(&ctx, sym.value);
    println!("=== f_while Structured ===\n{}", c_code);
    assert!(c_code.contains("while ("));
    assert_compiles(&c_code, "f_while");
}

#[test]
fn test_structuring_do_while() {
    let path = match fixture("test_fixtures/accuracy/structuring/fx_struct_a64_O2.so") {
        Some(p) => p,
        None => return,
    };
    let ctx = ElfContext::open(&path).unwrap();
    let info = ctx.get_info().unwrap();
    let sym = info
        .syms
        .iter()
        .find(|s| s.sym == "f_dowhile")
        .expect("find f_dowhile");
    let c_code = decompile_to_c_structured(&ctx, sym.value);
    println!("=== f_dowhile Structured ===\n{}", c_code);
    assert_compiles(&c_code, "f_dowhile");
}

#[test]
fn test_structuring_for_loop() {
    let path = match fixture("test_fixtures/accuracy/structuring/fx_struct_a64_O2.so") {
        Some(p) => p,
        None => return,
    };
    let ctx = ElfContext::open(&path).unwrap();
    let info = ctx.get_info().unwrap();
    let sym = info
        .syms
        .iter()
        .find(|s| s.sym == "f_for")
        .expect("find f_for");
    let c_code = decompile_to_c_structured(&ctx, sym.value);
    println!("=== f_for Structured ===\n{}", c_code);
    assert!(c_code.contains("while ("));
    assert_compiles(&c_code, "f_for");
}

#[test]
fn test_structuring_while_break() {
    let path = match fixture("test_fixtures/accuracy/structuring/fx_struct_a64_O2.so") {
        Some(p) => p,
        None => return,
    };
    let ctx = ElfContext::open(&path).unwrap();
    let info = ctx.get_info().unwrap();
    let sym = info
        .syms
        .iter()
        .find(|s| s.sym == "f_break")
        .expect("find f_break");
    let c_code = decompile_to_c_structured(&ctx, sym.value);
    println!("=== f_break Structured ===\n{}", c_code);
    assert_compiles(&c_code, "f_break");
}

#[test]
fn test_structuring_while_continue() {
    let path = match fixture("test_fixtures/accuracy/structuring/fx_struct_a64_O2.so") {
        Some(p) => p,
        None => return,
    };
    let ctx = ElfContext::open(&path).unwrap();
    let info = ctx.get_info().unwrap();
    let sym = info
        .syms
        .iter()
        .find(|s| s.sym == "f_continue")
        .expect("find f_continue");
    let c_code = decompile_to_c_structured(&ctx, sym.value);
    println!("=== f_continue Structured ===\n{}", c_code);
    assert_compiles(&c_code, "f_continue");
}

// Phase F: fallback verification and differential equivalence

#[test]
fn test_structuring_irreducible_falls_back_to_goto() {
    let path = match fixture("test_fixtures/accuracy/structuring/fx_struct_a64_O2.so") {
        Some(p) => p,
        None => return,
    };
    let ctx = ElfContext::open(&path).unwrap();
    let info = ctx.get_info().unwrap();
    let sym = info
        .syms
        .iter()
        .find(|s| s.sym == "f_irreducible")
        .expect("find f_irreducible");
    let c_code = decompile_to_c_structured(&ctx, sym.value);
    println!("=== f_irreducible Structured Fallback ===\n{}", c_code);
    assert!(c_code.contains("goto loc_") || c_code.contains("partial structure"));
    assert_compiles(&c_code, "f_irreducible");
}

#[test]
fn test_structuring_indirect_branch_falls_back_to_goto() {
    let path = match fixture("test_fixtures/accuracy/structuring/fx_struct_a64_O2.so") {
        Some(p) => p,
        None => return,
    };
    let ctx = ElfContext::open(&path).unwrap();
    let info = ctx.get_info().unwrap();
    let sym = info
        .syms
        .iter()
        .find(|s| s.sym == "f_indirect")
        .expect("find f_indirect");
    let c_code = decompile_to_c_structured(&ctx, sym.value);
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
    double res = {}((double*){}, {});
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
    let path = match fixture("test_fixtures/realworld_bins/rw_aarch64_O2.so") {
        Some(p) => p,
        None => return,
    };
    assert_behaviorally_equivalent(
        &path,
        "traverse_linked_list",
        &[
            ("NULL", "0"),
            ("(uintptr_t)&node3", "3"),
            ("(uintptr_t)&node1", "2"),
            ("(uintptr_t)&node1", "99"),
        ],
    );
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
    let nodes: Vec<StructuredNode> = structure(&ctx, &func, &graph);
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
fn test_structural_equivalence_realworld_suite() {
    let mut structured_count = 0;
    let mut total_count = 0;

    for arch in ["aarch64"] {
        let rel = "test_fixtures/accuracy/structuring/fx_struct_a64_O2.so";
        if let Some(path) = fixture(rel) {
            let ctx = ElfContext::open(&path).unwrap();
            let info = ctx.get_info().unwrap();
            for sym in &info.syms {
                if sym.size > 0
                    && !sym.sym.starts_with('.')
                    && !sym.sym.starts_with('_')
                    && !sym.sym.starts_with('$')
                {
                    total_count += 1;
                    let s_code = decompile_to_c_structured(&ctx, sym.value);
                    assert_compiles(&s_code, &format!("{}_{}", arch, sym.sym));
                    if !s_code.contains("goto loc_") {
                        structured_count += 1;
                    }
                }
            }
        }
    }

    // Skip cleanly if no fixture was found (e.g. CI where the structuring
    // fixture .so files are not checked into the repo).
    if total_count == 0 {
        eprintln!("SKIP: no structuring fixtures available for realworld suite");
        return;
    }

    let pct = (structured_count * 100) / total_count;
    println!(
        "Realworld Structuring Coverage: {} / {} symbols ({}%)",
        structured_count, total_count, pct
    );
    assert!(
        pct >= 50,
        "At least 50% of reducible functions must structure cleanly! Got {}%",
        pct
    );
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

/// Regression: shared exit tails the join-inliner deliberately kept (cyclic
/// canary-epilogue chains too big to duplicate per site under
/// MAX_INLINE_STMTS) are extracted into `static int64_t tail_XXXXXXXX(...)`
/// helper functions; each goto site becomes `return tail_XXXXXXXX(...)` and
/// the remaining goto count drops without the expansion blowup that capped
/// inlining. Poweramp JNI_OnLoad: 11 gotos -> 4.
#[test]
fn test_shared_exit_tails_become_helper_functions() {
    use elftrace::decompiler::decompile_to_c_structured_in_house;
    use elftrace::elf_parser::ElfContext;

    let rel = "test_fixtures/accuracy/libpowerampcore.so";
    let Some(path) = fixture(rel) else {
        eprintln!("SKIP: libpowerampcore.so not found");
        return;
    };
    let ctx = ElfContext::open(&path).unwrap();
    let code = decompile_to_c_structured_in_house(&ctx, 0x209478); // JNI_OnLoad

    // Helper functions were extracted.
    assert!(
        code.contains("static int64_t tail_"),
        "shared exit tails must be extracted into static helper functions, got:\n{}",
        code
    );
    // Goto sites were rewritten into tail calls.
    assert!(
        code.contains("return tail_"),
        "goto sites must become `return tail_...(...)` calls, got:\n{}",
        code
    );
    // And the goto count actually dropped below the 11 the inliner kept.
    let gotos = code.matches("goto loc_").count();
    assert!(
        gotos < 11,
        "helper extraction must reduce gotos below the 11 kept by the inliner, got {}",
        gotos
    );
    // The result still compiles under the same gate ladder_tests uses for this
    // fixture (cross-compiler, -Werror, -w for decompiled-noise locals).
    if let Some(cc) = ["aarch64-linux-gnu-gcc", "clang"].iter().find(|c| {
        std::process::Command::new(c)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }) {
        let tu = format!("#include <stdint.h>\n#include <stddef.h>\n{}\n", code);
        let tmp = std::env::temp_dir().join("elftrace_tail_helpers_jni_onload.c");
        std::fs::write(&tmp, &tu).unwrap();
        let mut cmd = std::process::Command::new(cc);
        if cc.ends_with("clang") {
            cmd.args(["--target=aarch64-linux-gnu"]);
        }
        let out = cmd
            .args(["-std=c11", "-Werror", "-w", "-c"])
            .arg(&tmp)
            .arg("-o")
            .arg("/dev/null")
            .output()
            .expect("run cross-compiler");
        assert!(
            out.status.success(),
            "structured JNI_OnLoad with tail helpers failed to compile:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    } else {
        eprintln!("SKIP compile gate: no AArch64 cross-compiler on this host");
    }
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
            eprintln!("SKIP return hints: no AArch64 cross-compiler ({e})");
            let _ = std::fs::remove_dir_all(&dir);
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
