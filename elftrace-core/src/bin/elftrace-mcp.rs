//! Standalone MCP server for the elftrace analysis engine.
//!
//! Desktop clients launch this on stdio; `--http` serves the same tools over
//! Streamable HTTP at `http://<addr>/mcp`.

use elftrace::mcp;

const DEFAULT_HTTP_ADDR: &str = "127.0.0.1:8765";

fn main() {
    let mut http: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--help" || arg == "-h" {
            print_help();
            return;
        }
        if arg == elftrace::hermes_worker::WORKER_ARG {
            // This process again, started by the engine to run hermes-decomp.
            std::process::exit(elftrace::hermes_worker::serve());
        }
        if arg == "--version" || arg == "-V" {
            println!("elftrace-mcp {}", env!("CARGO_PKG_VERSION"));
            if let Some(build) = mcp::build_info().as_object() {
                for (key, value) in build {
                    if let Some(value) = value.as_str() {
                        println!("  {key}: {value}");
                    }
                }
            }
            return;
        }
        if arg == "--schemas" {
            println!("{:#}", mcp::strict_tools());
            return;
        }
        if let Some(addr) = arg.strip_prefix("--http=") {
            http = Some(addr.to_string());
            continue;
        }
        if arg == "--http" {
            http = Some(args.next().unwrap_or_else(|| DEFAULT_HTTP_ADDR.to_string()));
            continue;
        }
        eprintln!("elftrace-mcp: unknown argument '{arg}'");
        print_help();
        std::process::exit(2);
    }

    let result = match http {
        Some(addr) => mcp::serve_http(&addr, std::env::var("ELFTRACE_MCP_TOKEN").ok().as_deref()),
        None => mcp::serve_stdio(),
    };
    if let Err(e) = result {
        eprintln!("elftrace-mcp: {e}");
        std::process::exit(1);
    }
}

fn print_help() {
    println!(
        "elftrace-mcp {} - static analysis, emulation and patching for ELF files
and Hermes bundles over MCP

USAGE:
    elftrace-mcp                 serve MCP on stdin/stdout (what desktop clients spawn)
    elftrace-mcp --http [ADDR]   serve Streamable HTTP at http://ADDR/mcp
                                 (ADDR defaults to {DEFAULT_HTTP_ADDR}).
                                 Clients must send the token in the environment
                                 variable ELFTRACE_MCP_TOKEN, if it is set; an
                                 ADDR open to the network needs one
    elftrace-mcp --schemas       print every tool with closed reply schemas, to
                                 generate a typed client for this version

Tools ({}): {}
Write tools ({}): patch, undo and hbc_patch_* edit the in-memory session,
dex_patch / dex_undo keep edits to Java code for apk_rebuild,
rename_function / identify_functions can rename symbols, rename_variable names
a variable in the decompiled code, cff_deflatten(apply) patches a flattened
function, bcf_fold(apply) folds branches that always go one way, close_file discards a cached session, open_workspace / close_workspace manage separate sets of edits,
and save / hbc_save / apk_extract / apk_rebuild / export_code /
build_signatures / emulate_function(output_out) write a file. Read-only tools never change a
session or write files; tools/list marks every write tool with
readOnlyHint false.",
        env!("CARGO_PKG_VERSION"),
        mcp::TOOL_NAMES.len(),
        mcp::TOOL_NAMES.join(", "),
        mcp::WRITE_TOOLS.join(", ")
    );
}
