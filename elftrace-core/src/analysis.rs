//! The app's whole-image analyses behind one call: the app names the analysis
//! and gets its reply as JSON. The MCP tools use the same engines.

use crate::elf_parser::ElfContext;
use serde::Serialize;
use serde_json::Value;

fn json<T: Serialize>(value: &T) -> Result<String, String> {
    serde_json::to_string(value).map_err(|e| format!("could not serialize the reply: {e}"))
}

fn number(args: &Value, key: &str, fallback: u64) -> u64 {
    args.get(key).and_then(Value::as_u64).unwrap_or(fallback)
}

/// Run analysis `kind`. Only `decode` works without an open library. A
/// canceled request is an error, never a partial reply.
pub fn run(ctx: Option<&ElfContext>, kind: &str, args: &Value) -> Result<String, String> {
    if kind == "decode" {
        return crate::deobf::decode_tool(args).map(|value| value.to_string());
    }
    let ctx = ctx.ok_or_else(|| "no library is open".to_string())?;
    let reply = match kind {
        "listing" => {
            let rows = number(args, "max_rows", 4_000).clamp(1, 200_000);
            json(&ctx.full_listing(args.get("from").and_then(Value::as_u64), rows as usize)?)
        }
        "call_graph" => {
            let edges = number(args, "max_edges", 20_000).clamp(1, 200_000);
            json(&crate::call_graph::build(ctx, edges as usize)?)
        }
        "radar" => json(&crate::scanner::scan_security(ctx)),
        "clones" => json(&crate::clones::detect(ctx)?),
        "cff_scan" => {
            let found = crate::cff::scan(ctx, crate::cff::MAX_SCANNED)?;
            json(&crate::cff::report::scan(&found, false, 0, 500))
        }
        // What emulation recovers, and the patches that prove out, or why
        // there are none.
        "cff_function" => {
            let address = args
                .get("address")
                .and_then(Value::as_u64)
                .ok_or_else(|| "bad analysis arguments: no address".to_string())?;
            let plan = crate::cff::patch::plan(ctx, address);
            crate::request::check()?;
            let reply = match plan {
                Ok(plan) => serde_json::json!({
                    "recovery": crate::cff::report::recovery(&plan.analysis),
                    "plan": crate::cff::report::plan(&plan, false),
                }),
                Err(refused) => serde_json::json!({
                    "recovery": crate::cff::report::recovery(&crate::cff::analyze(ctx, address)?),
                    "refused": refused,
                }),
            };
            json(&reply)
        }
        "bcf_scan" => {
            let found = crate::cff::opaque::scan(ctx, crate::cff::opaque::MAX_SCANNED)?;
            json(&crate::cff::report::folding_scan(&found, 0, 500))
        }
        // The branches of one function that go one way, with their patches.
        "bcf_function" => {
            let address = args
                .get("address")
                .and_then(Value::as_u64)
                .ok_or_else(|| "bad analysis arguments: no address".to_string())?;
            let found = crate::cff::opaque::plan(ctx, address)?;
            json(&crate::cff::report::folding(&found, false))
        }
        "heatmap" => json(&crate::string_heatmap::build(ctx)?),
        "signatures" => crate::signatures::build(ctx, crate::signatures::MAX_SIGNATURES)
            .and_then(|file| crate::signatures::to_json(&file)),
        "deobf" => {
            let emulate = args
                .get("emulate")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            json(&crate::deobf::auto_scan(ctx, emulate)?)
        }
        other => Err(format!("unknown analysis: {other}")),
    };
    crate::request::check()?;
    reply
}
