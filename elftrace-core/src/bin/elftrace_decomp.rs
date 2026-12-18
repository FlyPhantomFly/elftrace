//! `elftrace-decomp`: runs the Ghidra decompiler library (`libnative_rt.so`)
//! in its own process, so a crash or a hang inside it cannot take the app
//! down. The engine starts it (shipped as `libelftrace_decomp.so`, which
//! Android extracts as an executable next to the other libraries) and talks
//! to it over stdin/stdout, one JSON object per line each way.
//!
//! Requests: `{"op": "open", "home", "xml"}`, `{"op": "decompile", "addr",
//! "name"}`, `{"op": "signature", "name", "ret", "kinds"}`, `{"op": "context",
//! "reg", "value", "lo", "hi"}`, `{"op": "jni_slots", "names"}`, `{"op":
//! "jumptable", "at", "start", "targets"}`, `{"op": "caps"}`.
//! Replies: `{"rc": n}`, `{"text": s | null}` or `{"caps": {...}}`;
//! `{"error": s}` when the request was not understood.
//!
//! Usage: `elftrace-decomp /path/to/libnative_rt.so`

use serde_json::{json, Value};
use std::ffi::{c_char, c_int, CStr, CString};
use std::io::{BufRead, Write};
use std::os::fd::FromRawFd;

type OpenFn = unsafe extern "C" fn(*const c_char, *const c_char) -> c_int;
type DecompileFn = unsafe extern "C" fn(u64, *const c_char) -> *mut c_char;
type SignatureFn = unsafe extern "C" fn(*const c_char, c_int, *const c_int, c_int) -> c_int;
type ContextFn = unsafe extern "C" fn(*const c_char, i64, u64, u64) -> c_int;
type JniSlotsFn = unsafe extern "C" fn(*const *const c_char, c_int) -> c_int;
type JumpTableFn = unsafe extern "C" fn(u64, u64, *const u64, c_int) -> c_int;

struct Lib {
    open: OpenFn,
    decompile: DecompileFn,
    signature: Option<SignatureFn>,
    context: Option<ContextFn>,
    jni_slots: Option<JniSlotsFn>,
    jumptable: Option<JumpTableFn>,
}

unsafe fn sym(handle: *mut libc::c_void, name: &CStr) -> *mut libc::c_void {
    libc::dlsym(handle, name.as_ptr())
}

fn load(path: &str) -> Result<Lib, String> {
    let c_path = CString::new(path).map_err(|e| e.to_string())?;
    unsafe {
        let handle = libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        if handle.is_null() {
            let err = libc::dlerror();
            let msg = if err.is_null() {
                "dlopen failed".to_string()
            } else {
                CStr::from_ptr(err).to_string_lossy().into_owned()
            };
            return Err(msg);
        }
        let open = sym(handle, c"ghidra_open");
        let decompile = sym(handle, c"ghidra_decompile_addr");
        if open.is_null() || decompile.is_null() {
            return Err("ghidra_open / ghidra_decompile_addr missing".to_string());
        }
        let opt = |name: &CStr| {
            let p = sym(handle, name);
            (!p.is_null()).then_some(p)
        };
        Ok(Lib {
            open: std::mem::transmute::<*mut libc::c_void, OpenFn>(open),
            decompile: std::mem::transmute::<*mut libc::c_void, DecompileFn>(decompile),
            signature: opt(c"ghidra_set_signature")
                .map(|p| std::mem::transmute::<*mut libc::c_void, SignatureFn>(p)),
            context: opt(c"ghidra_set_context")
                .map(|p| std::mem::transmute::<*mut libc::c_void, ContextFn>(p)),
            jni_slots: opt(c"ghidra_set_jni_slots")
                .map(|p| std::mem::transmute::<*mut libc::c_void, JniSlotsFn>(p)),
            jumptable: opt(c"ghidra_set_jumptable")
                .map(|p| std::mem::transmute::<*mut libc::c_void, JumpTableFn>(p)),
        })
    }
}

fn cstring(value: &Value, key: &str) -> CString {
    CString::new(value.get(key).and_then(Value::as_str).unwrap_or_default()).unwrap_or_default()
}

fn u64_of(value: &Value, key: &str) -> u64 {
    value.get(key).and_then(Value::as_u64).unwrap_or(0)
}

fn handle(lib: &Lib, req: &Value) -> Value {
    let op = req.get("op").and_then(Value::as_str).unwrap_or_default();
    unsafe {
        match op {
            "caps" => json!({"caps": {
                "signature": lib.signature.is_some(),
                "context": lib.context.is_some(),
                "jni_slots": lib.jni_slots.is_some(),
                "jumptable": lib.jumptable.is_some(),
            }}),
            "open" => {
                let home = cstring(req, "home");
                let xml = cstring(req, "xml");
                json!({"rc": (lib.open)(home.as_ptr(), xml.as_ptr())})
            }
            "decompile" => {
                let name = cstring(req, "name");
                let ptr = (lib.decompile)(u64_of(req, "addr"), name.as_ptr());
                if ptr.is_null() {
                    json!({"text": null})
                } else {
                    let text = CStr::from_ptr(ptr).to_string_lossy().into_owned();
                    libc::free(ptr as *mut libc::c_void);
                    json!({"text": text})
                }
            }
            "signature" => match lib.signature {
                Some(f) => {
                    let name = cstring(req, "name");
                    let kinds: Vec<c_int> = req
                        .get("kinds")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_i64)
                                .map(|k| k as c_int)
                                .collect()
                        })
                        .unwrap_or_default();
                    let ret = req.get("ret").and_then(Value::as_i64).unwrap_or(0) as c_int;
                    json!({"rc": f(name.as_ptr(), ret, kinds.as_ptr(), kinds.len() as c_int)})
                }
                None => json!({"rc": -1}),
            },
            "context" => match lib.context {
                Some(f) => {
                    let reg = cstring(req, "reg");
                    let value = req.get("value").and_then(Value::as_i64).unwrap_or(0);
                    json!({"rc": f(reg.as_ptr(), value, u64_of(req, "lo"), u64_of(req, "hi"))})
                }
                None => json!({"rc": -1}),
            },
            "jni_slots" => match lib.jni_slots {
                Some(f) => {
                    let names: Vec<CString> = req
                        .get("names")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .map(|n| {
                                    CString::new(n.as_str().unwrap_or_default()).unwrap_or_default()
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let ptrs: Vec<*const c_char> = names.iter().map(|n| n.as_ptr()).collect();
                    json!({"rc": f(ptrs.as_ptr(), ptrs.len() as c_int)})
                }
                None => json!({"rc": -1}),
            },
            "jumptable" => match lib.jumptable {
                Some(f) => {
                    let targets: Vec<u64> = req
                        .get("targets")
                        .and_then(Value::as_array)
                        .map(|a| a.iter().filter_map(Value::as_u64).collect())
                        .unwrap_or_default();
                    let ptr = if targets.is_empty() {
                        std::ptr::null()
                    } else {
                        targets.as_ptr()
                    };
                    json!({"rc": f(u64_of(req, "at"), u64_of(req, "start"), ptr, targets.len() as c_int)})
                }
                None => json!({"rc": -1}),
            },
            other => json!({"error": format!("unknown op '{other}'")}),
        }
    }
}

fn main() {
    let Some(lib_path) = std::env::args().nth(1) else {
        eprintln!("usage: elftrace-decomp /path/to/libnative_rt.so");
        std::process::exit(2);
    };
    // The protocol gets a private copy of stdout; fd 1 then points at stderr,
    // so anything the decompiler library prints cannot corrupt a reply.
    let protocol_fd = unsafe { libc::dup(1) };
    if protocol_fd < 0 || unsafe { libc::dup2(2, 1) } < 0 {
        eprintln!("elftrace-decomp: cannot set up the protocol channel");
        std::process::exit(2);
    }
    let mut out = std::io::BufWriter::new(unsafe { std::fs::File::from_raw_fd(protocol_fd) });
    let lib = match load(&lib_path) {
        Ok(lib) => lib,
        Err(e) => {
            let _ = writeln!(out, "{}", json!({"fatal": e}));
            let _ = out.flush();
            std::process::exit(3);
        }
    };
    let _ = writeln!(out, "{}", json!({"ready": true}));
    let _ = out.flush();
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(req) => handle(&lib, &req),
            Err(e) => json!({"error": format!("bad request: {e}")}),
        };
        if writeln!(out, "{reply}").and_then(|_| out.flush()).is_err() {
            break;
        }
    }
}
