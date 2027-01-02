use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JObjectArray, JString, JValue};
use jni::sys::{jboolean, jbyteArray, jint, jlong, jstring, JNI_TRUE, JNI_VERSION_1_6};
use jni::{JNIEnv, JavaVM};

use crate::decompiler::{decompile_to_c, generate_disassembly_text, generate_flowchart_text};
use crate::elf_parser::ElfContext;

/// The VM `JNI_OnLoad` captured, kept so a call on the MCP server thread can
/// attach to it.
static JAVA_VM: std::sync::Mutex<Option<JavaVM>> = std::sync::Mutex::new(None);

/// The app's `DexSurgery` class, kept as a global reference. A native thread
/// attached with `AttachCurrentThread` has no app class loader context, so
/// `FindClass` from it fails; the class is passed in by `JNIBridge` instead.
static DEX_EDITOR_CLASS: std::sync::Mutex<Option<GlobalRef>> = std::sync::Mutex::new(None);

fn dex_editor_class() -> Result<GlobalRef, String> {
    let guard = match DEX_EDITOR_CLASS.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard
        .clone()
        .ok_or_else(|| "the in-app DEX editor class is not registered".to_string())
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_setDexEditorClass0(
    env: JNIEnv,
    _class: JClass,
    editor: JClass,
) {
    if let Ok(global) = env.new_global_ref(&editor) {
        let mut stored = match DEX_EDITOR_CLASS.lock() {
            Ok(stored) => stored,
            Err(poisoned) => poisoned.into_inner(),
        };
        *stored = Some(global);
    }
}

#[no_mangle]
pub unsafe extern "C" fn JNI_OnLoad(vm: JavaVM, _reserved: *mut std::ffi::c_void) -> jint {
    {
        let mut stored = match JAVA_VM.lock() {
            Ok(stored) => stored,
            Err(poisoned) => poisoned.into_inner(),
        };
        *stored = Some(vm);
    }
    JNI_VERSION_1_6
}

fn jni_error(env: &mut JNIEnv, what: &str, error: jni::errors::Error) -> String {
    if matches!(error, jni::errors::Error::JavaException) {
        let mut message: Option<String> = None;
        if let Ok(throwable) = env.exception_occurred() {
            let _ = env.exception_clear();
            if let Ok(value) = env.call_method(&throwable, "toString", "()Ljava/lang/String;", &[])
            {
                if let Ok(obj) = value.l() {
                    let js = JString::from(obj);
                    let content = env.get_string(&js);
                    if let Ok(content) = content {
                        let owned: String = content.into();
                        message = Some(owned);
                    }
                }
            }
        }
        if let Some(text) = message {
            let text = text
                .strip_prefix("java.lang.IllegalArgumentException: ")
                .or_else(|| text.strip_prefix("java.lang.RuntimeException: "))
                .unwrap_or(&text)
                .to_string();
            return text;
        }
    }
    format!("{what}: {error}")
}

/// Run `call` on a Java thread attached to the app's VM. The VM pointer is
/// copied out of the mutex before calling so a JNI callback cannot deadlock.
fn with_java<T>(
    what: &str,
    call: impl FnOnce(&mut JNIEnv) -> Result<T, String>,
) -> Result<T, String> {
    let raw = {
        let guard = match JAVA_VM.lock() {
            Ok(vm) => vm,
            Err(poisoned) => poisoned.into_inner(),
        };
        let Some(vm) = guard.as_ref() else {
            return Err("the in-app DEX editor needs the Android app's Java VM".to_string());
        };
        vm.get_java_vm_pointer()
    };
    let vm = unsafe { JavaVM::from_raw(raw) }
        .map_err(|e| format!("{what}: cannot reach the Java VM: {e}"))?;
    let mut env = vm
        .attach_current_thread_as_daemon()
        .map_err(|e| format!("{what}: cannot attach the thread: {e}"))?;
    // A native thread attached to the VM has no JNI local frame of its own;
    // make one per call so repeated edits do not fill the local table.
    let framed = env.push_local_frame(64).is_ok();
    let result = call(&mut env);
    if framed {
        unsafe {
            let _ = env.pop_local_frame(&JObject::null());
        }
    }
    result
}

/// Ask the app's DexSurgery to apply a JSON list of edits to one DEX image.
/// Returns one DEX part per split when a 64K table overflowed.
pub fn java_dex_apply(image: &[u8], edits_json: &str) -> Result<Vec<Vec<u8>>, String> {
    with_java("DEX editor", |env| {
        let class = dex_editor_class()?;
        let input = env
            .byte_array_from_slice(image)
            .map_err(|e| jni_error(env, "DEX bytes", e))?;
        let json = env
            .new_string(edits_json)
            .map_err(|e| jni_error(env, "DEX edits", e))?;
        let result = env
            .call_static_method(
                &class,
                "apply",
                "([BLjava/lang/String;)[[B",
                &[JValue::Object(&input), JValue::Object(&json)],
            )
            .map_err(|e| jni_error(env, "DEX editor", e))?;
        let object = result
            .l()
            .map_err(|e| jni_error(env, "DEX editor result", e))?;
        if object.is_null() {
            return Err("DEX editor returned no image".to_string());
        }
        let parts = JObjectArray::from(object);
        let len = env
            .get_array_length(&parts)
            .map_err(|e| jni_error(env, "DEX editor result", e))?;
        let mut out = Vec::with_capacity(len as usize);
        for index in 0..len {
            let part = env
                .get_object_array_element(&parts, index)
                .map_err(|e| jni_error(env, "DEX editor result", e))?;
            let bytes = JByteArray::from(part);
            out.push(
                env.convert_byte_array(&bytes)
                    .map_err(|e| jni_error(env, "DEX editor result", e))?,
            );
        }
        Ok(out)
    })
}

/// Ask the app's DexSurgery what one edit changes, as JSON with offset and
/// before/after instruction lines.
pub fn java_dex_preview(image: &[u8], edit_json: &str) -> Result<String, String> {
    with_java("DEX preview", |env| {
        let class = dex_editor_class()?;
        let input = env
            .byte_array_from_slice(image)
            .map_err(|e| jni_error(env, "DEX bytes", e))?;
        let json = env
            .new_string(edit_json)
            .map_err(|e| jni_error(env, "DEX edit", e))?;
        let result = env
            .call_static_method(
                &class,
                "preview",
                "([BLjava/lang/String;)Ljava/lang/String;",
                &[JValue::Object(&input), JValue::Object(&json)],
            )
            .map_err(|e| jni_error(env, "DEX preview", e))?;
        let object = result
            .l()
            .map_err(|e| jni_error(env, "DEX preview result", e))?;
        let text = JString::from(object);
        let value = env
            .get_string(&text)
            .map_err(|e| jni_error(env, "DEX preview result", e))?;
        Ok(value.into())
    })
}

/// Smali of one method, for the app's body editor.
pub fn java_dex_method_smali(
    image: &[u8],
    class: &str,
    method: &str,
    signature: &str,
) -> Result<String, String> {
    with_java("DEX body editor", |env| {
        let cls = dex_editor_class()?;
        let input = env
            .byte_array_from_slice(image)
            .map_err(|e| jni_error(env, "DEX bytes", e))?;
        let class_name = env
            .new_string(class)
            .map_err(|e| jni_error(env, "class name", e))?;
        let method_name = env
            .new_string(method)
            .map_err(|e| jni_error(env, "method name", e))?;
        let desc = env
            .new_string(signature)
            .map_err(|e| jni_error(env, "signature", e))?;
        let result = env
            .call_static_method(
                &cls,
                "methodSmali",
                "([BLjava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
                &[
                    JValue::Object(&input),
                    JValue::Object(&class_name),
                    JValue::Object(&method_name),
                    JValue::Object(&desc),
                ],
            )
            .map_err(|e| jni_error(env, "DEX body editor", e))?;
        let object = result
            .l()
            .map_err(|e| jni_error(env, "DEX body editor", e))?;
        let text = JString::from(object);
        let value = env
            .get_string(&text)
            .map_err(|e| jni_error(env, "DEX body editor", e))?;
        Ok(value.into())
    })
}

/// Whether this process runs on a live JVM — true in the app, where `JNI_OnLoad`
/// above has run, false for the host binary and the tests.
pub fn has_live_vm() -> bool {
    let guard = match JAVA_VM.lock() {
        Ok(vm) => vm,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.is_some()
}

// Panic guard.
//
// The ELF parser and disassembler contain `unwrap()`s on bounds that are
// normally checked, but a malformed or adversarial ELF can still reach a panic.
// With `panic = "unwind"` (see Cargo.toml) we catch it here and return a valid
// JSON error string instead of aborting the entire process.
//
// Usage: wrap the body of a `Java_*` export that returns a `jstring`.
unsafe fn guard_jstring<F>(env: &mut JNIEnv, fallback_json: &str, f: F) -> jstring
where
    F: FnOnce(&mut JNIEnv) -> jstring,
{
    // AssertUnwindSafe: the closures only touch the read-only ElfContext and the
    // JNIEnv. The single-threaded native dispatcher guarantees no concurrent
    // mutation, so a panic leaving partially-observed state is not a soundness
    // concern here.
    // The closure receives `env` as a reborrowed parameter: jni 0.21 methods take
    // `&mut self`, so a captured borrow would conflict with the fallback path.
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut *env))) {
        Ok(js) => js,
        Err(_) => match env.new_string(fallback_json) {
            Ok(s) => s.as_raw() as jstring,
            Err(_) => std::ptr::null_mut(),
        },
    }
}

/// The same guard for an export that returns a plain value.
fn guard_value<T>(fallback: T, f: impl FnOnce() -> T) -> T {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(fallback)
}

fn jstring_of(env: &mut JNIEnv, value: String) -> jstring {
    match env.new_string(value) {
        Ok(s) => s.as_raw() as jstring,
        Err(_) => std::ptr::null_mut(),
    }
}

// Native handlers.

/// A zero-length byte array, or `null` when the VM refuses (out of memory).
/// `new_byte_array(0).unwrap()` would otherwise abort the app on that error.
unsafe fn empty_byte_array(env: &JNIEnv) -> jbyteArray {
    match env.new_byte_array(0) {
        Ok(array) => array.as_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

unsafe fn handle_init(env: &mut JNIEnv, path_str: JString) -> jlong {
    let path: String = match env.get_string(&path_str) {
        Ok(s) => s.into(),
        Err(_) => return 0,
    };
    match ElfContext::open(&path) {
        Ok(ctx) => Box::into_raw(Box::new(ctx)) as jlong,
        Err(_) => 0,
    }
}

unsafe fn handle_info(env: &JNIEnv, handle: jlong) -> jstring {
    if handle == 0 {
        return env.new_string("{}").unwrap().as_raw() as jstring;
    }
    let ctx = &*(handle as *const ElfContext);
    let json = match ctx.get_info() {
        Ok(info) => serde_json::to_string(&info).unwrap_or_else(|_| "{}".to_string()),
        Err(err) => serde_json::json!({ "error": err }).to_string(),
    };
    match env.new_string(json) {
        Ok(s) => s.as_raw() as jstring,
        Err(_) => std::ptr::null_mut(),
    }
}

unsafe fn handle_disasm(
    env: &JNIEnv,
    handle: jlong,
    address: jlong,
    size: jlong,
    thumb: jboolean,
) -> jstring {
    if handle == 0 {
        return env.new_string("{\"data\":[]}").unwrap().as_raw() as jstring;
    }
    let ctx = &*(handle as *const ElfContext);
    let raw_vaddr = address as u64;
    let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
    let vaddr = if e_machine == 40 {
        raw_vaddr & !1
    } else {
        raw_vaddr
    };

    let offset = match ctx.vaddr_to_offset(vaddr) {
        Some(off) => off as usize,
        None => return env.new_string("{\"data\":[]}").unwrap().as_raw() as jstring,
    };

    if offset >= ctx.raw.len() {
        return env.new_string("{\"data\":[]}").unwrap().as_raw() as jstring;
    }

    let code_slice = &ctx.raw[offset..];
    // Resolve the enclosing function once: we need its `thumb` flag and its
    // extent. Computing it once avoids a second O(n) symbol scan and lets us
    // clamp the requested size so disassembly cannot overrun into the next
    // function (the caller passes a fixed 128/256-byte default).
    let fn_range = crate::decompiler::find_function_range(ctx, vaddr);
    let is_thumb = if e_machine == 40 {
        thumb == JNI_TRUE || (raw_vaddr & 1) != 0 || fn_range.thumb
    } else {
        false
    };
    // Clamp: never disassemble more than the remaining file, nor past the end
    // of the resolved function (with a small floor for symbols lacking size).
    let max_available = (ctx.raw.len() - offset) as u64;
    let requested = if size > 0 { size as u64 } else { 256 };
    let fn_remaining = if fn_range.size > 0 {
        fn_range
            .start
            .saturating_add(fn_range.size)
            .saturating_sub(vaddr)
            .max(4)
    } else {
        requested
    };
    let clamped_size = requested.min(fn_remaining).min(max_available);

    let is_jni = ctx
        .syms_map
        .get(&vaddr)
        .map(|s| s.sym.starts_with("Java_") || s.sym == "JNI_OnLoad" || s.jni_method.is_some())
        .unwrap_or(false);

    let symbol_resolver = |v: u64| {
        if let Some(sym) = ctx.syms_map.get(&v) {
            let name = sym.demangled.as_deref().unwrap_or(sym.sym.as_str());
            return Some(name.to_string());
        }
        ctx.get_string_at_vaddr(v)
            .map(|s| crate::decompiler::c_string_literal(&s))
    };
    match crate::disasm::disassemble_with_resolver(
        code_slice,
        vaddr,
        clamped_size,
        e_machine,
        is_thumb,
        Some(&symbol_resolver),
        is_jni,
    ) {
        Ok(mut code_ins) => {
            crate::cff::annotate(ctx, &mut code_ins);
            let json =
                serde_json::to_string(&code_ins).unwrap_or_else(|_| "{\"data\":[]}".to_string());
            env.new_string(json).unwrap().as_raw() as jstring
        }
        Err(err) => {
            let err_json = serde_json::json!({ "error": err, "data": [] });
            env.new_string(err_json.to_string()).unwrap().as_raw() as jstring
        }
    }
}

unsafe fn handle_dec(
    env: &JNIEnv,
    mode: jint,
    handle: jlong,
    address: jlong,
    token: jlong,
) -> jstring {
    if handle == 0 {
        return env
            .new_string("// Error: invalid ELF handle\n")
            .unwrap()
            .as_raw() as jstring;
    }
    let ctx = &*(handle as *const ElfContext);
    let vaddr = address as u64;
    // A token puts the native call under the same request state MCP uses, so
    // the Ghidra helper and the Hermes worker see a cancel the app made.
    crate::request::with_token(token.max(0) as u64, || {
        let output = match mode {
            1 => decompile_to_c(ctx, vaddr),
            2 => generate_disassembly_text(ctx, vaddr),
            3 => generate_flowchart_text(ctx, vaddr),
            // Mode 4: structured decompiler. Emits real if/while/do-while and (via
            // jump-table recovery) `switch` statements instead of the linear
            // per-block listing mode 1 produces. Kept as a separate mode so the
            // existing Decompile output is unchanged for callers that expect it.
            4 => crate::decompiler::decompile_to_c_structured(ctx, vaddr),
            // Mode 5: the same structured listing without the Ghidra backend. The
            // backend parses its sleigh spec on first use, which can take minutes
            // on a phone, so the screen shows this text at once and swaps in the
            // mode 4 text when that lands.
            5 => crate::decompiler::decompile_to_c_structured_in_house(ctx, vaddr),
            _ => format!("// Unknown mode: {}\n", mode),
        };
        env.new_string(output).unwrap().as_raw() as jstring
    })
}

unsafe fn handle_strings(env: &JNIEnv, handle: jlong) -> jstring {
    if handle == 0 {
        return env.new_string("{\"data\":[]}").unwrap().as_raw() as jstring;
    }
    let ctx = &*(handle as *const ElfContext);
    match ctx.extract_strings() {
        Ok(sdata) => {
            let json =
                serde_json::to_string(&sdata).unwrap_or_else(|_| "{\"data\":[]}".to_string());
            env.new_string(json).unwrap().as_raw() as jstring
        }
        Err(_) => env.new_string("{\"data\":[]}").unwrap().as_raw() as jstring,
    }
}

unsafe fn handle_write(env: &JNIEnv, handle: jlong, address: jlong, bytes: jbyteArray) -> jboolean {
    // Return 1 only when the patch actually landed. Previously this returned
    // void and swallowed the Err from patch_bytes, so the UI reported
    // "Patched N bytes" even for unmapped addresses / out-of-bounds writes.
    if handle == 0 || bytes.is_null() {
        return 0;
    }
    let ctx = &mut *(handle as *mut ElfContext);
    match env.convert_byte_array(jni::objects::JByteArray::from_raw(bytes)) {
        Ok(byte_vec) => {
            if ctx.patch_bytes(address as u64, &byte_vec).is_ok() {
                1
            } else {
                0
            }
        }
        Err(_) => 0,
    }
}

unsafe fn handle_save(env: &mut JNIEnv, handle: jlong) -> jbyteArray {
    if handle == 0 {
        return empty_byte_array(env);
    }
    let ctx = &*(handle as *const ElfContext);
    let len = ctx.raw.len();
    // JNI array length is a signed 32-bit jsize; refuse to overflow on >2GB files.
    if len > i32::MAX as usize {
        return std::ptr::null_mut();
    }
    let j_arr = match env.new_byte_array(len as i32) {
        Ok(a) => a,
        Err(_) => return std::ptr::null_mut(),
    };
    let j_arr = j_arr.as_raw();
    if len > 0 {
        // Zero-copy reinterpretation: the JNI API wants &[i8], but the bytes are
        // already in memory. Avoids duplicating the whole file (which can be
        // hundreds of MB for a large .so).
        let signed_slice: &[i8] = std::slice::from_raw_parts(ctx.raw.as_ptr() as *const i8, len);
        if env
            .set_byte_array_region(jni::objects::JByteArray::from_raw(j_arr), 0, signed_slice)
            .is_err()
        {
            return std::ptr::null_mut();
        }
    }
    j_arr
}

unsafe fn handle_finalize(handle: jlong) {
    if handle != 0 {
        let _ = Box::from_raw(handle as *mut ElfContext);
    }
}

// JNI exports for io.elftrace.app.core.JNIBridge.

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_init0(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) -> jlong {
    // Opening an arbitrary file can reach a parser panic; an unwind across
    // this extern "C" boundary would abort the app.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle_init(&mut env, path)))
        .unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_info0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    _flag: jboolean,
) -> jstring {
    guard_jstring(
        &mut env,
        "{\"error\":\"panic while parsing ELF info\"}",
        |env| handle_info(env, handle),
    )
}

/// One of the app's whole-image analyses (`analysis::run`): its reply, or
/// `{"error": ...}`. `token` is what `cancel0` takes to stop it.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_analyze0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    kind: JString,
    args: JString,
    token: jlong,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let mut text = |value: &JString| {
            env.get_string(value)
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default()
        };
        let (kind, args) = (text(&kind), text(&args));
        let ctx = (handle != 0).then(|| &*(handle as *const ElfContext));
        let reply = crate::request::with_token(token.max(0) as u64, || {
            let args =
                serde_json::from_str(&args).map_err(|e| format!("bad analysis arguments: {e}"))?;
            crate::analysis::run(ctx, &kind, &args)
        });
        let reply = reply.unwrap_or_else(|error| serde_json::json!({ "error": error }).to_string());
        jstring_of(env, reply)
    })
}

/// `RegisterNatives` mappings found in `JNI_OnLoad`:
/// `{"data":[{"name","signature","address"}]}`. The table has no class name.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_registerNatives0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    guard_jstring(&mut env, r#"{"data":[]}"#, |env| {
        let rows: Vec<serde_json::Value> = if handle == 0 {
            Vec::new()
        } else {
            let ctx = &*(handle as *const ElfContext);
            ctx.register_natives()
                .into_iter()
                .map(|(address, name, signature)| {
                    serde_json::json!({
                        "name": name,
                        "signature": signature,
                        "address": address,
                    })
                })
                .collect()
        };
        let json = serde_json::json!({ "data": rows }).to_string();
        env.new_string(json).unwrap().as_raw() as jstring
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_disasm0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
    size: jlong,
    thumb: jboolean,
) -> jstring {
    guard_jstring(
        &mut env,
        "{\"error\":\"panic while disassembling\",\"data\":[]}",
        |env| handle_disasm(env, handle, address, size, thumb),
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_dec0(
    mut env: JNIEnv,
    _class: JClass,
    mode: jint,
    handle: jlong,
    address: jlong,
    token: jlong,
) -> jstring {
    guard_jstring(&mut env, "// Error: panic during decompilation\n", |env| {
        handle_dec(env, mode, handle, address, token)
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_strings0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    guard_jstring(
        &mut env,
        "{\"error\":\"panic while extracting strings\",\"data\":[]}",
        |env| handle_strings(env, handle),
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_write0(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
    bytes: jbyteArray,
) -> jboolean {
    guard_value(0, || handle_write(&env, handle, address, bytes))
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_setCurrentFile0(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
    name: JString,
) {
    guard_value((), || {
        let path = if path.is_null() {
            None
        } else {
            env.get_string(&path)
                .ok()
                .map(|value| value.to_string_lossy().into_owned())
        };
        let name = if name.is_null() {
            None
        } else {
            env.get_string(&name)
                .ok()
                .map(|value| value.to_string_lossy().into_owned())
        };
        crate::mcp::set_current_file_named(path, name);
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_setMcpHomeDir0(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) {
    guard_value((), || {
        let path = if path.is_null() {
            None
        } else {
            env.get_string(&path)
                .ok()
                .map(|value| value.to_string_lossy().into_owned())
        };
        crate::mcp::set_home_dir(path);
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_setPluginsDir0(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) {
    guard_value((), || {
        let path = if path.is_null() {
            None
        } else {
            env.get_string(&path)
                .ok()
                .map(|value| value.to_string_lossy().into_owned())
        };
        crate::mcp::set_plugins_dir(path);
    })
}

/// Registers the signature libraries the app ships (assets/signatures).
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_setSignaturesDir0(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) {
    guard_value((), || {
        let path = if path.is_null() {
            None
        } else {
            env.get_string(&path)
                .ok()
                .map(|value| value.to_string_lossy().into_owned())
        };
        crate::mcp::set_signatures_dir(path);
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_setBackendDirs0(
    mut env: JNIEnv,
    _class: JClass,
    sleigh_home: JString,
    cache_dir: JString,
) {
    guard_value((), || {
        let home = if sleigh_home.is_null() {
            None
        } else {
            env.get_string(&sleigh_home)
                .ok()
                .map(|value| value.to_string_lossy().into_owned())
        };
        let cache = if cache_dir.is_null() {
            None
        } else {
            env.get_string(&cache_dir)
                .ok()
                .map(|value| value.to_string_lossy().into_owned())
        };
        crate::ghidra::set_paths(home, cache);
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_save0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jbyteArray {
    guard_value(std::ptr::null_mut(), || handle_save(&mut env, handle))
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_readBytes0(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
    length: jint,
) -> jbyteArray {
    guard_value(std::ptr::null_mut(), || {
        if handle == 0 || length <= 0 {
            return empty_byte_array(&env);
        }
        let ctx = &*(handle as *const ElfContext);
        // Only resolve through the program headers. The previous code silently fell
        // back to treating an unmapped vaddr as a raw file offset, which returns
        // bytes from a completely different location with no error. In a reversing
        // tool that silent-wrong-data behavior is worse than an empty result.
        let offset = match ctx.vaddr_to_offset(address as u64) {
            Some(off) => off as usize,
            // Address 0 means "unknown" to the analysis, but a library maps its
            // file header there and the Hex tab can show it.
            None if address == 0 => match ctx.vaddr_to_offset(1) {
                Some(1) => 0,
                _ => return empty_byte_array(&env),
            },
            None => return empty_byte_array(&env),
        };

        // A section header may claim a larger file range than the file holds, so
        // `offset` can land past EOF. Slicing then panics, and a panic across this
        // `extern "C"` boundary aborts the whole app.
        if offset >= ctx.raw.len() {
            return empty_byte_array(&env);
        }
        let len = (length as usize)
            .min(ctx.raw.len() - offset)
            .min(i32::MAX as usize);
        let slice = &ctx.raw[offset..offset + len];
        let byte_arr = match env.new_byte_array(slice.len() as i32) {
            Ok(a) => a,
            Err(_) => return std::ptr::null_mut(),
        };
        let signed_slice: &[i8] =
            std::slice::from_raw_parts(slice.as_ptr() as *const i8, slice.len());
        if env
            .set_byte_array_region(&byte_arr, 0, signed_slice)
            .is_err()
        {
            return std::ptr::null_mut();
        }
        byte_arr.as_raw()
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_finalize0(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    guard_value((), || handle_finalize(handle))
}

/// A cancellation token for a long native call that is not an MCP request.
/// The app creates one before `dec0` / `emulateFunction` / `hbcDecompile0` and
/// can cancel it from another thread while the call runs.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_tokenCreate0(
    mut env: JNIEnv,
    _class: JClass,
    tool: JString,
) -> jlong {
    guard_value(0, || {
        let tool: String = match env.get_string(&tool) {
            Ok(s) => s.into(),
            Err(_) => String::new(),
        };
        crate::request::token(if tool.is_empty() { "app" } else { &tool }) as jlong
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_tokenCancel0(
    _env: JNIEnv,
    _class: JClass,
    token: jlong,
) -> jboolean {
    guard_value(0, || {
        if token <= 0 {
            return 0;
        }
        if crate::request::cancel_token(token as u64) {
            1
        } else {
            0
        }
    })
}

/// How far the call under a token is: `{"done","total","message"}`, or an
/// empty object once it has finished.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_tokenProgress0(
    mut env: JNIEnv,
    _class: JClass,
    token: jlong,
) -> jstring {
    guard_jstring(&mut env, "{}", |env| {
        let state = crate::request::token_progress(token.max(0) as u64);
        let text = match state {
            Some((done, total, message)) => {
                serde_json::json!({"done": done, "total": total, "message": message})
            }
            None => serde_json::json!({}),
        };
        jstring_or_null(env, text.to_string())
    })
}

/// Copy an open library for `exportRun0`: `{"session": n}` or an error. The
/// export then needs no handle, so patches and navigation go on.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_exportOpen0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let result = if handle == 0 {
            Err("no library is open".to_string())
        } else {
            crate::code_export::open(&*(handle as *const ElfContext))
        };
        let result = result.map(|session| serde_json::json!({ "session": session }));
        jstring_or_null(env, package_json(result))
    })
}

/// How many functions the options (JSON, `code_export::Options`) select:
/// `{"functions": n}` or an error.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_exportCount0(
    mut env: JNIEnv,
    _class: JClass,
    session: jlong,
    options: JString,
    token: jlong,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let result = path_arg(env, &options).and_then(|options| {
            crate::request::with_token(token.max(0) as u64, || {
                crate::code_export::count(session as u64, &options)
            })
        });
        jstring_or_null(env, package_json(result))
    })
}

/// Decompile the selected functions into `output`; see `code_export::Summary`.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_exportRun0(
    mut env: JNIEnv,
    _class: JClass,
    session: jlong,
    options: JString,
    output: JString,
    token: jlong,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let result = path_arg(env, &options).and_then(|options| {
            let output = path_arg(env, &output)?;
            crate::request::with_token(token.max(0) as u64, || {
                crate::code_export::run(session as u64, &options, &output)
            })
        });
        jstring_or_null(env, package_json(result))
    })
}

/// Search the functions `from..from + max` of an export session's library;
/// see `code_export::search::search`.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_searchCode0(
    mut env: JNIEnv,
    _class: JClass,
    session: jlong,
    query: JString,
    from: jlong,
    max: jlong,
    token: jlong,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let result = path_arg(env, &query).and_then(|query| {
            crate::request::with_token(token.max(0) as u64, || {
                crate::code_export::search::search(
                    session as u64,
                    &query,
                    from.max(0) as usize,
                    max.max(1) as usize,
                )
            })
        });
        jstring_or_null(env, package_json(result))
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_exportClose0(
    _env: JNIEnv,
    _class: JClass,
    session: jlong,
) -> jboolean {
    guard_value(0, || crate::code_export::close(session as u64).into())
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_getXrefs(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
) -> jstring {
    if handle == 0 {
        return env
            .new_string("{\"target_address\":0,\"refs\":[]}")
            .unwrap()
            .as_raw() as jstring;
    }
    let ctx = &*(handle as *const ElfContext);
    let target_vaddr = address as u64;

    guard_jstring(&mut env, "{\"target_address\":0,\"refs\":[]}", |env| {
        let refs = crate::xref::find_callers_to(ctx, target_vaddr).unwrap_or_default();
        let resp = crate::xref::XRefResponse {
            target_address: target_vaddr,
            refs,
        };
        let json = serde_json::to_string(&resp)
            .unwrap_or_else(|_| "{\"target_address\":0,\"refs\":[]}".to_string());
        env.new_string(json).unwrap().as_raw() as jstring
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_getHierarchy(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
) -> jstring {
    if handle == 0 {
        return env
            .new_string(
                "{\"function_address\":0,\"function_name\":\"\",\"callers\":[],\"callees\":[]}",
            )
            .unwrap()
            .as_raw() as jstring;
    }
    let ctx = &*(handle as *const ElfContext);
    let target_vaddr = address as u64;

    guard_jstring(
        &mut env,
        "{\"function_address\":0,\"function_name\":\"\",\"callers\":[],\"callees\":[]}",
        |env| {
            let json = crate::xref::get_hierarchy(ctx, target_vaddr)
                .and_then(|hierarchy| serde_json::to_string(&hierarchy).map_err(|e| e.to_string()))
                .unwrap_or_else(|_| "{}".to_string());
            env.new_string(json).unwrap().as_raw() as jstring
        },
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_traceValue0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
    target: JString,
) -> jstring {
    if handle == 0 {
        return env
            .new_string("{\"error\":\"Invalid handle\"}")
            .unwrap()
            .as_raw() as jstring;
    }
    let target_text: String = match env.get_string(&target) {
        Ok(s) => s.into(),
        Err(_) => String::new(),
    };
    let ctx = &*(handle as *const ElfContext);
    guard_jstring(
        &mut env,
        "{\"error\":\"panic while tracing the value\"}",
        |env| {
            let report = crate::dataflow::trace_value(ctx, address as u64, &target_text);
            let json = serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string());
            env.new_string(json).unwrap().as_raw() as jstring
        },
    )
}

/// Index the library's branches now, so the first callers question is quick:
/// how many it holds, or -1 when it is too large to index or failed.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_prepareXrefs0(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jlong {
    if handle == 0 {
        return -1;
    }
    guard_value(-1, || {
        let ctx = &*(handle as *const ElfContext);
        match crate::xref_index::prepare(ctx) {
            Ok(Some(branches)) => branches as jlong,
            _ => -1,
        }
    })
}

/// Match a crash report's frames to the open library; see `crash::Report`.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_readCrash0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    text: JString,
    name: JString,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let result = if handle == 0 {
            Err("no library is open".to_string())
        } else {
            path_arg(env, &text).and_then(|text| {
                let name = path_arg(env, &name)?;
                crate::crash::read(&*(handle as *const ElfContext), &text, &name)
            })
        };
        jstring_or_null(env, package_json(result))
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_pathToOffset0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
) -> jstring {
    if handle == 0 {
        return env
            .new_string("{\"error\":\"Invalid handle\"}")
            .unwrap()
            .as_raw() as jstring;
    }
    let ctx = &*(handle as *const ElfContext);
    guard_jstring(
        &mut env,
        "{\"error\":\"panic while resolving the path\"}",
        |env| {
            let found = crate::xref::path_to_offset(ctx, address as u64);
            let json = serde_json::to_string(&found).unwrap_or_else(|_| "{}".to_string());
            env.new_string(json).unwrap().as_raw() as jstring
        },
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_emulateFunction(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
    args_str: JString,
    token: jlong,
) -> jstring {
    if handle == 0 {
        return env
            .new_string("{\"error\":\"Invalid handle\"}")
            .unwrap()
            .as_raw() as jstring;
    }
    let args_text: String = match env.get_string(&args_str) {
        Ok(s) => s.into(),
        Err(_) => String::new(),
    };
    guard_jstring(&mut env, "{\"error\":\"panic while emulating\"}", |env| {
        crate::request::with_token(token.max(0) as u64, || {
            let ctx = &*(handle as *const ElfContext);
            let args_json: serde_json::Value =
                serde_json::from_str(&args_text).unwrap_or(serde_json::Value::Null);
            let mut options = match crate::mcp::emulation_options(&args_json) {
                Ok(options) => options,
                Err(e) => {
                    let json = serde_json::json!({ "error": e }).to_string();
                    return env.new_string(json).unwrap().as_raw() as jstring;
                }
            };
            options.memory_diff = true;
            let json = match crate::emulator::emulate_in(ctx, address as u64, &options) {
                Ok(run) => {
                    let mut warnings: Vec<serde_json::Value> = Vec::new();
                    if run.stop_reason == "instruction_limit" {
                        warnings.push(serde_json::json!(
                            "instruction budget reached; result is partial"
                        ));
                    }
                    if let Some(hint) = run.null_argument_hint(
                        !options.args.is_empty() || options.stack_string.is_some(),
                    ) {
                        warnings.push(serde_json::json!(hint));
                    }
                    if run.skipped_relocations > 0 {
                        warnings.push(serde_json::json!(format!(
                            "{} unresolved",
                            crate::plural(run.skipped_relocations, "relocation", "relocations")
                        )));
                    }
                    if let Some(note) = &run.construct_note {
                        warnings.push(serde_json::json!(note));
                    }
                    if let Some(note) = &run.setup_note {
                        warnings.push(serde_json::json!(note));
                    }
                    if let Some(note) = &run.lock_note {
                        warnings.push(serde_json::json!(note));
                    }
                    for note in &run.stub_notes {
                        warnings.push(serde_json::json!(note));
                    }
                    serde_json::json!({
                        "function": run.function,
                        "returned": run.returned,
                        "stop_reason": run.stop_reason,
                        "fault": run.fault.as_ref().map(|fault| serde_json::json!({
                            "access": fault.access,
                            "address": fault.address,
                        })),
                        // Registers go to Kotlin as signed: its Long cannot
                        // hold 2^63 and above, and -1 reads as -1.
                        "return_value": run.return_value as i64,
                        "arg_registers": run.arg_registers.iter().map(|&v| v as i64).collect::<Vec<_>>(),
                        "imports_called": run
                            .imports_called
                            .iter()
                            .map(|(name, calls)| serde_json::json!({"name": name, "calls": calls}))
                            .collect::<Vec<_>>(),
                        "stub_log": run
                            .stub_log
                            .iter()
                            .map(|call| serde_json::json!({
                                "name": call.name,
                                "args": call.args.iter().map(|&v| v as i64).collect::<Vec<_>>(),
                                "return_value": call.return_value.map(|v| v as i64),
                                "handled": call.handled,
                                "return_string": call.return_string,
                            }))
                            .collect::<Vec<_>>(),
                        "writes": run
                            .writes
                            .iter()
                            .map(|(addr, end)| serde_json::json!({"address": addr, "size": end - addr}))
                            .collect::<Vec<_>>(),
                        "write_bytes": run.write_bytes,
                        "trace": run
                            .trace
                            .iter()
                            .map(|step| serde_json::json!({
                                "address": step.address,
                                "symbol": step.symbol,
                                "kind": step.kind,
                                "count": step.count,
                            }))
                            .collect::<Vec<_>>(),
                        "trace_dropped": run.trace_dropped,
                        "memory_changes": run.memory.iter().flat_map(|memory| &memory.changes)
                            .map(|change| serde_json::json!({
                                "region": change.region,
                                "address": change.address,
                                "size": change.size,
                                "before": change.before,
                                "after": change.after,
                            }))
                            .collect::<Vec<_>>(),
                        "memory_dropped": run.memory.as_ref().map_or(0, |memory| memory.dropped),
                        "strings": run.strings,
                        "return_string": run.return_string.as_ref().or(run.return_jstring.as_ref()),
                        "output": run.output.as_ref().map(|bytes| {
                            bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
                        }),
                        "output_address": run.output_address,
                        "constructed": run.constructed,
                        "jni": run.jni.as_ref().map(|jni| serde_json::json!({
                            "table": jni.table,
                            "live_vm": jni.live_vm,
                            "served": jni
                                .served
                                .iter()
                                .map(|(name, calls)| serde_json::json!({"name": name, "calls": calls}))
                                .collect::<Vec<_>>(),
                            "refused": jni.refused,
                        })),
                        "warnings": warnings,
                        "summary": run.summary(),
                    })
                }
                Err(e) => serde_json::json!({ "error": e }),
            };
            env.new_string(json.to_string()).unwrap().as_raw() as jstring
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_quickPatch(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
    patch_type: jint,
    thumb: jboolean,
) -> jstring {
    if handle == 0 {
        return env
            .new_string("{\"success\":false,\"error\":\"Invalid handle\"}")
            .unwrap()
            .as_raw() as jstring;
    }
    let ptype = match patch_type {
        1 => crate::patcher::QuickPatchType::Nop,
        2 => crate::patcher::QuickPatchType::ReturnTrue,
        3 => crate::patcher::QuickPatchType::ReturnFalse,
        4 => crate::patcher::QuickPatchType::ReturnVoid,
        _ => {
            return env
                .new_string("{\"success\":false,\"error\":\"Invalid patch type\"}")
                .unwrap()
                .as_raw() as jstring
        }
    };
    guard_jstring(
        &mut env,
        "{\"success\":false,\"error\":\"panic while patching\"}",
        |env| {
            let ctx = &mut *(handle as *mut ElfContext);
            // The Kotlin `thumb` flag is only a hint: both UI call sites default it
            // to false.
            let is_thumb = ctx.get_info().is_ok_and(|info| info.e_machine == 40)
                && (thumb == JNI_TRUE || crate::patcher::is_thumb_at(ctx, address as u64));
            let res = crate::patcher::apply_quick_patch(ctx, address as u64, ptype, is_thumb);
            let json = serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string());
            env.new_string(json).unwrap().as_raw() as jstring
        },
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_assemblePatch(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
    text_str: JString,
) -> jstring {
    if handle == 0 {
        return env
            .new_string("{\"success\":false,\"error\":\"Invalid handle\"}")
            .unwrap()
            .as_raw() as jstring;
    }
    let text: String = match env.get_string(&text_str) {
        Ok(s) => s.into(),
        Err(_) => {
            return env
                .new_string("{\"success\":false,\"error\":\"Invalid text\"}")
                .unwrap()
                .as_raw() as jstring
        }
    };
    guard_jstring(
        &mut env,
        "{\"success\":false,\"error\":\"panic while patching\"}",
        |env| {
            let ctx = &mut *(handle as *mut ElfContext);
            let res = crate::patcher::assemble_and_patch(ctx, address as u64, &text);
            let json = serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string());
            env.new_string(json).unwrap().as_raw() as jstring
        },
    )
}

/// What `assemblePatch` would write and replace: `{plan}` or `{error}`.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_previewPatch(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
    text_str: JString,
) -> jstring {
    let text: String = match env.get_string(&text_str) {
        Ok(s) if handle != 0 => s.into(),
        _ => return std::ptr::null_mut(),
    };
    guard_jstring(&mut env, "{\"error\":\"panic while assembling\"}", |env| {
        let ctx = &*(handle as *const ElfContext);
        let json = match crate::patcher::plan_patch(ctx, address as u64, &text) {
            Ok(plan) => serde_json::json!({ "plan": plan }),
            Err(error) => serde_json::json!({ "error": error }),
        };
        env.new_string(json.to_string()).unwrap().as_raw() as jstring
    })
}

/// The changes that suit one instruction, as `[{kind, instruction}]`.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_patchIdeas(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
) -> jstring {
    if handle == 0 {
        return std::ptr::null_mut();
    }
    guard_jstring(&mut env, "[]", |env| {
        let ctx = &*(handle as *const ElfContext);
        let ideas = crate::patcher::patch_ideas(ctx, address as u64);
        let json = serde_json::to_string(&ideas).unwrap_or_else(|_| "[]".to_string());
        env.new_string(json).unwrap().as_raw() as jstring
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_loadScriptJson(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    path_str: JString,
) -> jint {
    if handle == 0 {
        return 0;
    }
    let ctx = &mut *(handle as *mut ElfContext);
    let path: String = match env.get_string(&path_str) {
        Ok(s) => s.into(),
        Err(_) => return 0,
    };
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::il2cpp::load_script_json(ctx, &path)
    })) {
        Ok(Ok(count)) => count as jint,
        _ => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_loadGlobalMetadata(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    path_str: JString,
) -> jint {
    if handle == 0 {
        return -1;
    }
    let ctx = &mut *(handle as *mut ElfContext);
    let path: String = match env.get_string(&path_str) {
        Ok(s) => s.into(),
        Err(_) => return -1,
    };
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::il2cpp::load_global_metadata(ctx, &path)
    })) {
        Ok(Ok(_)) => 0, // validated, no symbols injected (expected)
        _ => -1,        // file invalid or parser panicked
    }
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_renameFunction(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
    new_name: JString,
) -> jboolean {
    if handle == 0 {
        return 0;
    }
    let ctx = &mut *(handle as *mut ElfContext);
    let name: String = match env.get_string(&new_name) {
        Ok(s) => s.into(),
        Err(_) => return 0,
    };
    guard_value(0, || {
        ctx.rename_function(address as u64, &name);
        1
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_discoverFunctions(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    max_scanned: jlong,
) -> jstring {
    guard_jstring(
        &mut env,
        "{\"error\":\"panic during function discovery\"}",
        |env| {
            if handle == 0 {
                return env
                    .new_string("{\"error\":\"No binary loaded\"}")
                    .map(|s| s.into_raw())
                    .unwrap_or(std::ptr::null_mut());
            }
            let ctx = &mut *(handle as *mut ElfContext);
            let budget = if max_scanned > 0 {
                max_scanned as u64
            } else {
                crate::discovery::MAX_SCANNED_BYTES
            };
            let report = ctx.discover_functions(budget);
            let json = report.to_summary_json();
            match env.new_string(json) {
                Ok(s) => s.into_raw(),
                Err(_) => std::ptr::null_mut(),
            }
        },
    )
}

/// Compare the open image against a second `.so` on disk: names, basic blocks,
/// strings and calls across builds. Nothing is patched or written.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_diffBuilds0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    other_path: JString,
    limit: jint,
    detail_limit: jint,
) -> jstring {
    guard_jstring(
        &mut env,
        r#"{"error":"panic while diffing the builds"}"#,
        |env| {
            if handle == 0 {
                return env
                    .new_string(r#"{"error":"No binary loaded"}"#)
                    .map(|s| s.into_raw())
                    .unwrap_or(std::ptr::null_mut());
            }
            let other: String = match env.get_string(&other_path) {
                Ok(s) => s.into(),
                Err(_) => {
                    return env
                        .new_string(r#"{"error":"No second build was given"}"#)
                        .map(|s| s.into_raw())
                        .unwrap_or(std::ptr::null_mut());
                }
            };
            let ctx = &*(handle as *const ElfContext);
            let options = crate::diff::DiffOptions {
                limit: if limit > 0 { limit as usize } else { 200 },
                detail_limit: if detail_limit > 0 {
                    detail_limit as usize
                } else {
                    40
                },
                ..Default::default()
            };
            let other_ctx = match crate::elf_parser::ElfContext::open(&other) {
                Ok(ctx) => ctx,
                Err(error) => {
                    let json = serde_json::json!({ "error": error });
                    return env
                        .new_string(serde_json::to_string(&json).unwrap_or_default())
                        .map(|s| s.into_raw())
                        .unwrap_or(std::ptr::null_mut());
                }
            };
            let report = match crate::diff::diff_builds(&other_ctx, ctx, &options) {
                Ok(report) => report,
                Err(error) => {
                    let json = serde_json::json!({ "error": error });
                    return env
                        .new_string(serde_json::to_string(&json).unwrap_or_default())
                        .map(|s| s.into_raw())
                        .unwrap_or(std::ptr::null_mut());
                }
            };
            let json = serde_json::to_string(&report)
                .unwrap_or_else(|_| r#"{"error":"cannot encode the build diff"}"#.to_string());
            env.new_string(json)
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut())
        },
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_runPlugin(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    plugin_json: JString,
    token: jlong,
) -> jstring {
    if handle == 0 {
        return env
            .new_string("{\"plugin_id\":\"\",\"plugin_name\":\"\",\"total_findings\":0,\"findings\":[],\"error\":\"Invalid handle\"}")
            .unwrap()
            .as_raw() as jstring;
    }
    let ctx = &*(handle as *const ElfContext);
    let json_str: String = match env.get_string(&plugin_json) {
        Ok(s) => s.into(),
        Err(_) => {
            return env
                .new_string("{\"plugin_id\":\"\",\"plugin_name\":\"\",\"total_findings\":0,\"findings\":[],\"error\":\"Invalid plugin JSON\"}")
                .unwrap()
                .as_raw() as jstring;
        }
    };
    guard_jstring(&mut env, "{\"plugin_id\":\"\",\"plugin_name\":\"\",\"total_findings\":0,\"findings\":[],\"error\":\"panic while running plugin\"}", |env| {
        let out = crate::request::with_token(token.max(0) as u64, || {
            crate::plugins::run_plugin_json(ctx, &json_str)
        });
        env.new_string(out).unwrap().as_raw() as jstring
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_applyPluginPatch(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
    mode_str: JString,
    value_str: JString,
) -> jstring {
    if handle == 0 {
        return env
            .new_string("{\"success\":false,\"error\":\"Invalid handle\"}")
            .unwrap()
            .as_raw() as jstring;
    }
    let mode: String = match env.get_string(&mode_str) {
        Ok(s) => s.into(),
        Err(_) => {
            return env
                .new_string("{\"success\":false,\"error\":\"Invalid patch mode\"}")
                .unwrap()
                .as_raw() as jstring;
        }
    };
    let value: String = match env.get_string(&value_str) {
        Ok(s) => s.into(),
        Err(_) => {
            return env
                .new_string("{\"success\":false,\"error\":\"Invalid patch value\"}")
                .unwrap()
                .as_raw() as jstring;
        }
    };
    guard_jstring(
        &mut env,
        "{\"success\":false,\"error\":\"panic while applying plugin patch\"}",
        |env| {
            let ctx = &mut *(handle as *mut ElfContext);
            let res = crate::plugins::apply_plugin_patch(ctx, address as u64, &mode, &value);
            let out = serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string());
            env.new_string(out).unwrap().as_raw() as jstring
        },
    )
}

/// Patch Propagation: spread one seed patch across the binary.
///
/// `mode`: 1 = ExactClone, 2 = Callers.
/// `patch_mode` / `patch_value`: same encoding pair as `applyPluginPatch`
/// (e.g. "quick"/"ret_true" or "hex"/"C0 03 5F D6").
/// `dry_run`: when true nothing is written; candidates are returned for review.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_propagatePatch(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    seed_addr: jlong,
    mode: jint,
    patch_mode: JString,
    patch_value: JString,
    dry_run: jboolean,
) -> jstring {
    if handle == 0 {
        return env
            .new_string(
                "{\"seed_address\":0,\"mode\":\"\",\"dry_run\":false,\"total_candidates\":0,\"applied\":0,\"skipped\":0,\"truncated\":false,\"entries\":[],\"error\":\"Invalid handle\"}",
            )
            .unwrap()
            .as_raw() as jstring;
    }
    let p_mode: String = match env.get_string(&patch_mode) {
        Ok(s) => s.into(),
        Err(_) => return std::ptr::null_mut(),
    };
    let p_value: String = match env.get_string(&patch_value) {
        Ok(s) => s.into(),
        Err(_) => return std::ptr::null_mut(),
    };
    let dry = dry_run == JNI_TRUE;

    guard_jstring(
        &mut env,
        "{\"seed_address\":0,\"mode\":\"\",\"dry_run\":false,\"total_candidates\":0,\"applied\":0,\"skipped\":0,\"truncated\":false,\"entries\":[],\"error\":\"panic while propagating\"}",
        |env| {
            let ctx = &mut *(handle as *mut ElfContext);
            let seed = seed_addr as u64;
            // Detect Thumb the same way apply_plugin_patch / propagate_exact do:
            // bit 0 of the address or the enclosing symbol's Thumb flag. Without
            // this a Thumb binary's quick seed is encoded as A32 bytes and
            // propagated as garbage into every clone site.
            let e_machine = ctx.get_info().map(|i| i.e_machine).unwrap_or(183);
            let is_thumb = if e_machine == 40 {
                (seed & 1) != 0 || crate::decompiler::find_function_range(ctx, seed).thumb
            } else {
                false
            };
            let prop_mode = crate::propagation::PropagationMode::from_i32(mode);
            let seed_patch = match crate::propagation::resolve_seed_patch(
                ctx,
                &p_mode,
                &p_value,
                seed,
                is_thumb,
            ) {
                Ok(b) => b,
                Err(e) => {
                    let rep = crate::propagation::PatchPropagationReport {
                        seed_address: seed,
                        mode: prop_mode.map(|m| m.name().to_string()).unwrap_or_default(),
                        dry_run: dry,
                        total_candidates: 0,
                        applied: 0,
                        skipped: 0,
                        truncated: false,
                        entries: Vec::new(),
                        error: Some(e),
                    };
                    let json = serde_json::to_string(&rep).unwrap_or_else(|_| "{}".to_string());
                    return env.new_string(json).unwrap().as_raw() as jstring;
                }
            };

            let opts = crate::propagation::PropagateOptions {
                dry_run: dry,
                ..Default::default()
            };
            let report = match prop_mode {
                Some(crate::propagation::PropagationMode::ExactClone) => {
                    crate::propagation::propagate_exact(ctx, seed, &seed_patch, &opts)
                }
                Some(crate::propagation::PropagationMode::Callers) => {
                    crate::propagation::propagate_callers(ctx, seed, &seed_patch, &opts)
                }
                None => crate::propagation::PatchPropagationReport {
                    seed_address: seed,
                    mode: String::new(),
                    dry_run: dry,
                    total_candidates: 0,
                    applied: 0,
                    skipped: 0,
                    truncated: false,
                    entries: Vec::new(),
                    error: Some(format!("Invalid propagation mode: {}", mode)),
                },
            };
            let json = serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string());
            env.new_string(json).unwrap().as_raw() as jstring
        },
    )
}

/// Revert the most recent in-place patch. Returns the reverted address, or -1
/// when the undo stack is empty. Every patch path (quick/assemble/plugin/
/// propagate/hex) records an entry, so one Undo covers all of them.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_undoLast(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jlong {
    if handle == 0 {
        return -1;
    }
    let ctx = &mut *(handle as *mut ElfContext);
    guard_value(-1, || {
        ctx.undo_last().map_or(-1, |address| address as jlong)
    })
}

/// Number of reversible patches currently recorded (0 = nothing to undo).
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_undoLen(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jint {
    guard_value(0, || {
        if handle == 0 {
            return 0;
        }
        let ctx = &*(handle as *const ElfContext);
        ctx.undo_len().min(i32::MAX as usize) as jint
    })
}

// In-app MCP server.
//
// `mcp.rs` is compiled into the same cdylib as the analysis engine, so the
// HTTP transport that the desktop binary exposes can be started from the app
// itself. The listener runs on its own thread; `stop_server` flips a flag that
// the accept loop polls, then the socket closes. Every request must carry the
// token the UI generated, because the server may listen on Wi-Fi.

unsafe fn jstring_or_null(env: &mut JNIEnv, value: String) -> jstring {
    match env.new_string(value) {
        Ok(s) => s.as_raw() as jstring,
        Err(_) => std::ptr::null_mut(),
    }
}

/// Start the HTTP MCP server on `addr` (e.g. `0.0.0.0:8765`).
///
/// An empty `token` serves without auth. Returns `{"url":"http://..."}` on
/// success or `{"error":"..."}`.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_startMcp0(
    env: JNIEnv,
    _class: JClass,
    addr: JString,
    token: JString,
) -> jstring {
    let mut env = env;
    let addr: String = match env.get_string(&addr) {
        Ok(s) => s.into(),
        Err(_) => return jstring_or_null(&mut env, r#"{"error":"bad address"}"#.to_string()),
    };
    let token: String = match env.get_string(&token) {
        Ok(s) => s.into(),
        Err(_) => return jstring_or_null(&mut env, r#"{"error":"bad token"}"#.to_string()),
    };
    let started = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::mcp::start_server(&addr, &token)
    }));
    let payload = match started {
        Ok(Ok(url)) => serde_json::json!({ "url": url }).to_string(),
        Ok(Err(err)) => serde_json::json!({ "error": err }).to_string(),
        Err(_) => serde_json::json!({ "error": "the server panicked while starting" }).to_string(),
    };
    jstring_or_null(&mut env, payload)
}

/// Set the MCP access mode: true blocks every write tool (read-only mode).
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_setMcpReadOnly0(
    _env: JNIEnv,
    _class: JClass,
    read_only: jboolean,
) {
    guard_value((), || {
        crate::mcp::set_read_only(read_only == JNI_TRUE);
    })
}

/// Stop the in-app MCP server. Returns whether one was running.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_stopMcp0(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    guard_value(0, || {
        if crate::mcp::stop_server() {
            JNI_TRUE
        } else {
            0
        }
    })
}

/// `{"running":true,"url":"http://...","auth":true,"activity":{...}}` while
/// the server is up; `activity` is [`crate::mcp::app_activity`].
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_mcpStatus0(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    guard_value(std::ptr::null_mut(), || {
        let mut env = env;
        let payload = match crate::mcp::running_url() {
            Some(url) => serde_json::json!({
                "running": true,
                "url": url,
                "auth": crate::mcp::running_auth().unwrap_or(false),
                "activity": crate::mcp::app_activity(),
            })
            .to_string(),
            None => r#"{"running":false}"#.to_string(),
        };
        jstring_or_null(&mut env, payload)
    })
}

// Package (APK/DEX) inspection for the in-app Package screen. Each handler
// reads a file and returns JSON; failures come back as `{"error":"..."}` so a
// malformed package never aborts the process.

fn package_json<T: serde::Serialize>(result: Result<T, String>) -> String {
    match result {
        Ok(value) => serde_json::to_string(&value)
            .unwrap_or_else(|error| serde_json::json!({ "error": error.to_string() }).to_string()),
        Err(error) => serde_json::json!({ "error": error }).to_string(),
    }
}

/// Mapped, not read: a package can be larger than the app's memory.
fn read_bytes(path: &str) -> Result<crate::elf_parser::RawImage, String> {
    crate::elf_parser::RawImage::open(path)
        .map_err(|error| format!("cannot read '{path}': {error}"))
}

unsafe fn path_arg(env: &mut JNIEnv, path: &JString) -> Result<String, String> {
    env.get_string(path)
        .map(Into::into)
        .map_err(|_| "path is not a UTF-8 string".to_string())
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_apkInfo0(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let result = path_arg(env, &path).and_then(|path| {
            let bytes = read_bytes(&path)?;
            crate::apk::summarize(&path, &bytes)
        });
        jstring_or_null(env, package_json(result))
    })
}

/// A page of named resources (`package_report::resources`) for the package
/// screen. `query` is `{"id"|"filter"|"type", "offset", "limit"}`.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_apkResources0(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
    query: JString,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let result = (|| {
            let path = path_arg(env, &path)?;
            let query: serde_json::Value =
                serde_json::from_str(&path_arg(env, &query)?).map_err(|e| e.to_string())?;
            let text = |key: &str| query[key].as_str().filter(|s| !s.is_empty());
            let bytes = read_bytes(&path)?;
            let package = crate::apk::open(&path, &bytes)?;
            let table = crate::apk::resource_table(&package, &bytes)?;
            crate::package_report::resources(
                &table,
                &crate::package_report::ResourceQuery {
                    id: text("id").map(Into::into),
                    filter: text("filter").map(Into::into),
                    type_name: text("type").map(Into::into),
                    offset: query["offset"].as_u64().unwrap_or(0) as usize,
                    as_text: true,
                },
                query["limit"].as_u64().unwrap_or(200).clamp(1, 100_000) as usize,
            )
        })();
        jstring_or_null(env, package_json(result))
    })
}

/// Cross-layer link for the Package screen: declared `native` methods against
/// the `Java_*` exports and `RegisterNatives` tables of the shipped libraries.
/// One path per line, for the splits of an installed app.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_apkNativeLinks0(
    mut env: JNIEnv,
    _class: JClass,
    paths: JString,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let result = path_arg(env, &paths).and_then(|paths| {
            let files = paths
                .lines()
                .map(|path| Ok((path, read_bytes(path)?)))
                .collect::<Result<Vec<_>, String>>()?;
            let files: Vec<(&str, &[u8])> = files
                .iter()
                .map(|(path, bytes)| (*path, &bytes[..]))
                .collect();
            crate::link::apk_native_links(&files)
        });
        jstring_or_null(env, package_json(result))
    })
}

/// The strings of a Java `String[]`.
unsafe fn string_array(env: &mut JNIEnv, array: &JObjectArray) -> Result<Vec<String>, String> {
    let count = env.get_array_length(array).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for index in 0..count {
        let item = env
            .get_object_array_element(array, index)
            .map_err(|e| e.to_string())?;
        out.push(path_arg(env, &JString::from(item))?);
    }
    Ok(out)
}

/// Unpack the DEX files of a package (every path of it: an installed app's
/// splits are separate files) for `dexQuery0`: `{"session": n}` or an error.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_dexOpen0(
    mut env: JNIEnv,
    _class: JClass,
    paths: JObjectArray,
    token: jlong,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let result = string_array(env, &paths).and_then(|paths| {
            let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
            crate::request::with_token(token.max(0) as u64, || crate::dex_query::open(&paths))
        });
        let result = result.map(|session| serde_json::json!({ "session": session }));
        jstring_or_null(env, package_json(result))
    })
}

/// One question about a package `dexOpen0` opened; see `dex_query::Query`.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_dexQuery0(
    mut env: JNIEnv,
    _class: JClass,
    session: jlong,
    query: JString,
    token: jlong,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let result = path_arg(env, &query).and_then(|query| {
            crate::request::with_token(token.max(0) as u64, || {
                crate::dex_query::answer(session as u64, &query)
            })
        });
        jstring_or_null(env, package_json(result))
    })
}

/// Write the DEX images of a `dexOpen0` package that the JSON list of
/// `DexEdit`s changes into `dir`: `{"files": [{dex, path}]}` or an error.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_dexWritePatched0(
    mut env: JNIEnv,
    _class: JClass,
    session: jlong,
    edits: JString,
    dir: JString,
    token: jlong,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let result = path_arg(env, &edits).and_then(|edits| {
            let dir = path_arg(env, &dir)?;
            let edits: Vec<crate::dex_patch::DexEdit> =
                serde_json::from_str(&edits).map_err(|e| format!("bad edits: {e}"))?;
            crate::request::with_token(token.max(0) as u64, || {
                crate::dex_query::write_patched(session as u64, &edits, std::path::Path::new(&dir))
            })
        });
        jstring_or_null(env, package_json(result))
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_dexClose0(
    _env: JNIEnv,
    _class: JClass,
    session: jlong,
) -> jboolean {
    guard_value(0, || crate::dex_query::close(session as u64).into())
}

/// Preview manifest switch edits on individual `.apk` files at `paths`:
/// `{"lines":[...], "notes":[...]}` or `{"error":"..."}`.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_manifestPreview0(
    mut env: JNIEnv,
    _class: JClass,
    paths: JObjectArray,
    labels: JObjectArray,
    edits: JString,
    token: jlong,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let result = (|| {
            let paths = string_array(env, &paths)?;
            let labels = string_array(env, &labels)?;
            if labels.len() != paths.len() {
                return Err("manifest labels do not match APK paths".to_string());
            }
            let edits: crate::manifest::ManifestEdits =
                serde_json::from_str(&path_arg(env, &edits)?)
                    .map_err(|e| format!("bad manifest edits: {e}"))?;
            crate::request::with_token(token.max(0) as u64, || {
                let mut images = Vec::with_capacity(paths.len());
                for path in &paths {
                    images.push(read_bytes(path)?);
                }
                let slices: Vec<(String, &[u8])> = labels
                    .iter()
                    .cloned()
                    .zip(images.iter().map(|image| &image[..]))
                    .collect();
                let plan = crate::manifest::edit::plan(&slices, &edits)?;
                crate::request::check()?;
                Ok(plan.diff)
            })
        })();
        jstring_or_null(env, package_json(result))
    })
}

/// Apply the manifest switch edits on individual `.apk` files at `paths` and
/// write each changed member into fresh files inside `dir`:
/// `{"files":[{"part","member","path","add"}],"lines":[...],"notes":[...]}`.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_manifestApply0(
    mut env: JNIEnv,
    _class: JClass,
    paths: JObjectArray,
    labels: JObjectArray,
    dir: JString,
    edits: JString,
    token: jlong,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let result = (|| {
            let paths = string_array(env, &paths)?;
            let labels = string_array(env, &labels)?;
            if labels.len() != paths.len() {
                return Err("manifest labels do not match APK paths".to_string());
            }
            let dir = path_arg(env, &dir)?;
            let edits: crate::manifest::ManifestEdits =
                serde_json::from_str(&path_arg(env, &edits)?)
                    .map_err(|e| format!("bad manifest edits: {e}"))?;
            crate::request::with_token(token.max(0) as u64, || {
                let mut images = Vec::with_capacity(paths.len());
                for path in &paths {
                    images.push(read_bytes(path)?);
                }
                let slices: Vec<(String, &[u8])> = labels
                    .iter()
                    .cloned()
                    .zip(images.iter().map(|image| &image[..]))
                    .collect();
                let plan = crate::manifest::edit::plan(&slices, &edits)?;
                crate::request::check()?;
                std::fs::create_dir_all(&dir)
                    .map_err(|e| format!("cannot create manifest work folder: {e}"))?;
                let mut files = Vec::new();
                let mut seq = 0usize;
                for (part_idx, changes) in &plan.parts {
                    let members = changes
                        .replacements
                        .iter()
                        .map(|(m, b)| (m, b, false))
                        .chain(changes.additions.iter().map(|(m, b)| (m, b, true)));
                    for (member, bytes, is_add) in members {
                        crate::request::check()?;
                        let out_path = std::path::Path::new(&dir).join(format!("member{seq}.bin"));
                        seq += 1;
                        std::fs::write(&out_path, bytes)
                            .map_err(|e| format!("cannot write {}: {e}", out_path.display()))?;
                        files.push(serde_json::json!({
                            "part": part_idx,
                            "member": member,
                            "path": out_path.to_string_lossy(),
                            "add": is_add,
                        }));
                    }
                }
                crate::request::check()?;
                Ok(serde_json::json!({
                    "files": files,
                    "lines": plan.diff.lines,
                    "notes": plan.diff.notes,
                }))
            })
        })();
        jstring_or_null(env, package_json(result))
    })
}

/// Every declared component of one APK (`package_report::components`); the
/// package screen filters them itself.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_apkComponents0(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let result = path_arg(env, &path).and_then(|path| {
            let bytes = read_bytes(&path)?;
            let package = crate::apk::open(&path, &bytes)?;
            let facts = crate::apk::manifest(&package, &bytes)?;
            Ok(crate::package_report::components(
                &facts,
                &Default::default(),
                20_000,
            ))
        });
        jstring_or_null(env, package_json(result))
    })
}

/// The open library's security scan and the entropy of its sections:
/// `{"scan": ScanReport, "entropy": EntropyReport}`.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_security0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    token: jlong,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let result = if handle == 0 {
            Err("no library is open".to_string())
        } else {
            let ctx = &*(handle as *const ElfContext);
            crate::request::with_token(token.max(0) as u64, || {
                let scan = crate::scanner::scan_security(ctx);
                crate::request::check()?;
                let entropy = crate::scanner::calculate_entropy_report(ctx);
                crate::request::check()?;
                Ok(serde_json::json!({ "scan": scan, "entropy": entropy }))
            })
        };
        jstring_or_null(env, package_json(result))
    })
}

// ---- Hermes bytecode (.hbc / index.android.bundle) ----
//
// A bundle session is a second context type with its own handle: nothing here
// touches `ElfContext`, so a native library and a React Native bundle can be
// open at the same time.
//
// `hbcOpen0` returns 0 on failure, like `init0`; the reason is kept in
// `LAST_OPEN_ERROR` so the app can say why ("HBC v101 is not supported")
// instead of a generic toast. Patch entry points return `{"ok":true,...}` or
// `{"error":"..."}`, the same shape as the APK tools.

static LAST_OPEN_ERROR: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

fn set_open_error(error: Option<String>) {
    let mut stored = match LAST_OPEN_ERROR.lock() {
        Ok(stored) => stored,
        Err(poisoned) => poisoned.into_inner(),
    };
    *stored = error;
}

unsafe fn hbc_handle(handle: jlong) -> Option<&'static mut crate::hermes::HermesBundle> {
    if handle == 0 {
        None
    } else {
        Some(&mut *(handle as *mut crate::hermes::HermesBundle))
    }
}

/// Turn a `HermesBundle::open*` outcome into the handle the JVM keeps, or 0
/// with the reason in `LAST_OPEN_ERROR`.
unsafe fn hbc_finish_open(
    opened: Result<Result<crate::hermes::HermesBundle, String>, Box<dyn std::any::Any + Send>>,
) -> jlong {
    match opened {
        Ok(Ok(bundle)) => {
            set_open_error(None);
            Box::into_raw(Box::new(bundle)) as jlong
        }
        Ok(Err(error)) => {
            set_open_error(Some(error));
            0
        }
        Err(_) => {
            set_open_error(Some(
                "the Hermes parser panicked on this bundle".to_string(),
            ));
            0
        }
    }
}

unsafe fn hbc_open(env: &mut JNIEnv, bytes: JByteArray, name: JString) -> jlong {
    if bytes.is_null() {
        set_open_error(Some("no bytes: the file could not be read".to_string()));
        return 0;
    }
    let name: String = match env.get_string(&name) {
        Ok(name) => name.into(),
        Err(_) => "bundle.hbc".to_string(),
    };
    let raw = match env.convert_byte_array(bytes) {
        Ok(raw) => raw,
        Err(_) => {
            set_open_error(Some("could not read the bundle bytes".to_string()));
            return 0;
        }
    };
    // BytecodeFile::parse_auto or the worker-stack spawn can panic on a
    // hostile or huge bundle; catch it instead of letting it cross extern "C".
    let opened = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::hermes::HermesBundle::open(raw, &name)
    }));
    hbc_finish_open(opened)
}

/// Open a bundle from its path: the native side maps the file and parses from
/// the mapping, so the bytes never cross the JNI boundary or sit in the JVM
/// heap (the old path read the whole file into a Kotlin `ByteArray` first).
unsafe fn hbc_open_path(env: &mut JNIEnv, path: JString, name: JString) -> jlong {
    let path: String = match env.get_string(&path) {
        Ok(path) => path.into(),
        Err(_) => {
            set_open_error(Some("could not read the bundle path".to_string()));
            return 0;
        }
    };
    let name: String = match env.get_string(&name) {
        Ok(name) => name.into(),
        Err(_) => "bundle.hbc".to_string(),
    };
    let opened = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::hermes::HermesBundle::open_path(&path, &name)
    }));
    hbc_finish_open(opened)
}

/// JSON for a read-only call on a live bundle; `{}` for a bad handle.
unsafe fn hbc_read<F>(env: &mut JNIEnv, handle: jlong, f: F) -> jstring
where
    F: FnOnce(&crate::hermes::HermesBundle) -> Result<serde_json::Value, String>,
{
    match hbc_handle(handle) {
        Some(bundle) => {
            let result = f(bundle);
            jstring_or_null(env, package_json(result))
        }
        None => jstring_or_null(env, "{\"error\":\"no bundle is open\"}".to_string()),
    }
}

/// JSON for a call that patches the live bundle.
unsafe fn hbc_patch<F>(env: &mut JNIEnv, handle: jlong, f: F) -> jstring
where
    F: FnOnce(&mut crate::hermes::HermesBundle) -> Result<serde_json::Value, String>,
{
    match hbc_handle(handle) {
        Some(bundle) => {
            let result = f(bundle);
            jstring_or_null(env, package_json(result))
        }
        None => jstring_or_null(env, "{\"error\":\"no bundle is open\"}".to_string()),
    }
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcOpen0(
    mut env: JNIEnv,
    _class: JClass,
    bytes: JByteArray,
    name: JString,
) -> jlong {
    guard_value(0, || hbc_open(&mut env, bytes, name))
}

/// Open a bundle from its path through the native mapping (the memory-saving
/// path the app uses).
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcOpenPath0(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
    name: JString,
) -> jlong {
    guard_value(0, || hbc_open_path(&mut env, path, name))
}

/// The reason the last `hbcOpen0` / `hbcOpenPath0` failed, or `""` when it
/// succeeded.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcLastError0(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    guard_value(std::ptr::null_mut(), || {
        let message = match LAST_OPEN_ERROR.lock() {
            Ok(stored) => stored.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        jstring_or_null(&mut env, message.unwrap_or_default())
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcSummary0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    guard_jstring(
        &mut env,
        r#"{"error":"panic while reading the bundle"}"#,
        |env| {
            hbc_read(env, handle, |bundle| {
                Ok(serde_json::to_value(bundle.summary()).unwrap_or(serde_json::Value::Null))
            })
        },
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcFunctions0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    offset: jint,
    limit: jint,
    filter: JString,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"panic listing functions"}"#, |env| {
        let filter: String = match env.get_string(&filter) {
            Ok(text) => text.into(),
            Err(_) => String::new(),
        };
        hbc_read(env, handle, |bundle| {
            let page = bundle.functions(
                offset.max(0) as usize,
                limit.clamp(1, 5000) as usize,
                &filter,
            );
            Ok(serde_json::to_value(page).unwrap_or(serde_json::Value::Null))
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcStrings0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    offset: jint,
    limit: jint,
    filter: JString,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"panic listing strings"}"#, |env| {
        let filter: String = match env.get_string(&filter) {
            Ok(text) => text.into(),
            Err(_) => String::new(),
        };
        hbc_read(env, handle, |bundle| {
            let page = bundle.strings(
                offset.max(0) as usize,
                limit.clamp(1, 5000) as usize,
                &filter,
            );
            Ok(serde_json::to_value(page).unwrap_or(serde_json::Value::Null))
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcStringXrefs0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    string_id: jint,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"panic on string xrefs"}"#, |env| {
        hbc_read(env, handle, |bundle| {
            let xrefs = bundle.string_xrefs(string_id.max(0) as u32)?;
            Ok(serde_json::to_value(xrefs).unwrap_or(serde_json::Value::Null))
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcFunctionCalls0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    function_id: jint,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"panic on function calls"}"#, |env| {
        hbc_read(env, handle, |bundle| {
            let calls = bundle.function_calls(function_id.max(0) as u32)?;
            Ok(serde_json::to_value(calls).unwrap_or(serde_json::Value::Null))
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcDisasm0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    function_id: jint,
) -> jstring {
    guard_jstring(
        &mut env,
        r#"{"error":"panic while disassembling"}"#,
        |env| {
            hbc_read(env, handle, |bundle| {
                let disasm = bundle.disasm(function_id.max(0) as u32)?;
                Ok(serde_json::to_value(disasm).unwrap_or(serde_json::Value::Null))
            })
        },
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcDecompile0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    function_id: jint,
    token: jlong,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"panic while decompiling"}"#, |env| {
        crate::request::with_token(token.max(0) as u64, || {
            hbc_read(env, handle, |bundle| {
                let result = bundle.decompile_or_disasm(function_id.max(0) as u32)?;
                Ok(serde_json::json!({
                    "id": function_id,
                    "js": result.code,
                    "decompiled": result.decompiled,
                    "note": result.note,
                }))
            })
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcPatchFunction0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    function_id: jint,
    hasm: JString,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"panic while patching"}"#, |env| {
        let text: String = match env.get_string(&hasm) {
            Ok(text) => text.into(),
            Err(_) => {
                return jstring_or_null(env, r#"{"error":"unreadable HASM text"}"#.to_string())
            }
        };
        hbc_patch(env, handle, |bundle| {
            let report = bundle.patch_function(function_id.max(0) as u32, &text)?;
            Ok(serde_json::json!({
                "ok": true,
                "patches": report.patches,
                "size_bytes": report.size_bytes,
                "opened_bytes": report.opened_bytes,
            }))
        })
    })
}

/// What a string edit would change; see `hermes::StringPreview`.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcPreviewString0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    string_id: jint,
    text: JString,
    token: jlong,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let text: String = match env.get_string(&text) {
            Ok(text) => text.into(),
            Err(_) => return jstring_or_null(env, r#"{"error":"unreadable string"}"#.to_string()),
        };
        hbc_read(env, handle, |bundle| {
            crate::request::with_token(token.max(0) as u64, || {
                let preview = bundle.preview_string(string_id.max(0) as u32, &text)?;
                serde_json::to_value(preview).map_err(|e| e.to_string())
            })
        })
    })
}

/// Match signatures against the open file: every library for its architecture,
/// or only the file the user picked, whose text is `library`:
/// `signatures::IdentifyReport`. Nothing is renamed.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_identifyFunctions0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    token: jlong,
    library: JString,
    name: JString,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let mut text = |value: &JString| {
            env.get_string(value)
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default()
        };
        let (library, name) = (text(&library), text(&name));
        let result = if handle == 0 {
            Err("no library is open".to_string())
        } else {
            let ctx = &mut *(handle as *mut ElfContext);
            crate::request::with_token(token.max(0) as u64, || {
                let arch = crate::signatures::arch_of(ctx.get_info()?.e_machine);
                let file = if library.is_empty() {
                    crate::mcp::all_signature_libraries(arch)?
                } else {
                    crate::signatures::picked(&library, &name, arch)?
                };
                let report = crate::signatures::identify(ctx, &file, false);
                crate::request::check()?;
                serde_json::to_value(report).map_err(|e| e.to_string())
            })
        };
        jstring_or_null(env, package_json(result))
    })
}

/// Search everything the open library maps: `pattern::FileMatches`. `query` is a
/// byte pattern with wildcards, or plain text when `text` is set.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_findBytes0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    query: JString,
    text: jboolean,
    limit: jint,
    token: jlong,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let query: String = match env.get_string(&query) {
            Ok(query) => query.into(),
            Err(_) => return jstring_or_null(env, r#"{"error":"unreadable text"}"#.to_string()),
        };
        let result = if handle == 0 {
            Err("no library is open".to_string())
        } else {
            let ctx = &*(handle as *const ElfContext);
            crate::request::with_token(token.max(0) as u64, || {
                let pattern = if text != 0 {
                    crate::pattern::from_text(&query)?
                } else {
                    crate::pattern::parse(&query)?
                };
                let found = crate::pattern::find_mapped(ctx, &pattern, limit.max(1) as usize)?;
                serde_json::to_value(found).map_err(|e| e.to_string())
            })
        };
        jstring_or_null(env, package_json(result))
    })
}

/// Rename many functions at once: `names` is `[[address, "name"], ...]`.
/// Returns how many, or -1.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_renameFunctions0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    names: JString,
) -> jint {
    let names: String = match env.get_string(&names) {
        Ok(text) if handle != 0 => text.into(),
        _ => return -1,
    };
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Ok(names) = serde_json::from_str::<Vec<(i64, String)>>(&names) else {
            return -1;
        };
        let ctx = &mut *(handle as *mut ElfContext);
        for (address, name) in &names {
            ctx.rename_function(*address as u64, name);
        }
        names.len() as jint
    }))
    .unwrap_or(-1)
}

/// Replace the session's named variables with the app's saved ones, a JSON
/// list of `{function, variable, name, type?}`. Returns how many were taken,
/// or -1; an entry the engine refuses is skipped.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_setVariables0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    variables: JString,
) -> jint {
    #[derive(serde::Deserialize)]
    struct Entry {
        function: i64,
        variable: String,
        name: String,
        #[serde(default, rename = "type")]
        ty: Option<String>,
    }
    let text: String = match env.get_string(&variables) {
        Ok(text) if handle != 0 => text.into(),
        _ => return -1,
    };
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Ok(entries) = serde_json::from_str::<Vec<Entry>>(&text) else {
            return -1;
        };
        let ctx = &mut *(handle as *mut ElfContext);
        let mut fresh = crate::decompiler::variables::Variables::new();
        let mut taken = 0;
        for e in &entries {
            let function = ctx.code_address(e.function as u64);
            if crate::decompiler::variables::set(
                &mut fresh,
                function,
                &e.variable,
                &e.name,
                e.ty.as_deref(),
            )
            .is_ok()
            {
                taken += 1;
            }
        }
        ctx.variables = fresh;
        taken
    }))
    .unwrap_or(-1)
}

/// Name and type one variable of the function containing `address`: the
/// function's start, or the engine's reason as `"error: ..."`.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_setVariable0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    address: jlong,
    variable: JString,
    name: JString,
    ty: JString,
) -> jstring {
    guard_jstring(&mut env, "error: native panic", |env| {
        let (Ok(variable), Ok(name), Ok(ty)) = (
            env.get_string(&variable),
            env.get_string(&name),
            env.get_string(&ty),
        ) else {
            return jstring_or_null(env, "error: bad arguments".to_string());
        };
        let (variable, name, ty): (String, String, String) =
            (variable.into(), name.into(), ty.into());
        if handle == 0 {
            return jstring_or_null(env, "error: no file is open".to_string());
        }
        let ctx = &mut *(handle as *mut ElfContext);
        let ty = Some(ty.as_str()).filter(|t| !t.trim().is_empty());
        let out = match ctx.set_variable(address as u64, &variable, &name, ty) {
            Ok(start) => start.to_string(),
            Err(e) => format!("error: {e}"),
        };
        jstring_or_null(env, out)
    })
}

/// Compare the open bundle with an older one; the report of `diffBuilds0`.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcDiffBuilds0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    other_path: JString,
    limit: jint,
    detail_limit: jint,
    token: jlong,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        let other = match path_arg(env, &other_path) {
            Ok(other) => other,
            Err(error) => {
                let error = serde_json::json!({ "error": error });
                return jstring_or_null(env, error.to_string());
            }
        };
        hbc_read(env, handle, |bundle| {
            crate::request::with_token(token.max(0) as u64, || {
                let old = crate::hermes::HermesBundle::open_path(&other, "")?;
                let options = crate::diff::DiffOptions {
                    limit: usize::try_from(limit).unwrap_or(0).max(1),
                    detail_limit: usize::try_from(detail_limit).unwrap_or(0).max(1),
                    ..Default::default()
                };
                let name = bundle.summary().file;
                let report = crate::diff::diff_bundles(&old, bundle, (&other, &name), &options)?;
                serde_json::to_value(report).map_err(|e| e.to_string())
            })
        })
    })
}

/// Copy the bundle for `exportCount0` and `exportRun0`: `{"session": n}`.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcExportOpen0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    guard_jstring(&mut env, r#"{"error":"native panic"}"#, |env| {
        hbc_read(env, handle, |bundle| {
            let session = crate::code_export::open_bundle(bundle)?;
            Ok(serde_json::json!({ "session": session }))
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcPatchString0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    string_id: jint,
    text: JString,
) -> jstring {
    guard_jstring(
        &mut env,
        r#"{"error":"panic while patching a string"}"#,
        |env| {
            let value: String = match env.get_string(&text) {
                Ok(value) => value.into(),
                Err(_) => {
                    return jstring_or_null(env, r#"{"error":"unreadable string"}"#.to_string())
                }
            };
            hbc_patch(env, handle, |bundle| {
                let report = bundle.patch_string(string_id.max(0) as u32, &value)?;
                Ok(serde_json::json!({
                    "ok": true,
                    "patches": report.patches,
                    "size_bytes": report.size_bytes,
                    "opened_bytes": report.opened_bytes,
                }))
            })
        },
    )
}

/// The patched bundle, for the export flow. Empty on a bad handle.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcBytes0(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jbyteArray {
    guard_value(std::ptr::null_mut(), || {
        let Some(bundle) = hbc_handle(handle) else {
            return empty_byte_array(&env);
        };
        let bytes = bundle.export();
        if bytes.len() > i32::MAX as usize {
            return std::ptr::null_mut();
        }
        let array = match env.new_byte_array(bytes.len() as i32) {
            Ok(array) => array,
            Err(_) => return std::ptr::null_mut(),
        };
        if !bytes.is_empty() {
            let signed: &[i8] =
                std::slice::from_raw_parts(bytes.as_ptr() as *const i8, bytes.len());
            if env.set_byte_array_region(&array, 0, signed).is_err() {
                return empty_byte_array(&env);
            }
        }
        array.as_raw()
    })
}

/// A hex dump of `length` bytes at `offset` in the bundle buffer, capped at
/// 4096 bytes per call. The Hex tab reads through this instead of pulling a
/// whole (possibly 100 MB) bundle onto the JVM heap.
#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcHex0(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    offset: jlong,
    length: jlong,
) -> jstring {
    guard_jstring(
        &mut env,
        r#"{"error":"panic while reading bytes"}"#,
        |env| {
            hbc_read(env, handle, |bundle| {
                let bytes = bundle.export();
                let start = (offset.max(0) as usize).min(bytes.len());
                let want = length.clamp(0, 4096) as usize;
                let end = start.saturating_add(want).min(bytes.len());
                let hex: String = bytes[start..end]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                Ok(serde_json::json!({
                    "offset": start,
                    "length": end - start,
                    "total": bytes.len(),
                    "hex": hex,
                }))
            })
        },
    )
}

#[no_mangle]
pub unsafe extern "C" fn Java_io_elftrace_app_core_JNIBridge_hbcClose0(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    guard_value((), || {
        if handle != 0 {
            drop(Box::from_raw(handle as *mut crate::hermes::HermesBundle));
        }
    })
}
