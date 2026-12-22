//! MCP revision 2026-07-28, where nothing is agreed in advance.
//!
//! There is no `initialize` and no session: every request names its protocol
//! version and capabilities in `params._meta`, and over HTTP repeats the
//! version, method and tool name in headers. A request that carries the
//! version field is served here; one without it is served as an earlier
//! revision, so both kinds of client can use the same endpoint at once.
//!
//! State that an `Mcp-Session-Id` used to select (patches, renames, open
//! files) is selected by the `workspace` argument instead, see
//! [`super::SessionManager`].

use serde_json::{json, Value};

use super::{
    call_tool_message, offer, rpc_error, server_info, tool_definitions, Host, RpcError,
    INSTRUCTIONS, INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND, SUPPORTED_PROTOCOL_VERSIONS,
};

/// The revision served here.
pub const VERSION: &str = "2026-07-28";

const HEADER_MISMATCH: i64 = -32020;
const UNSUPPORTED_VERSION: i64 = -32022;

const VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
const CAPABILITIES_KEY: &str = "io.modelcontextprotocol/clientCapabilities";
const SERVER_INFO_KEY: &str = "io.modelcontextprotocol/serverInfo";

/// How long a client may keep the tool list or the discovery reply. Both
/// change only when the app is updated.
const LIST_TTL_MS: u64 = 300_000;

fn meta<'a>(message: &'a Value, key: &str) -> Option<&'a Value> {
    message.get("params")?.get("_meta")?.get(key)
}

/// True when the message has to be answered by this module: it names a
/// version in `_meta`, or calls the method only this revision has.
pub fn is_stateless(message: &Value) -> bool {
    meta(message, VERSION_KEY).is_some()
        || message.get("method").and_then(Value::as_str) == Some("server/discover")
}

/// Every revision, newest first. The older ones open with `initialize`.
fn supported_versions() -> Vec<&'static str> {
    std::iter::once(VERSION)
        .chain(SUPPORTED_PROTOCOL_VERSIONS.iter().rev().copied())
        .collect()
}

fn unsupported(requested: &str) -> RpcError {
    RpcError {
        data: Some(json!({"supported": supported_versions(), "requested": requested})),
        ..rpc_error(
            UNSUPPORTED_VERSION,
            format!(
                "Unsupported protocol version: send {VERSION} in _meta, or open with \
                 'initialize' for an earlier one"
            ),
        )
    }
}

/// The per-request fields every request must have.
pub fn check(message: &Value) -> Result<(), RpcError> {
    match meta(message, VERSION_KEY) {
        Some(Value::String(version)) if version == VERSION => {}
        Some(Value::String(version)) => return Err(unsupported(version)),
        _ => {
            return Err(rpc_error(
                INVALID_PARAMS,
                format!("params._meta needs '{VERSION_KEY}' (a string)"),
            ))
        }
    }
    match meta(message, CAPABILITIES_KEY) {
        Some(Value::Object(_)) => Ok(()),
        _ => Err(rpc_error(
            INVALID_PARAMS,
            format!("params._meta needs '{CAPABILITIES_KEY}' (an object, may be empty)"),
        )),
    }
}

/// True when an `MCP-Protocol-Version` header asks for this revision or a
/// later one. Earlier values were never checked here and still are not.
pub fn header_is_stateless(version: Option<&str>) -> bool {
    version.is_some_and(|version| version.trim() >= VERSION)
}

/// The checks of [`check`] plus the headers an HTTP request repeats from its
/// body. A proxy may have judged the request by its headers, so a request
/// whose body says something else is refused.
pub fn check_http<'a>(
    message: &Value,
    header: impl Fn(&str) -> Option<&'a str>,
) -> Result<(), RpcError> {
    let header = |name: &str| header(name).map(str::trim);
    if !message.is_object() {
        return Err(rpc_error(
            INVALID_REQUEST,
            "the body must be one JSON-RPC message",
        ));
    }
    let version = header("mcp-protocol-version");
    if let (Some(sent), None) = (version, meta(message, VERSION_KEY)) {
        if sent != VERSION && header_is_stateless(version) {
            return Err(unsupported(sent));
        }
    }
    if let Some(Value::String(body)) = meta(message, VERSION_KEY) {
        same("MCP-Protocol-Version", version, body)?;
    }
    check(message)?;
    let method = message.get("method").and_then(Value::as_str);
    if let Some(method) = method {
        same("Mcp-Method", header("mcp-method"), method)?;
    }
    let source = match method {
        Some("tools/call" | "prompts/get") => Some("/params/name"),
        Some("resources/read") => Some("/params/uri"),
        _ => None,
    };
    if let Some(source) = source {
        if let Some(name) = message.pointer(source).and_then(Value::as_str) {
            let sent = match header("mcp-name") {
                Some(text) => Some(decode_header(text).ok_or_else(|| {
                    rpc_error(
                        HEADER_MISMATCH,
                        "Header mismatch: Mcp-Name is not valid Base64",
                    )
                })?),
                None => None,
            };
            same("Mcp-Name", sent.as_deref(), name)?;
        }
    }
    Ok(())
}

fn same(name: &str, header: Option<&str>, body: &str) -> Result<(), RpcError> {
    match header {
        Some(value) if value == body => Ok(()),
        Some(value) => Err(rpc_error(
            HEADER_MISMATCH,
            format!("Header mismatch: {name} is '{value}' but the body says '{body}'"),
        )),
        None => Err(rpc_error(
            HEADER_MISMATCH,
            format!("Header mismatch: the {name} header is missing"),
        )),
    }
}

/// `=?base64?…?=` carries a value that is not plain ASCII.
fn decode_header(text: &str) -> Option<String> {
    let Some(encoded) = text
        .strip_prefix("=?base64?")
        .and_then(|rest| rest.strip_suffix("?="))
    else {
        return Some(text.to_string());
    };
    String::from_utf8(crate::signing::base64_decode(encoded)?).ok()
}

fn cached(mut result: Value, ttl_ms: u64, scope: &str) -> Value {
    result["ttlMs"] = json!(ttl_ms);
    result["cacheScope"] = json!(scope);
    result
}

/// Answer one checked request.
pub fn dispatch(host: &Host, method: &str, params: &Value) -> Result<Value, RpcError> {
    let mut result = match method {
        "server/discover" => json!({
            "supportedVersions": supported_versions(),
            "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
            "instructions": INSTRUCTIONS,
            "ttlMs": LIST_TTL_MS,
            "cacheScope": "public",
        }),
        "tools/list" => json!({
            "tools": tool_definitions(),
            "ttlMs": LIST_TTL_MS,
            "cacheScope": "public",
        }),
        "tools/call" => call_tool_message(host, params)?,
        // The plugins of one user are not for a shared cache.
        "resources/list" => cached(offer::list_resources(), LIST_TTL_MS, "private"),
        "resources/templates/list" => cached(offer::list_templates(), LIST_TTL_MS, "public"),
        "resources/read" => cached(
            offer::read_resource(host, params, INVALID_PARAMS)?,
            0,
            "private",
        ),
        "prompts/list" => cached(offer::list_prompts(), LIST_TTL_MS, "public"),
        "prompts/get" => offer::get_prompt(params)?,
        other => {
            return Err(rpc_error(
                METHOD_NOT_FOUND,
                format!("Method not found in {VERSION}: {other}"),
            ))
        }
    };
    result["resultType"] = json!("complete");
    result["_meta"] = json!({SERVER_INFO_KEY: server_info()});
    Ok(result)
}

/// HTTP status of an answer whose request passed [`check_http`].
pub fn http_status(response: &Value) -> u16 {
    match response.pointer("/error/code").and_then(Value::as_i64) {
        Some(METHOD_NOT_FOUND) => 404,
        _ => 200,
    }
}
