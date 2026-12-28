# Writing ELFTrace plugins

A plugin is one JSON manifest. It holds declarative rules, a Rhai script, or
both, and runs against one ELF file (`run_plugin` over MCP, or the Plugins
screen in the app).

## Where plugins come from

`list_plugins` and `run_plugin <id>` search, in order:

1. `<home>/plugins/*.json`: your own, in the ELFTrace home folder
   (`/storage/emulated/0/ELFTrace/plugins` on a phone). Copy a file there and
   it is picked up on the next call; no restart, no rebuild.
2. The bundled manifests (`app/src/main/assets/plugins`, unpacked into app
   storage at start).

The Plugins screen in the app reads this folder when the app starts, so restart
the app after adding or changing a file there. It needs "All files access" to
read it. Rules and scripts made on that screen are kept inside the app, and never
appear in this folder. **Share** copies them to the clipboard as text, and
**Import** reads that text back, on the same phone or another.

The bin icon on a plugin of your own asks "Are you sure you want to delete" and
its name before it does anything. A rule or script made or imported on the
screen is then gone for good. A plugin that is a file in this folder only leaves
the list: the file stays, so the plugin is back after the app restarts. Delete
the file to remove it for good.

A home plugin whose `id` matches a bundled one replaces it. `list_plugins`
shows the bundled entry with `"overridden": true` and the home one with
`"source": "home"`. Pass `dir` to `list_plugins` to list one folder only.

`run_plugin` also takes a path to a manifest, or the manifest JSON itself
(starting with `{`), so you can try a draft without saving it.

## Manifest

```json
{
  "id": "my-anti-debug",
  "name": "Anti-debug callers",
  "version": "1.0",
  "author": "you",
  "description": "What it looks for.",
  "arch": ["aarch64"],
  "rules": [
    {"name": "ptrace import", "type": "symbol", "pattern": "ptrace",
     "match_mode": "exact", "severity": "HIGH"}
  ],
  "script": "..."
}
```

- `arch`: `aarch64`, `arm`, `x86`, `x86_64`, or `all`. Empty means all.
  A plugin for another architecture is refused with an error.
- Rule `type`: `byte_pattern` (hex with `??` wildcards), `symbol` or
  `string`. `match_mode` (symbol and string rules): `contains` (default),
  `exact` or `word_boundary`. `case_sensitive` defaults to false. Each rule
  reports at most 64 matches.
- `severity`: free text; the built-ins use `INFO`, `LOW`, `MEDIUM`, `HIGH`.

## Script API (Rhai)

Addresses are integers (virtual addresses). Functions that find nothing
return an empty array, an empty string or `-1`; they never throw.

| Function | Returns |
|---|---|
| `arch()` | `"aarch64"`, `"arm"`, `"x86"`, `"x86_64"` |
| `hex(n)`, `parse_addr(s)` | formatting / parsing `0x…` |
| `find_bytes(pattern)` | addresses (integers) where a hex pattern with `??` matches |
| `find_symbols(needle)` | `[#{name, address, size}]` |
| `find_strings(needle)` | `[#{value, address, offset}]` |
| `get_xrefs(addr)` | `[#{from, kind, instruction, caller}]`, the code that references `addr` |
| `disasm(addr, size)` | `[#{address, mnemonic, op_str, thumb}]` |
| `find_jni_methods()` | JNI entry points (`Java_*` exports and `RegisterNatives` tables) |
| `read_u8(addr)`, `read_u32(addr)`, `read_u64(addr)` | integer, or `-1` when unmapped |
| `read_bytes(addr, len)` | array of byte values (`len` ≤ 4096) |
| `read_cstr(addr)` | NUL-terminated string |
| `section_of(addr)`, `symbol_at(addr)` | names, or `""` |
| `is_executable(addr)` | whether `addr` is in an executable section (`SHF_EXECINSTR`) |
| `entropy_of(addr)` | Shannon entropy (0–8) of the section holding `addr`, `-1.0` if unmapped |
| `function_at(addr)` | `#{name, start, size}` of the function holding `addr` |
| `callers(addr)` | distinct calling functions: `[#{name, start}]` |
| `emulate(addr, [args])` | runs the function under the emulator: `#{returned, stop_reason, return_value, return_string, strings}` |
| `report(rule, addr, severity, description)` | adds a finding |
| `report_patch(rule, addr, severity, description, mode, value)` | adds a finding with a suggested patch (`mode` `quick`, `value` `nop`, `ret_true`, `ret_false`, `ret_void`; or `asm`/`hex` with the instruction text). A seventh argument sets the patch offset from `addr` (default 0) |

Limits: a script runs at most 200,000 operations. `emulate` runs each call
for at most 200,000 instructions or 2 seconds, and a script may call it 16
times. When the MCP client cancels the request (`notifications/cancelled`),
the script stops with "cancelled by the client".

`find_bytes`, `find_strings`, `find_jni_methods`, `get_xrefs`, `callers` and
`entropy_of` read through the whole file. A script may do that 64 times; the
next call ends it with "scan budget exhausted". Call them once and keep the
result rather than calling them in a loop. A cancel also stops a byte search
halfway.

Mistakes are named in the report's `error`: a byte pattern that cannot be
parsed, an empty pattern, a rule `type` other than `byte_pattern`, `symbol` and
`string`, or a script that failed. The other rules still run, and what a script
reported before it failed is kept.

### Example: decode a string the library builds at run time

```rhai
for s in find_symbols("decrypt") {
    let r = emulate(s.address, [0]);
    if r.returned && r.return_string != "" {
        report("Decoded string", s.address, "INFO", r.return_string);
    }
    for c in callers(s.address) {
        report("Calls " + s.name, c.start, "LOW", c.name);
    }
}
```
