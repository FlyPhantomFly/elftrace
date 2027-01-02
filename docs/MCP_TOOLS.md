# MCP tool reference

The 86 tools ELFTrace offers an AI assistant. You do not need to learn
them: the assistant reads their descriptions and picks. This page is for seeing
what is possible. To set up a connection, see [AI clients](AI_CLIENTS.md).

## How to read the tables

Arguments in **bold** are required. Others are optional.

- Where a tool takes `path`, you can usually leave it out on the phone to mean the
  open file. On the desktop, give it.
- Tools that read a file also accept `timeout_ms`, a time limit in milliseconds.
- A tool that takes `workspace` can work in a separate set of changes.
- Tools marked ✎ can change something in memory or write a file. The rest only
  read.

For the exact schema of every argument and reply, run `elftrace-mcp --schemas`.

## Finding files

What is open, and what the assistant is allowed to read.

| Tool | What it does | Arguments |
|---|---|---|
| `current_file` | Tells which file is open in the app. | none |
| `list_imports` | Lists the open file and the files in the home folder. On the desktop there is neither, so give tools a path. | none |

## Looking at a library

These work on ELF files such as `.so` libraries.

| Tool | What it does | Arguments |
|---|---|---|
| `elf_info` | Processor, sections, segments and the libraries the file needs. | `path` |
| `list_symbols` | The names in the file, with addresses and sizes. | `filter`, `limit`, `offset`, `path` |
| `binary_facts` | Where the loader looks for libraries and how many startup functions there are. | `path` |
| `strings` | The text stored in the file. | `filter`, `limit`, `min_length`, `offset`, `path` |
| `disassemble` | Instructions at an address. | **`address`**, `path`, `size`, `thumb` |
| `decompile` | C-like code for the function at an address. It can also give an annotated listing or a text flowchart. | **`address`**, `line_limit`, `line_offset`, `path`, `style` |
| `function_info` | Where the function at an address starts and ends. | **`address`**, `path` |
| `discover_functions` | Finds functions that have no name. | `limit`, `max_scanned_bytes`, `path` |
| `read_bytes` | Raw bytes at an address. | **`address`**, `length`, `path` |
| `find_pattern` | Searches for a byte pattern, with `??` as a wildcard. | **`pattern`**, `max`, `path`, `section` |

## Following the code

How the pieces connect.

| Tool | What it does | Arguments |
|---|---|---|
| `xrefs` | The instructions that refer to an address. | **`address`**, `path` |
| `call_hierarchy` | Who calls a function and what it calls. | **`address`**, `path` |
| `trace_value` | Follows a register or stack slot through one function. | **`address`**, **`target`**, `path` |
| `path_to_offset` | The decisions that lead to an address, for example from a crash report. | **`address`**, `path` |
| `resolve_import` | Names the outside function behind an address. | **`address`**, `path` |
| `resolve_jni` | Names the Java interface function behind a table offset. | **`offset`**, `path` |
| `read_crash` | Reads a tombstone or logcat stack trace and names each frame that is in the library. | **`text`**, `name`, `path` |
| `call_graph` | Which function calls which across the whole library, with how often. | `max_edges`, `path` |
| `string_heatmap` | The functions that use the most text, with a few examples from each. | `path` |
| `find_clones` | Groups functions whose code is the same, such as copies of one template. | `path` |

## Hidden text and anti-debugging

Some libraries store text scrambled or check whether they are being watched.
These tools look for both. What they report are leads to verify.

| Tool | What it does | Arguments |
|---|---|---|
| `deobf_scan` | Looks for scrambled text, text assembled at run time, anti-debugging tricks and functions that unscramble. | `emulate`, `path` |
| `decode_string` | Tries the common ways of unscrambling one piece of text: XOR, RC4, Base64 and hex. | **`input`**, `brute_two`, `hex`, `key`, `mode` |
| `deobf_stack_strings` | Rebuilds text that the code writes into memory piece by piece. | `path` |
| `deobf_emulate_decryptor` | Runs one unscrambling function on your input and reads back the result. | **`address`**, `input`, `input_hex`, `max_instructions`, `mode`, `path` |
| `deobf_patch` ✎ | Replaces anti-debugging instructions that the scan found with do-nothing ones. | `addresses`, `all`, `path` |

## Flattened code and fake branches

Some protectors hide a function's shape: one loop that picks the next step from
a number, or branches that look like a choice but always go one way. These tools
work out what really happens.

| Tool | What it does | Arguments |
|---|---|---|
| `cff_scan` | Lists the functions that look flattened. | `all`, `limit`, `offset`, `path` |
| `cff_recover` | Shows where each step of one function really goes, and what it could not work out. | **`address`**, `path` |
| `cff_deflatten` ✎ | Puts direct jumps back. It only shows the plan unless `apply` is true, and offers nothing that behaves differently in the emulator. | **`address`**, `apply`, `path` |
| `bcf_fold` ✎ | Finds branches that always go one way because of values nothing changes, and folds them. Changes nothing unless `apply` is true. | `address`, `apply`, `limit`, `offset`, `path` |

## Checks and recognition

Findings from these are leads to verify.

| Tool | What it does | Arguments |
|---|---|---|
| `security_scan` | Looks for packers, root and debugger checks, integrity checks and similar. | `path` |
| `security_radar` | The same findings grouped by kind, with an overall score. | `path` |
| `entropy` | Spots regions that look compressed or encrypted. | `path` |
| `list_plugins` | Lists the available plugins. | `dir` |
| `run_plugin` | Runs one plugin. | **`plugin`**, `path` |
| `validate_plugin` | Checks a plugin for mistakes, and can try it on a file. | **`plugin`**, `path` |
| `add_plugin` ✎ | Installs a plugin into the home folder. It needs the phone's home folder. | **`plugin`**, `replace` |
| `load_il2cpp_script` ✎ | Names the C# methods of a Unity game from Il2CppDumper's `script.json`. | **`script`**, `path` |
| `list_signatures` | Lists the libraries of known functions. | none |
| `identify_functions` ✎ | Recognizes known library functions and can name them. | `apply`, `limit`, `path`, `signatures` |
| `build_signatures` ✎ | Learns a new library of known functions from a file that still has names. | **`reference`**, `append`, `limit`, `out` |

## Running code

In the emulator, not on the device.

| Tool | What it does | Arguments |
|---|---|---|
| `emulate_function` ✎ | Runs one function and reports what it returned, called and changed. | `address`, `args`, `capture_writes`, `construct_this`, `input_bytes`, `input_bytes_text`, `instruction_trace`, `java_env`, `jni`, `max_instructions`, `memory_diff`, `object_args`, `output_from`, `output_len`, `output_out`, `path`, `setup`, `stack_string`, `stop_at`, `string_args`, `stub_log`, `stub_returns`, `symbol`, `synthetic_this` |
| `triage_constant` | Runs a function with several inputs to see whether the answer ever changes. | `address`, `path`, `samples`, `symbol` |

## Changing a library

Changes stay in memory until `save`.

| Tool | What it does | Arguments |
|---|---|---|
| `assemble` | Shows the bytes for new instructions without applying them. | **`address`**, **`instruction`**, `path` |
| `patch_ideas` | Suggests the patches that fit one instruction. | **`address`**, `path` |
| `patch` ✎ | Replaces instructions or bytes. | **`address`**, `bytes`, `instruction`, `kind`, `path` |
| `patch_callers` ✎ | Removes every call to one function. It can list them first. | **`address`**, `dry_run`, `path` |
| `list_patches` | Lists the changes not yet saved. | `path` |
| `undo` ✎ | Takes back the latest patches. | `count`, `path` |
| `rename_function` ✎ | Gives a function a readable name for this session. | **`address`**, **`name`**, `path` |
| `rename_variable` ✎ | Names a parameter or local variable in the decompiled code, and gives it a type for its declaration. | **`address`**, **`name`**, **`variable`**, `path`, `type` |
| `save` ✎ | Writes the patched library to a new file. | `output`, `path` |

## Comparing and exporting

| Tool | What it does | Arguments |
|---|---|---|
| `diff_builds` | What changed between two versions of a library or bundle. | **`new`**, **`old`**, `detail_limit`, `filter`, `limit`, `offset` |
| `export_code` ✎ | Decompiles many functions into one file. | `address`, `depth`, `engine`, `filter`, `format`, `id`, `limit`, `offset`, `output`, `path`, `scope`, `source_map` |
| `search_code` | Searches every function for a text in the decompiled code, an instruction, a constant or calls to an import. | **`kind`**, **`text`**, `engine`, `limit`, `offset`, `path`, `scope` |

## Android packages

These work on APKs and split bundles.

| Tool | What it does | Arguments |
|---|---|---|
| `apk_info` | Name, version, permissions, libraries, code files and signature. | `libraries`, `path` |
| `apk_list` | The libraries, code files and bundles inside. | `kind`, `limit`, `offset`, `path` |
| `apk_extract` ✎ | Takes one library or code file out so that it can be analyzed. | `abi`, `entry`, `out`, `path` |
| `apk_rebuild` ✎ | Writes a copy of an app with new files, the `dex_patch` changes and manifest switches. You have to sign the copy. | `entry`, `files`, `manifest`, `out`, `path`, `source` |
| `apk_components` | The app's activities, services, receivers and providers, and who can reach them. | `exported_only`, `filter`, `kind`, `limit`, `path` |
| `apk_resources` | The app's resources, such as its text. | `filter`, `id`, `limit`, `path`, `type` |
| `apk_icon` | The app's icon. | `path` |
| `apk_native_links` | Matches Java `native` methods to the library functions behind them. | `filter`, `limit`, `missing_only`, `path` |
| `apk_batch` | A one-line summary of every package in a folder. | **`directory`**, `filter`, `limit`, `recursive` |

## Java and Kotlin code

These work on the DEX files of a package, or on one `.dex` file.

| Tool | What it does | Arguments |
|---|---|---|
| `dex_classes` | Lists classes, or the fields and methods of one class. | `class`, `filter`, `limit`, `offset`, `path` |
| `dex_strings` | The text constants in the code. | `filter`, `limit`, `offset`, `path` |
| `dex_disasm` | The bytecode of one method. | **`class`**, **`method`**, `limit`, `offset`, `path`, `signature` |
| `dex_xrefs` | Where a string, method, field or class is used. | **`kind`**, **`target`**, `exact`, `limit`, `offset`, `path` |
| `dex_patch` ✎ | Changes a method's return, a constant or condition, its body, adds a call, or adds a method, field or class; can show the effect first. | **`kind`**, **`path`**, `at`, `class`, `dex`, `dry_run`, `method`, `position`, `signature`, `smali`, `target`, `value` |
| `dex_patches` | Lists those changes. | `path` |
| `dex_undo` ✎ | Takes back the latest of them. | `count`, `path` |

## Hermes bundles

The compiled JavaScript of React Native apps. Changes stay in memory until `hbc_save`.

| Tool | What it does | Arguments |
|---|---|---|
| `hbc_info` | Version and size of the bundle. | `path` |
| `hbc_functions` | Lists its functions. | `filter`, `limit`, `offset`, `path` |
| `hbc_strings` | Lists its strings. | `filter`, `limit`, `offset`, `path` |
| `hbc_disasm` | The bytecode of one function. | **`id`**, `hasm`, `line_limit`, `line_offset`, `path` |
| `hbc_decompile` | JavaScript for one function. | **`id`**, `line_limit`, `line_offset`, `path` |
| `hbc_string_xrefs` | Which functions use a string. | **`id`**, `path` |
| `hbc_function_calls` | Which functions create a function, and which it creates. | **`id`**, `path` |
| `hbc_patch_string` ✎ | Changes a string. It can show the effect first. | **`id`**, **`text`**, `dry_run`, `path` |
| `hbc_patch_function` ✎ | Replaces the body of one function. | **`hasm`**, **`id`**, `path` |
| `hbc_save` ✎ | Writes the changed bundle to a new file. | `output`, `path` |

## Sessions and server

| Tool | What it does | Arguments |
|---|---|---|
| `server_status` | What the server is busy with. | none |
| `open_workspace` ✎ | Starts a separate set of changes, so two tasks do not mix. | none |
| `close_workspace` ✎ | Ends one and discards its unsaved changes. | none |
| `close_file` ✎ | Forgets a file and discards its unsaved changes. | `path` |
