# Roadmap

The one plan for ELFTrace: known limits, the plan, the open items ranked from
highest to lowest priority (correctness and safety first, then value for
effort), then the completed items. The numbers are stable IDs used by code comments and
`CHANGELOG.md` ("idea 24"); they are not ranks. Each item names the code it
touches.

hermes-decomp is pinned to the `maintained` branch of our own fork,
`FlyPhantomFly/hermes-decomp`. The original has not merged fixes since
October 2026 (SymbioticSec/hermes-decomp#36 is still open).

## Known limits

- **Flattened code.** Dispatch through a table and computed branches are not
  followed, and a next step that depends on data, or that may have been chosen
  elsewhere in the function, is left as it is. Protectors that nest several
  dispatchers in one function are mostly left unresolved. A function whose
  compare tree is entered at several points can be recovered but scores too low
  to be listed or patched. The comparison before a patch does not enter called
  functions and runs the whole function with a few sets of arguments, so it is
  evidence, not a proof. A scan emulates candidates up to a fixed budget and
  counts the rest as not confirmed.
- **Fake branches.** Only a test of constants and of data that nothing in the
  library writes is folded. A write by another library through an address it was
  never handed is not seen. If one piece of code cannot be read through, nothing
  in that library is folded. Code that picks a value by condition codes instead
  of branching (some optimized 32-bit ARM) and branches inside a Thumb `it`
  block are left. The comparison before a patch does not enter called functions.
  Scanning takes time: about 16 seconds for a 3 MB library on a recent phone.
- **No section headers.** A library whose section headers are removed loads
  without its exported names.
- **In-process Hermes.** An embedder without the helper or `elftrace-mcp` runs
  hermes-decomp on a thread, which a cancel abandons but cannot stop.
- **Hermes bytecode 100.** No released compiler writes it. It is read as the
  Hermes build `64d47e223980` writes it; later builds changed an instruction
  and the builtin list under the same number, and such a bundle can read wrong
  (item 114).
- **Editing Hermes instructions.** An edit is checked for what can be written:
  sizes, jumps, tables, and that registers, strings, functions and other things
  it names exist. Whether the instructions make sense is not checked, such as an
  environment slot or a register read before it is written. A new `switch`
  cannot be written, and no new text can be added to the bundle by an
  instruction.
- **Very large Hermes functions.** `export_code` writes a function over 512 KB
  as HASM: hermes-decomp needs many minutes for one.
- **Hermes code that still reads wrong.** Small programs compiled with the
  official compilers and run again after decompiling show these left: `for..in`
  loops, object rest patterns (`{a, ...rest}`), variables a nested function
  shares with its parent in bytecode 96 and older, `i++` used as a value inside
  a nested function, generators and `class B extends A` calls in 98 and 99.
  The HASM of a function is exact; compare with it before relying on a detail.
- **Signatures.** They fit the compiler and options of the reference: the same
  OpenSSL release built by someone else matches in part or not at all. Only
  arm64 has whole-body signatures; the other architectures compare the first
  24 bytes, and no library for them ships.
- **In-process Ghidra.** Without the helper file (desktop builds,
  `ELFTRACE_DECOMP_INPROCESS=1`), a decompile notices a cancel or its
  timeout only after it returns, and a crash in it still takes the process
  down.
- **Session cache.** Per client session, up to 8 parsed files stay cached;
  files with unsaved edits (or a running request) are kept beyond that, but
  past 16 entries the oldest is dropped even if edited. Up to 32 client
  sessions stay warm (128 hard cap, dropping the oldest even if edited); idle
  sessions are evicted when a new one initializes.
- **Canceling a plugin.** A cancel stops a byte search, `get_xrefs` and
  `callers` at once, but `find_strings`, `find_jni_methods` and `entropy_of`
  finish the pass over the file they are in.
- **Host tests.** CI installs `gcc-aarch64-linux-gnu`. Without it (as on the
  development machine), `tools/host_test.sh` provides NDK-clang shims.
- **Rebuild App.** It is offered while the app knows the package a file came
  from: open the library from its package, not from Recent Files.
- **Update notifications.** Android decides when the background check runs.
  With **Daily** it is asked for every 6 hours; in battery saving, or for an app
  that is rarely opened, Android runs it later, so a notification can still come
  a day or more after a release.
- **Variable types.** A type the user gives a variable is written into its
  declaration only. Neither decompiler takes it as input (the Ghidra library is
  a committed build without an entry point for it), so the casts in the body
  stay as they were (item 86).
- **Bytecode edits.** Only three kinds, all the size of the code they replace:
  an object method can return only `null`, a new constant must fit its
  instruction, and a new string must already be in the DEX.
  They belong to one version of the code: after an update of the app they are
  kept, but not used (item 79).
- **Code search.** A text search decompiles every function, which takes minutes
  on a large library even with the in-house decompiler; it lists at most 20
  places a function and 2000 in all. Hermes bundles are not searched.
- **Data references.** Only calls and jumps are indexed: who uses a string
  or a global is still found by a pass over the code, each time (item 83).
- **Deobfuscation scan.** It goes by patterns, so what it reports are leads. It
  reads at most 1.5 million instructions and says when there was more
  (items 96 and 110).
- **Clone functions.** At most 40000 functions are compared.
- **APK rebuild over MCP.** `apk_rebuild` replaces members but adds none of the
  client's own, and leaves the copy unsigned: the user signs it in the app.
- **Languages.** Hindi and Russian cover short labels (`ui/theme/Translations.kt`);
  explanations and messages are in English, and no native speaker has checked
  the wording.
- **HTTP transport.** Every response closes the connection (no keep-alive),
  and compressed request bodies are refused (`415`) rather than decoded
  (item 92).

## The plan

4.6.0 shipped a way through flattened control flow where one dispatcher loop
hides it (96, first part). Next:

- **Protected code.** Flattened and bogus control flow hide the logic from both
  decompilers, and emulation can bring it back. Fake branches are folded (109).
  Table dispatch is left (96), then 110.
- **Changing apps is still the best way to grow.** A real DEX writer (79) and a
  manifest editor (80).
- **Dart no longer needs Blutter.** Newer tools read a Flutter app's code
  without compiling a Dart runtime for each version (81, which waits).
- **Installing is changing.** Developer verification goes global in 2027 (90,
  which waits).

The ELF side is otherwise mature: what is left there is better names and types
(85, 86). The app's layout and look were renewed in 4.4.0; 103, 105 and 106
hold what is left of that.

| Release | Items | Theme |
|---|---|---|
| 4.7 | 108, 109, 103, the trial of 79 | Updates, protected code, comfort |
| 4.8 | 85, 106, 110, second step of 79 | Names and data |
| 5.0 | Rest of 79, 105 | DEX surgery |
| Later | 90 and 81, which wait, and the rest by demand | |

**Size** is about scope: **S** touches one area, **M** crosses the engine, MCP
and the app, **L** needs several releases or a new subsystem. **Checked** says
how we know: *measured* (run on our own build), *read* (from our code) or
*reported* (by someone else, not tried here).

Rules for every item:

- Measure the problem on a real file before building, and again after.
- New parsers are bounded, can be canceled, and get a fuzz target.
- A new dependency needs a permissive license and a check of what it adds to
  the APK. Large third-party engines run in a helper process.
- A change to the app, its guide page, its tests and the phone check go together.
- The desktop server gets what the engine gives it, and nothing extra.

## Open, highest priority first

Every open item, in order. The details follow in the same order.

| Item | What | Priority | Size | Next step |
|---|---|---|---|---|
| 96 | See through flattened control flow | High | M | Table dispatch, several entry points and nested outer loops shipped; optimized hoisted choices and nested inner loops left |
| 90 | Installing under developer verification | High | M | Waiting (owner, 2026-12-30) |
| 79 | DEX surgery: edits of any size | High | L | Trial: write a DEX back unchanged |
| 81 | The Dart code of Flutter apps | High | L | Waiting (owner, 2026-12-30) |
| 110 | Run constructors, read what they decrypt | Medium | M | Emulate `.init_array` |
| 103 | Readable and usable for everyone | Medium | S | A TalkBack walk-through |
| 106 | The new look: small touches | Medium | S | The chosen logo on the About page |
| 105 | Decompiled code follows the other views | Medium | M | Ghidra's markup output |
| 85 | Names from debug data | Medium | M | `.gnu_debugdata` |
| 86 | Structures in decompiled code | Medium | L | Define structures |
| 82 | Readable names for shrunk Java code | Medium | M | Load `mapping.txt` |
| 80 | Edit manifests, resources and files | Medium | L | Any manifest element or attribute |
| 88 | One search for everything | Medium | M | One engine search over every layer |
| 83 | Index who uses data | Medium | M | Measure the memory it needs |
| 84 | Compare two versions of an app | Medium | L | Manifest and signer differences |
| 112 | Names shared by the app and AI clients | Medium | M | One store by content hash |
| 94 | Java for one method | Medium | M | Trial of dexdec |
| 95 | Unity names without a computer | Medium | M | Metadata versions 29 and 31 |
| 87 | Patches that do not fit | Medium | M | Find free space |
| 89 | Plugins for packages and bundles | Medium | M | A package context for scripts |
| 91 | Ready for Android 17 | Medium | S | Ask for LAN access at API 37 |
| 114 | Hermes bytecode 100 | Low | S | Check the tables when a compiler release builds it |
| 97 | .NET MAUI apps | Low | S | List the assemblies |
| 98 | DEX version 041 | Low | S | Detect it and warn |
| 99 | Split the largest files | Low | M | As other items touch them |
| 92 | HTTP keep-alive and compressed requests | Low | S | Measure the gain |
| 111 | Hermes bundle checks | Low | S | Direct `eval` and the footer hash |
| 113 | Small package checks | Low | S | DEX files hidden in assets |
| 49 | macOS builds that do not depend on luck | Low | S | A runner that is there when needed |

### High

#### 96. See through flattened control flow (M left)

Some protectors turn a function into one big loop: a dispatcher reads a state
variable and jumps to one block after another, so both decompilers show a state
machine instead of the logic. Others replace jumps with computed ones.

**Shipped in 4.6.0:** the engine (`src/cff/`), the tools `cff_scan`,
`cff_recover` and `cff_deflatten`, and the **Flattening** tab of
**Deobfuscation**, on AArch64, ARM, Thumb, x86-64 and i386. The method follows
[ghidra-deobfuscation-lab](https://github.com/XiaoTong6666/ghidra-deobfuscation-lab)
(MIT), rewritten in Rust so that it needs no Ghidra, Java or Python. Its notice
is in `src/cff/mod.rs`.

- **Find** dispatchers by shape, then confirm the few that compare constants by a
  short emulation. Read-only.
- **Recover** each block's successors by emulating it, both outcomes of each
  condition. What depends on data is reported, never guessed.
- **Patch**, after the user confirms, only proven edges, and only when the
  patched copy does what the original does in the emulator.

**Measured (2026-12-30):** our samples (`tests/fixtures_src/flatten.c`) recover
the edges of the source at `-O0` on every architecture; at `-O2` some ways stay
unresolved and are said so. Two public functions flattened by O-LLVM (ARM and
x86-64) recover all 16 blocks, and the patched copies behave like the
unobfuscated builds on 8 inputs. On twelve AArch64 libraries flattened by others
(not committed), 1,445 of 1,629 flattened functions get 12,341 patches. Each
patched function was emulated beside its original on 16 inputs, 23,120 runs:
what it returns, writes and calls is the same, except that three runs which
crash in both differ in a register that is overwritten two instructions later.
180 runs that reached the instruction limit are not compared, and many runs stop
early, where a real pointer is needed, so this is a limited check. A scan of
eight ordinary libraries with 48,000 functions, our 20 MB engine among them,
lists nothing. On the phone the three tools answer for all 20 functions of our
samples exactly as the desktop build does, the patched functions emulate like
the originals, undo restores them, and the tab's find, apply and take back work.
The twelve libraries also plan the same there, function for function.

**Left:**

1. Nested dispatchers: the inner dispatcher of a case block is found
   (`shape::find_all`) but only the outer loop's ways out are recovered and
   patched. Compare trees entered at several points are now scored by the code
   they cover, listed, and patched.
2. **Shipped (Unreleased):** table dispatch through pointers or relative
   offsets and indirect branches, on all five architectures. The tables are
   read from the loaded image (relocations applied) and every target must land
   on an instruction of the function.
3. **Shipped (Unreleased):** recovered successors appear as comments in
   **Disasm**, in the app and over MCP, cached per function and file revision.
4. Fewer unresolved ways in optimized code, where the compiler moves the choice
   of the next state above the dispatcher. The compare cases still stay
   unresolved when two contexts lead to different blocks.
5. Try more protectors than O-LLVM; we have no sample of another one. The new
   fixtures cover table dispatch, nested dispatchers and a compare tree entered
   at several points, written from public descriptions rather than captured
   from another packer.
6. **Shipped (Unreleased):** a direct call to a function of the same library is
   looked into for `x8` (AArch64) and `rax` (x86-64); it no longer counts as
   reading the register unless its code does. Unknown and external calls stay
   conservative.

- **Touch:** `src/cff/`, `src/disasm.rs`, `ui/screens/FlatteningTab.kt`.

#### 90. Installing under developer verification (M, before 2027)

**Waiting** (owner, 2026-12-30): not started, since we do not want to begin what
we cannot finish.

Google now requires Android apps to come from a registered developer.
[Enforcement began on 2026-09-30](https://developer.android.com/developer-verification)
for participating stores in Brazil, Indonesia, Singapore and Thailand and goes
global in 2027. An unregistered app can still be installed with ADB, or after the
user turns on a setting that
[takes 24 hours the first time](https://support.google.com/android/answer/17588095).

**Rebuilt apps** are signed with a key made on the phone, so they should count
as unregistered. **ELFTrace itself** will probably stay unregistered and keep to
GitHub releases or a FOSS repository (owner, 2026-12-28), so in-app updates
(item 71) are affected too.

1. Read [`EXTRA_DEVELOPER_VERIFICATION_FAILURE_REASON`](https://developer.android.com/reference/android/content/pm/PackageInstaller)
   (API 36.1) and say what really happened. Today a blocked install would be
   reported as "The installation was canceled".
2. Explain the setting and the wait before the rebuild, not after, and offer the
   saved APK with the `adb install` command.
3. Never offer to uninstall the original before the user knows that the copy can
   be installed.
4. Explain the same setting to ELFTrace's own users in the guide and on the
   update screen. If a FOSS repository is chosen, check first how its signing
   key fits the in-app updates, which accept only the key of the installed app.

- **Checked:** Google's pages, and our messages read. No blocked install tried.
- **Touch:** `core/PackageInstall.kt`, `core/AndroidUpdateSteps.kt`,
  `viewmodel/UpdateInstaller.kt`, `viewmodel/ApkRebuilder.kt`,
  `ui/screens/RebuildSheet.kt`, the guide.

#### 79. DEX surgery: edits of any size (L)

Today an edit must fit the space of the code it replaces, and a new string must
already be in the file. Going further means moving things, so the DEX has to be
written again. There is no shortcut by appending: Android's verifier
[refuses a file whose map lists a section type twice](https://android.googlesource.com/platform/art/+/refs/heads/master/libdexfile/dex/dex_file_verifier.cc),
and a new string renumbers every use of the ones sorted after it.

A writer for this already exists: [DexFile](https://github.com/vova7878/DexFile),
the MIT-licensed Java library behind the owner's own
[dexfile-cli](https://github.com/FlyPhantomFly/dexfile-cli), with its Smali
assembler. It writes every DEX version, replaces method bodies and splits files
that are too large. Using it in the app could save the hardest step, so try it
before writing anything.

Steps, each useful alone:

1. **Trial: write a DEX back unchanged on the phone,** with the same classes,
   code, annotations and debug information. DexFile asks for Java 17, so check
   that it runs on our oldest Android (7.0, API 24), its memory for a large DEX,
   and what it adds to the APK.
2. **Strings and constants of any value,** widening the instruction if needed.
3. **Replace a method body** from smali text, with an editor in the app like the
   one for HASM.
4. **Insert a call** at the start or the returns of a method, for logging.
5. **Add methods, fields and classes,** and split into another DEX when the
   65,536 limit is reached.

| What to build on | For | Against |
|---|---|---|
| **DexFile 1.8 in the app** (try first) | MIT, maintained, reads and writes versions 007 to 041, comes with Smali; already used and tested in dexfile-cli | Java: the phone's MCP server would have to call into the app for it, and the desktop server would go without |
| **Our own writer in Rust** (if the trial fails) | `src/dex.rs` already reads the format; works in the app and over MCP | Most work |
| [dexlib-oxide](https://github.com/Morrowhalo/dexlib-oxide) | Rust, Apache-2.0, has a writer and a smali assembler | Three commits, none since May 2026: a reference only |
| [dexlib2](https://github.com/google/smali) in the app | Long proven, permissive license | Java as well; [out-of-memory reports on phones](https://github.com/ReVanced/revanced-patcher/issues/253) |
| `smali` and `pulse-dex` crates | Rust, active | GPL-3.0: cannot be linked |

- **Checked:** documentation and licenses read; no option was run on a phone.
- **Done when (step 1):** every DEX of at least 100 real packages survives the
  round trip, agrees with `dexdump` and passes ART's verifier on the phone
  (`dalvikvm`), and memory for a large DEX is measured.
- **Touch:** `src/dex.rs`, `src/dex_patch.rs`, `src/dex_query.rs`,
  `src/jni_bridge.rs`, `core/PackageEngine.kt`, `ui/screens/PackageEdits.kt`,
  `viewmodel/PackageBrowser.kt`, `viewmodel/ApkRebuilder.kt`.

#### 81. Flutter apps: read the Dart code (L, in stages)

**Waiting** (owner, 2026-12-30): not started. Past step 1 it rests on a trial
whose targets we cannot promise to meet. Blutter cannot run in the app: it
compiles Dart from source for each version.

A Flutter app keeps its logic in `libapp.so`. ELFTrace opens a current example
and finds 15,671 functions, none with a real name. The bundled Flutter plugin
finds nothing in it, because newer Dart renamed the symbols it looks for. Dart
also keeps strings in an object pool (`x27` on arm64), so string references are
missed.

**Blutter is the wrong base.** It compiles a Dart runtime for each Dart version,
which cannot happen on a phone, and support for the newest ones is in
[open pull requests and issues](https://github.com/worawit/blutter/issues/236).
Newer projects read the snapshot directly:

| Project | Language, license | Notes (reported by the projects) |
|---|---|---|
| [dae](https://github.com/ejfkdev/dae) | Rust, MIT | Dart 3.0 to 3.14, older ones in part; a library as well as a program; also decompiles; one author, four months old |
| [AOTopsy](https://github.com/BroNils/aotopsy) | Go, BSD-3-Clause | Dart 2.10 to 3.13; published accuracy tests, good to compare against |
| [r2flutter](https://github.com/radareorg/r2flutter) | C, MIT | A radare2 plugin: version profiles for Dart 2.10 to 3.14, the object pool, obfuscation maps; a reference for our own reader |

1. **Say what it is (S).** Recognize old and new symbol names, fix the
   plugin, and show the snapshot hash and features in `elf_info` and the app.
2. **Trial (S).** Run both on five Flutter apps of different ages. Go on only if
   function names agree at 95% or better, damaged files give errors instead of
   crashes, a 25 MB `libapp.so` stays within a mid-range phone's memory, and the
   APK grows by an acceptable amount.
3. **Names and strings:** classes, methods and strings in the function list,
   search, notes and MCP, from a helper process as with Hermes.
4. **References** through the object pool: which function uses which string.
5. **Dart-like code,** only after step 4 has proved itself.

The lasting cost is a new profile whenever Dart changes its format. Add a
nightly check like `tools/check_hermes_version.py`, and show an unknown version
as unknown instead of guessing. If the trial fails, keep step 1 and stop.

- **Checked:** the library measured; the two projects not run.
- **Touch:** `src/flutter.rs` (new), `src/fingerprints.rs`, `src/elf_parser.rs`,
  `src/disasm.rs`, `src/decompiler/`, `src/mcp.rs`, `src/jni_bridge.rs`,
  `app/src/main/assets/plugins/07-builtin-flutter-rn.json`,
  `ui/screens/HomeScreen.kt`, `viewmodel/ELFTraceViewModel.kt`, `tools/`.

### Medium

#### 110. Run constructors and read what they decrypt (M)

Obfuscated libraries often decrypt their strings and fill their tables in
`.init_array`, before any function runs. The emulator does not run those
constructors, so the listing, the strings and emulated functions see ciphertext.
Run them under the emulator with a step limit, and list what changed in the
data: strings and pointer tables. Show that as a view over the file; never write
it into the file unasked.

- **Checked:** read.
- **Touch:** `src/emulator.rs`, `src/elf_parser.rs`, `src/deobf.rs`,
  `src/mcp.rs`, `src/jni_bridge.rs`, `ui/screens/DeobfToolkit.kt`.

#### 103. Readable and usable for everyone: what is left (S)

Contrast, text sizes, headings and translated descriptions came with 4.4.0. Open:

1. Go through one whole task with TalkBack: open a file, find a function, patch
   it, save it. Give long presses a named action where one is missing.
2. Measure the real touch areas on the phone and widen those that are too small.
   Android advises 48 dp; some icon buttons are smaller.
3. A compact density for those who want the row heights of 4.3.0. Text size at
   90% comes close.

- **Touch:** `ui/theme/`, `ui/screens/`, `ui/components/`.

#### 106. The new look: small touches (S)

The logos, the start screen and the Phantom theme came with 4.4.0. Open: the
chosen logo on the About page, and the same hand in empty lists and in the wait
for a long decompile. The code itself stays calm, and nothing may add a wait or
a tap.

- **Touch:** `ui/components/`, `ui/screens/`; `tools/make_logos.py` draws the
  pictures.

#### 105. The decompiled code follows the other views (M)

Since 4.4.0 Disasm, Flowchart and Hex keep to the same place, and two views fit on
one screen. **Decompile** does not follow them: the Ghidra adapter
(`tools/ghidra-decompiler/adapter.cc`) prints plain text. Addresses for each line
need Ghidra's markup output, a rebuilt helper library, and a way to keep them
through our own clean-up of the text. Then tapping a decompiled line can mark its
instructions, and the other way round.

- **Checked:** read.
- **Touch:** `src/ghidra.rs`, `src/decompiler/codegen.rs`,
  `ui/screens/DecompileScreen.kt`, `ui/screens/DisasmScreen.kt`.

#### 85. Names from debug data (M)

ELFTrace reads the symbol tables and `.eh_frame`, and ignores other debug data.

1. **`.gnu_debugdata`,** a small compressed symbol table inside a library. In 28
   system libraries it held 18,101 names beyond the 12,689 exported ones. In app
   libraries it may hold only unwind data, as in the one we found. Needs an XZ
   decoder in Rust with a limit on the unpacked size.
2. **A separate symbol file:** the unstripped `.so` or `native-debug-symbols.zip`
   of the user's own app, matched by build ID.
3. **DWARF** through `gimli` (Apache or MIT): source lines in listings and crash
   reports (item 65), parameter names, and types for item 86.

Missing or broken debug data never stops a file from opening.

- **Checked:** measured.
- **Done when:** names from each source show in the function list and over MCP
  with where they came from, sizes are capped, and the `elf` fuzz target covers
  the parsers.
- **Touch:** `Cargo.toml`, `src/elf_parser.rs`, `src/discovery.rs`,
  `src/crash.rs`, `src/decompiler/codegen.rs`, `src/decompiler/variables.rs`,
  `src/mcp.rs`, `fuzz/parsers.rs`, `ui/screens/HomeScreen.kt`,
  `viewmodel/ELFTraceViewModel.kt`.

#### 86. Structures in decompiled code (L)

Code reads `*(int64_t *)(a0 + 0x28)` where the source said `session->expires`,
even when the library carries full DWARF types. A type given by the user changes
only the declaration (Known limits). This is the largest remaining gap to the
desktop tools.

1. Define structures in the app and over MCP; keep, export and import them.
2. Use them in both decompilers. Ghidra's needs a new entry point in the adapter
   and a new build of its library.
3. Fill them from DWARF (85), `JNIEnv` and Unity's `il2cpp.h`, and suggest one
   from the offsets a function uses, for the user to confirm.

- **Checked:** measured on a small library with DWARF.
- **Reference:** [r2ghidra](https://github.com/radareorg/r2ghidra) takes only
  types it can read back. It is LGPL-3.0: read it, do not copy it.
- **Touch:** `src/decompiler/variables.rs`, `src/decompiler/codegen.rs`,
  `src/ghidra.rs`, `src/bin/elftrace_decomp.rs`, `tools/ghidra-decompiler/`,
  `src/jni_bridge.rs`, `src/mcp.rs`, `core/db/WorkspaceStore.kt`,
  `ui/screens/VariableDialog.kt`, `viewmodel/CodeNames.kt`,
  `viewmodel/NotesImport.kt`.

#### 82. Readable names for shrunk Java code (M)

Release APKs usually have their class and method names shortened to letters, and
a Java stack trace then names places ELFTrace cannot find: `read_crash` reads
only native frames.

1. Load the user's own R8 or ProGuard `mapping.txt`, including line ranges and
   inlined frames. Show the original name beside the short one in classes,
   methods, search and strings, and find either.
2. Let `read_crash` read Java and Kotlin frames and translate them through the
   mapping.
3. Without a mapping: read the names Kotlin leaves in `@Metadata`, and let the
   user rename and annotate classes and methods, as native functions can be.

A damaged mapping is refused with a message and never breaks the package. Follow
R8's own retrace documentation, and compare with its `retrace` in the tests.

- **Checked:** read.
- **Touch:** `src/mapping.rs` (new), `src/dex_query.rs`, `src/dex.rs`,
  `src/crash.rs`, `src/mcp.rs`, `src/jni_bridge.rs`, `core/PackageEngine.kt`,
  `core/db/WorkspaceStore.kt`, `viewmodel/PackageBrowser.kt`,
  `viewmodel/CrashReader.kt`, `ui/screens/PackageScreen.kt`,
  `ui/screens/CrashReportSheet.kt`.

#### 80. Edit manifests, resources and files before a rebuild (L)

Rebuild App has four manifest switches and can add one `xml` resource (item 67).
Any other change still needs a computer.

1. **Manifest:** set or remove any element or attribute, such as permissions,
   intent filters, `<queries>`, meta-data and SDK versions.
2. **Files:** add, replace or remove any member of the APK.
3. **Resource values:** strings, booleans, numbers and references in
   `resources.arsc`, then styles and arrays, then other binary XML files.

Resource ids and references stay consistent across splits, and the complete
difference is shown before Rebuild is enabled.
[ARSCLib](https://github.com/REAndroid/ARSCLib) (Apache-2.0, Java) is a reference
for how resources behave, not a dependency.

- **Checked:** read.
- **Done when:** `aapt2` reads the output and the rebuilt apps install and run on
  the phone, as for item 67.
- **Touch:** `src/axml/edit.rs`, `src/manifest/edit.rs`, `src/resources.rs`,
  `src/apk.rs`, `core/ApkBuilder.kt`, `core/ApkRewriter.kt`,
  `viewmodel/ApkRebuilder.kt`, `ui/screens/RebuildSheet.kt`.

#### 88. One search for everything (M)

Each layer has its own filter: functions, native strings, classes, DEX strings,
resources, components and Hermes strings. One question ("where is this URL?")
means asking many times, and native code search leaves Hermes out.

1. An engine search over all of these and the member names, grouped by layer, in
   pages, stopping at once when canceled. It does not decompile anything unless
   asked. Offer it as an MCP tool.
2. One search box in the app, reached from every screen and with Ctrl+K. It also
   takes an address, and the names of tools and settings, so that typing "clone"
   finds Clone functions. It belongs on the **Tools** tab.
3. Each hit opens in its own view, and back returns to the results.

- **Checked:** read.
- **Touch:** `src/code_export/search.rs`, `src/dex_query.rs`, `src/hermes.rs`,
  `src/package_report.rs`, `src/mcp.rs`, `src/jni_bridge.rs`,
  `ui/screens/SearchScreen.kt`, `viewmodel/CodeSearch.kt`,
  `viewmodel/PackageBrowser.kt`, `viewmodel/KeyCommands.kt`.

#### 83. Index who uses data (M)

Calls are indexed once (item 68), but "who uses this string or global" still
reads all the code each time (Known limits).

1. Measure memory on a 100 MB library first; stop if it does not fit a phone.
2. Record addresses as they are formed: `adrp` with `add` or `ldr` and literal
   loads on arm64, PC-relative loads on ARM and Thumb, RIP-relative and
   immediate operands on x86, and pointer slots in data (now also packed ones).
3. Keep it beside the branch index, by image content and patch revision, and let
   `xrefs`, the listings, the flowchart and plugins use it.

- **Checked:** read.
- **Done when:** it agrees with today's scan on the four architectures, and the
  Known limits entry is gone.
- **Touch:** `src/xref_index.rs`, `src/xref.rs`, `src/elf_parser.rs`,
  `src/discovery.rs`, `src/analysis.rs`, `src/plugins.rs`, `src/jni_bridge.rs`,
  `viewmodel/ELFTraceViewModel.kt`.

#### 84. Compare two versions of an app (L)

`diff_builds` compares two libraries or two Hermes bundles, not two apps.

1. Version, signing certificates, permissions, components with their `exported`
   state, SDK levels and network settings.
2. Classes, methods and strings added, removed or changed (code by hash, renamed
   ones by shape); resources by name and value.
3. Changed libraries through the existing function comparison, and all other
   members by size and hash.

A summary by area leads to the details, in a screen like Compare Builds and in an
MCP tool. [diffuse](https://github.com/JakeWharton/diffuse) shows the categories
worth covering.

- **Checked:** read.
- **Touch:** `src/diff/` (a new package module), `src/apk.rs`, `src/dex.rs`,
  `src/resources.rs`, `src/signing.rs`, `src/package_report.rs`, `src/mcp.rs`,
  `src/jni_bridge.rs`, `core/PackageEngine.kt`, `core/models/BuildDiffModels.kt`,
  `ui/screens/BuildDiffSheet.kt`, `viewmodel/PackageBrowser.kt`.

#### 112. Names shared by the app and AI clients (M)

A function an AI client renames keeps the name for its session only and never
reaches the app, and the names given in the app never reach a client. Keep one
store by the file's content, so that a person and an assistant can work on the
same library.

- **Checked:** read.
- **Touch:** `src/mcp.rs`, `core/McpServer.kt`, `core/db/WorkspaceStore.kt`.

#### 94. Java for one method (M, reopened by the owner on 2026-12-28)

A Java decompiler was left out because jadx does it well. What changed: people
can now edit bytecode here, jadx is a desktop program, and
[dexdec](https://github.com/asLody/dexdec) is a Rust library under Apache-2.0
that writes Java or Kotlin.

1. Trial: 1,000 random methods against jadx, with memory, time and what it adds
   to the APK. Its workspace is about 228,000 lines of Rust, so size may decide.
   If it fails, stop.
2. A read-only Java view beside the bytecode and one MCP tool, from a helper
   process. Nothing for whole apps.

- **Checked:** its manifest and layout read; not run.
- **Touch:** `src/dex_query.rs`, `src/mcp.rs`, `src/jni_bridge.rs`,
  `core/PackageEngine.kt`, `ui/screens/PackageScreen.kt`.

#### 95. Unity names without a computer (M, reopened by the owner on 2026-12-28)

`load_il2cpp_script` needs a file made by Il2CppDumper on a computer. Reading the
metadata here was left out because its layout changes with Unity. In practice
[six versions are reported to cover shipping games](https://github.com/zboralski/disunity)
(24, 27, 29, 31, 39 and 106), and an MIT-licensed
[Rust implementation](https://github.com/blender1337/il2cpp-dumper-rs), a month
old, can be compared against, as can
[r2unity](https://github.com/radareorg/r2unity) (MIT, versions 24.1 to 39,
also method pointers and P/Invoke).

1. Read `global-metadata.dat` with `libil2cpp.so` for versions 29 and 31 and name
   the methods.
2. Say which version a file has when it is not supported, or that it looks
   encrypted, and keep `script.json` for the rest.
3. Add versions by demand.

- **Checked:** reported.
- **Done when:** names agree with Il2CppDumper on games of both versions, and
  the parser has a fuzz target.
- **Touch:** `src/il2cpp.rs`, `src/mcp.rs`, `src/jni_bridge.rs`,
  `viewmodel/ELFTraceViewModel.kt`, `fuzz/parsers.rs`.

#### 87. Patches that do not fit (M)

A patch is written over the code it replaces. Longer code overwrites the
instructions after it.

1. Find free space in executable sections: padding between functions and at the
   end of a section. If there is none, add an executable segment.
2. Write the code there and jump to it and back, on arm64, ARM, Thumb and x86.
   Move the replaced instructions correctly when they use the PC.
3. Show the place and the whole detour before it is applied; undo restores all.

- **Checked:** read.
- **Done when:** patched fixtures give the expected result in the emulator and
  load on the phone.
- **Touch:** `src/patcher.rs`, `src/assembler/`, `src/elf_parser.rs`,
  `src/jni_bridge.rs`, `ui/screens/AssembleDialog.kt`,
  `ui/screens/DisasmScreen.kt`, `viewmodel/InstructionEditor.kt`,
  `docs/PATCHING_AND_EMULATION.md`.

#### 89. Plugins for packages and bundles (M)

Plugins see only a library. Packages and Hermes bundles have built-in checks and
nothing a user can add to.

1. A package context for scripts: `classes`, `methods`, `dex_strings`,
   `dex_uses`, components, resources, members, `hermes_strings` and
   `hermes_functions`, all bounded and cancelable.
2. Rule types for DEX strings, manifest facts, resources and Hermes strings.
3. Bundled plugins for hard-coded secrets, exported components and dangerous
   permissions. A finding opens its class, resource or function.

- **Checked:** read.
- **Touch:** `src/plugins.rs`, `src/mcp.rs`, `src/jni_bridge.rs`,
  `app/src/main/assets/plugins/`, `ui/screens/PluginsScreen.kt`,
  `viewmodel/ELFTraceViewModel.kt`, `docs/PLUGINS.md`.

#### 91. Ready for Android 17 (S)

1. **LAN access.** Once the app targets API 37, accepting connections from other
   devices [needs a new permission](https://developer.android.com/privacy-and-security/local-network-permission).
   Without it the MCP server's LAN switch would stop working. Ask when the
   switch is turned on. Nothing changes while we target 36.
2. **Memory.** Android 17 [limits memory per app](https://android-developers.googleblog.com/2026/06/Android-17.html).
   Try the largest DEX, Hermes and Ghidra jobs under it.
3. **Signatures.** [Scheme v3.2](https://source.android.google.cn/docs/security/features/apksigning/v3-2)
   adds a key made for quantum computers in a block of its own, which
   `src/signing.rs` does not know. Report the block first, then verify it (the
   `ml-dsa` crate is MIT or Apache-2.0).

- **Checked:** Google's pages, and our code read.
- **Touch:** `AndroidManifest.xml`, `core/McpServer.kt`,
  `ui/components/McpServerDialog.kt`, `src/signing.rs`.

### Low

The Android app comes first; the desktop server is kept working, not extended.

#### 114. Hermes bytecode 100 (S, when a compiler release builds it)

Version 100 is read as the development build `64d47e223980` of Hermes
(`static_h`) writes it; the expression programs compiled with that build run the
same after decompiling as those of version 99. No released compiler builds it,
and Hermes has since changed it without
[changing the number](https://github.com/facebook/hermes/blob/static_h/include/hermes/BCGen/HBC/BytecodeVersion.h).
When a release does, compare the tables with it
(`tools/check_hermes_version.py`), update our fork and prove it again. Raise the
priority as soon as React Native ships it.

- **Checked:** measured: bundles of that build open, disassemble and decompile.
- **Touch:** `FlyPhantomFly/hermes-decomp` (`maintained`), the `rev` in
  `elftrace-core/Cargo.toml`.

#### 97. .NET MAUI apps (S)

List and extract the assemblies packed in `libassembly-store.so`
([mauidll](https://github.com/BishopFox/mauidll) documents the format). No C#
decompiler. **Checked:** reported.

#### 98. DEX version 041 (S)

One such file can hold several DEX images. We would read only the first and not
say so. Android calls it
[experimental](https://source.android.google.cn/docs/core/runtime/dex-format), and
none of 233 DEX files checked use it. Detect it and warn; no more for now.
DexFile (79) reads and writes it, should that change.
**Touch:** `src/dex.rs`.

#### 99. Split the largest files (M)

`src/mcp.rs` has 7,800 lines, `ELFTraceViewModel.kt` 3,700 and `HomeScreen.kt`
2,327. Move a part out whenever an item above touches it, as 4.4.0 did with the
export sheet, the tools and the history. No separate rewrite.

#### 92. HTTP keep-alive and compressed requests (S)

Every response closes its connection, and a compressed request is refused with
`415` (Known limits). Add a loop per connection with an idle timeout, and unpack
gzip and deflate within the 16 MiB cap. Measure first whether any client gains
from it. **Touch:** `src/mcp.rs`, `tests/transport_session_tests.rs`,
`docs/DESKTOP.md`.

#### 111. Hermes bundle checks (S)

List the direct `eval` calls of a bundle, check the SHA-1 at the end of the file
when it is opened and say when it does not match, and say which Metro module a
function belongs to. [r2hermes](https://github.com/radareorg/r2hermes)
(BSD-3-Clause) does all three.

- **Checked:** read.
- **Touch:** `src/hermes.rs`, `src/mcp.rs`, `ui/screens/`.

#### 113. Small package checks (S)

List DEX files hidden under `assets/` or `res/raw/`, name calls through the
`JavaVM` table as well as `JNIEnv`, and write a Frida hook for a Java method
from its DEX page, as the app already does for native functions.

- **Checked:** read.
- **Touch:** `src/apk.rs`, `src/package_report.rs`, `src/jni_resolver.rs`,
  `ui/screens/PackageScreen.kt`.

#### 49. macOS builds that do not depend on luck

GitHub often has no free `macos-15` runner and cancels the job before it starts,
so `macos.yml` is apart from `build.yml` and a release can go out without the
macOS archive: 4.1.0 and 4.5.0 have none, and for 4.5.0 no runner took the job.
Find a runner that is there when needed (another image, a self-hosted Mac),
make the archive part of the release again, and list it in `SHA256SUMS`.
**Touch:**
`.github/workflows/macos.yml`, `.github/workflows/build.yml`.

## Not planned

Considered and left out, so they are not proposed again without a new reason:

- **A whole-app Java decompiler.** jadx does this well. A view of one method is
  idea 94.
- **Bundling Blutter,** for the reasons in idea 81.
- **Taint analysis and vulnerability rule packs.** Component `concerns`,
  security scans and plugins cover the native side; a general scanner is a
  different product.
- **App bundles for the store (`.aab`).** They hold protobuf manifests and
  resources and are never installed on a device.
- **More charts of the whole library.** 4.3.0 added several. Better names and
  types (85, 86) improve all of them.
- **Running hooks or injecting Frida from the app.** Exporting a hook script is
  enough; attaching to other apps needs root and is another product.
- **An AI chat inside the app.** The MCP server already lets people use the
  assistant they choose, without ELFTrace holding their keys.
- **More translations** (was idea 93). Closed by the owner on 2026-12-27; the
  Hindi and Russian labels stay as they are.

## Done

### Unreleased

115. **Hermes edits that keep the function working.** Jumps, `switch` cases and
     `try` blocks follow their labels through added and removed lines; a number,
     register, string or jump that does not fit is refused; identical functions
     get their own copy; large functions keep their `try` blocks
     (`FlyPhantomFly/hermes-decomp`, `write/patch/`, `write/hasm/`).

119. **Assemble takes the ARM listings.** Lines the hand-written encoders do
     not know are matched against the disassembler (`src/assembler/search.rs`).

120. **Hermes edits that name nothing are refused.** Builtins, BigInts, regular
     expressions, shapes and literals are looked up in the bundle
     (`FlyPhantomFly/hermes-decomp`, `write/hasm/check.rs`).

116. **A help button beside Settings.** It opens the installed release's page
     about what is open (`core/AppLinks.kt`).

117. **Patches that stay inside their instruction.** Thumb `it` blocks keep their
     sizes and conditions, **True**, **False** and **Void** stop at the next
     function, and the AArch64 assembler takes the listing's negative post-index
     and more integer instructions.

118. **Screens that show the change.** **Patch String** reloads the open
     function, **Jump** on the **Hex** tab goes to the address, and **Undo**
     closes the instruction sheet.

### 4.7.0

108. **Hear about an update the same day.** **Daily** asks Android for a check
    every 6 hours instead of every 24, an update of the app replaces the old job
    by itself, and **Updates** says when the last check ran, or that none has.

109. **Fold bogus control flow.** `bcf_fold` and the **Fake branches** tab find
    branches that data nothing writes decides, and make each a jump or a `NOP`
    once a copy behaves the same in the emulator. No solver: each condition is
    evaluated by emulating one instruction at a time.

### 4.6.0

96. **Flattened code with a dispatcher loop, first part.** `cff_scan`,
    `cff_recover`, `cff_deflatten` and the **Flattening** tab find such functions,
    work out where each step goes by emulating it, and patch the direct jumps back
    in where the patched copy behaves like the original in the emulator
    (`src/cff/`). Libraries without section headers have their unwind data read
    too. What is left is under item 96.

### 4.5.0

107. **Hermes code that does what the bytecode does.** hermes-decomp is our own
    maintained fork, with the unmerged work of others and fixes for literals,
    shared code after branches, loops and `try`, and the order of reads and
    stores. `tests/hermes_paths_tests.rs` covers it here; the fork runs its
    programs through six compilers. What still reads wrong is under Known limits.
78. **Bytecode edits that last, for AI clients too.** `dex_patch`, `dex_patches`
    and `dex_undo` keep edits per session; `dex_disasm` shows them. `apk_rebuild`
    takes several files, those edits, the manifest switches and split bundles,
    and still cannot sign. The app keeps its edits in the workspace by package
    and by the SHA-256 of the DEX they were made to, lists the app in Recent
    Files, and puts them in the notes export and import. Rebuild App signs a
    package that has no valid signature even without other changes.

### 4.4.0

77. **Packed relocations: RELR and Android APS2.** One bounded reader
    (`src/relocs.rs`) for the plain and packed lists of pointers a loader fills
    in, used by the listings, vtables, native methods, references, the
    emulator and Ghidra's input. Before, an APS2 library lost its vtables and
    native methods, a virtual call in the emulator jumped to an address that
    was never relocated, and Ghidra was given nonsense read from the packed
    table. `elf_info` names the forms, and `patch` warns when the loader will
    write over the patch. This matters today: NDK r29 writes RELR by default
    from API 28, and of 77 system libraries sampled, 58 use APS2 and 75 RELR.
    `tests/packed_relocation_tests.rs` compares four forms on four
    architectures.

100. **Tools that can be found.** The **Tools** tab under Analysis holds every
    tool that applies to the open file, in groups, and **Export** is one sheet
    (`viewmodel/Tools.kt`, `ui/screens/ToolsScreen.kt`, `ExportSheet.kt`).

101. **Back, forward and where was I.** One history for code, screens and tabs,
    with a list of recent places (`viewmodel/Trail.kt`). The package browser, IDA
    View and the Hermes code keep their own steps inside their screen.

102. **Messages that stay, and work you can see.** A message bar with actions,
    a mark with the running jobs, and a notification outside the app
    (`core/Messages.kt`, `core/JobService.kt`, `viewmodel/RunningJob.kt`).
    Android stops this kind of notification job after six hours a day.

103. **Readable for everyone, first part.** No text under 11 sp, contrast of at
    least 4.5 to 1 checked by a test in every theme, accent and tint, headings
    for TalkBack and translated descriptions (`ui/theme/Contrast.kt`).

104. **A first screen that helps.** Three ways in, recent files with their notes,
    suggestions after opening a library, and going on where you were
    (`ui/screens/StartScreen.kt`, `viewmodel/LastPlace.kt`, `Suggestions.kt`).

105. **Two views of a function, first part.** Disasm, Flowchart and Hex keep the
    same place, and two views share the screen (`ui/screens/ReadingPlace.kt`).

106. **A look of its own.** Nine logos chosen by the owner, each with a
    single-color version, the phantom of the start screen traced from the
    owner's own picture, and the Phantom theme (`tools/make_logos.py`,
    `core/AppLogo.kt`, `ui/components/PhantomScene.kt`). The launcher entries
    start a small activity of their own, which costs about 50 ms on a cold start
    (319 against 269 ms, median of 8). Without it Android closes the app, and the
    file open in it, when another logo is chosen.

### 4.3.0

72. **IDA view.** The whole image as one listing, read in pages: every function
    decoded from its own start, with strings and pointer slots between
    (`ElfContext::full_listing` in `src/elf_parser.rs`, `ui/screens/IdaView.kt`).

73. **Deobfuscation toolkit.** One scan for the app and MCP: encoded and
    stack-built strings, anti-debugging, decryptors run under the emulator, and
    NOPs for what is safe to skip (`src/deobf.rs`, `ui/screens/DeobfToolkit.kt`).

74. **Views of the whole library.** Security radar, call graph, string heatmap
    and clone groups behind one cancelable call (`src/analysis.rs`,
    `viewmodel/Insights.kt`, `ui/screens/Extras.kt`), with analysis reports and
    signature files (`viewmodel/AnalysisReport.kt`, `SignatureFiles.kt`).

75. **Appearance.** Theme, accent, page tint, text size, code font, and labels
    in Hindi and Russian (`ui/theme/Appearance.kt`,
    `ui/components/AppearanceDialog.kt`, `ui/theme/Localization.kt`,
    `ui/theme/Translations.kt`).

76. **A stricter MCP server.** The token encrypted with an Android Keystore key,
    a read-only mode enforced by the engine, and a client configuration to copy
    (`core/McpServer.kt`, `ui/components/McpServerDialog.kt`).

### 4.2.0

67. **Edit the manifest before a rebuild.** Rebuild App has Keep/On/Off
    switches for debuggable and cleartext traffic, Keep/Export all/Unexport
    all for components in base and split manifests, and trusting user
    certificates. The difference and caveats come from the same planner that
    builds, before Rebuild is enabled. `src/axml/edit.rs` writes binary XML
    with sorted framework attributes and resource-map slots;
    `src/manifest/edit.rs` edits base flags and network security config XML,
    adding a new `xml` resource through `src/resources.rs` (never overwriting
    an existing resource) when an app has no config. `core/ApkBuilder.kt` and
    `core/ApkRewriter.kt` add new members and put all parts back; the switches
    live in `viewmodel/ApkRebuilder.kt` and `ui/screens/RebuildSheet.kt`, opened
    from the package screen and package bar menus too. Verified with Rust
    tests (766 passed, 0 failed; host-Ghidra case run separately and passed),
    Kotlin tests (487 passed), `aapt2` cross-checks on rewritten manifests and
    extended tables, and on a phone: smoke 16/16, screens 7/7, and 11/11
    targeted checks where rebuilt apps installed and showed `run-as` working
    for debuggable, HTTP 200 for cleartext, external launch of an exported
    component on a non-debuggable app, and a TLS handshake with a user-installed
    CA succeeding; an update from 4.1.0 on an Android 14 emulator kept all 10
    checks.

### 4.1.0

69. **Test an update of the app before each release.** `tools/update_test.py`
    installs the last release, writes a pinned file with its own name, a rename,
    a bookmark, a patch and a plugin the way the app stores them, updates and
    checks every one after the database migrates; `device-test` runs it after
    the smoke test from the newest GitHub release. First run: 4.0.0 (schema 2)
    to this build (schema 4), all 10 checks passed on an API 34 emulator.

68. **Remember the cross-references of a library.** Measured first: one callers
    question on a 7 MB arm64 library cost 34 ms on a desktop, most of it
    reading the export stubs and symbols again, the rest one pass over the code.
    Both are now kept per image content and patch revision
    (`src/xref_index.rs`): every direct branch by target, plus the symbol bounds
    and export stubs. The index builds on the first question, and the app builds
    it right after opening. Twenty questions: 0.73 s → 0.06 s. A test compares
    it with the scan on four architectures.

66. **Saved emulator runs.** Every finished run is kept with its inputs in a
    `runs` table (newest 10 per function, dropped with the file's session;
    `viewmodel/EmulationRuns.kt`). The panel lists them to run again or load,
    and compares two side by side (`compareRuns`), also the newest with the one
    before.

65. **Read a crash report.** Tombstone and logcat frames are read
    (`src/crash.rs`, `read_crash`), matched to the open library by GNU build ID
    or else by name, and named by function and offset; another build of the
    same library is reported, not matched. The Emulate pane's Crash Report
    dialog opens each frame's code or its Path.

64. **Search all the code.** Text in the decompiled code, an instruction, a
    number or calls to an import, through every function, in batches on a copy
    of the library (`src/code_export/search.rs`, `search_code`); the Analysis
    screen's Search tab shows the places as they are found, stops at once and
    opens each in the code.

63. **Edit Java and Kotlin code.** Return a fixed value, replace a constant of
    the same size (or a string the DEX holds), turn an `if` round. The edits
    keep the code's size, so the DEX is changed in place and its checksum and
    SHA-1 written again (`src/dex_patch.rs`); the package screen previews and
    keeps them, and Rebuild App replaces every changed DEX in one build. Checked
    with ART's verifier through `dalvikvm` on the phone.

62. **Rename variables and set types in decompiled code.** The engine keeps
    the names and types per function and writes them into every listing, from
    Ghidra or the in-house decompiler (`decompiler/variables.rs`,
    `rename_variable`); the app stores them in a `variables` table, exports
    them with the notes and opens a card when a variable is tapped.

61. **Carry work over to a new version of a library.** `diff_builds` pairs the
    functions; names move to the partner, bookmarks keep their offset in an
    unchanged function and go to the start of a changed one, and each match
    says how sure it is (`viewmodel/CarryOver.kt`, `ui/screens/CarryOverSheet.kt`).

60. **Import notes.** Recent Files reads a notes export back, lists what it
    adds and changes, and merges it in one transaction; a file not opened yet
    keeps the notes for when it is (`viewmodel/NotesImport.kt`,
    `viewmodel/RecentFiles.kt`, `core/db/WorkspaceStore.kt`).

70. **Update notifications.** Opt-in, daily or weekly, from a JobScheduler job
    that needs a network and survives a reboot; each version is announced once
    and a conditional request keeps GitHub's limit (`core/UpdateNotifications.kt`,
    `ui/components/SettingsDialog.kt`).

71. **Install an update from the app.** The release APK is downloaded, its hash
    compared with `SHA256SUMS` and GitHub's digest, its package, version and
    signer checked against the installed app, and Android's installer asked
    (`core/UpdateDownload.kt`, `core/AndroidUpdateSteps.kt`,
    `viewmodel/UpdateInstaller.kt`).

### 3.6.0

50. **Hermes edits that last.** They are kept in the patch journal, made again
    when the bundle is opened, exported with the notes, and the last one can be
    taken back (`viewmodel/HermesEdits.kt`). An edit over 1 MB compressed lasts
    until the bundle is closed, and the screen says so.

51. **Search the whole file in the Hex tab.** Bytes with wildcards or text, in
    everything the library maps, up to 1000 matches to step through
    (`src/pattern.rs`, shared with `find_pattern`).

42. **Shell and Kotlin style checks (the rest of the item).** ShellCheck runs
    over every script and ktlint over the app, both in CI (`.shellcheckrc`,
    `.editorconfig`). The app was formatted once with `ktlintFormat`.

48. **The signature crates moved together.** `rsa` 0.10, `p256`, `p384` and
    `p521` 0.14, `sha1` and `sha2` 0.11, `rand` 0.10. `signing.rs` passes its
    own limits, so 512 to 16384 bit RSA keys are still checked; OpenSSL made the
    signatures the test uses. hermes-decomp takes the same hash crates.

52. **Names in decompiled code that can be tapped.** Open the function, rename
    it, note something or see who uses it; the title of the function on screen
    offers the same (`viewmodel/CodeNames.kt`, `ui/screens/CodeNameDialog.kt`).
    Imports have no address and stay plain text.

58. **Notes on functions and bookmarks.** Written from the same dialog, shown
    above the code and in the bookmark list. A note bookmarks its function.

53. **A Security tab for a library.** Beside Strings and Emulate: packer, root,
    emulator, debugger and cipher findings, and entropy per section; a row opens
    the hex view (`viewmodel/SecurityCheck.kt`, `ui/screens/SecurityScreen.kt`).

54. **A Components tab for a package.** Filtered by kind, reach, name, link or
    authority; a row shows who can start it and opens its class
    (`ui/screens/PackageDeclared.kt`, `src/package_report.rs`).

56. **A Resources tab for a package.** By name, id or type, with references,
    styles and arrays spelled out, over all splits.

55. **Every installed app in the picker.** With a search field and the system
    apps apart (`core/InstalledApp.kt`, `ui/screens/InstalledAppsDialog.kt`);
    needs `QUERY_ALL_PACKAGES`.

57. **All the emulation inputs in the app.** A buffer, Java strings and objects,
    a call to make first, and the app a Context answers for, behind More Inputs
    (`viewmodel/EmulationForm.kt`, `ui/components/EmulationInputs.kt`).

59. **Rebuild an app with a changed library or bundle.** The other members keep
    their bytes, all splits are signed with a key from the Android Keystore, and
    Android asks before it installs or removes anything (`core/ApkRewriter.kt`,
    `core/ApkBuilder.kt`, `core/PackageInstall.kt`, `viewmodel/ApkRebuilder.kt`).

### 3.5.0

15. **Text fields on `TextFieldState`.** Every `BasicTextField` uses it. The
    eight search and filter fields are one, `FilterField` in
    `ui/theme/Components.kt`; `rememberReportingFieldState` is for text that a
    state holder has to know.
36. **Tablet, foldable and keyboard workflow.** `AppShell.kt` puts the
    navigation in a rail from 600 dp and the code beside the lists from
    840 dp; phones keep their layout in both orientations. Ctrl shortcuts are
    routed in `viewmodel/KeyCommands.kt`, and rows are picked with
    `ui/RowSelection.kt`.
37. **Workspace and recent-file management.** The Recent Files sheet pins,
    renames, opens and removes files, clears or exports what was noted in one,
    and shows and frees the space their copies take
    (`viewmodel/RecentFiles.kt`, `core/InputShelf.kt`). Files with names,
    bookmarks or patches are no longer dropped after five others. The
    `script.json` of a Unity library is kept with them.
23. **Richer tool contracts.** Titles, fixed values and examples in
    `tools/list` (`src/mcp/contracts.rs`), an error for an argument a tool does
    not have, and `elftrace-mcp --schemas`, which prints the tools with closed
    reply schemas for client generators. `tools/list` keeps them open.
4. **MCP resources and prompts.** Resources for the open file, the unsaved
   patches of a session or workspace and every plugin manifest, and five
   prompts: triage of an app, a library and a bundle, one function, and two
   builds (`src/mcp/offer.rs`).
42. **Lint and documentation gates (part).** CI fails on any Android lint
    finding (`lint` in `app/build.gradle.kts` lists what is off and why), and
    `.github/dependabot.yml` proposes updates every week. ShellCheck and a
    Kotlin style checker are still open above.
43. **Publish the desktop MCP server too.** The `desktop` job of `build.yml`
    packs `elftrace-mcp` with Ghidra's decompiler (built from the tagged
    source), plugins and signatures for Linux and macOS
    (`tools/build_desktop.sh`), tests each archive as unpacked
    (`tools/desktop_smoke.py`), and the release attaches them with checksums.
    The engine finds its files beside itself (`src/install.rs`). No Windows
    build: the helper processes and the library loading are POSIX.
10. **More signature libraries.** OpenSSL, BoringSSL and the Flutter engine,
    from `tools/build_signature_libs.sh` with pinned references, matched by
    whole bodies and by callers (`src/signatures.rs`) and named from the app
    (`FunctionIdentifier.kt`, `IdentifySheet.kt`). Unity publishes no engine
    with symbols; `build_signatures` works on an editor's `libunity.sym.so`.
29. **Hermes: newer bytecode tables and bundle tooling.** The v98 and v99
    tables match the released compilers. `tools/check_hermes_version.py`
    compares them with the sources of each compiler on npm every night
    (`fuzz.yml`), and `tests/hermes_tables_tests.rs` opens a bundle of every
    version. v100 exists only on Hermes' development branch, so there is no
    table for it yet. `src/diff/hermes.rs` compares bundles,
    `HermesBundle::preview_string` shows what a string edit changes
    (`HermesStringEditor.kt`), and `src/code_export/bundle.rs` writes JavaScript
    with a source map, one entry per function.
27. **Assembler support for ARM32/Thumb and x86.** `src/assembler/` encodes
    integer, load/store and branch instructions for arm64, ARM, Thumb, x86 and
    x86-64 in the syntax the listing prints. `tests/assembler_tests.rs` checks
    it against the NDK's assembler and against the listings of the fixtures.
    Patches for one instruction (which way a branch goes, a call left out) come
    from `patcher::patch_ideas`, and the app's Assemble dialog shows the result
    before it is written. Floating point and vector instructions need hex bytes.
24. **Structured decompilation for ARM32 and x86.** Switches are found by
    following values instead of matching instructions
    (`structuring/jumptable.rs`), so A32, Thumb, x86-64, i386 and Clang's packed
    arm64 tables work, with one table inside another. `tests/switch_tests.rs`
    and the round-trip tests cover them. Ghidra gets a table only for a switch
    it gives up on: handing it all of them made its output worse.
39. **Expand the emulator suite and publish evidence.** The device job checks
    replies against their published schemas, `server_status`, the DEX and
    Hermes tools, home-folder plugins, path confinement and progress over SSE,
    then drives the package screen and the Plugins tab (`tools/device_ui.py`).
    The emulator image is cached, and a release carries the JSON results.
40. **Coverage-guided fuzzing.** `elftrace-core/fuzz/` has a `cargo-fuzz`
    target for each parser of an untrusted file (ELF, ZIP and signing block,
    AXML, `resources.arsc`, DEX, Hermes); `.github/workflows/fuzz.yml` runs
    them nightly and keeps the corpus. Crashers become fixtures that
    `tests/hostile_input_tests.rs` replays.
26. **Richer emulator stubs and execution traces.** Syscalls, memory mapping,
    threads and time in `src/emulator/system.rs`, Java fields in
    `src/emulator/fields.rs`, and `instruction_trace` and `memory_diff`.
22. **Queue status and per-call deadlines.** `timeout_ms` on every tool that
    reads a file, and an ordered queue for the decompiler
    (`src/decompile_queue.rs`) shown in `server_status` and the activity panel.
25. **Batch decompile and export.** `export_code` and the export sheet of the
    Code tab (`src/code_export/`, `viewmodel/CodeExporter.kt`).
47. **Newer MCP revisions.** 2025-11-25, and 2026-07-28 without handshake or
    sessions (`src/mcp/stateless.rs`), beside the older ones on one endpoint.
    Edits are kept apart by a `workspace` handle where there is no session.
46. **Tests that skip must say so.** Every fixture is committed with its source,
    CI sets `ELFTRACE_NO_SKIP=1`, and the round-trip tests run the structured
    form too. What the tests found in the structurer is fixed: blocks are placed
    by the dominator tree (`structuring/place.rs`), with a proof in the tests.
45. **Deadlines that hold everywhere.** The in-house decompiler's passes stop at
    a cancel or the deadline, a wait for the one Ghidra helper ends with the
    caller's own budget (`request::lock_unless_stopped`), and deep nesting is
    structured in linear memory with a dominator tree.
44. **Kill a canceled Hermes decompile.** hermes-decomp runs in a process of
    its own (`src/hermes_worker.rs`), kept while the bundle is open and killed
    by a cancel or a deadline. A crash in it costs one function, not the app.
30. **APK and DEX analysis in the app.** The package screen shows the signature
    verdict and key history, fingerprints, splits, anomalies, DEX files and
    libraries, and browses classes, methods, bytecode, strings and uses; a
    `native` method opens its function in the library. The engine reads the
    signer lineage and styles, arrays, plurals and attribute definitions.

### 3.4.0

Also the engine half of 30 (the DEX tools, split bundles and signature checks) and the
fixed mutation tests of 40.

28. **Function similarity and build diff.** `diff_builds` compares two builds
    of one library: functions match on stable names, exact bodies, basic-block
    hashes and string/call sets, and rows are ordered changed → added →
    removed → unchanged. A matched row carries a bounded side-by-side listing
    and the app's Compare Builds sheet shows the same report. Touch
    `src/diff/`, `src/signatures.rs`, `src/mcp.rs`, `src/jni_bridge.rs`,
    `ui/screens/BuildDiffSheet.kt`, `viewmodel/ELFTraceViewModel.kt`.

35. **Cancel and progress in the app's own decompile/emulate screens.** Long
    native calls now take a cancellation token: the emulator stops on a block
    hook, the Ghidra and Hermes helpers see the same request state as MCP, and
    the app's Decompile/Emulate/Hermes screens show elapsed time and a Cancel
    button while the in-house preview stays visible. Touch `src/request.rs`,
    `src/jni_bridge.rs`, `src/emulator.rs`, `viewmodel/ELFTraceViewModel.kt`,
    `DecompileScreen.kt`, `HermesCodeScreen.kt`.

31. **Ghidra throughput and health.** The Ghidra bridge caches annotated
    listings in a bounded LRU keyed by image identity (path, globally unique
    revision, content id, symbol edition, helper generation), address, name
    and mode options; the helper forwards progress lines from the adapter's
    `ghidra_set_progress` callback and its own stages, drains stderr into a
    bounded tail with restarts in `server_status`, and `decompile` takes a
    `timeout_ms` budget that covers sync wait and kills a hung helper without
    discarding an idle one for an already-spent deadline. Touch
    `src/ghidra.rs`, `src/ghidra_helper.rs`, `src/bin/elftrace_decomp.rs`,
    `tools/ghidra-decompiler/`, `src/mcp.rs`, `src/request.rs`,
    `src/elf_parser.rs`.

2. **Per-client sessions keyed by `Mcp-Session-Id`.** `initialize` over HTTP
   creates a session and returns `Mcp-Session-Id`; each session has its own
   cache view over a shared base parse and its own request-id namespace.
   `DELETE /mcp` ends a session (canceling its calls), unknown ids get 404,
   and the default session keeps stdio and session-less clients working.
   Touch `src/mcp.rs`, `src/request.rs`.

32. **Open files from other apps.** `ACTION_VIEW` / `ACTION_SEND` filters for
    `.so`, `.apk` and `.hbc` hand the URI from `MainActivity` to `HomeScreen`,
    which imports it through `InputCache` and the ViewModel (Hermes also
    recognized by header magic); a `FileProvider` over `cache/` backs Share in
    the open-file menu. Touch `AndroidManifest.xml`, `AppActivity.kt`,
    `HomeScreen.kt`, `core/InputCache.kt`, `viewmodel/ELFTraceViewModel.kt`.

33. **Stream Hermes bundles into native memory.** `HermesBundle::open_path`
    maps the file with `RawImage`, the parser's duplicate `raw_bytes` copy is
    dropped until a patch needs it, and the app opens bundles by path through
    `hbcOpenPath0`. Touch `src/jni_bridge.rs`, `src/hermes.rs`,
    `core/HermesBridge.kt`, `viewmodel/ELFTraceViewModel.kt`.

### 3.3.0

6. **Expand `~` in tool paths.** `~` and `~/x` expand like the home-folder
   setting (`/storage/emulated/0` on the phone, `$HOME` on a desktop build)
   before confinement, instead of becoming a literal `~` folder.
14. **Server status in the UI.** The MCP dialog shows running calls (elapsed
    time, progress) and the files the sessions hold, from `mcpStatus`'s
    `activity`.
16. **`try_compile` in `accuracy_tests.rs`** stops after the first compiler
    that accepts the code.
17. **Reproducible engine builds.** `build.rs` records rustc, target,
    profile, NDK, cargo-ndk and the hermes-decomp commit; `server_status`
    (`build`) and `elftrace-mcp --version` report them.
19. **Complete the HTTP transport.** Chunked bodies under the 16 MiB cap,
    `501`/`415`/`431`/`400` for unsupported or malformed requests, caps on
    concurrent connections (64) and idle SSE streams (8) with `503`, and a
    test per status.
20. **Keep the parsed sessions when settings change.** The in-app server
    keeps one `Host` across listener restarts; tested patch-then-restart.
21. **Cancel and report progress in whole-bundle scans.** Hermes string-xref
    and closure indexes, `discover_functions` and `identify_functions` check
    for a cancel and report progress; a canceled index is not cached.
34. **Backup rules and token hygiene.** Backup and device transfer exclude the
    `mcp_server` preferences; NEW TOKEN rotates the token and restarts a
    server that requires it.
38. **One source of truth for the version.** `appVersion` in Gradle derives
    `versionCode`; `tools/check_version.py` gates CI on Cargo, Gradle, the
    changelog and the tag agreeing.
41. **Release provenance and checksums.** The release attaches `SHA256SUMS`
    for the APK and its native libraries and repeats it in the body.

### 3.2.0

5. **Make replies match the tool descriptions.** Every JSON tool publishes an
   `outputSchema` (`src/output_schema.rs`) and returns `structuredContent`;
   descriptions name only keys the reply has.
7. **Hermes robustness.** 122 of the 50,334 functions in a large Hermes test
   bundle panicked in hermes-decomp itself; a panic now falls back to HASM
   with a note. All 122 were one upstream bug (HBC v99's 36-byte large
   function header read as 37); the fix, pinned from the fork
   (SymbioticSec/hermes-decomp#36), makes all 122 decompile and drops the
   made-up exception handlers from 18,838 other functions.
18. **On-device test job.** The CI `device-test` job runs the smoke battery on
    an API 30 x86_64 emulator; it passed on the 3.2.0 push. Idea 39 extends it.
9. **More Ghidra architectures.** Sleigh specs for ARM32 and x86/x86-64 ship
   in `assets/sleigh` and the backend maps each machine to its language
   (`ARM:LE:32:v7`, `x86:LE:64:default`, `x86:LE:32:default`) with ARM32
   Thumb mode ranges and x86 PLT stub names. Idea 24 did
   the same for the in-house structuring pass.

### 3.1.0

1. **Cancellation and progress.** Each request runs on its own thread and
   handles `notifications/cancelled`; long loops check a cancel flag and send
   `notifications/progress` over SSE. The emulator part moved to idea 44.
2. **Discard a session (`close_file`).** Drops one cache entry with its
   unsaved patches. Per-client sessions remain open as idea 2 above.
3. **Paged replies instead of a byte cap.** `decompile`, `hbc_decompile` and
   `hbc_disasm` page by line (`line_offset` / `line_limit`), and `strings`
   pages matches with `offset` / `limit`.
8. **Run Ghidra in a separate process.** The helper contains decompiler
   crashes and allows a hard per-call timeout.
10. **Signature libraries (libc++).** libc++/libc++abi/libunwind signatures
    from three NDK releases ship with the app; more libraries remain open.
11. **Rhai host API.** `read_u8`, `read_bytes`, `function_at`, `callers` and
    `emulate` are registered; `docs/PLUGINS.md` lists the full API.
13. **User plugins in the home folder.** `<home>/plugins/*.json` load next to
    the bundled ones.
