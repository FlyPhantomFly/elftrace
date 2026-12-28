# Roadmap

The one plan for ELFTrace: known limits, the plan, the open items ranked from
highest to lowest priority (correctness and safety first, then value for
effort), then the completed items. The numbers are stable IDs used by code comments and
`CHANGELOG.md` ("idea 24"); they are not ranks. Each item names the code it
touches.

hermes-decomp stays pinned to `FlyPhantomFly/hermes-decomp` until upstream
merges SymbioticSec/hermes-decomp#36; then pin upstream's merge commit.

## Known limits

- **In-process Hermes.** An embedder without the helper or `elftrace-mcp` runs
  hermes-decomp on a thread, which a cancel abandons but cannot stop.
- **Very large Hermes functions.** `export_code` writes a function over 512 KB
  as HASM: hermes-decomp needs many minutes for one.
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
- **Cancelling a plugin.** A cancel stops a byte search, `get_xrefs` and
  `callers` at once, but `find_strings`, `find_jni_methods` and `entropy_of`
  finish the pass over the file they are in.
- **Host tests.** CI installs `gcc-aarch64-linux-gnu`. Without it (as on the
  development machine), `tools/host_test.sh` provides NDK-clang shims.
- **Rebuild App.** It is offered while the app knows the package a file came
  from: open the library from its package, not from Recent Files.
- **Update notifications.** Android decides when the background check runs:
  at most once per interval, when the phone is online, and later in battery
  saving. A notification can come a day or more after a release.
- **Variable types.** A type the user gives a variable is written into its
  declaration only. Neither decompiler takes it as input (the Ghidra library is
  a committed build without an entry point for it), so the casts in the body
  stay as they were.
- **Bytecode edits.** Only three kinds, all the size of the code they replace:
  an object method can return only `null`, a new constant must fit its
  instruction, and a new string must already be in the DEX. The app keeps the
  edits until another package is opened.
- **Code search.** A text search decompiles every function, which takes minutes
  on a large library even with the in-house decompiler; it lists at most 20
  places a function and 2000 in all. Hermes bundles are not searched.
- **Data references.** Only calls and jumps are indexed: who uses a string
  or a global is still found by a pass over the code, each time.
- **Deobfuscation scan.** It goes by patterns, so what it reports are leads. It
  reads at most 1.5 million instructions and says when there was more.
- **Clone functions.** At most 40000 functions are compared.
- **APK rebuild over MCP.** `apk_rebuild` takes one APK, not a split bundle, and
  leaves it unsigned; the app's Rebuild App signs what was changed in the app.
- **Languages.** Hindi and Russian cover short labels (`ui/theme/Translations.kt`);
  explanations and messages are in English, and no native speaker has checked
  the wording.
- **HTTP transport.** Every response closes the connection (no keep-alive),
  and compressed request bodies are refused (`415`) rather than decoded.

## The plan

Four things stand out after 4.3.0:

- **The ELF side is mature.** What was missing was reading the packed pointer
  lists that current build tools write (77, fixed and waiting for a release).
  What is left there is better names and types (85, 86), not more views.
- **Changing apps is the best way to grow.** Small bytecode edits exist, but AI
  clients cannot reach them and they are forgotten (78). A real DEX writer (79)
  and a manifest editor (80) follow.
- **Dart no longer needs Blutter.** Newer tools read a Flutter app's code
  without compiling a Dart runtime for each version (81).
- **The app has outgrown its layout.** 4.3.0 added many tools, and most of them
  went into one long menu (100 to 105). It also deserves a look of its own (106).

| Release | Items | Theme |
|---|---|---|
| 4.4 | 77, 78, 100, 102, first step of 81, the trial of 79 | Correct on today's apps, tools that can be found |
| 4.5 | 90, 101, 103, 104, 106, 85, second step of 79 | Installing, comfort and a new look, names |
| 5.0 | Rest of 79, 81 if its trial passes, 105 | DEX surgery and Dart |
| Later | The rest, by demand | |

**Size** is about scope: **S** touches one area, **M** crosses the engine, MCP
and the app, **L** needs several releases or a new subsystem. **Checked** says
how we know: *measured* (run on our own build), *read* (from our code) or
*reported* (by someone else, not tried here).

Rules for every item:

- Measure the problem on a real file before building, and again after.
- New parsers are bounded, can be cancelled, and get a fuzz target.
- A new dependency needs a permissive licence and a check of what it adds to
  the APK. Large third-party engines run in a helper process.
- A change to the app, its guide page, its tests and the phone check go together.
- The desktop server gets what the engine gives it, and nothing extra.

## Open, highest priority first

### High

#### 78. Finish the bytecode editing we have (M)

The app can make a method return a fixed value, change a constant or turn an
`if` round (item 63). Three gaps keep that from being useful: AI clients cannot
do it, the edits are forgotten when another package is opened, and `apk_rebuild`
replaces one file of one APK.

1. Add the MCP tools `dex_patch` (with `dry_run`), `dex_patches` and `dex_undo`,
   kept per session as library patches are.
2. Keep the app's edits in the workspace database by package and DEX hash, as
   Hermes edits are (item 50), and put them in the notes export and import.
3. Let `apk_rebuild` take several files, the session's DEX edits, the manifest
   switches of item 67, and split bundles.

Signing stays in the app: its key is in the Android Keystore, and an AI client
must not be able to sign an app without the user.

- **Checked:** read.
- **Done when:** an MCP client can change a method and rebuild, the user can
  sign and install the result, and an edit survives closing the app.
- **Touch:** `src/dex_patch.rs`, `src/dex_query.rs`, `src/mcp.rs`,
  `src/output_schema.rs`, `src/jni_bridge.rs`, `core/PackageEngine.kt`,
  `core/db/WorkspaceStore.kt`, `viewmodel/PackageBrowser.kt`,
  `viewmodel/NotesImport.kt`, `viewmodel/ApkRebuilder.kt`,
  `docs/APK_AND_DEX.md`.

#### 100. Tools that can be found (M)

The ⋮ menu of an open library is one flat list of 17 entries, 19 when it came
from a package. **Security radar**, **Export report (HTML)** and **Share** sit
side by side in no order, while the Analysis screen has only four tabs. A new
user will not find half of what the app can do.

1. Make Analysis the home of the tools. Its first tab, **Tools**, shows cards in
   groups, each with one line saying what it does and its last result:
   - *Understand:* Security radar, Call graph, String heatmap, Clone functions,
     Deobfuscation
   - *Name:* Recover Functions, Library Functions, Il2Cpp JSON, signature files
   - *Compare and connect:* Compare Builds, Native Links, crash report
2. Cut the ⋮ menu to what concerns the file: Bookmarks, Patch history, Export,
   Share, Recent Files, Rebuild App. **Export** opens one sheet for the report
   (Markdown or HTML), signatures and code.
3. Radar findings and the Security tab overlap: show them in one place.
4. Give packages and Hermes bundles the same Tools tab, with only what applies.

- **Checked:** read (`ui/screens/HomeScreen.kt`).
- **Done when:** no menu has more than eight entries, every tool is at most two
  taps from an open file, nothing was lost (a test compares the list), and it
  works at 200% text, in landscape and on a wide window.
- **Touch:** `ui/screens/HomeScreen.kt`, `ui/screens/Extras.kt`,
  `ui/screens/SecurityScreen.kt`, `AppShell.kt`, `viewmodel/KeyCommands.kt`,
  the guide.

#### 102. Messages that stay, and work you can see (M)

The app reports through 95 pop-up messages (toasts), 82 of them the short kind.
An error can be gone before it is read, and "Saved to …" has no way to open or
share the file. Long jobs each show progress in their own sheet, so once it is
closed nothing shows that an export is still running.

1. One message bar in `AppShell` for results, with an action where there is one:
   **Open**, **Share**, **Undo**, **Copy**. Errors stay until dismissed, or
   appear beside the field or row that caused them.
2. A small activity mark in the frame while something runs. It opens a list of
   the jobs with progress and Cancel, and leads back to each one's screen.
3. A notification for a job that is still running when the user leaves the app,
   and when it ends. Check what Android allows for the export's length first.

- **Checked:** read.
- **Done when:** no error is shown only as a toast, each saved file can be
  opened or shared from its message, and TalkBack reads the messages.
- **Touch:** `AppShell.kt`, `MainActivity.kt`, a new `viewmodel/Activity.kt`,
  the screens that call `Toast.makeText`, `viewmodel/CodeExporter.kt`.

#### 90. Installing under developer verification (M, before 2027)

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
   reported as "The installation was cancelled".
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
| [dexlib2](https://github.com/google/smali) in the app | Long proven, permissive licence | Java as well; [out-of-memory reports on phones](https://github.com/ReVanced/revanced-patcher/issues/253) |
| `smali` and `pulse-dex` crates | Rust, active | GPL-3.0: cannot be linked |

- **Checked:** documentation and licences read; no option was run on a phone.
- **Done when (step 1):** every DEX of at least 100 real packages survives the
  round trip, agrees with `dexdump` and passes ART's verifier on the phone
  (`dalvikvm`), and memory for a large DEX is measured.
- **Touch:** `src/dex.rs`, `src/dex_patch.rs`, `src/dex_query.rs`,
  `src/jni_bridge.rs`, `core/PackageEngine.kt`, `ui/screens/PackageEdits.kt`,
  `viewmodel/PackageBrowser.kt`, `viewmodel/ApkRebuilder.kt`.

#### 81. Flutter apps: read the Dart code (L, in stages)

A Flutter app keeps its logic in `libapp.so`. ELFTrace opens a current example
and finds 15,671 functions, none with a real name. The bundled Flutter plugin
finds nothing in it, because newer Dart renamed the symbols it looks for. Dart
also keeps strings in an object pool (`x27` on arm64), so string references are
missed.

**Blutter is the wrong base.** It compiles a Dart runtime for each Dart version,
which cannot happen on a phone, and support for the newest ones is in
[open pull requests and issues](https://github.com/worawit/blutter/issues/236).
Two newer projects read the snapshot directly:

| Project | Language, licence | Notes (reported by the projects) |
|---|---|---|
| [dae](https://github.com/ejfkdev/dae) | Rust, MIT | Dart 3.0 to 3.14, older ones in part; a library as well as a program; also decompiles; one author, four months old |
| [AOTopsy](https://github.com/BroNils/aotopsy) | Go, BSD-3-Clause | Dart 2.10 to 3.13; published accuracy tests, good to compare against |

1. **Say what it is (S, in 4.4).** Recognise old and new symbol names, fix the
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

#### 101. Back, forward and where was I (S)

System back walks through the functions that were opened. With none left it
leaves the app, even from Analysis or in the middle of a package's code. The
flowchart, the Hermes code, the package browser and IDA View each keep a history
of their own, and only IDA View has a forward button.

1. One order for back: close the sheet, undo the last step in the code, return
   to the screen it was opened from, then Files, and only then leave.
2. A **Forward** button, and a list of recent places on a long press of Back.
3. Keep the scroll position and the chosen row with each place.

- **Checked:** read (`MainActivity.kt`, `viewmodel/ELFTraceViewModel.kt`).
- **Done when:** a test walks from a package to a method, its library, a string
  and a caller, and back returns through each. Android's predictive back
  animation shows the right screen.
- **Touch:** `MainActivity.kt`, `AppShell.kt`, `viewmodel/ELFTraceViewModel.kt`,
  `viewmodel/PackageBrowser.kt`, `ui/screens/FlowchartScreen.kt`,
  `ui/screens/HermesCodeScreen.kt`, `ui/screens/IdaView.kt`.

#### 103. Readable and usable for everyone (M)

- **Small text.** 200 places use text under 11 sp, down to 8.5 sp. Text size can
  be raised, but the default is hard to read for many.
- **Weak contrast.** Accessibility guidelines (WCAG) ask for 4.5 to 1 for small
  text. In the light theme register names reach 2.9 and mnemonics 3.8. White on
  the dark theme's main colour, as on **Open**, reaches 3.1.
- **TalkBack.** Only two places are marked as headings, nothing offers its long
  press as a named action, and the 40 icon descriptions written in the code are
  English in every language.
- **Small buttons.** Many icon buttons are 26 to 44 dp; Android advises 48 dp.

1. Correct the colours, and add a test that computes the contrast of each theme,
   page tint and accent.
2. A type scale in the theme with 11 sp as the smallest size, used instead of
   numbers in the screens. Row heights may grow; offer a compact density for
   those who want today's.
3. Headings, row actions and translated descriptions. Then go through one whole
   task with TalkBack: open a file, find a function, patch it, save it.
4. Measure the real touch areas on the phone and widen those that are too small.

- **Checked:** contrast computed from `ui/theme/Color.kt`; the rest read.
- **Touch:** `ui/theme/`, `ui/screens/`, `ui/components/`.

#### 104. A first screen that helps (S)

With nothing open, the app shows the title, **Apps**, **Open** and a row of
small chips for recent files. It does not say what it can open or what to do
next, and nothing is saved for when Android closes the app in the background.

1. Three starting points, each with one sentence: an installed app, a file, and
   the MCP server for AI clients.
2. Recent files as rows with their kind, date and notes, instead of chips.
3. After opening a file, up to three suggestions from what was found, such as
   "This library has 12 native methods" or "This is a Flutter app".
4. Return to the last file, screen and function after Android closed the app.
   Offer it rather than doing it at once: a large file takes a while.

- **Checked:** read. Try first what happens now when the system ends the app.
- **Touch:** `ui/screens/HomeScreen.kt`, `ui/screens/RecentFilesSheet.kt`,
  `viewmodel/ELFTraceViewModel.kt`, `viewmodel/RecentFiles.kt`.

#### 106. A look of its own: logo, launch screen and phantom theme (M)

The app looks tidy and a little anonymous. The owner's GitHub profile already has
a strong picture to draw from: a winged phantom in night blue with violet eyes,
traced in horizontal strokes like terminal output, with stars, thin lines, wide
small capitals and an `adb` prompt. How the app works comes first: none of this
may add a wait, a tap or noise to a working screen.

**1. The theme "Phantom",** beside Dark, Light and AMOLED. Night `#081831` for
the page, steel `#1D5180` for borders, signal `#2F789F` and the pale blue of the
strokes for accents, violet `#A855F7` only for what is alive or found: a running
job, a new finding. Signal blue is dark on night, so it is for lines, not text;
the contrast test of 103 decides.

**2. A better logo.** Keep the idea of the E whose middle bar is a trace arrow,
and draw it again: even stroke widths, optical centring, readable at 24 dp. The
single-colour layer for Android's themed icons gets a drawing of its own; today it
reuses the coloured one.

**3. A choice of logos** under Settings, Appearance, each with a preview:

| Name | Picture |
|---|---|
| Trace | The new E with its arrow, the default |
| Phantom | The winged phantom's outline and two violet eyes |
| Phantom E | The E with wings, eyes in the arrow bar |
| Terminal | A prompt and a block cursor in the profile's strokes |
| Classic | Today's icon |

The choice changes the launcher icon, the launch screen and the About page. The
launcher icon switches through `activity-alias` entries, one per logo. Some
launchers then drop a shortcut the user placed, so say so before switching, and
keep the files, share targets and update path working from every alias.

**4. The launch screen.** Android 12 and later always show the icon first; use
that moment for a short animation of the chosen logo (under one second, never
held longer than loading takes) and give older versions the same background. It
runs into the start screen of 104, which carries the scene: the phantom drawn
stroke by stroke over a few stars, eyes blinking, the version and the last file
in a prompt line, then the three starting points. It plays once per launch, a tap
skips it, and it is still when Android's animations are off. Opening a file from
another app goes straight to that file.

**5. Small touches** in the same hand: empty lists, the wait for a long decompile
and the About page. The code itself stays calm.

- **Order:** sketches of the logos and the start screen for the owner to choose
  from, then 1 and 2, then 3 to 5.
- **Watch out for:** the phantom is built on Android's robot. Read
  [Google's brand rules](https://developer.android.com/distribute/marketing-tools/brand-guidelines)
  before it becomes an app icon, or draw a head of our own.
- **Checked:** the profile and our icon looked at; launcher behaviour not tried.
- **Done when:** the start to a usable screen is no slower than in 4.3.0
  (measured), every logo is sharp in round, square and themed shapes, the choice
  survives an update, and the pictures are vectors that add little to the APK.
- **Touch:** `app/src/main/res/`, `AndroidManifest.xml`, `MainActivity.kt`,
  `ui/theme/Appearance.kt`, `ui/theme/Color.kt`,
  `ui/components/AppearanceDialog.kt`, `ui/screens/HomeScreen.kt`,
  `docs/assets/banner.svg`.

#### 105. Read two views of a function together (M)

Disasm, Decompile, Flowchart and Hex are separate tabs. Comparing a decompiled
line with its instructions means switching and searching each time.

1. **Keep the place.** Switching tabs shows the same address in the other view.
   This helps phones most and needs no new layout.
2. **Side by side.** On a wide window let the code area hold two views that
   scroll together; on a phone in portrait, one above the other on request.
3. **Tap to match.** Mark the instructions of a decompiled line. That needs
   addresses in the decompiler's output: check what Ghidra's adapter and the
   in-house decompiler can give before promising it.
4. A header with the function's name that stays while scrolling.

- **Checked:** read; whether the addresses exist was not checked.
- **Touch:** `AppShell.kt`, `ui/WindowLayout.kt`, `ui/screens/DisasmScreen.kt`,
  `ui/screens/DecompileScreen.kt`, `ui/screens/FlowchartScreen.kt`,
  `ui/screens/HexScreen.kt`, `src/ghidra.rs`, `src/decompiler/codegen.rs`.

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
   pages, stopping at once when cancelled. It does not decompile anything unless
   asked. Offer it as an MCP tool.
2. One search box in the app, reached from every screen and with Ctrl+K. It also
   takes an address, and the names of tools and settings, so that typing "clone"
   finds Clone functions. Depends on 100 for the list of tools.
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
old, can be compared against.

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
   `hermes_functions`, all bounded and cancellable.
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

#### 96. See through flattened control flow (L)

Some protectors replace jumps with computed ones or turn a function into one big
loop, and both decompilers then show little. Other tools
[solve this by emulating](https://deepwiki.com/mrack/deobfbr), and ELFTrace has an
emulator, an assembler and a dataflow engine.

1. Build a set of samples ourselves.
2. Resolve computed branches and show the targets as comments.
3. Offer patches that the user confirms. Never change code on a guess.

- **Checked:** reported.
- **Touch:** `src/deobf.rs`, `src/emulator.rs`, `src/decompiler/structuring/`,
  `ui/screens/DeobfToolkit.kt`.

### Low

The Android app comes first; the desktop server is kept working, not extended.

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

`src/mcp.rs` has 7,800 lines, `ELFTraceViewModel.kt` 3,475 and `HomeScreen.kt`
2,443. Move a part out whenever an item above touches it: 100 for `HomeScreen.kt`,
101 for the view model's history. No separate rewrite.

#### 92. HTTP keep-alive and compressed requests (S)

Every response closes its connection, and a compressed request is refused with
`415` (Known limits). Add a loop per connection with an idle timeout, and unpack
gzip and deflate within the 16 MiB cap. Measure first whether any client gains
from it. **Touch:** `src/mcp.rs`, `tests/transport_session_tests.rs`,
`docs/DESKTOP.md`.

#### 49. macOS builds that do not depend on luck

GitHub often has no free `macos-15` runner and cancels the job before it starts,
so `macos.yml` is apart from `build.yml` and a release can go out without the
macOS archive. The macOS server was last built and tested for 3.6.3. Find a
runner that is there when needed (another image, a self-hosted Mac), make the
archive part of the release again, and list it in `SHA256SUMS`. **Touch:**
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

### 4.3.0

72. **IDA view.** The whole image as one listing, read in pages: every function
    decoded from its own start, with strings and pointer slots between
    (`ElfContext::full_listing` in `src/elf_parser.rs`, `ui/screens/IdaView.kt`).

73. **Deobfuscation toolkit.** One scan for the app and MCP: encoded and
    stack-built strings, anti-debugging, decryptors run under the emulator, and
    NOPs for what is safe to skip (`src/deobf.rs`, `ui/screens/DeobfToolkit.kt`).

74. **Views of the whole library.** Security radar, call graph, string heatmap
    and clone groups behind one cancellable call (`src/analysis.rs`,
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
44. **Kill a cancelled Hermes decompile.** hermes-decomp runs in a process of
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
   `DELETE /mcp` ends a session (cancelling its calls), unknown ids get 404,
   and the default session keeps stdio and session-less clients working.
   Touch `src/mcp.rs`, `src/request.rs`.

32. **Open files from other apps.** `ACTION_VIEW` / `ACTION_SEND` filters for
    `.so`, `.apk` and `.hbc` hand the URI from `MainActivity` to `HomeScreen`,
    which imports it through `InputCache` and the ViewModel (Hermes also
    recognised by header magic); a `FileProvider` over `cache/` backs Share in
    the open-file menu. Touch `AndroidManifest.xml`, `MainActivity.kt`,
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
    for a cancel and report progress; a cancelled index is not cached.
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
