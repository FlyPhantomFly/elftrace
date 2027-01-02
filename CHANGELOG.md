# Changelog

## 5.0.1

- **Decompiled floating-point code keeps its fraction.** The in-house
  decompiler cast a stack `double` or `float` read through `int64`, so the C it
  wrote truncated 2.5 to 2.0 and 0.25 to 0.0. It keeps the floating-point type
  now; `traverse_linked_list` returns the same values as Ghidra does.
- **Guides and reference corrected.** The roadmap's flattened-code limits and
  plan, the Hermes bytecode range, the `dex_patch` argument list and the 5.0.0
  results row now match the code.

## 5.0.0

- **DEX surgery of any size** (item 79). The app now writes the DEX again
  with DexFile and Smali (both MIT), so an edit no longer has to fit the code
  it replaces. **Constant** takes any number of the register's size and any
  text (the instruction is widened and a new string is added); **Body**
  replaces a method body from smali; **Call** inserts a static no-argument
  `void` call at the start or before the returns; **Add** adds a method, field
  or class from smali, and a full 65,536-entry table splits into another
  `classesN.dex`. `dex_patch` takes `body`, `call`, `add_method`, `add_field`
  and `add_class` too. On the desktop server, without a Java VM, only the
  in-place edits remain. The existing DEX is kept intact except for the edited
  methods and members.
- **Wider touch targets, named long presses and compact rows** (item 103).
  Icon buttons are 48 dp instead of 26 to 44 dp on the phone, list rows keep a
  48 dp target, and long-press actions have names for TalkBack. **Appearance**
  has a **Row density** choice: **Compact rows** brings back the shorter rows
  and tighter margins of 4.3.0, and its explanation joins the translated labels.
- **Flattened control flow: tables, several entry points, nested loops and x8/rax** (item 96).
  The flattening engine now also follows dispatchers that pick their next step
  from a table of pointers or relative offsets and jump through a register, on
  AArch64, ARM, Thumb, x86-64 and i386; before, only compare trees were read.
  A compare tree entered in the middle, or from several blocks, is scored by the
  code it covers instead of only what its header dominates, so it is listed and
  patched where it used to be too low to try. A function with a dispatcher
  nested inside one of its steps has both loops found; the outer loop's ways
  out are recovered and patched. A dispatcher that moves a value into `x8` or
  `rax` no longer blocks a patch when the called function is in the same
  library and does not read it. **Disasm** now shows the recovered successors
  as comments on the instructions they belong to, in the app and over MCP.
  New fixtures cover a pointer table, a relative table and a table indexed by a
  register on all five architectures, a compare tree entered in the middle, a
  nested dispatcher, and a call after `x8` is changed.
- **Ready for Android 17** (item 91). The app targets API 37. The MCP server's
  **Allow other devices** switch asks for the new local-network permission when
  turned on and keeps the server on loopback until it is granted. Package
  signatures using APK Signature Scheme **v3.2** report the block and verify
  its classical and ML-DSA-65/87 pair with the `ml-dsa` crate, including shared
  signing history and stripping detection. Large DEX, Hermes and Ghidra jobs
  were run under the API 37 memory limiter.
- **Assemble takes what the ARM listings print** (item 119). Vector and
  floating point, exclusive and ordered access, barriers, system registers and
  register lists were refused; they now assemble, by finding the encoding the
  disassembler prints as the typed line. Nothing that reads back differently is
  written. A Thumb instruction that belongs in an `it` block still needs the
  whole block.
- **Hermes edits that name nothing are refused** (item 120). A builtin, BigInt,
  regular expression, object shape or literal that the bundle does not have was
  written without a word, and the Hermes engine does not check for it.
- **A help button beside Settings** (item 116), on the start screen and in the
  Files header. It opens the installed release's guide: the page about the
  library, package or bundle that is open, or the contents when nothing is.
- **Hermes instruction edits are checked, and jumps follow them** (item 115).
  In **Edit HASM**, the one-instruction editor and `hbc_patch_function`, jumps,
  `switch` cases and `try` blocks now stay with the `L<n>:` labels that the
  listing shows, so lines can be added and removed on every bytecode version. A
  number, register, string or jump that does not fit its place is refused with a
  message; before, it was cut down or left pointing elsewhere without a word. A
  function that shares its bytes with an identical one now gets its own copy,
  where both changed before. A function too big for its short header, also after
  a text change shifts it past 32 MB, gets the long header. A large function in
  bytecode 96 and older no longer loses its `try` blocks when read. Checked by
  running patched bundles in the Hermes engines for 60 to 100.
- **ARM patches stay inside their instruction** (item 117). In a Thumb `it`
  block, **NOP** over a 4-byte instruction writes `nop.w`, **Assemble** keeps
  each place's size and condition, and a patch that would break the block is
  refused. **True**, **False** and **Void** are refused where they would write
  over the next function. The AArch64 assembler accepts the negative
  post-index as the listing prints it, and now also `ccmp`, `ccmn`, `adc`,
  `sbc`, `extr`, `hint`, the long multiply-and-add forms, the exclusive and
  ordered loads and stores, and Thumb `rbit`.
- **Screens show the change** (item 118). After **Patch String**, the open
  function's **Disasm** and **Decompile** are reloaded. **Jump** on the ELF
  **Hex** tab goes to the address. The instruction sheet closes on **Undo**.
- **Guides: reading and patching.** The ELF page now says how to read ARM
  instructions and how a patch changes the file, with three patches of the
  sample library. The Hermes page explains the bytes, closures, common
  instructions, large apps and what an instruction edit may do. The pages say
  where versions up to 4.7.0 behave differently.
- **Decompiled `JNI_OnLoad` always compiles.** When more argument registers were
  inferred than `jni.h` passes, the C named them without declaring them.
- **Dependencies.** The engine now uses `parking_lot` 0.13 and is built with
  Rust 1.95.0 (was 1.93.1). The release job uses `action-gh-release` 3.1.1.
  `jni` stays at 0.21: 0.22 fails under ARM translation.
- **Hermes bytecode 100.** Such a bundle now opens, disassembles and
  decompiles. No released compiler writes this version yet, and Hermes still
  changes it: ELFTrace reads it as the development build `64d47e223980` writes
  it, and a bundle of a later build can read wrong. In bytecode 98 and newer, a
  test for `null` or `undefined` is no longer shown as a test for `undefined`
  alone.
- **Back twice to leave.** On the start screen, one press of Back closed
  ELFTrace. It now says *Press back again to leave ELFTrace*, and the next press
  leaves.
- **Pop-ups are no longer cut off.** A long message at the bottom of the screen
  stopped after six lines; it now scrolls. Several small dialogs (going to an
  address, editing bytes or an instruction, renaming, confirming) scroll when
  large text or a short screen leaves no room for their buttons. The
  notification of a finished job shows its whole sentence.
- **An update no longer gets stuck.** If Android's question to install never
  appeared, or went away unanswered, **Updates** waited for good and **Check for
  updates** stayed off. You can now ask again or cancel. ELFTrace asks only
  while it is on screen, and a download goes on when you change tabs.
- **Allow looks like the button to press.** Before ELFTrace may install an
  update, only **Allow** shows, filled. It looked switched off next to
  **Install**, which could not work yet.

## 4.7.0

- **Fold fake branches.** Protectors add branches that always go one way, such
  as a test of `x * (x - 1) % 2` on globals nothing writes, so that dead code
  looks real. **Deobfuscation** has a **Fake branches** tab, and AI clients have
  `bcf_fold` (86 tools): each such branch becomes a plain jump or a `NOP`. A
  branch is offered only when no instruction of the library stores into what it
  tests, that address goes nowhere it cannot be followed, and the patched copy
  behaves like the original in the emulator. Works on AArch64, ARM, Thumb,
  x86-64 and i386. On one protected AArch64 library, 38 branches in 11 functions
  are folded; six other real libraries had none. A scan of a 3 MB library took
  16 seconds on a phone.
- **Libraries without section headers** now have the relocations that name a
  symbol applied, so pointers to the library's own data and functions are read
  as the loader would write them.
- **Hear of an update the same day.** With **Daily**, ELFTrace now looks for a
  new version about every 6 hours. Before, two checks could be almost 48 hours
  apart. Android still picks the moment. After an update the app changes its own
  schedule, without being opened, and **Updates** says so when no background
  check has run yet.
- **Two new guide pages.** *How an ELF library is put together* and *How Hermes
  bytecode works*, each with a sample file and its source, show the parts of a
  file, how to read it and how a patch changes it.

## 4.6.0

- **See through flattened control flow.** **Deobfuscation** has a
  **Flattening** tab: it finds functions whose steps are hidden behind one
  dispatcher loop, runs them in the emulator to see where each step really goes,
  and offers to turn the dispatch back into direct jumps. A patch is offered only
  when the patched copy behaves like the original in the emulator. Works on
  AArch64, ARM, Thumb, x86-64 and i386. It does not yet handle dispatch through
  a table of pointers, or steps that depend on data. On twelve AArch64 libraries
  flattened by others, 1,445 of 1,629 flattened functions get patches.
- **AI clients can do the same** with `cff_scan`, `cff_recover` and
  `cff_deflatten`, which only shows its plan unless `apply` is true. That makes
  85 tools.
- **Libraries without section headers**, as some packers leave them, now have
  their unwind data read through the program headers, so functions in them are
  found.

## 4.5.0

- **Changes to an app's code are kept.** A method you changed in the package
  screen is still changed after you open another package or close the app. The
  app is listed in Recent Files, and **Export notes** and **Import notes** carry
  the changes. They belong to the version of the code they were made to: after an
  update they stay stored, but are not used. Notes files with such changes need
  this version or a later one.
- **AI clients can change an app's code.** `dex_patch` makes a method return a
  value, changes a constant or turns a condition round, and can show the result
  first with `dry_run`. `dex_patches` lists the edits and `dex_undo` takes them
  back. `dex_disasm` shows the edited code. That makes 82 tools.
- **`apk_rebuild` does more.** It takes several files at once (`files`), the
  session's `dex_patch` edits and the manifest switches, and it handles bundles of
  split APKs. The single `entry` and `source` still work. The reply lists
  `entries` instead of one `entry`. It cannot sign: that stays with you.
- **Sign a package that has no signature.** **Rebuild App** now works for one that
  is unsigned or whose signature does not hold, without other changes, so a copy
  from an AI client can be signed and installed.
- **Three more logos, and new names.** **Moon**, **Outline** and **Amber** join
  the choice under **Appearance**. E Ghost, Hex Ghost and Trace Ghost are now
  E Phantom, Hex Phantom and Trace Phantom; the logo you chose stays.
- **New starting colors.** Until you choose your own, the accent is green and the
  page has a blue tint. AMOLED keeps its black page and Phantom its own colors.
  If you never chose an accent or a tint, you will see the new ones after the
  update; **Appearance** changes them back (Teal and **No tint**).
- **Decompiled Hermes code is right far more often.** The decompiler is now our
  own maintained copy of hermes-decomp, with the work of
  [SokolskyNikita/hermes-decomp](https://github.com/SokolskyNikita/hermes-decomp)
  and our own fixes. In 246 checks (small programs, six official compilers from
  bytecode 60 to 99), the decompiled code ran like the original in 200, up from
  75. What changed:
  - `undefined` inside an object or array no longer shifts the values after it
    (bytecode 98 and 99). `{b: undefined, c: "x"}` showed `c: null`.
  - Code after a `try`, in a `switch` or in nested loops is no longer missing
    from some paths, and a `return` in the middle is kept.
  - A value read before it is changed is no longer shown as read afterwards.
  - `for..of` loops, `delete` and class methods read like the source.
- **United States spelling** in the app, the messages and the guide: color,
  license, canceled.
- **A constructor no longer returns at once.** Android refuses to load a class
  whose constructor skips its parent's, so this change is now turned down.

## 4.4.0

- **A Tools tab.** **Analysis** starts with every tool for the open file, in
  groups, with a line on what each does and its last result. The menu on the file
  card keeps what concerns the file, and **Export** holds the library, code,
  reports and signatures in one list. The security radar's score is now on the
  **Security** tab.
- **A start screen.** With nothing open it offers an installed app, a file or the
  MCP server, lists recent files with their date and notes, and can go on where
  you were. A library that was just opened gets up to three suggestions.
- **Back and forward.** One history leads back through code, screens and tabs
  before the app closes. There is a forward button, and holding the back arrow
  lists recent places.
- **Two views of a function.** Disasm, Flowchart and Hex keep your place when you
  switch. A button beside the tabs shows two views at once, and these three
  keep to the same place.
- **Messages and running work.** Messages have a bar of their own with **Open**,
  **Share** or **Undo**, and errors stay until closed. A line above the
  navigation shows what is running, with progress and **Cancel**; a notification
  does the same for long jobs when you leave the app.
- **Easier to read.** No text is smaller than 11 sp, and every text color has a
  contrast of at least 4.5 to 1 in each theme, accent and page tint. TalkBack
  reads headings, and icon descriptions follow the chosen language.
- **A look of its own.** A phantom with bat wings and antennas is the new logo,
  with eight more to choose from under **Appearance**, each with a version for
  Android's single-color icons. It flies in over the mountains on the start
  screen. There is a night-blue **Phantom** theme too.
- **Packed relocations.** Current build tools store the list of pointers a
  library needs filled in in a compact form (RELR, or Android's APS2). ELFTrace
  now reads both. Before, C++ classes and `RegisterNatives` methods of an APS2
  library were missing, the emulator stopped at the first virtual call of either
  form, and Ghidra was given wrong pointer values for APS2. `elf_info` names the
  forms a library uses, and `patch` warns when the loader will write over the
  patched bytes.
- **Resource table fuzzing crash.** Adding an XML resource to a hostile table
  whose header claims `u32::MAX` packages overflowed the new package count.
  It now returns an error; the minimized input is replayed by
  `hostile_input_tests`.

## 4.3.0

- **IDA View.** A third list beside **Functions** and **JNI** shows the whole
  library in address order: instructions with names in place of addresses, and
  the strings and pointer slots between the code. It reads a page at a time,
  jumps to an address, goes back and forward and folds functions away. Tap a
  line to open it in Disasm; hold it to list its references, assemble, rename,
  carry a patch to identical copies, make a Frida hook, bookmark or trace.
- **Deobfuscation.** A new entry in the file's menu. It looks for scrambled
  strings (Base64, hex, XOR, with the key the code holds when there is one),
  text built on the stack, anti-debugging calls, system calls and traps, and
  functions that look like decryptors, which it can run in the emulator on your
  input. There is a decoder for one string, which shows the plain Base64 or
  hex decoding before its XOR guesses, and the findings that are safe to
  skip can be replaced with NOPs, on request or each time a file opens.
- **Views of the whole library.** **Security radar** (a score out of 100 and
  the findings by category), **Call graph**, **String heatmap**, **Clone
  functions** and **Patch history**, all in the file's menu.
- **Signature files and reports.** **Apply a signature file** and **Export
  signatures** in the menu; **Export report** writes what is known about the
  file as Markdown or HTML.
- **Flowchart.** It draws in four directions, a search dims the blocks that do
  not match, holding a block offers patches, and a block's actions include the
  list of references, rename and a Frida hook.
- **Appearance.** Settings has an **Appearance** row: dark, light, AMOLED or
  following the system, an accent color (a preset, your own, or taken from a
  picture), a tint for the page, text size, the code font (or a font file of
  your own). The code font is used by every code view and listing; the Hex
  view stays monospace.
- **Hindi and Russian.** Buttons, tabs, menus, headings and field names follow
  the language chosen under **Appearance**. Explanations, messages and
  technical names (IDA View, XREFs, JNI, NOP) stay in English.
- **Frida hooks for Frida 17.** The hook script no longer calls
  `Module.findBaseAddress`, which Frida 17 removed, so it failed on its first
  line. Hooks on 32-bit ARM Thumb functions now target the odd address Frida
  expects, and names containing quotes or backslashes no longer break the
  script.
- **Emulation.** **Stub returns** says what an imported function answers, and
  **Log import calls** records each call with its arguments and result
  (`stub_returns` and `stub_log` in `emulate_function`).
- **Plugins and apps.** **Share** copies your plugins to the clipboard and
  **Import** reads them back; the installed-app picker shows icons.
- **Deleting a plugin asks first**, naming the plugin.
- **Telegram group.** **Settings > Updates > Links** opens the Reverse
  Engineering Discussion group.
- **15 more MCP tools**, 79 in all: `deobf_scan`, `decode_string`,
  `deobf_stack_strings`, `deobf_emulate_decryptor`, `deobf_patch`,
  `security_radar`, `call_graph`, `string_heatmap`, `find_clones`,
  `patch_ideas`, `patch_callers`, `apk_rebuild` (an unsigned, aligned copy of
  an APK with one file replaced), `load_il2cpp_script`, `validate_plugin` and
  `add_plugin`.
- **MCP server settings.** The token is stored encrypted with a key in the
  Android Keystore. **Read only** mode refuses every call that changes a
  session or writes a file. A client configuration can be copied ready to
  paste, and the battery exemption that keeps the server answering with the
  screen off is one button.
- **Disassembly.** Branches and `adr` name their targets, and strings that
  32-bit Thumb code addresses with `ldr; add rX, pc` are found, with their
  references. `security_scan` also reports `radar_score`.
- **Monospace everywhere.** Code views, the Hex view and the Hermes patch
  editor load the platform's monospace font file. Some makers' builds (seen on
  ColorOS) draw their own proportional font when an app only asks for
  `monospace`, so listings there did not line up.
- **Large text.** In the flowchart and Disasm, addresses are no longer cut off
  or wrapped and a mnemonic no longer runs into its operands. The Files
  screen's buttons, the Disasm buttons and the Settings tabs move to a second
  row, and the Code and Analysis tabs scroll, instead of cutting names off.

Thanks to SDUDE for the ideas and suggestions he contributed to ELFTrace.

Checked with 809 Rust tests and 542 Kotlin tests. On a phone, with a copy
installed beside the app: smoke 16/16, screens 7/7, 22/22 targeted checks with
the same replies as the desktop server, path confinement 5/5, read-only mode
12/12, Frida hooks 6/6 with Frida 17, and an update from 4.2.0 that kept the MCP
token and the theme. On an emulator: smoke 16/16, screens 7/7, and the update
from the released 4.2.0 (10/10).

## 4.2.0

- **Edit the manifest before a rebuild.** **Rebuild App** now has switches for
  what testers change most: `android:debuggable`, cleartext traffic, exporting
  or unexporting components, and trusting user-installed certificates. Each
  switch is Keep, On or Off (Keep leaves it as declared); before **Rebuild**
  runs, ELFTrace shows the exact difference and any caveats. When an app has
  no network security config, trusting user certificates adds a new one and a
  resource for it without touching existing resources. **Rebuild App** is also
  in the package screen and package bar menus now, so a package can be rebuilt
  for its manifest alone. Checked with 766 Rust tests, 487 Kotlin tests, and on
  a phone: smoke 16/16, screens 7/7 and 11/11 targeted checks; an update from
  4.1.0 kept a pin, a name, a rename, a bookmark, a patch and a plugin (10/10).

## 4.1.0

- **Updates are tested.** `tools/update_test.py` installs the last release,
  leaves a pinned file, a name, a bookmark, a patch and a plugin in it, updates
  to the new APK and checks that all are kept; the emulator device test runs it
  from the newest release.
- **Callers found at once.** The calls and jumps of a library are indexed once,
  in the background after it opens, and kept until it is patched. Twenty
  callers questions on a 7 MB library took 0.73 s on a desktop and now take
  0.06 s (2.7 MB library: 0.12 s to under 0.002 s). Callers, call hierarchies,
  plugins and the MCP tools all use it, and the answers are the same.
- **Saved emulator runs.** The last 10 runs of each function are kept with
  their inputs. **Run** repeats one in a tap, holding it puts its inputs back
  in the form, and two runs can be compared side by side, with the changed lines
  marked; **Compare with last** shows what a patch or a new input changed.
- **Read a crash report.** **Crash Report** on Analysis > Emulate reads a
  tombstone or a logcat stack trace, pasted or from a file, and names every frame
  that is in the open library, matched by build ID. Each opens its code or the
  branches that lead to it, and a report from another build is pointed out. The
  MCP tool `read_crash` does the same for an assistant.
- **Search all the code.** The new **Search** tab under Analysis looks through
  every function of a library for a word in the decompiled code, an instruction,
  a number or calls to an imported function. Places show while it searches,
  **Stop** ends it, and tapping one opens it. The MCP tool `search_code` does
  the same for an assistant, page by page.
- **Change Java and Kotlin code.** On a method's bytecode, **Change** makes it
  return a fixed value at once, replaces one of its constants, or turns one of its
  conditions round. You see the instructions before and after, and **Rebuild
  App** puts the kept changes into a copy of the app. Rebuilding can now replace
  several files of a package at once.
- **Name and type variables in decompiled code.** Tap a parameter or local such
  as `param_1` or `iVar2` in the code to give it a name and a type. They are
  kept with your notes, exported with them, and an AI client can set them with
  the new `rename_variable` tool.
- **Carry your work over to a new version of a library.** When you open a
  library that has no names yet and an earlier one of the same file name has,
  ELFTrace offers to compare the two and carry names, bookmarks and their notes
  across. Each match shows how sure it is; the unsure ones start unticked.
  Recent Files can start it for any earlier copy.
- **Import notes.** Recent Files has **Import notes**, which reads a file made
  by **Export notes** and shows what it would add or change before merging:
  new names, bookmarks and patches, functions it would rename, and notes it
  would replace. A patch on bytes you already changed another way is left
  out. Notes for a library that is not in Recent Files are kept and appear
  when you open it, so work moves to a new phone or survives a reinstall.
- **Update notifications, if you want them.** Settings > Updates has a switch,
  off by default, that checks GitHub Releases daily or weekly in the
  background and posts a notification once for each new version. Android 13
  and later ask for the notification permission when you turn it on, not
  before. A tap on the notification opens Settings at Updates. The tab shows
  when the last background check ran and what it found, and says so when
  Android is not showing ELFTrace's notifications. Repeated checks send
  GitHub's ETag, so an unchanged release does not use up its hourly limit.
- **Install an update from the app.** When a newer release is out, **Download
  and install** fetches its APK and checks it before Android sees it: the
  SHA-256 must match the release's `SHA256SUMS` and GitHub's own digest, and
  the APK must be ELFTrace, newer, and signed with the same key as the app you
  have. Android then asks you to install it. The download shows its progress
  and can be canceled; a verified APK is kept, so a declined install can be
  tried again without downloading it twice. If Android first needs you to
  allow ELFTrace to install apps, the tab takes you to that switch.

## 4.0.0

Version 3.7.0 is skipped. Another clone's release numbering conflicts with the
next increment after 3.6.4, so this release is numbered 4.0.0.

- **Settings is now a dialog with General, Updates and About.** General keeps
  the day/night switch and opens the MCP Server. Updates shows the installed
  version and checks GitHub Releases on request for a newer one; it links to
  the release to download, without downloading or notifying by itself. About
  describes the app and links to the documentation and changelog for the
  installed version, plus the source code and issue tracker. Licenses moved
  under About.

## 3.6.4

- **An update of the app no longer deletes your own plugins.** Rules and scripts
  written on the Plugins screen were removed the first time a new version of
  ELFTrace started. The screen also took the built-in plugins for your own.
- **Pinned files no longer stop Android's backup.** They could take it past its
  25 MB limit, and Android then backs up nothing, notes included. Pinned files,
  and data the app can unpack again, now stay out of the cloud backup. A transfer
  to a new phone still takes the pinned files along.

## 3.6.3

- **Run works for Java methods registered through a table.** A library can hand
  Java a table of its methods instead of naming them `Java_…`. Those did not get
  the Java environment they expect, so a run stopped at address 0. They now run
  like any other native method, in the app and over MCP.
- **An address inside a function without a name finds the whole function.** In a
  stripped library, `path_to_offset`, `trace_value`, `function_info`, `decompile`
  and others took the address for the start of a new function. They now read the
  start and length from the library's unwind table, when it has one.
- **The Referenced filter for strings no longer misses some.** It left out strings
  loaded with a single `adr` instruction, and those followed by other data.
- **References name the function they are in** when it was recovered, registered
  with Java or has no name. The app showed **In: unknown**.
- **New guide page:** the [advanced walkthrough](docs/ADVANCED_WALKTHROUGH.md)
  takes a stripped library apart and explains how to read each result.

## 3.6.2

- **Method names from an Il2Cpp JSON are kept.** They were gone the next time the
  library was opened, and the `script.json` had to be loaded again. The app now
  keeps a compressed copy with your other work on that library. Names you gave
  yourself win over it. **Recent Files** shows that a library has one and can
  clear it. The copy is not part of Android's cloud backup, whose size limit it
  could exceed.
- **Loading an Il2Cpp JSON no longer pushes a library out of the recent files.**
  It took the place of one of the five copies the app keeps.

## 3.6.1

- **A reference that opens the middle of a function no longer hides the rest.**
  After such a jump, **Calls** listed no callers, **Run** started halfway through
  the function, **Decompile** showed only the part from there on, and a new name
  went to the wrong address. All of them now take the whole function, and so do
  the MCP tools `decompile` and `call_hierarchy`.
- **Compare Builds shows the names of the two files.** It showed those of the
  app's cached copies.
- **The Files list keeps its Functions or JNI filter** while you look at other
  screens. Opening another library shows everything again.

## 3.6.0

### The app

- **Edits to a Hermes bundle are kept.** They were lost when the bundle was
  closed. They now come back when it is opened again, as a library's patches do,
  and the last one can be undone.
- **The Hex tab searches the whole library.** It looked only at the 2 KB on
  screen. It takes bytes with wildcards or text and steps through the matches.
  It also shows the file header at address 0.
- **Function names in decompiled code can be tapped** to open or rename the
  function, see who uses it, or write a note. The title above the code offers
  the same.
- **Notes on functions.** They show above the code and in the bookmark list, and
  are part of the notes export.
- **A Security tab for libraries:** packers, root, emulator and debugger checks,
  cipher tables, and entropy per section. A finding opens in the hex view.
- **Components and Resources tabs for packages:** what an app declares and which
  parts other apps can reach; named resources with their values, by name, id or
  type.
- A mistyped argument of an emulation is now reported in the app instead of being
  left out.
- **Rebuild App:** puts a patched library or Hermes bundle back into the app it
  came from, splits included, signs it with a key made on the device, and
  installs it or saves it to Downloads. The app is not touched before Android has
  asked, and the copy is saved before the original can be uninstalled. Needs the permissions to request installing and uninstalling apps.
- **All installed apps can be opened,** not only those with a launcher icon, with
  a search field and the system apps on their own tab. Needs the permission to
  see all packages.
- **More emulation inputs in the app:** a buffer (shown again after the run), Java
  strings and objects, a call to make first, and the app a Context answers for.
- Opening a library of an app no longer writes over the open one when both have
  the same file name.
- Rules and scripts made on the Plugins screen are kept between starts; before,
  they were gone although the app had said "Saved".
- Opening another file closes the export, patch and string sheets about the
  previous one, and Native Links is only offered for a library of the package.

### Analysis

- **Callers of an exported function are complete:** a library calls its own
  exported functions through an import stub, and xrefs, the call hierarchy and
  patching callers now follow it, on all four architectures.
- A cancel stops `xrefs`, `call_hierarchy` and the plugin functions `get_xrefs`
  and `callers` at once. Before, a stopped search could end as a shorter list on
  x86, and patching the callers would have taken it for the whole one.
- `emulate_function` and `triage_constant` given a name run the function and not
  the import stub of the same name, which GNU-linked libraries put first.

### Build and libraries

- Updated libraries: `object`, `flate2`, `memchr`, `cpp_demangle` and `libc` in
  the engine, Compose, AndroidX Core, Kotlin and the Android build tools in the app.
- The build uses Gradle's open-source cache, and the nightly fuzz run names its
  Rust version, so updating the pinned action cannot change it.
- The crates that check APK signatures are current (`rsa` 0.10, the elliptic
  curves 0.14, the hashes 0.11). This closes RUSTSEC-2023-0071 and
  RUSTSEC-2026-0387, which concern private keys and did not affect ELFTrace. RSA
  keys from 512 to 16384 bits are still checked; a smaller one is reported as
  unsupported instead of being compared.
- The macOS server is built by its own workflow, so a missing Mac runner cannot
  hold up a release. Its archive and checksum file are attached when it is ready.
- ShellCheck and ktlint run in CI. The app's sources were formatted once.

## 3.5.0

### Access and limits

- **The MCP server on the phone asks for its token by default.** Any app with
  network access could connect to it and read and write the home folder. After
  the update a client that worked without a token gets `401`: copy the token
  from the MCP dialog into it, or turn "Require token" off in the settings.
  Someone who had saved those settings with the token off keeps it off.
- Letting other devices connect is a switch of its own, off by default. It came
  with the token before; whoever had the token on keeps LAN access.
- `elftrace-mcp --http` asks for the token in `ELFTRACE_MCP_TOKEN` when that is
  set, and refuses to listen on an address open to the network without one.
- Clients that send their request byte by byte no longer lock others out. 64
  such connections made every other client get `503`. A request's headers must
  arrive within 10 seconds and its body within two minutes, and when all places
  are taken the slowest unfinished one makes room. The token is checked before
  the body is read.
- Plugins cannot scan without end: a script may read the whole file 64 times,
  and a cancel or deadline stops a scan halfway. Run All in the app can be
  stopped.
- A plugin rule with a bad byte pattern, an unknown type or an empty pattern is
  reported instead of finding nothing, and the other rules still run. A script
  that fails keeps what it had reported.
- Files from other apps are taken as `content://` only. Another app could name
  a `file://` path in ELFTrace's own private folder.
- Packages with more than 512 MB of unpacked DEX are refused with a message
  instead of filling the memory.
- serde_json 1.0.157: earlier versions could overflow the stack on hostile JSON
  (RUSTSEC-2026-0650), which a client of the MCP server can send.
- Starting the server no longer blocks the screen while the decompiler's data
  is unpacked, and two starts at once no longer leave a listener that nothing
  can stop.
- New: Licenses in the start screen's menu lists every component with its
  terms. The app and the desktop server contain Unicorn, which is GPL-2.0.

### MCP

- The server speaks protocol revisions 2025-11-25 and 2026-07-28 as well. The
  latter has no `initialize` and no sessions: each request carries its version
  in `_meta` and repeats it in HTTP headers, `server/discover` describes the
  server, and closing the connection cancels a call. Both kinds of client use
  the same address at the same time.
- `export_code` decompiles many functions into one file: all named ones, all
  that discovery finds, or one function and what it calls to a given depth. The
  file is a C listing or a JSON project with each function's calls. It runs on a
  copy, so the library stays usable meanwhile, and a time limit leaves a whole
  file and the offset to go on from. 61 tools now.
- Every tool that reads a file takes `timeout_ms`. It covers the whole call,
  the wait for a busy file included, which was a fixed 30 seconds.
- Calls for the one Ghidra decompiler get their turn in order. `server_status`
  gives each running call's `queue_position` and the length of the queue, a
  progress note says how many are ahead, and the app's activity list shows it.
- `open_workspace` returns a handle for a separate set of edits, and every tool
  takes it as `workspace`. Clients without a session used to share one set of
  patches and renames. `close_workspace` ends it.
- Clients can attach the open file, the unsaved patches and any plugin manifest
  as resources, and offer five recipes as prompts: triage an app, a library or
  a React Native bundle, explain a function, compare two builds.
- An argument a tool does not have is an error that lists the ones it takes. It
  was ignored, so `list_symbols` with `query` instead of `filter` returned
  every symbol as if all had matched.
- Tools have titles, the allowed values of an argument are in its schema, and
  the tools that are easy to call wrongly carry examples. `elftrace-mcp
  --schemas` prints the tools with closed reply schemas, to generate a typed
  client.

### Patching

- `assemble`, `patch`, plugins and the app assemble ARM, Thumb, x86 and x86-64
  as well as many more arm64 instructions, several at a time with `;` between
  them. They read the syntax `disassemble` prints, and an error says what is
  wrong. It was a handful of arm64 instructions. Floating point and vector
  instructions still need hex bytes.
- Code shorter than the instruction it replaces is filled up with `nop`.
  Before, the rest of a longer x86 or Thumb instruction stayed and ran.
- `patch` takes `instruction`, and new kinds for the instruction at hand:
  `always`, `never` and `invert` for a conditional branch, `skip`, `skip_true`
  and `skip_false` for a call. `assemble` also returns the new code as listed,
  what it replaces and the padding.
- In the app the instruction sheet offers the same choices, and Assemble shows
  the old and new code, the bytes or the error while you type. A patch that is
  refused is reported as such instead of as done, and Jump follows x86 branches
  and calls.

### Emulator

- Raw syscalls are answered instead of ending the run, on all four
  architectures, and so are the libc calls a packed library makes: `mmap` and
  the rest of memory mapping, threads and locks, time, `ptrace`, signals and
  more string functions. There are no files, network or other processes, so
  such a call fails with the error code a device would give; it used to return
  0, which reads as a valid descriptor or pointer. `warnings` names every value
  that was assumed, and time does not depend on the host.
- Static locals are initialized. `__cxa_guard_acquire` returned 0, which means
  that another thread had done it, and `pthread_once` never ran its routine.
- Java fields written through JNI can be read back.
- JNI calls from 32-bit Thumb code work. The table led to Thumb stubs that ran
  as ARM code, so one call was answered four times and changed its arguments.
- `instruction_trace` returns the last instructions of a run with the registers
  each one changed, and `memory_diff` returns what is different in memory
  afterwards, before and after. Both are new arguments of `emulate_function`;
  the raw syscalls are in `syscalls`.
- Code that was unpacked to new memory is part of the trace, and a cancel stops
  it there.
- A failure while answering a call ends the run instead of the whole app.

### Decompiler

- A `switch` is recovered on ARM, Thumb, x86-64 and i386, and in the packed
  form Clang uses on arm64. It was arm64 with full addresses only; elsewhere the
  jump ended the C. Eight libraries of the NDK have 320 of them. A jump nothing
  puts a limit on stays an indirect jump, with a note.
- The flowchart and `path_to_offset` follow the cases on every
  architecture, and a table that lies in the code is no longer shown as
  instructions.
- With Ghidra, a switch it could not solve gets the table from the in-house
  search.
- ARM: a constant kept behind the code is printed as the number or the string
  instead of a read from an address, and conditional returns (`bxhi lr`) return.
- i386: a local keeps its name after a tail jump in the middle of a function,
  and `add edx, -0x69` subtracts instead of naming a register `-0x69`.
- arm64: data in the first 4 KB of a small library has its full address.
- The stack buffer of the C is as large as the frame, not always 512 bytes.

### Disassembler

- arm64 syscall 65 is labeled `readv` and 57 `close`; 65 was called `close`.
  About 30 more syscalls have a name.

### Desktop

- Releases include `elftrace-mcp` for Linux (x86-64 and arm64) and macOS (Apple
  silicon): the MCP server with Ghidra's decompiler, the plugins and the
  signature libraries in one folder, which it finds from its own place. See
  `docs/DESKTOP.md`.

### Library functions

- Signature libraries for OpenSSL (1.1.1 to 3.6), BoringSSL and the Flutter
  engine (nine releases, 3.27 to 3.50) come with the app, beside libc++. In a
  stripped `libflutter.so` of a known release 21,500 of 34,400 functions get
  their name back; most of the rest are fragments the compiler made. The APK
  grows by about 4 MB.
- arm64 signatures cover the whole function instead of its first 24 bytes, and
  ignore only what the linker fills in. A matched function also names the ones
  it calls, small ones included. From one Flutter release to the next, 27% of
  the old names were wrong; now 0.3% to 5% differ, mostly functions whose
  class or namespace was renamed. Files of older versions still work.
- New in the app: Library Functions in the menu of an open library lists what
  is known, by library, and names it when you say so. The names are kept.
- `identify_functions` uses every library when none is given, and says for each
  match how it was found and in which library. Helpers the compiler adds to
  every library are credited to `compiler-rt`. `build_signatures` can add
  further releases to a file (`append`) and compresses one named `.sigz`.
- Function discovery finds up to 100,000 functions instead of 40,000, which
  `libflutter.so` exceeds.
- A function renamed to a C++ symbol is shown demangled.

### Hermes

- Bundles of current React Native (bytecode v99) are read correctly. The opcode
  table had eight instructions the released compiler does not have, so every
  later one was taken for another: `===` was shown as `>=`, and `==` and the
  checks around `Function.prototype.call` were misread. Listings and JavaScript
  of a v99 bundle made with an earlier version are wrong in these places; HASM
  edited with one should be checked. In a production bundle `===` now appears
  on 55,000 lines.
- Built-in functions have their right names in v98 and v99, `spawnAsync` of
  every async function among them.
- `diff_builds` and Compare Builds compare two bundles: functions by their code
  without register numbers, so moved ids do not count as changes, with
  instructions side by side, and the strings only one side has. Two builds of
  50,000 functions take about five seconds on a desktop.
- The string editor shows what an edit changes while you type: how many
  instructions in how many functions use the string, each before and after, and
  whether it is a property name that every object shares. For MCP that is
  `dry_run` of `hbc_patch_string`.
- `hbc_string_xrefs` includes strings in object and array literals.
- `export_code` and the app's Export code write a bundle as one JavaScript file
  or a JSON project, with an optional source map. A release build's stack trace
  says `address at index.android.bundle:1:48213`; with the map, tools such as
  `metro-symbolicate` lead to the function in the exported file.
  `hbc_functions` finds the function for such a place as well.
- A text with accents or other non-ASCII letters is stored correctly when it
  has as many bytes as the old text.
- Functions with thousands of registers decompile faster.
- Canceling a Hermes decompile now stops it. hermes-decomp cannot be
  interrupted inside a function, so it ran on in a background thread and kept a
  core busy, for minutes on a large function. It runs in a process of its own
  now, which a cancel, a deadline or closing the bundle ends. A stack overflow
  in it falls back to the HASM listing instead of taking the app down.

### App

- One search and filter field everywhere: all of them have a clear button, no
  autocorrection and the same height, and Search on the keyboard goes to the
  next match in the decompiled code. The cursor of the script editor is visible
  in the dark theme.
- Tablets, unfolded phones and desktop windows: the navigation moves to the
  side, and on a wide window the code stays next to the list of functions,
  strings or plugins it is opened from. Choose Code to give it the whole
  width. Folding, unfolding or attaching a keyboard no longer restarts the
  screen.
- External keyboard: Ctrl+F search, Ctrl+G go to an address, Ctrl+C copy,
  Ctrl+E assemble over the selected instruction, Ctrl+D bookmark, Ctrl+O open,
  Ctrl+1 to 4 for the screens and Alt+Left for the previous function. Meta+/
  lists them.
- Several rows at once: hold a function or string (Select in an instruction's
  sheet), then tap more, or use Ctrl and Shift with a mouse. Copy them,
  bookmark functions, or replace instructions with NOPs.
- Opening a search puts the cursor in it. Copying a very long text says that it
  is too long, where it went beyond what Android's clipboard can carry.
- Names, bookmarks and patches are no longer lost. The app forgot everything
  about a file once five others had been opened, and also when Android had
  cleared its copy and the file was tapped in the recent list. Now they stay
  until they are cleared, and come back when the same file is opened again.
- New: Recent Files (Manage on the start screen, or the menu of an open file)
  lists every file the app remembers with what was noted in it. Pin a file to
  keep its copy, give it a name of your own, export its names, bookmarks and
  patches as JSON, clear or remove them, and free the space of copies. Hermes
  bundles are listed too.
- The launcher icon follows the themed icons setting of Android 13.
- The emulation result lists the memory a run changed, as text where it reads
  as text. A change inside the library opens in Disasm.
- Export code from the Code tab: this function, what it calls, or the whole
  library, as a C listing or a JSON project in Downloads. The sheet counts the
  functions first and shows progress, and the export goes on while you hide it,
  browse or patch.
- A package screen. An opened APK or installed app stays on Files as a bar of
  its own and opens a screen with four tabs: About (signature verdict with the
  certificate and any earlier keys, packers and frameworks, manifest leads,
  archive oddities, splits, DEX files, libraries), Classes, Strings and Uses.
  A class leads to its methods and fields, a method to its Dalvik listing, and
  an instruction to the method, class or string it names or to every other use
  of it. Back walks the links one by one.
- A `native` method in the class browser opens the function that implements it
  in Disasm, arm64 first.
- A package without native libraries opens on this screen; it used to end in a
  message that nothing was found.
- Native Links reads all APKs of an installed app together. The DEX files are
  in the base and the libraries in a split, so every method of such an app was
  listed as missing, and a tap looked for the library in the base only.
- A native link no longer lands in another app's library of the same name. The
  unpacked copy was named after the library alone, so with one app's
  `libflutter.so` open, a tap in a second app stayed in the first one's code.
  Old copies are now removed.

### APK

- `apk_info` reports the signing key's rotation in `signing.lineage`: every
  certificate, oldest first, with the capabilities Android still grants it.
  The proof is checked (each certificate signed by the key before it, the last
  one the package's signer), and a proof that does not hold makes the
  signature unverified, as it does on Android.
- `apk_resources` reads styles, arrays, plurals and attribute definitions
  (`kind` `bag`, with the parent and the named items) instead of returning no
  value, and gives colors, dimensions, fractions and theme attributes as text
  instead of a raw type and data word. Checked against aapt2 on 3,844 style
  items.

### CI

- Actions are pinned to commits, Cargo runs with `--locked`, the Gradle download
  and the committed decompiler library are checked against their hashes, and
  `cargo audit` runs every night.
- The workflow actions run on Node.js 24; the Node.js 20 versions are
  deprecated.

### APK signatures

- A package with bytes after the archive is no longer called verified: Android
  refuses it, and no signature covers them. `apk_info` also lists it under
  `anomalies`.
- P-384 and P-521 keys and RSA keys above 4096 bits are checked. They were
  reported as `unverified`.
- A new verdict, `unsupported`, for a signature this build cannot check, such
  as one over a verity tree alone. It says nothing about the content, and the
  app shows it as "Signature not checked" instead of as a wrong signature.

### In-house decompiler

- Structured C keeps every block and runs it in the right order. Loops were
  recognized by a few shapes and forced into them: a `while` tested its
  condition before the statements in front of it, a loop entered in the middle
  lost the call it starts with, and some `goto`s led to labels that were never
  written. Blocks are now placed by the dominator tree, each once, with every
  other edge a `break`, `continue` or `goto`; a test proves the result
  equivalent to the control-flow graph on random graphs and on all fixtures.
- Structured C computes what the original does: `double` values went through an
  integer, a division with remainder was left out, and x86 functions returned
  an undeclared `eax`. The linear and the structured form write statements with
  the same code now, and both are compiled and run against the source.
- The linear form declares the functions it calls. A tail call through the PLT
  is written as a call, not as `goto *x17`; an unknown jump ends in a trap
  instead of running into the next block. Names such as `f.cold` become valid C.
- ARM: a computed `pc` (`add pc, r0, r1`) is a jump, and an operand the lifter
  cannot read is shown as assembly.

### Tests

- 28 tests that passed without testing anything, because their fixtures were not
  in the repository, now run on small libraries built from
  `tests/fixtures_src/`. CI fails when a test skips itself.

### Deadlines

- `decompile` keeps its `timeout_ms`, and a cancel, in two more places: while
  it waits for another file's decompile, which could take minutes, and inside
  the in-house engine.
- The in-house engine handles deeply nested functions about 100 times faster (a
  function with 190 nested `if`s: 36 ms instead of 4.9 s) and stops indenting
  at 40 levels, so the text no longer grows with the square of the nesting. It
  also writes the same declarations in the same order every time.

### Robustness

- A split bundle can no longer multiply a small file into gigabytes of memory:
  its splits may not overlap in the file and share a limit of 500,000 entries.
  A split that is left out is the first item in `anomalies`.
- A damaged ELF with an executable section across the end of the address space
  no longer sends function discovery past it. Found by the new fuzz targets.

### Build and tests

- Six `cargo-fuzz` targets (ELF, APK, manifest, resource table, DEX, Hermes)
  and a workflow that runs them nightly. Inputs that crash one become fixtures
  replayed by the ordinary tests.
- The device job checks 14 server behaviors instead of 7 and drives the app's
  screens: an APK opened from another app, the class browser and the Plugins
  tab. A release carries the results as JSON.

## 3.4.0

### APK and DEX analysis

- **DEX tools.** Four new tools read the bytecode of an APK, a split bundle or
  a bare `.dex`: `dex_classes` (class list, or one class with its fields and
  methods), `dex_strings`, `dex_disasm` (one method as Dalvik instructions with
  names resolved and its exception handlers) and `dex_xrefs` (who uses a
  string, method, field or type). They page, can be canceled and report
  progress. The server now has 58 tools. Pinned in `tests/dex_tests.rs`,
  including a listing compared with `dexdump`.
- **Signatures are verified, not just listed.** v2, v3 and v3.1 signers are
  checked against the file: certificate key, signature and content digest. A
  JAR signature is checked when there is no signing block (`v1-unverified`
  means it does not check out), and a package
  whose signing block was stripped does not pass as signed.
- **Split bundles.** `.apks`, `.xapk` and `.apkm` files open as one package,
  base first, and their members are named `<split>.apk!/<member>`. A bundle
  counts as verified only when every split has the same signer.
- **Fingerprints and ZIP anomalies.** `apk_info` and `apk_batch` name packers,
  protections and frameworks recognized by shipped file names (a lead, with
  the file as evidence). `apk_list` and `apk_info` report ZIP tricks used
  against analysis tools: duplicate names, unknown compression methods, names
  that leave the archive. ZIP64 archives are read.
- **Manifests are read as Android reads them.** Attributes are found by
  resource id, so a package that blanks or swaps the names no longer hides
  `exported` or `debuggable`; references resolve through `resources.arsc`; a
  wrong document type is accepted; provider read/write permissions are
  reported per direction. Android 14's compact resource entries are read, and
  one damaged string or package no longer loses the whole table.

### Fixes from the whole-code audit

- **Emulator.** 32-bit libraries now load by their own header layout, symbol
  relocations add their addend, and stack arguments no longer overwrite the
  string argument. `printf` output with non-ASCII text could panic, and 64-bit
  values printed wrong on 32-bit. A setup call uses its own Thumb mode and
  reports when it did not finish.
- **Main decompiler on 32-bit libraries.** Symbol relocations were never
  applied, and an import pointer cleared the word after it. On ARM the call
  walk stopped at the first literal load, took `ble`/`blt`/`bls` for calls, and
  gave the last Thumb function only four bytes. Symbol relocations on 64-bit
  libraries used the symbol after the one they name.
- **Function list.** Untyped data symbols such as `_DYNAMIC` are no longer
  counted as functions.
- **x86 conditions after `test` were inverted** in the in-house decompiler:
  `x == 0` came out as `x != 0`. Pinned with compiled C in
  `tests/conditions_tests.rs`.
- **In-house decompiler results are checked by running them.** The C written
  for 78 small functions (AArch64, x86-64) and 36 (i386, ARM, Thumb), each
  built at `-O1` and `-O2`, is compiled and compared with the original source
  (`tests/roundtrip_tests.rs`). All now agree except one x86-64 jump table,
  which the output marks as not modeled. Before, 17 of the first 47 were
  wrong on x86-64. Fixed: a compare whose register or memory was overwritten
  before the branch; signed operations on 8-, 16- and 32-bit values; partial
  register writes on x86; shifted, extended and register-indexed operands;
  base updates (`[x0], #8`, `[x0, #8]!`); `movk`, `ccmp`, bit-field, `sbb` and
  64-bit `div`; dropped branches and calls; i386 arguments
  read from the wrong slot in a function with a stack frame; `push`/`pop`
  pairs, pushed call arguments, `ldrd`/`ldm` and 32-bit ARM extensions.
  Tail calls name the function they reach. An instruction or a condition that
  is not modeled is written as `__asm__` or `flags_cond`, never left out.
- **ARM32 decompilation.** A conditional store, call or return (`strne`,
  `blne`, `popne`) was written as if it always ran; `blx rN` lost its target;
  `pop {.., pc}` now ends a function; `bic` and `bfi` no longer count as
  branches, and a literal load no longer counts as a return.
- **`nop` patches cover the whole instruction.** One `nop` replaced the first
  byte of a 5-byte x86 `call`, or half of a 4-byte Thumb `bl`, and left the
  rest as code. Quick patches, plugin patches and "patch every caller" now
  size the patch at each address; a longer patch than the caller's instruction
  is skipped on x86.
- **Patching.** A plugin patch in several parts is written completely or not at
  all, and one undo takes it back. Patch propagation used only the first of
  several `;`-separated instructions; it now uses all and refuses a relative
  branch, which would reach a different target from every address. The
  assembler refuses branch targets and `mov` immediates that do not fit
  instead of encoding something else.
- **C++ classes and unwind data.** Virtual tables are found through the real
  Itanium layout and the relocations, with demangled names, on 32- and 64-bit
  files. `.eh_frame` honors the encodings its entries declare; the function
  count now equals `readelf`'s on six test libraries. Functions called from
  Thumb code are recorded as Thumb.
- **String references in stripped AArch64 libraries.** `adrp` + `add`/`ldr`
  pairs were decoded wrongly and mostly missed (23 found in a library that has
  about 3,000).
- **x86 code scans** continue after bytes that do not decode instead of
  stopping there, so callers behind a jump table are found.
- **`RegisterNatives` tables** that depend on relocations are read, on AArch64
  and ARM32.
- **Hermes string references** include every string an instruction names, not
  only the first.
- **A file replaced on disk is parsed again** on the next call, unless its
  session holds unsaved edits. Writes go through a temporary file and a
  rename, so saving over an open file cannot crash the server or leave half a
  file.
- **Cancel works over stdio and in the app.** The stdio server reads
  `notifications/cancelled` while a call runs. The app's Cancel button had no
  effect once a call had started, because its token was dropped at the start.
- **`find_pattern` has no 16 MiB cap** and finds overlapping matches.
- **App.** Opening a second file no longer shows the first one's string
  references, undo count, bookmarks or build diff; a file that fails to open
  leaves the current one in place; closing a bundle clears the MCP current
  file. The build-diff and native-links sheets crashed on two rows with the
  same name. Native Links opens libraries inside a bundle's splits. Trimming
  the cache no longer deletes a copy that is still being written.
- **IL2CPP script names** in the `Class$$Method` form and constructors parse.
- **Release checks.** `check_native_alignment.py` crashed on 32-bit
  libraries; `check_unit_test_results.py` now also rejects reports older than
  the app's own sources.

### Tests

- Deterministic mutation tests cover ZIP, manifests, resource tables, DEX and
  Hermes files beside ELF (`tests/hostile_input_tests.rs`), and a test checks
  the tool count and the links in the documents.

### MCP server

- **Function similarity and build diff (roadmap 28).** The new `diff_builds`
  tool compares two builds of one library: it extracts every function (symbol
  starts plus discovery for a stripped build), hashes the function's basic
  blocks with the same link-address masks `build_signatures` uses, and records
  the strings it loads and the calls it makes. Matching then uses stable names,
  exact bodies and a one-to-one score over that evidence, so a function that
  moved but did not change is unchanged, while a new/removed literal, a changed
  call, an added function or a vanished one is reported. Rows are ordered
  changed → added → removed → unchanged, paged (`offset`/`limit`) and filtered
  by name; each changed/added/removed row carries a bounded side-by-side
  listing. Pinned in `tests/diff_tests.rs` (fixtures `diff_v1.so` /
  `diff_v2.so`), `tests/home_folder_tests.rs`, `tests/output_schema_tests.rs`
  and `tests/mcp_tests.rs`.

- **Ghidra cache, progress, health and timeouts (roadmap 31).** The Ghidra
  bridge now keeps a bounded LRU cache of annotated decompiler listings keyed
  by the loaded image identity (path, globally unique patch revision, content
  fingerprint, symbol edition, helper generation) plus effective address,
  function name and machine/mode options. Repeating a decompile (including
  from another MCP session with the same untouched image) skips the decompiler
  entirely and never waits on its lock; a patch, undo, rename, symbol
  discovery, helper restart or Thumb-mode change makes a fresh entry. While a
  function is running, the helper forwards progress lines from the adapter's
  new optional `ghidra_set_progress` callback (plus its own loading and
  decompiling stages) to the MCP request, so SSE clients see the current stage
  instead of only elapsed time. `server_status` now reports the helper's
  restarts and a bounded tail of its captured stderr, which still holds
  diagnostics from a crashed child after the restart. `decompile` accepts
  `timeout_ms` (default 420000, at most 600000): the budget starts before
  waiting for a busy file, a blocked call stops waiting on its deadline, and a
  running helper that passes it is killed and restarted; a deadline that was
  already spent before a helper call sends anything leaves the idle child and
  its loaded image alone. Pinned in `tests/ghidra_cache_tests.rs`,
  `tests/helper_process_tests.rs`, `tests/v31_extension_tests.rs` and unit
  tests in `src/ghidra.rs`, `src/ghidra_helper.rs` and `src/request.rs`.

- **Per-client sessions keyed by `Mcp-Session-Id` (roadmap 2).** Over HTTP,
  `initialize` now creates a client session and returns its id in the
  `Mcp-Session-Id` response header. Every request carrying that header runs in
  that session's own view: it has its own files and caches, so a patch, rename
  or `close_file` in one client no longer reaches another, and its own
  request-id namespace, so `notifications/cancelled` for id 3 only stops that
  session's call. The parsed base image is shared, and a session's ELF or
  Hermes copy gets its own private mapping rather than a second heap copy.
  Unknown session ids (on POST, GET or DELETE) get 404 so the client
  initializes again; `DELETE /mcp` ends the session and cancels its running
  calls; the app's activity panel lists files from all sessions once. Requests
  without the header (and stdio) keep using the default session, and the
  session list evicts idle sessions past 32 (128 hard cap) while keeping
  edited or busy ones. Pinned in `tests/transport_session_tests.rs`.

### Hermes

- **Bundles open through a native mapping (roadmap 33).** Opening a Hermes
  bundle from the app used to read the whole file into a Kotlin `ByteArray`,
  copy it across JNI, parse it into another heap buffer and clone it again
  inside the parser. `HermesBundle::open_path` maps the file with a private
  `RawImage` (the ELF path), and the parser's duplicate `raw_bytes` copy is
  dropped after parsing and restored only when a patch needs it. The MCP
  server also opens bundles by path now.

### App

- **Cancel and elapsed time in the app's own decompile/emulate screens (roadmap 35).**
  Long native calls no longer leave the tab waiting: `dec0`, `emulateFunction`
  and `hbcDecompile0` accept a cancellation token, and the emulator installs a
  block hook that stops the run when the flag is set. The Decompile tab shows
  the in-house preview while the Ghidra run is in flight plus elapsed seconds
  and a Cancel button, and the Emulate panel shows the same for a run. The
  Hermes disassembly screen cancels its decompile with the same token. Pinned
  in `src/request.rs`, `src/emulator.rs`,
  `app/src/test/.../ui/components/EmulationPanelCancelTest.kt`.

- **Compare Builds in the open-file menu (roadmap 28).** The app now runs the
  same engine over the open image and a picked older `.so`; the sheet shows the
  summary counts, the changed/added/removed functions, and a side-by-side
  listing for a selected row. The second file is copied into its own `diff`
  cache folder (so it does not evict the open document) and nothing is patched
  or written. Pinned in `app/src/test/.../core/models/BuildDiffModelsTest.kt`
  and `app/src/test/.../ui/BuildDiffSheetTest.kt`.

- **Open `.so`, `.apk` and `.hbc` files from other apps (roadmap 32).**
  ELFTrace now appears in the Open with / Share chooser for content URIs
  carrying an APK, shared-library or octet-stream MIME type, and `.hbc`
  bundles are also recognized by their header magic when the provider supplies
  no filename. `MainActivity` (`singleTop`, so a second share lands in
  `onNewIntent`) queues the URI, brings up Files, and `HomeScreen` imports it
  through `InputCache` with the same magic probe and routing as the document
  picker: ELF and Hermes copies are cached and loaded through the ViewModel
  (updating the MCP current file), and APKs are scanned for `.so`/`.hbc`
  entries. Provider display names are still reduced to one path component.
  A `FileProvider` over `cache/` backs a new Share action in the open file's
  overflow menu for both ELF and Hermes documents. Pinned in
  `app/src/test/.../core/IncomingFileTest.kt` (classification, intent
  extraction, manifest resolution, provider path confinement).

## 3.3.0

### Fixes from the code audit

- **A symlink could carry a write out of the home folder.** For a target that
  did not exist, `physically_within` resolved only the direct parent and
  accepted it when that did not exist either, so an output such as
  `link/new/out.bin` (with `link` pointing outside the home folder) passed,
  and `create_dir_all` then created `new/` behind the link. The nearest
  existing ancestor is now resolved through symlinks, and a dangling link is
  refused. Pinned in `tests/home_folder_tests.rs`.
- **ARM32 quick patches used the wrong instruction set.** MCP `patch kind=`
  treated every ARM32 image as Thumb, writing a 2-byte Thumb `nop`/`bx lr`
  into ARM-mode functions. It now uses the JNI bridge's rule (Thumb bit set,
  or inside a Thumb function). `apply_quick_patch` also masks the Thumb bit,
  so `0x3d5` (a Thumb symbol value) is patched at `0x3d4` instead of failing
  the alignment check.
- **Edited sessions survive cache eviction.** Opening a ninth file dropped the
  least recently used session even when it held unsaved patches or renames.
  Eviction now skips sessions with edits (`ElfContext::has_unsaved_edits`,
  `HermesBundle::has_unsaved_edits`) or a running request, letting the cache
  grow to 16 before the oldest goes regardless.
- **HTTP status lines and bodies.** A 401 went out as `401 OK` (the reason
  table lacked it); every status now has its reason phrase, and error bodies
  are `text/plain`. An empty body, an unparsable or conflicting
  `Content-Length`, and a body cut short by the client were handled as an
  empty notification (`202`) or a truncated request; they now get `400`.
- **The accept loop no longer spins on socket errors.** An `accept` error
  other than `WouldBlock` (for example `EMFILE`) was retried at once, pegging
  a core while the descriptor shortage lasted; it now backs off 50 ms.
- **`input_bytes_text` works on its own.** `emulate_function` read it only
  when `input_bytes` was also present. It is now honored alone and listed in
  the tool's schema.
- **`HermesBridge.close` is synchronized** like `JNIBridge.close`, so two
  racing closes cannot free the native bundle twice.
- **The home-folder setting trims before expanding `~`,** so a pasted
  ` ~/ELFTrace` no longer becomes a literal `~` folder.

### MCP server

- **Chunked request bodies (roadmap 19).** `Transfer-Encoding: chunked` is
  decoded under the same 16 MiB cap (extensions and trailers allowed). Other
  transfer codings get `501`, a compressed body `415`, oversized headers
  `431`, and chunked plus `Content-Length` `400`. At most 64 connections and
  8 idle `GET /mcp` event streams are served at once; past that the client
  gets `503` with `Retry-After`. Each status is pinned in
  `tests/transport_session_tests.rs`.
- **Sessions survive a settings change (roadmap 20).** The in-app server's
  parsed files live in one process-wide `Host`, so changing the port, the
  token switch or the home folder (which restarts the listener) keeps unsaved
  MCP patches and renames. Tested by patching, restarting with a new token
  and listing the patch.
- **`~` in tool paths (roadmap 6).** `~` and `~/x` expand the way the
  home-folder setting does (`/storage/emulated/0` on the phone, `$HOME` on a
  desktop build) and are then confined like any other absolute path. Before,
  `~/x` became a literal `~` folder inside the home folder.
- **Whole-bundle scans can be canceled (roadmap 21).** The first
  `hbc_string_xrefs` / `hbc_function_calls` call scans every function of the
  bundle on a worker thread that could not see the request; the worker now
  inherits it, checks for a cancel every 256 functions and reports progress.
  A canceled scan is not cached. `discover_functions` checks every 1 MiB of
  code and `identify_functions` every 256 candidates; a canceled
  `identify_functions apply` renames nothing.
- **Build provenance (roadmap 17).** `build.rs` records the rustc version,
  target, profile, NDK revision, cargo-ndk version and the pinned
  hermes-decomp commit. `server_status` reports them under `build`, and
  `elftrace-mcp --version` prints them.

### App

- **Server activity in the MCP dialog (roadmap 14).** While the server runs,
  the dialog lists each running tool call with its elapsed time and progress
  and the files the MCP sessions hold (and which tool is busy on one), polled
  once a second. The data comes from `mcpStatus` (`activity`), the same as
  `server_status`.
- **The MCP token stays out of backups (roadmap 34).** `dataExtractionRules`
  and `fullBackupContent` exclude the `mcp_server` preferences from cloud
  backup and device transfer, so a restored install generates a new token.
  The settings panel has a NEW TOKEN action; a running server that requires
  the token restarts with it at once.

### Build and CI

- **One version, checked (roadmap 38).** `app/build.gradle.kts` writes the
  version once (`appVersion`) and derives `versionCode`
  (major×1000 + minor×100 + patch). `tools/check_version.py` fails CI unless
  `Cargo.toml`, Gradle and the newest `CHANGELOG.md` section agree, and on a
  tag also the tag and the top section.
- **Release checksums (roadmap 41).** The release job attaches `SHA256SUMS`
  (the APK and every `lib/arm64-v8a/*.so` in it) and repeats it in the
  release body.
- **`try_compile` stops at the first compiler that accepts the code (roadmap
  16)**, so the self-compile gate no longer also needs
  `clang --target=aarch64-linux-gnu` with glibc headers. Its scratch files
  (and the other accuracy-test temporaries) go to the target directory
  instead of `/tmp`.

## 3.2.1

### MCP server

- **Two path arguments are confined again.** `build_signatures reference`
  opened the raw argument and `emulate_function output_out` wrote to the raw
  argument; both now go through `resolve_path`, so inside the app they cannot
  leave the home folder. Both cases are pinned in
  `tests/home_folder_tests.rs`.
- **`strings` pages with `offset`.** It already took `limit`; `offset` makes a
  large string table pageable like `list_symbols` and the text tools. The reply
  now carries `offset` and the schema declares it.
- **Write-tool annotations cover every mutating tool.** `rename_function`,
  `identify_functions`, `emulate_function`, `apk_extract` and
  `build_signatures` were marked read-only although they rename the session,
  write a file, or both. They are now in `WRITE_TOOLS` (`readOnlyHint: false`),
  and `tests/mcp_tests.rs` lists the full set in both annotation tests. The
  `initialize` instructions and `elftrace-mcp --help` describe the same rule
  instead of naming only `patch`/`undo`/`save`.
- **DNS-rebinding origin check fixed.** `origin_is_local` collected numeric
  octets with a `filter_map`, so a hostname starting with a private IPv4
  address and followed by extra labels (or an incomplete one) counted as a
  private address. It now parses the authority strictly as `localhost`, an
  IPv4/IPv6 literal (with optional port) or rejects it. Tests include the
  spoofed origins.
- **Server restart waits for the old listener.** `start_server` set the stop
  flag and retried `bind` for 250 ms without waiting for the accept loop,
  which could fail on a quick settings change or toggle with "Address already
  in use". It now joins the old accept thread before binding, and maps an
  over-limit HTTP body or header block to a 413 response instead of dropping
  the connection.
- **CORS preflight works when a token is on.** `OPTIONS` is answered before
  the bearer check (a browser sends the preflight without credentials, then
  the real POST with the header); previously the 401 blocked browser-based
  clients on the LAN. The token still guards every actual request.
- **Output arguments never overwrite the input.** `save` and `hbc_save`
  refused this, but `apk_extract out`, `build_signatures out` and
  `emulate_function output_out` could replace the input binary with the
  extracted member, the signature JSON or the read-back bytes. `write_output`
  now takes the input path and refuses the same file (also through symlinks or
  `./`); pinned in `tests/home_folder_tests.rs`.
- **Hermes patch calls keep one session lock.** `hbc_patch_function`,
  `hbc_patch_string` and `hbc_save` locked the bundle twice in a row, so a
  concurrent `close_file` could replace the session between the read and the
  write. Each now holds one guard for both steps.
- **Three argument fixes.** `assemble` and `patch` with mnemonic text handed
  AArch64 encodings to ARM32/x86 images; mnemonics now error unless the image
  is AArch64, while raw hex bytes still work everywhere. `triage_constant`
  rejects an out-of-range `timeout_ms` instead of silently returning no runs.
  `find_pattern` uses checked section bounds. The `build_signatures out`
  description now says the default lands in the home folder, not beside the
  reference.

### Hermes

- **A failed patch restores the parsed tables.** hermes-decomp mutates its
  `BytecodeFile` in place before some errors (for example a failed finalize
  after writing the instructions cache). A failed `patch_function` or
  `patch_string` now re-parses the unchanged session bytes, so the next call
  does not see half-updated tables. Covered by a new test in `src/hermes.rs`.

### Analysis

- **`apk_extract` can take `classes.dex`.** `pick_library` searched only native
  entries even when `entry` named a member, although the tool description
  promised a DEX entry. An exact member name now matches any entry; an ABI or
  no name still picks a native library.
- **Deflate extraction respects both caps.** `apk::extract` trusted the
  header's size for `Vec::with_capacity` (a tiny hostile APK claiming 512 MB
  allocated up front), stopped silently at the cap, and never compared the
  inflated length with the header. It now grows a small buffer as bytes
  arrive, stops one byte past `MAX_ENTRY`, and rejects a size mismatch.
- **Malformed `resources.arsc` and AXML.** A type chunk with `type_id` 0
  underflowed `type_id as usize - 1` (debug panic, wrapped index in release);
  it now uses `checked_sub`. AXML UTF-16 strings decode with
  `String::from_utf16_lossy`, so surrogate pairs become one character instead
  of two replacement characters.
- **`apk_batch` is deterministic with a limit.** `collect` stopped after
  `limit * 4` entries in directory order before sorting, so a small `limit`
  could miss the alphabetically first files and a filter could miss matching
  files later in the folder. It now collects and sorts every match;
  `truncated` compares the match count with `limit` rather than the row count
  (which also omitted skipped oversized files).
- **ARM32 Thumb veneer lookup reads the mapped file offset.** `is_thumb_veneer`
  sliced `ctx.raw` at the virtual address; `vaddr_to_offset` makes it read
  the right bytes on images whose file offset differs from the vaddr.
- **ELF mapping stays inside the file.** `vaddr_to_offset` / `offset_to_vaddr`
  use checked arithmetic and reject offsets past the buffer, and
  `patch_bytes` uses checked bounds, so a crafted section/segment header
  cannot panic or slice out of range in `read_bytes`, xrefs or patching.
- **JNI entry points catch parser panics.** `init0`, `hbcOpen0`, `startMcp0`
  and the il2cpp loaders could unwind across `extern "C"` (which aborts the
  app) if a parser or worker-thread spawn panicked; they now return the same
  error/null result as other failures. `save0` uses the null-safe empty array
  helper on a bad handle.

### Android app

- **A failed MCP server start stops the service.** `Failed to start: cannot
  bind 127.0.0.1:8765: Address already in use (os error 98)` means another
  process on the phone already owns port 8765 (for example another MCP tool,
  or a second ELFTrace server instance), so Linux refused the socket bind
  with `EADDRINUSE` (error 98). After that error the foreground service used
  to stay alive with an ongoing error notification while the dialog showed
  "Server off", and a sticky restart could retry forever. The service now
  publishes the error, removes the foreground notification, posts a one-shot
  error notification without a Stop action and stops itself
  (`START_NOT_STICKY`); the dialog shows the reason in its toast, and a
  settings restart reports failure instead of "Saved — server restarted".
  To start it, stop the other listener or pick a free port in Settings.
- **Downloads export only replaces this app's own file.** `BinaryExport`
  deleted every Downloads row with the display name; with all-files access
  that could remove another app's or the user's file. The delete now also
  matches `OWNER_PACKAGE_NAME`.

### Build and release

- **The 3.2.0 GitHub release APK is replaced.** The one CI attached had
  versionCode 1 (CI set it to the run number) and was signed with the
  runner's throwaway debug key, so it could not update an installed 3.1.0.
  The replacement is built from the same source, versionCode 3200, signed
  with the key that signed 3.0.0 and 3.1.0, and checked on the phone (smoke
  7/7, 9/9 targeted checks). sha256: APK `95eb0be7…8d66c4c`,
  `libelftrace.so` `103870d7…6427521035`, `libelftrace_decomp.so`
  `06769b52…3e902f769`.
- CI keeps versionCode from `app/build.gradle.kts` and fails a build whose
  versionCode is below 3100. It restores both keys from repository secrets
  (`ELFT_RELEASE_KEYSTORE_B64`, `ELFT_RELEASE_KEYSTORE_PASS`,
  `ELFT_DEBUG_KEYSTORE_B64`); without them a tag gets no APK.
- **Release signing key.** Starting with 3.2.1, releases are signed with a
  dedicated ELFTrace key (`CN=ELFTrace`, SHA-256 `0fc9755f…b6afa0b3`)
  through APK Signature Scheme v3 key rotation. The lineage in
  `tools/signing/elftrace-lineage.bin`, signed once by the old key, lets
  Android 9 and newer update an installed 3.0.0 to 3.2.0 build in place and
  keep the app's data. The old key still signs v2 for Android 7 and 8, as
  rotation requires. The 3.2.0 APK on the Releases page predates this and is
  still signed with the old key only. `tools/sign_release.sh` signs locally
  and in CI.
- Tag releases come from a new `release` job that runs after the emulator
  smoke test passes. The emulator run now includes the cancel check.
- **Workflow permissions and signer check.** The workflow default is now
  `contents: read` (the `release` job keeps `contents: write`), and when the
  signing secrets are present the build fails unless the APK carries the
  ELFTrace release certificate SHA-256.
- **Device smoke script cleans up on every exit.** `tools/ci_device_smoke.sh`
  removes the scratch folder and port forward through an exit trap, fails
  fast if the server does not answer on 8765, and no longer leaves a service
  or forward behind after a failed run. `tools/host_test.sh` quotes the NDK and
  host clang paths, and `tools/check_unit_test_results.py` watches
  `gradle.properties` instead of the non-existent `gradle/libs.versions.toml`.
- **Tag releases get the versioned APK and CHANGELOG notes.** The `release`
  job names the built artifact `ELFTrace_<version>.apk`, uses the matching
  `CHANGELOG.md` section as the GitHub release body, and adds a line naming
  the tag and workflow that built the APK.

## 3.2.0

Output schemas for the MCP tool replies, the Hermes decompiler fallback and
pinned v99 fix, plus development tooling and an APK test fixture.

### MCP server

- **Output schemas (roadmap #5).** Every tool whose reply is JSON (52 of
  53) publishes an `outputSchema` in `tools/list` and returns its reply as
  `structuredContent` as well as text (MCP 2025-06-18). `decompile` is the
  one text tool and its description now says so. Descriptions that named
  keys the replies do not have are fixed: `hbc_info` returns `path` (not
  `file`), `hbc_functions` / `hbc_strings` return `functions` / `strings`
  (not `items`), and `hbc_patch_string`, `apk_list` and `apk_extract` list
  every key they return. `tests/output_schema_tests.rs` calls every tool and
  fails on any key its schema does not declare.

### Hermes

- **Decompiler failures fall back to disassembly (roadmap #7).** When
  hermes-decomp fails or panics on a function, `hbc_decompile` (and the app's
  Code tab) returns the function's HASM, headed by a comment with the
  decompiler's message, instead of an error. The reply says
  `"decompiled": false` and gives the message in `note`. A cancel and an
  unknown id are still errors.
- **Cause found upstream and fix pinned.** All 122 failures in a
  50,334-function Hermes test bundle are one hermes-decomp bug: HBC v99
  shortened the out-of-line ("large") function header from 37 to 36 bytes,
  and hermes-decomp still reads 37, so every overflowed function takes the
  next header's first byte as its flags. In that bundle it gives 21,133
  functions exception handlers instead of the real 2,295, which adds
  spurious try/catch blocks to the output and, when a made-up range runs
  backwards, panics. `Cargo.toml` now pins `FlyPhantomFly/hermes-decomp` at
  `12bc1fa` (upstream `ad4c924` plus the 36-byte v99 header read), offered
  upstream as
  [SymbioticSec/hermes-decomp#36](https://github.com/SymbioticSec/hermes-decomp/pull/36)
  (issue #35). All 122 functions now decompile and the spurious try/catch
  blocks are gone. When upstream merges it, pin upstream's merge commit
  instead. The HASM fallback stays for any future decompiler failure.

### Development

- `tools/build_engine.sh` builds the arm64 engine and the Ghidra helper into
  `jniLibs` with CI's settings. `tools/host_test.sh` runs the Rust tests on a
  host without `gcc-aarch64-linux-gnu` (NDK-clang shims, fixture built once).
- `docs/TESTING.md`: build, host test and device procedures, and results per
  version. `ROADMAP.md` gained a "Known limits" section.
- `tests/fixtures/sample.apk` (built by `tests/fixtures_src/build-apk.sh`
  with aapt2): a small unsigned APK with a compiled manifest, resources, an
  icon, a dex and an arm64 library, so the `apk_*` tools have a fixture.

## 3.1.0

Covers roadmap items 1, 2, 3, 8, 10 (libc++ only), 11 and 13.

### MCP server

- **Cancellation.** `notifications/cancelled` stops a running `tools/call`:
  a wait on a busy file, a Hermes decompile, a batch APK scan, a plugin
  script and a Ghidra decompile all check for it and reply "canceled by the
  client". The emulator is not interruptible (its runs are capped at 10 s).
  A canceled Hermes decompile frees the client and the bundle, but
  hermes-decomp cannot be stopped mid-function, so its worker thread runs on
  in the background until the function is done.
- **Progress.** A `tools/call` that sends `params._meta.progressToken` with
  `Accept: text/event-stream` is answered as an SSE stream: a
  `notifications/progress` every second (work done and total where the tool
  counts them, seconds elapsed otherwise), then the response. If the client
  hangs up the call is canceled. Clients that send neither get plain JSON
  as before.
- **`server_status`**: the running calls (id, tool, seconds, progress), the
  files held parsed and which call is using each, and where the decompiler
  runs.
- **`close_file`** drops the parsed copy of a file (ELF and Hermes) with
  its unsaved patches and renames, and reports what was thrown away.
  The 3.0.0 Hermes run showed why: a string patch from one run stayed in the
  server's session and changed the next run's output.
- **Paged replies.** `decompile`, `hbc_decompile` and `hbc_disasm` take
  `line_offset` / `line_limit`. A text over half the 16 MiB cap is paged
  automatically (20,000 lines) instead of being cut. Paged replies describe
  the page and the next offset.

### Decompiler

- **Ghidra runs in a helper process** (`elftrace-decomp`, shipped as
  `libelftrace_decomp.so`). A crash or hang in the decompiler costs one call:
  the helper is killed (120 s per function, or at once on cancel), the call
  falls back to the in-house decompiler, and the next call starts a fresh
  helper and reloads the image. Without the helper file the decompiler is
  loaded in-process as before (`ELFTRACE_DECOMP_INPROCESS=1` forces that).
  The APK now extracts native libraries at install
  (`useLegacyPackaging = true`), because only an extracted file can be
  executed.

### Analysis

- **Bundled signature libraries.** libc++ / libc++abi / libunwind from NDK
  r26, r27 and r29 (arm64), about 2,500 functions each, are shipped as
  assets. `identify_functions signatures="libcxx-ndk"` merges all three.
  `list_signatures` lists them, plus any `*.sig.json` in `<home>/signatures`.
  Rebuild with `tools/build_signature_libs.sh`.
- **`identify_functions` works on stripped images.** It only looked at
  symbols already named `sub_*`, so a stripped library offered nothing to
  match. It now also takes the functions the discovery pass finds. A name
  whose prologue matches more than one address is left out. Measured on a
  stripped NDK r27 library: 78 of 597 functions named, all 78 correct.

### Plugins

- **User plugins** in `<home>/plugins/*.json` are listed and run next to the
  bundled ones, over MCP and in the app's Plugins tab. The same `id` replaces the bundled plugin, which
  `list_plugins` marks `overridden`. Each row has a `source`.
- **New script functions**: `read_u8`, `read_bytes` (≤ 4096 bytes),
  `function_at`, `callers`, and `emulate` (200,000 instructions / 2 s per
  call, 16 calls per script). Scripts stop when the request is canceled.
- `docs/PLUGINS.md` documents the manifest format and the whole script API.

### CI

- **On-device job** (`device-test`): installs the APK on an x86_64 API 30
  emulator (arm64 runs through ARM translation) and runs
  `tools/device_smoke.py` against the app's MCP server.
  `tools/ci_device_smoke.sh` does the same on a rooted phone.
- The build checks that the helper is packaged.

## 3.0.0

Fixes for the defects found while reverse engineering and testing 2.0.0 on a
device, plus the design changes those fixes needed. The 2.0.0-fixed build
applied most of these as byte patches and smali hooks; here they are made in
the source.

### Security

- **The MCP server listens on loopback unless the token is on.** 2.0.0 always
  bound `0.0.0.0` with the token off by default, so anyone on the same Wi-Fi
  could read and write the home folder and patch files. Clients on the phone
  and computers using `adb forward` are unaffected. Turning the token on (Settings)
  opens the server to the LAN, as before. The dialog shows which mode is active
  and only shows the LAN address when it is reachable.
- **Every path a tool reads is confined to the home folder.**
  `identify_functions signatures=`, `run_plugin plugin=` (a manifest file)
  and `list_plugins dir=` read the argument as given: from any directory the
  app can read, and relative to the process working directory (`/`) rather
  than the home folder.
- **Patches are refused in data tables.** The shared "is this address
  executable" check accepted any section whose *name* contained `text`,
  `plt`, `init` or `fini`, so `.got.plt`, `.rela.plt`, `.init_array` and
  `.fini_array` counted as code. It now uses the section's `SHF_EXECINSTR`
  flag. The same check gates decompile, flowchart, plugin patches and Rhai
  `is_executable`.

### Fixes

- **The service sets up the decompiler and plugins itself** (`NativeBackend`).
  Before, only MainActivity did. A server started from the service (boot,
  `am start-foreground-service`, sticky restart) without the activity
  decompiled with the in-house fallback instead of Ghidra. In that case
  `list_plugins` / `run_plugin <id>` also failed with "no plugins directory
  found".
- **Bundled plugins are available to the MCP server**: they are unpacked into
  app storage and registered over JNI (`setPluginsDir0`).
  `ELFTRACE_PLUGINS_DIR` still overrides them.
- **`apk_batch` accepts the home folder itself** (`"."` or its path), not
  just its subfolders.
- **Reproducible plugin output.** The symbol table was a `HashMap`, so Rhai
  `find_symbols`, symbol rules, discovery and the Ghidra symbol feed iterated
  in a different order in every process. With the per-rule match cap, even the
  *set* of matches could change. It is now a `BTreeMap` in address order.
  2.0.0-fixed achieved this by zeroing std's hash keys. The source fix keeps
  HashDoS randomization everywhere else.
- **Large replies are no longer cut into invalid JSON.** The 400,000-byte
  reply cap is now 16 MiB (the HTTP body limit). A reply that still exceeds it
  is marked `isError`.
- `serverInfo.version` reports the engine version (it said 1.0.0 in 2.0.0).

### Design

- **The MCP server handles requests in parallel.** 2.0.0 held one lock around
  the whole host for every call, so a single long `hbc_decompile` (minutes on
  a large function) blocked every client and every tool. Each cached ELF or
  Hermes bundle now has its own lock: requests on other files, `initialize`,
  `tools/list` and `ping` are answered while it runs. A request on the busy
  file waits up to 30 s, then gets an error naming the tool that holds the
  file and how long it has been running, instead of hanging.
- Opening a file no longer holds the cache lock while the file is parsed.

### Tests

- `elftrace-core/tests/v3_regression_tests.rs`: one test per fix above
  (executable check on `.got.plt`/`.rela.plt`/`.init_array`/`.fini_array`,
  `patch` refused in the GOT, symbol order, a busy file not blocking other
  requests, the home folder itself, confined side paths, the registered
  plugins directory).
