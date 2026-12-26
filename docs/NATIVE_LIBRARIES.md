# Native libraries

A native library is a file of compiled code, usually ending in `.so`. Android
apps use them for speed, to reuse C and C++ code, and sometimes to make their
logic harder to read. The file format is called ELF.

If you are new, try [Your first exercise](FIRST_EXERCISE.md) first. To see these
tools used together on one library, follow the
[advanced walkthrough](ADVANCED_WALKTHROUGH.md).

## The overview

After you open a library, the **Files** screen shows a card with its name,
processor type, the number of libraries it depends on and the number of symbols.

Tap the card to see the **binary layout**: processor, entry point, the libraries
it needs, and its *segments* and *sections* (the labelled regions of the file).

## Find a function

The list under the card holds the file's symbols.

- **All** shows everything.
- **Functions** shows only code.
- **JNI** shows functions that Java or Kotlin code can call. These are good
  starting points in an Android library.

Tap the magnifying glass to search by name or address. Long-press an entry to
select several, then bookmark or copy them.

## Read a function

Tap a function to open it on the **Code** screen. The four tabs show it in
different ways.

### Disasm

The processor's instructions, one per line, with notes where ELFTrace can tell
what is being called or which text is being loaded.

The buttons above the code:

| Button | What it does |
|---|---|
| **Run** | Run this function in the [emulator](PATCHING_AND_EMULATION.md#run-a-function) |
| **Go To** | Jump to an address |
| **Calls** | List who calls this function (**Callers**) and what it calls (**Callees**) |
| **Trace** | Follow one register: where its value came from and where it goes |

The star bookmarks the function, and the arrow takes you back to the previous
one.

Tap an instruction for more actions. **Jump** follows a branch or call, **Find
XREFs** lists the code that refers to the address, **Rename** gives the function
a name of your choosing, and **Frida** writes a hook script for
[Frida](https://frida.re/), a tool for watching a program while it runs. The
patching actions are covered in
[Running and patching code](PATCHING_AND_EMULATION.md).

### Decompile

The function rewritten as C-like code. You can search it, copy it, or export it.

Function names in the code can be tapped. You can **Open** the function,
**Rename** it, **Find Uses** of it, or **Add Note**. The title above the code
offers the same for the function you are reading. A note shows above the code and
in your bookmark list, and adding one bookmarks the function.

Variables can be tapped too: the names the decompiler makes up, such as
`param_1`, `iVar2` or `local_28`. Give one a name that says what it holds, and
if you know it, a type such as `char *` or `struct session *`. The name replaces
the made-up one everywhere in the function, and the type shows in its
declaration. A name you gave is shown in italics; tap it again to change it or
**Reset** it. The type is only written into the declaration: the decompiler does
not use it, so the casts in the rest of the code stay. Names and types are kept
with your other notes and go into **Export notes**.

Decompiling a large function can take a while. The screen shows the elapsed time
and a **Cancel** button.

### Flowchart

The function drawn as blocks joined by arrows, one block for each straight run
of instructions. It makes loops and decisions easy to see.

### Hex

The raw bytes. The arrows move 2 KB at a time, and the button beside them opens
a box with three choices:

- **Go To** jumps to an address.
- **Find** searches the whole library for **Text**, or for **Bytes**, where `?`
  stands for any digit, as in `FF 03 ?? D1`. Arrows step through the matches.
- **Calc** is a small calculator that converts between memory addresses and file
  positions.

Tap a row to edit its bytes or to open that address as instructions.

## Start from a clue: strings

*Strings* are the pieces of text stored in the file: messages, file paths, web
addresses, names of functions looked up at run time. They are often the fastest
way into an unfamiliar library.

1. Go to **Analysis**, then **Strings**.
2. Type part of a word in the filter. **Referenced** shows only text that some
   code uses.
3. Tap a string to see its cross-references, then tap one to open that code.

After [**Recover Functions**](#when-names-are-missing), tapping a string goes
straight to the code. The **Referenced** filter needs that step too; before it, the
filter is empty.

## Cross-references

A *cross-reference*, or XREF, is a place in the code that points at something:
a call to a function, or a load of a string.

Some functions appear twice in the list, once with only 16 bytes. The short one
is a *stub* that calls from inside the library go through. You do not have to
care: asking for the callers of the real function includes those calls.

Calls made through a pointer that is computed while the program runs may not
appear at all.

## Security checks

Go to **Analysis**, then **Security**. ELFTrace looks for signs of a packer, for
root, emulator and debugger checks, and for the tables that common encryption
algorithms use. Tap a finding to see it in the **Hex** view.

The same screen shows *entropy*, a measure of how random the bytes look, for the
whole file and for each section. Code scores about 6 out of 8. Compressed or
encrypted data comes close to 8, which suggests that the real code is hidden.

These are leads to check, not proof.

## Search all the code

Go to **Analysis**, then **Search**, to look through every function of the
library at once. Choose what to look for:

- **Code**: a word in the decompiled code, such as `strcmp` or `"licence"`.
  This decompiles each function, so it is the slowest; leave **Quick
  decompiler** on unless you need Ghidra's output.
- **Instruction**: part of an instruction as the disassembly writes it, such as
  `svc` or `mrs x0, tpidr_el0`. Spaces and capitals do not matter.
- **Number**: a number the code uses, written `42`, `-1` or `0x2a`. Addresses
  that a branch jumps to are not counted.
- **Call**: calls to an imported function whose name contains the text, such
  as `ptrace` or `dlopen`.

Type it and tap **Search**. Places appear under the name of their function
while the search goes on, and **Stop** ends it. Tap a place to open it: an
instruction in **Disasm**, a line of code in **Decompile**. In a stripped
library, turn on **Unnamed functions too** to include the functions ELFTrace
finds itself.

A function shows its first 20 places and the list stops at 2000; the count says
how many more there were.

## When names are missing

A *stripped* library has had most of its names removed. Functions show up as
`sub_` followed by an address. Three things help. They are in the menu on the
file card.

- **Recover Functions** looks for places where functions start and adds them to
  the list.
- **Library Functions** recognises well-known code from libc++, OpenSSL,
  BoringSSL and the Flutter engine, and names it for you. You choose which
  matches to apply. This works on 64-bit ARM libraries.
- **Il2Cpp JSON** is for Unity games. Load the `script.json` produced by
  [Il2CppDumper](https://github.com/Perfare/Il2CppDumper) to name the game's
  methods. ELFTrace keeps a compressed copy, so the names are there the next
  time you open the library.

Then rename functions yourself as you work out what they do. A good name makes
every function that calls it easier to read.

## Compare two versions

To see what changed in an update:

1. Open the newer library.
2. In the menu on the file card, choose **Compare Builds**.
3. Pick the older file and run the comparison.

Functions are listed as changed, added, removed or unchanged. Tap one to see the
two side by side.

## Export code

The export button on the **Decompile** tab saves many functions at once: this
function, this function and what it calls, all named functions, or all
functions. Choose a single C file for reading, or a JSON project for other
programs. The file goes to your Download folder.

Large libraries take a long time, up to an hour with Ghidra. **Quick** uses the
built-in decompiler, which is much faster and gives rougher code. You can hide
the export and keep working, but leave ELFTrace open or Android may stop it.

## Plugins

The **Plugins** screen runs ready-made searches: root and debugger detection,
certificate pinning, packers, cryptographic constants, hard-coded secrets and
more. Tap a plugin to run it, or **Run All**. Tap a finding to jump to it.

A finding is a lead. Check the code before drawing conclusions.

The **Rule** and **Script** buttons let you make your own search, which the app
keeps for next time. You can also write plugins as files, as described in
[Writing plugins](PLUGINS.md).
