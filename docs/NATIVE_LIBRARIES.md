# Native libraries

A native library is a file of compiled code, usually ending in `.so`. Android
apps use them for speed, to reuse C and C++ code, and sometimes to make their
logic harder to read. The file format is called ELF;
[how an ELF library is put together](ELF_FILES.md) walks through one.

If you are new, try [Your first exercise](FIRST_EXERCISE.md) first. To see these
tools used together on one library, follow the
[advanced walkthrough](ADVANCED_WALKTHROUGH.md).

## The overview

After you open a library, the **Files** screen shows a card with its name,
processor type, the number of libraries it depends on and the number of symbols.

Tap the card to see the **binary layout**: processor, entry point, the libraries
it needs, and its *segments* and *sections* (the labeled regions of the file).

## Find a function

The list under the card holds the file's symbols.

- **All** shows everything.
- **Functions** shows only code.
- **JNI** shows functions that Java or Kotlin code can call. These are good
  starting points in an Android library.

Tap the magnifying glass to search by name or address. Long-press an entry to
select several, then bookmark or copy them.

## Read the whole library in one list

Choose **IDA View**, beside **Functions** and **JNI**, to see every instruction
in the library in address order, with the text and pointers that sit between
the functions. Addresses that have a name are shown by name.

The list comes a page at a time. **NEXT PAGE**, **PREV PAGE** and **START**
move between pages, and the jump field takes an address on any page; **BACK**
and **FWD** return to where you were. Tap the line that starts a function to
fold it away, or tap it again to open it. The search field narrows the page you
are on.

Tap an instruction to open it in **Disasm**. Hold it for more: its
cross-references, **Assemble**, **Rename**, **Propagate** (find identical code
and patch it the same way), a Frida hook, a bookmark, a trace, or a copy of the
line. **COPY** takes the whole page and **RANGE** the lines between where you
are and where you last jumped.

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

The star bookmarks the function. The arrows take you back to the code you read
before and forward again; hold the back arrow for a list of recent places.
Android's own back goes the same way, screen by screen, before it leaves the app.

Changing between **Disasm**, **Flowchart** and **Hex** keeps your place in the
function. The button at the end of the tabs shows two views at once, side by side
on a wide window and one above the other on a phone. When you scroll
**Disasm** or **Hex**, or tap a block of the flowchart, the other view follows. **Decompile** does not follow, because its lines
carry no addresses.

Tap an instruction for more actions. **Jump** follows a branch or call, **Find
XREFs** lists the code that refers to the address, **Rename** gives the function
a name of your choosing, and **Frida** writes a hook script for
[Frida](https://frida.re/) 17 or later, a tool for watching a program while it
runs. The patching actions are covered in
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
of instructions. It makes loops and decisions easy to see. The arrow button
turns the drawing: downwards, upwards, left to right or right to left. The
magnifying glass dims the blocks that do not match what you type.

Hold a block to work on its first instruction: go to it in **Disasm**, list its
cross-references, assemble a patch, rename the function or write a Frida hook.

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

## Hidden text and anti-debugging

Some libraries keep their text scrambled, or check whether someone is watching
them run. Go to **Analysis**, then **Tools**, and tap **Deobfuscation**. It has
five tabs.

- **Auto** shows what a scan of the whole library found: text it could
  unscramble, and functions that look like they do the unscrambling
  (*decryptors*). You can run a decryptor in the emulator on an input of your
  choosing and read the result.
- **Decoder** unscrambles one piece of text you paste, trying XOR, RC4, Base64
  and hex.
- **Stack strings** lists text that the code writes into memory piece by piece,
  so that it never appears whole in the file.
- **Patterns** lists anti-debugging calls, system calls, traps and similar. You
  can replace a finding with `NOP`, an instruction that does nothing.

**Scan on open** runs the scan whenever a library is opened. **Auto NOP safe
findings** also patches the findings that can be skipped without changing
anything else the program does. Patches can be undone, and the file is not
written until you save.

The scan goes by patterns, so treat its results as leads to verify.

### Flattened functions

The fifth tab, **Flattening**, is for one particular disguise. Some protectors
cut a function into steps and put them all inside one loop. A number, the
*state*, says which step comes next, and a *dispatcher* at the top of the loop
jumps there. The decompiled code then shows a long loop full of comparisons, and
you cannot see which step follows which.

1. Tap **Find flattened functions**. Or, with a function open, tap **Check this
   function**.
2. Tap a function. ELFTrace runs it in the emulator and lists **Where each step
   goes**. A step with a condition shows both ways. Tap a line to open it in
   **Disasm**.
3. If it can, it offers **Apply patches**. The patches replace the trip through
   the dispatcher with a direct jump, so the decompiler shows more of the real
   shape of the function. **Take back** undoes them.

Often a few jumps are left alone. Then part of the loop and some of its
comparisons stay in the decompiled code; **Where each step goes** still gives
the whole order.

Patches are offered only when the patched copy did the same things as the
original in the emulator: the same calls, the same writes to memory and the same
results. The emulator does not go into the functions this one calls, so this is
good evidence but not a proof. Keep the original file.

Ways it cannot follow are listed under **Left as they are**, with the reason.
A common one is that the next step depends on data, such as what you typed.
Another is that the next step may have been chosen earlier in the function, so
one jump would not fit every case. ELFTrace says so and does not guess. Nothing is patched in a function
whose dispatcher turns out to act on data, because then it is not flattening but
the program's own logic.

A dispatcher that reads its next block from a table of pointers or offsets and
jumps through a register is followed as well, on AArch64, ARM, Thumb, x86-64
and i386. The table is read from the loaded image, and only entries that still
land inside the function count. A comparison tree entered at several points is
scored by the code it covers. When one dispatcher is nested inside a step of
another, both are found and the outer loop's ways out are offered first.

Where a step stretches over a comparison tree, **Disasm** shows the recovered
successors as comments on the branch or comparison they belong to.

An empty list means no flattening of this kind was recognized. It does not mean
the code is not protected in another way.

### Fake branches

The sixth tab, **Fake branches**, is for another disguise, often found next to
flattening. A protector adds an `if` whose answer is always the same, and puts
code that never runs on the other side. A typical test is whether
`x * (x - 1)` is even, which it always is. You cannot tell from the listing that
one side is dead.

1. Tap **Find fake branches**. Or, with a function open, tap **Check this
   function**.
2. Tap a function. Under **Always the same way**, each line says where the
   branch always goes and which stored values decide it. Tap a line to open it
   in **Disasm**.
3. Tap **Apply patches**. A branch that always jumps becomes a plain jump, and
   one that never jumps becomes `NOP`, so the decompiler stops showing the dead
   side. **Take back** undoes it.

ELFTrace offers a branch only when nothing in the library can change what it
tests: no instruction writes the value, and its address is never handed to code
that could. If it cannot read part of the library, it offers nothing. A test
that depends on what you typed, or on anything read while the program runs, is
left alone. Under **Left as they are** you can see which tests of stored values
were kept, and why.

The patched copy must do the same as the original in the emulator before it is
offered. It is good evidence, not a proof, because two things are outside what
ELFTrace looks at: other libraries that write into this one without being given
an address, and called functions, which the comparison does not enter. Keep the
original file.

A few kinds are not folded. Some optimized 32-bit ARM code tests the value
without a branch, so there is nothing to fold. A branch inside a Thumb `it`
block is left as it is.

## Views of the whole library

The **Tools** tab on the **Analysis** screen lists everything ELFTrace can do
with the open file, and shows the last result of each tool. Among them:

- **Security radar** opens the **Security** tab. Its score out of 100 is higher
  the harder the library works at hiding itself.
- **Call graph**: which function calls which, and how often. Type to filter,
  and tap a row to open the function that is called.
- **String heatmap**: the functions that use the most text, with examples. They
  are often a good place to start.
- **Clone functions**: groups of functions with the same code.

**Patch history**, in the menu on the file card, lists the changes you have made
to the library, with the bytes before and after. It can be saved to a file.

## Search all the code

Go to **Analysis**, then **Search**, to look through every function of the
library at once. Choose what to look for:

- **Code**: a word in the decompiled code, such as `strcmp` or `"license"`.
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
`sub_` followed by an address. Three things help. They are on the **Analysis**
screen, under **Tools**.

- **Recover Functions** looks for places where functions start and adds them to
  the list.
- **Library Functions** recognizes well-known code from libc++, OpenSSL,
  BoringSSL and the Flutter engine, and names it for you. You choose which
  matches to apply. This works on 64-bit ARM libraries.
- **Il2Cpp JSON** is for Unity games. Load the `script.json` produced by
  [Il2CppDumper](https://github.com/Perfare/Il2CppDumper) to name the game's
  methods. ELFTrace keeps a compressed copy, so the names are there the next
  time you open the library.

**Library Functions** knows the libraries that ship with ELFTrace. To use a
signature file of your own, choose **Apply a signature file**. To make one from a
library that still has its names, choose **Export** in the menu on the file card,
then **Signatures**.

Then rename functions yourself as you work out what they do. A good name makes
every function that calls it easier to read.

## Compare two versions

To see what changed in an update:

1. Open the newer library.
2. Go to **Analysis**, then **Tools**, and tap **Compare Builds**.
3. Pick the older file and run the comparison.

Functions are listed as changed, added, removed or unchanged. Tap one to see the
two side by side.

## Write a report

Choose **Export** in the menu on the file card, then **Report (Markdown)**. It
writes a summary of the library to a file in your Download folder: its details,
the security findings, any plugin findings and the patches you made. **Report
(HTML)** writes the same as a web page. Your names and notes are not in it; **Export notes** saves
those.

## Export code

The export button on the **Decompile** tab saves many functions at once: this
function, this function and what it calls, all named functions, or all
functions. Choose a single C file for reading, or a JSON project for other
programs. The file goes to your Download folder.

Large libraries take a long time, up to an hour with Ghidra. **Quick** uses the
built-in decompiler, which is much faster and gives rougher code. You can hide
the export and keep working. If you leave ELFTrace, a notification shows how far
it is. Android still limits how long an app may work out of sight, so keep
ELFTrace open for a very large library.

## Plugins

The **Plugins** screen runs ready-made searches: root and debugger detection,
certificate pinning, packers, cryptographic constants, hard-coded secrets and
more. Tap a plugin to run it, or **Scan All**. Tap a finding to jump to it.

A finding is a lead. Check the code before drawing conclusions.

The **Rule** and **Script** buttons let you make your own search, which the app
keeps for next time. The bin icon on one of your own deletes it; ELFTrace asks
first. You can also write plugins as files, as described in
[Writing plugins](PLUGINS.md).
