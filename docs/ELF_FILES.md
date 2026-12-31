# How an ELF library is put together

ELF is the file format of native libraries, the `.so` files inside Android apps.
Knowing its parts helps you understand what ELFTrace shows and where to look. This page shows
how to read one and how patching it works.

The example is [`libvault.so`](examples/libvault.so), a 6 KB practice library
for 64-bit ARM, built from [`vault.c`](examples/vault.c). Download it to your
phone and open it to follow along. The
[advanced walkthrough](ADVANCED_WALKTHROUGH.md) takes it apart step by step;
this page explains the format itself.

## The big picture

```
+------------------------+
| ELF header             |  what kind of file this is, and where the lists are
+------------------------+
| program headers        |  segments: what to load into memory, and how
+------------------------+
| the contents           |  code, constants, names, data
+------------------------+
| section headers        |  labels for each region, used by tools
+------------------------+
```

The same bytes are described twice. **Segments** are what the phone reads to
load the library. **Sections** are finer labels that tools use; the phone ignores
them, and a protected library may have removed them.

## The header

The first 64 bytes:

```
00000000: 7f45 4c46 0201 0100 0000 0000 0000 0000  .ELF............
00000010: 0300 b700 0100 0000 0000 0000 0000 0000  ................
00000020: 4000 0000 0000 0000 0011 0000 0000 0000  @...............
00000030: 0000 0000 4000 3800 0900 4000 1600 1500  ....@.8...@.....
```

Numbers are stored smallest byte first, so `b7 00` is `0x00b7`.

| Position | Bytes | Meaning |
|---|---|---|
| 0 | `7f 45 4c 46` | The mark of an ELF file |
| 4 | `02` | 64-bit |
| 5 | `01` | Smallest byte first |
| 16 | `03 00` | A shared library |
| 18 | `b7 00` | Processor: 64-bit ARM (AArch64) |
| 24 | all zero | No entry point: a library is entered through its functions |
| 32 | `40 00 …` | The program headers start at byte 64 |
| 40 | `00 11 …` | The section headers start at `0x1100` |
| 56 | `09 00` | 9 program headers |
| 60 | `16 00` | 22 section headers |

## Segments

`libvault.so` has nine. The ones worth knowing:

| Segment | Access | In the file at | Loaded at | What it is |
|---|---|---|---|---|
| `PT_LOAD` | read, run | `0x0` | `0x0` | Headers, names, constants and code |
| `PT_LOAD` | read, write | `0xcd0` | `0x4cd0` | Data |
| `PT_LOAD` | read, write | none | `0x8ed0` | 33 bytes of variables that start as zero |
| `PT_DYNAMIC` | read, write | `0xd00` | `0x4d00` | The loader's to-do list: libraries needed, where the names and fix-ups are |
| `GNU_RELRO` | read | `0xcd0` | `0x4cd0` | Data that becomes read-only once loading is done |

Notice that a place in the file and its address in memory are not the same: the
data is at byte `0xcd0` of the file and at address `0x4cd0` in memory. ELFTrace
shows addresses. In the **Hex** tab, **Calc** converts between the two.

No segment can be both written and run. That is normal, and a library that asks
for both deserves a closer look.

## Sections

| Section | Address | Bytes | What is in it |
|---|---|---|---|
| `.dynsym` | `0x2d0` | 264 | The table of names shared with other libraries |
| `.dynstr` | `0x430` | 119 | The text of those names |
| `.rela.dyn`, `.rela.plt` | `0x4a8`, `0x538` | 144, 216 | Fix-ups made while loading |
| `.rodata` | `0x610` | 158 | Text and other constants |
| `.eh_frame` | `0x720` | 392 | Where each function starts and ends |
| `.text` | `0x8a8` | 876 | The code |
| `.plt` | `0xc20` | 176 | Short stubs for calls into other libraries |
| `.data.rel.ro` | `0x4cd0` | 32 | Constant data that holds addresses |
| `.fini_array` | `0x4cf0` | 16 | Functions to run when the library is unloaded |
| `.dynamic` | `0x4d00` | 368 | The loader's to-do list again |
| `.got.plt` | `0x4e70` | 96 | Addresses of the borrowed functions |
| `.bss` | `0x8ed0` | 33 | Variables that start as zero |

## Names

The `.dynsym` table holds ten names. One is what the library offers to others,
`JNI_OnLoad`. The other nine it borrows from the system's C library: `fopen`,
`fgets`, `strlen` and so on.

Every other function in `vault.c` has no name in the file. The library was built
to leave them out (`-s -fvisibility=hidden`), as most release libraries are.
That is what **stripped** means.

## Calling into another library

The code cannot know where `fopen` will be on a given phone. So it calls a
16-byte **stub** in `.plt` (for `fopen`, at `0xc70`). The stub reads an address
from `.got.plt` and jumps there. While loading the library, the phone writes the
real address of `fopen` into that place.

## Fix-ups while loading

A library can be loaded anywhere in memory, so any address stored in its data
has to be adjusted. Each such place has an entry, called a **relocation**.
`libvault.so` has 15.

Three of them are worth seeing. They fill a small table in `.data.rel.ro`:

| Place | Points to | Which is |
|---|---|---|
| `0x4cd8` | `0x645` | the text `unlock` |
| `0x4ce0` | `0x64c` | the text `(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;` |
| `0x4ce8` | `0x990` | a function |

This is how the library tells Java which function is behind the method
`unlock`: a name, a type and an address. The function itself has no name in the
file, yet ELFTrace reads the table and lists `0x990` as `unlock`.

## Text

`.rodata` holds the library's constants: `/proc/self/status`, `TracerPid:`,
`com/example/vault/Vault`, `denied`, and some bytes that look like nonsense. Text
often says what code is for before you read any of it. The nonsense is something
the library hides, which the walkthrough uncovers.

## Code that runs by itself

A library may list functions in `.init_array`, to run as soon as it is loaded,
and in `.fini_array`, to run when it is unloaded. `libvault.so` has only the
second kind. In a protected library, look at `.init_array` first: hidden text is
often unpacked there, before anything else happens.

## Where functions start

To handle crashes, a library records where each function starts and ends, in
`.eh_frame`. This survives stripping. ELFTrace's **Recover Functions** reads it:
here it finds 10 more functions and names each one `sub_` followed by its
address, such as `sub_00000A68`.

## Reading the instructions

`.text` holds machine code. Every instruction of 64-bit ARM is 4 bytes, and
ELFTrace shows each one with its address. The processor works in *registers*:

| Register | What it is |
|---|---|
| `x0` to `x30` | 64-bit registers. `w0` is the lower 32 bits of `x0`, and so on |
| `x0` to `x7` | A function's parameters, in order. The answer comes back in `x0` |
| `x29`, `x30` | Where the caller's frame is, and where to return to |
| `sp` | The top of the stack |

| Instructions | What they do |
|---|---|
| `mov`, `add`, `sub`, `eor` | Copy, add, subtract, XOR |
| `ldr`, `ldp` / `str`, `stp` | Read from memory / write to memory |
| `adr`, or `adrp` and `add` | Put the address of something in a register |
| `cmp`, then `b.eq`, `b.ne`, … | Compare, then jump if the result was so |
| `cbz`, `cbnz` | Jump if a register is zero / is not zero |
| `b`, `bl`, `blr`, `br` | Jump, call, call the address in a register, jump to it |
| `ret` | Return |

Here is the heart of `unlock`, the function at `0x990`:

```
09e4  bl    #0xa68          call the debugger check
09e8  cbz   w0, #0x9f8      it answered 0: go on at 9f8
09ec  adrp  x24, #0         it did not: x24 = the address of "denied"
09f0  add   x24, x24, #0x685
09f4  b     #0xa14          ... and skip to the end
09f8  mov   x0, x23         first parameter: the name
09fc  mov   x1, x22         second parameter: the code
0a00  bl    #0xb3c          call the check of the code
0a04  cbz   w0, #0x9ec      it answered 0: go back to "denied"
0a08  bl    #0xba4          it did not: unscramble the web address
0a0c  nop
0a10  adr   x24, #0x8ed0    x24 = where the web address is now
```

`bl` followed by `cbz` or `cbnz` is the shape of most checks: ask a function,
then decide. ELFTrace marks a jump backwards with `loop`, as it does at `0a04`.
This one is not a loop.

## How patching works

A patch overwrites bytes where they are. Nothing moves and the file stays the
same size. So:

- Every instruction is 4 bytes. If your new code needs more instructions than
  the one you tapped, it goes over the instructions after it.
- A new text or table cannot be longer than the old one. There is something else
  right behind it.

Three ways to change what `libvault.so` answers, each undone with **Undo**. Run
**Recover Functions** first, and try each on the unchanged library. To check one,
open `unlock [Dynamic JNI]`, tap **Run**, **More Inputs**, add a Java string
`ada` as number 2 and `00000000`, a wrong code, as number 3, and run it. Before
any patch the **Return string** is `denied`.

### Change which way a branch goes

Tap the `cbz` at `0xA04` and choose **Never**:

```
before:  0a04  cbz  w0, #0x9ec     40 ff ff 34
after:   0a04  nop                 1f 20 03 d5
```

The refusal is never taken: the wrong code now returns
`https://vault.example/api/unlock`.

**Invert** instead turns `cbz` into `cbnz` (`40 ff ff 35`). That swaps the
answers: wrong codes are accepted and the right one, `181fcd65`, is refused.
**Never** removes the question; **Invert** asks it backwards.

### Change what a function answers

Open `sub_00000B3C`, the check of the code, tap its first instruction and choose
**True**:

```
before:  0b3c  stp  x29, x30, [sp, #-0x20]!    fd 7b be a9
         0b40  stp  x20, x19, [sp, #0x10]      f4 4f 01 a9
after:   0b3c  mov  w0, #1                     20 00 80 52
         0b40  ret                             c0 03 5f d6
```

**True** writes two instructions, so two are replaced. **Decompile** now shows
`return 1;`. The rest of the function is still in the file and never runs.

The difference from the first patch: this one changes the answer for every
caller of the function, the first only what one caller does with it.

### Change a byte of data

The text `denied` starts at `0x685`. On the **Hex** tab, tap the arrow beside
the address (**Go to Address**), stay on **Go To**, enter `0x685` and tap
**Jump**. The rows now begin at `00000680`. If you had already scrolled further
down, versions up to 4.7.0 may not move to it: scroll up. Tap the row that starts at
`00000680`, then **Edit**, and change the sixth byte from `64` (`d`) to `44`
(`D`):

```
before:  69 6E 67 3B 00 64 65 6E
after:   69 6E 67 3B 00 44 65 6E
```

Run `unlock` again: the answer is `Denied`. A text ends at its first zero byte,
so this one could be made shorter but not longer: one byte after its zero, at
`0x68C`, is the `r` that the library gives to `fopen`.

### Before you rely on a patch

- **Some places are filled in while loading.** The pointers under
  [Fix-ups while loading](#fix-ups-while-loading) are written by the phone, so a
  change to them in the file is lost. The **Hex** tab does not warn you; an
  assistant's `patch` tool does.
- **Very short functions and Thumb `it` blocks** need care, or a patch reaches
  further than you meant: see
  [patching a function](PATCHING_AND_EMULATION.md#patch-a-function).
- **Addresses are not file positions.** ELFTrace takes addresses. Another tool
  may want the position in the file: convert with **Hex**, then **Calc**.
- **An exported library is only a file.** The app must be
  [rebuilt and signed](PATCHING_AND_EMULATION.md#putting-a-change-back-into-an-app)
  to use it, and an app that checks its own files or signature can notice.

## Where to see each part in ELFTrace

| Part | Where |
|---|---|
| Processor, libraries needed, segments, sections | Open the file, then tap its card on the **Files** screen |
| Names | The list under the card: **All**, **Functions**, **JNI** |
| Every instruction in address order | **IDA View** |
| One function | Tap it: **Disasm**, **Decompile**, **Flowchart**, **Hex** |
| Text, and the code that uses it | **Analysis**, then **Strings** |
| Functions without names | **Analysis**, **Tools**, **Recover Functions** |
| An address as a place in the file | **Hex**, then **Calc** |

An [AI assistant](AI_CLIENTS.md) gets the same through `elf_info` (header,
segments and sections), `list_symbols`, `strings`, `discover_functions`,
`disassemble`, `decompile` and `xrefs`.

To keep going, read [Native libraries](NATIVE_LIBRARIES.md).
