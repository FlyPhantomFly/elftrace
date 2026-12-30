# How an ELF library is put together

ELF is the file format of native libraries, the `.so` files inside Android apps.
Knowing its parts helps you understand what ELFTrace shows and where to look.

The example is [`libvault.so`](examples/libvault.so), a 6 KB practice library
for 64-bit ARM, built from [`vault.c`](examples/vault.c). Download it to your
phone and open it to follow along. The
[advanced walkthrough](ADVANCED_WALKTHROUGH.md) takes it apart step by step;
this page only shows how it is laid out.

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
