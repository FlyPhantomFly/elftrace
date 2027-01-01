# Running and patching code

## Run a function

The emulator runs a single function on a simulated processor. It answers
questions such as "what does this return for this input?" or "what text does this
build?" without starting the app it came from.

You can start it in two places: the **Run** button above the disassembly, or
**Analysis**, then **Emulate**.

### Inputs

All inputs are optional.

| Field | What to enter |
|---|---|
| **Arguments** | Numbers separated by commas, decimal or hex, such as `0x1, 100`. They fill the registers the function reads its parameters from. |
| **Stack string** | Text the function should receive. ELFTrace puts it in memory and passes a pointer to it as the first parameter. |
| **Offset** | An address inside the function, for example from a crash report. **Path** lists the decisions needed to get there, and **Run** stops when it arrives. |

**More Inputs** holds the ones you need less often:

| Field | What to enter |
|---|---|
| **Buffer** | Bytes or text put in memory and passed as the first parameter. The result shows what the function left in it. |
| **Add Java String**, **Add Java Object** | A value for a parameter of a native method. Parameters count from 0, and a method's own first parameter is number 2. |
| **Call first** | A function to run beforehand in the same memory, such as one that sets things up. |
| **Package name**, **Path of its APK** | The answers a function gets if it asks which app it is in. |
| **Stub returns** | What an outside function should answer, such as `fgets=0, getenv=hello`. A number is returned as it is; anything else is returned as text. `*` at the start or end of a name matches many, such as `str*`, and `*` alone matches all. |
| **Log import calls** | Records each call to an outside function, with its first four arguments and what it got back. |

### Reading the result

| Line | Meaning |
|---|---|
| **Return** | The value the function gave back |
| **Return string** | The text at that value, if it points to text |
| **Imports** | Outside functions it called, and how often |
| **Stub calls** | The calls one by one, when **Log import calls** is on: up to 128 |
| **Writes** and **Memory Changes** | What it changed in memory |
| **Trace** | The route it took |
| **Notes** | Anything ELFTrace had to assume |

Read the notes. If the emulator had to guess a value, the result may not match a
real device.

The line above the results says how the run ended. If it is not **Returned
normally**, the function did not finish, so do not trust **Return**.

A function that needs files, a network connection or a running Android app may
stop early. That is a limit of emulation, not necessarily a fault in the file.

### Earlier runs

ELFTrace keeps the last 10 runs of each function, with their inputs, for as
long as the file is in Recent Files. They are listed under **Earlier runs** in
the form:

- **Run** runs it again with the same inputs, in one tap.
- Touch and hold a run to put its inputs back in the form and change them.
- Tap two runs, then **Compare**, to see them side by side. The lines that
  differ are marked.

After a run, **Compare with last** shows at once what changed since the run
before: the effect of a patch, or of another input. **Forget** removes a run.

## Read a crash report

When an app crashes in a native library, Android writes a *tombstone* and prints
a stack trace to logcat. Its lines look like this:

```
#00 pc 000000000006bc98  /data/app/…/lib/arm64/libfoo.so (BuildId: 1f2e…)
```

On **Analysis > Tools**, tap **Crash Report** (it is on **Emulate** too). Paste the report, or tap
**Open File** to pick a tombstone or a saved logcat, then tap **Read**.

ELFTrace lists the frames of the thread that crashed, and of any other thread
that passes through the library. Frames in the open library are named by
function and offset. For each one:

- **Code** opens the instruction in **Disasm**.
- **Path** lists the branches taken from the start of the function to that
  place. Tap one to see it.

A frame is matched by its *build ID*, a fingerprint of the exact build, when the
report has one, and otherwise by the library's name. If the report names the
library but with another build ID, ELFTrace says so and does not match it: the
offsets belong to another version. Open the library from the app version that
crashed.

## Patch a function

A *patch* replaces instructions with different ones. ELFTrace applies patches to
its copy in memory, so you can experiment freely. A patch overwrites bytes in
place: nothing moves and the file does not grow. For a worked example with the
bytes before and after, see
[how patching works](ELF_FILES.md#how-patching-works).

Tap an instruction in **Disasm**.

### One-tap patches

Under **PATCH**:

| Button | Effect at the tapped instruction |
|---|---|
| **NOP** | Do nothing. The instruction is skipped. |
| **False** | Return false (0) from the function |
| **True** | Return true (1) from the function |
| **Void** | Return without setting a value |

**True** and **False** are two instructions on ARM and x86: on 64-bit ARM they
replace the instruction you tapped and the one after it. **NOP** and **Void**
replace one. So check that a function has at least two instructions: on one that
is only a `ret` or `bx lr` there is no room for them. ELFTrace then refuses, and
names the function that would be written over. Versions up to 4.7.0 write over
the start of that function without a warning.

To force a whole function's answer, apply **True** or **False** to its *first*
instruction. Returning from the middle of a function can leave the processor's
stack in a bad state and crash the program, so only do that if you know the code
allows it.

Some newer libraries begin each function with `bti c` or `paciasp`. Besides
their other work, these mark the function as a legal target for a call through a
pointer, and a phone that enforces this stops the app when the mark is gone. If
a function starts with `bti c`, apply **True** or **False** to the *second*
instruction. If it starts with `paciasp`, first tap it, **Assemble** `bti c`
over it, then apply the patch to the second instruction.

On a conditional branch you are also offered **Always**, **Never** and
**Invert**, which decide which way the program goes. Think about what the branch
is for. One that ends a loop may then loop forever, and the check in front of a
`switch` (`cmp` and `bhi`) keeps the program inside its table of cases.

On a call you are offered **Skip**, **Skip, return 0** and **Skip, return 1**.
**Skip** leaves the call out and keeps whatever was in the result register, often
the first argument. The other two put 0 or 1 there. A function that ends by
jumping to another one with a plain `b` is not offered **Skip**.

### 32-bit code with `it` blocks

Much 32-bit ARM code is Thumb, where an `it` instruction (`it ne`, `itt eq`,
`ite gt`) makes the next one to four instructions conditional, one for each
letter after the `i`. Each place in the block holds one instruction, 2 or 4
bytes long. A 4-byte instruction is the one whose listing shows four bytes.

ELFTrace keeps a block in step:

- **NOP** over a 4-byte instruction writes one 4-byte `nop.w`, so the conditions
  stay where they were.
- **Assemble** replaces an instruction with one of the same size and the same
  condition. You may type the mnemonic with or without the condition (`mov` or
  `moveq` in a place that runs when `eq`). It refuses what cannot go there, such
  as two instructions in the place of one, or a conditional branch.
- To change the `it` itself, replace the whole block with it.
- **True** and **False** are refused inside a block, where the return would
  happen only under the block's condition.
- A branch inside a block is offered **Never**, and not **Always** or
  **Invert**.

**Versions up to 4.7.0 do not do this.** **NOP** over a 4-byte instruction
writes two 2-byte ones there, and the block's conditions fall on the wrong
instructions without a warning. In those versions, **Assemble** `nop.w` to
remove a 4-byte instruction, replace it only with another 4-byte one (such as
`mov.w r0, #1`), and do not type a conditional branch: the processor rejects the
result. A branch inside a block is offered none of the three buttons.

### Write your own instructions

Tap **Assemble** and type one or more instructions, separated by semicolons:

```
mov w0, #1; ret
```

You see the old code, the new code and the bytes before you apply anything. If
the new code is shorter than the instruction it replaces, the gap is filled with
`nop`. If it is longer, it goes over the instructions that follow, so check the
old code shown to see what you are losing.

ELFTrace assembles ARM (32 and 64-bit) instructions as its listing prints them,
vector and floating point ones included. On x86 it assembles the common integer,
memory, branch and call instructions; for others you can type the raw bytes in
hex. The first rare instruction of a session takes a few seconds, while ELFTrace
indexes what the disassembler knows. Versions up to 4.7.0 assemble no floating
point or vector instructions, and also lack `ccmp`, `adc`, `ldxr` and a few like
them.

An arm64 listing shows a negative step after a load or store as
`#0xfffffffffffffff8`. You can type it as it is shown, or as `#-8`; versions up
to 4.7.0 take only `#-8`.

**Run** works on the patched code, so try a patch there before you export. In
our tests on patched arm64, ARM and Thumb functions it gave the same results as
a real processor.

### Several places at once

**Select** starts a selection, so you can tap more rows and **NOP** them
together. **Propagate** looks for other copies of the same code, which compilers
often create, and lets you review them before patching.

## Undo

Tap an instruction and choose **Undo**. The number beside it is how many patches
can be undone.

## Save the patched library

Tap an instruction and choose **Export**. ELFTrace writes a new file, named like
`libname_patched.so`, to your Download folder.

## Putting a change back into an app

ELFTrace can put a patched library, a changed
[Hermes bundle](HERMES.md), [code changes](APK_AND_DEX.md#change-a-method) or
manifest switches back into an app. For a library or bundle, the file has to
have been opened from that app or package, through **Apps** or **Open**;
changes to code go back from the bar on the package screen. To rebuild for
code or manifest changes alone, choose **Rebuild App** in the package screen's
menu (or on the package bar on **Files**). That also signs a package that has no
valid signature, such as a copy an AI assistant made, without changing anything
else.

1. Make your patch, code changes or manifest switches.
2. Open **Rebuild App** (from the file card menu on **Files**, or from the
   package's menu).
3. Under **Manifest switches**, flip any of the four switches you want:
   - **Debuggable**: sets `android:debuggable` on `<application>` so `run-as`
     and debuggers can attach.
   - **Cleartext traffic**: sets `android:usesCleartextTraffic`. When the app
     already uses a network security config, its `base-config` gets
     `cleartextTrafficPermitted` too, because Android ignores the manifest
     flag whenever a network security config is present.
   - **Exported components**: sets `android:exported` on activities,
     activity-aliases, services, receivers and providers in every APK part
     (**Export all** or **Unexport all**).
   - **Trust user certificates**: adds `certificates src="user"` to trust
     anchors alongside the certificates already there (system CAs are kept).
     If the app has no network security config, ELFTrace adds one — a new
     resource in `resources.arsc` and a new XML file, never overwriting an
     existing one — and points `android:networkSecurityConfig` at it. A newly
     added config keeps the app's current cleartext setting.

   Each switch starts at **Keep**, which leaves that setting alone. **Difference
   before rebuild** lists what changes and any notes (for example components
   that still require a permission, domain configs that set their own
   `cleartextTrafficPermitted`, or a launcher activity that would stop being
   exported). **Rebuild** stays off until that difference has loaded cleanly,
   and stays off when nothing would change, unless the package still needs a
   signature.
4. Tap **Rebuild**. ELFTrace makes a copy of the app with your changes in it and
   signs it with a key that it keeps on your phone. Split apps are rebuilt with
   all their parts; `android:exported` changes apply to split manifests too.
5. Choose **Save to Downloads** to keep the file, or **Install**. Android asks
   you to confirm an install, and may first ask you to allow ELFTrace to
   install apps.

Changing a switch after a copy is built clears that copy so you cannot install
one built with different settings. Switch choices are not kept once you close
the sheet.

Read this before you install:

- **The copy has a new signature.** Apps that check their signature may refuse to
  run, and signing in with a Google account or push messages can stop working.
- **Android will not replace the original** with a copy signed differently. You
  have to uninstall the original first, which **deletes its data** on the phone.
  ELFTrace saves the rebuilt app to Downloads before you do.
- After the first install, later rebuilds update the copy and keep its data.

Patch only software you own or have permission to modify.
