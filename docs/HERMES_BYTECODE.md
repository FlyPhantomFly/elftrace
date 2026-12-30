# How Hermes bytecode works

React Native apps are written mostly in JavaScript. Before the app is shipped,
a compiler called `hermesc` turns that JavaScript into **Hermes bytecode**:
short instructions for the Hermes engine, which starts faster than reading the
source would. In an APK the result is usually `index.android.bundle`.

This page explains what is in such a file, how to read it and how a change to it
works. For the screens and buttons, see [Hermes bundles](HERMES.md).

The examples use a small program of ours, [`shop.js`](examples/shop.js), and the
bundle compiled from it, [`shop.hbc`](examples/shop.hbc) (816 bytes). Download
`shop.hbc` to your phone and open it in ELFTrace to follow along.

```js
var API = "https://api.example.invalid/v1";

function isMember(points) {
  return points >= 100;
}

function total(price, points) {
  if (isMember(points)) {
    return price * 0.9;
  }
  return price;
}

function receipt(name, price, points) {
  return "Thanks, " + name + ". Total: " + total(price, points);
}

print(receipt("Sam", 50, 20), API);
```

Run as it is, it prints:

```
Thanks, Sam. Total: 50 https://api.example.invalid/v1
```

## What is inside a bundle

| Part | What it holds |
|---|---|
| Header | A mark that says "this is Hermes", the bytecode version, a fingerprint of the source, the file's length and how many functions and strings there are |
| Tables | For each function: where its code starts, how long it is, how many parameters and registers it uses. Then the list of strings |
| Strings | Every name and piece of text, stored once. The code refers to them by number |
| Code | The instructions of each function |
| Debug information | Which place in the source each instruction came from, for error messages |
| Footer | A SHA-1 fingerprint of everything before it |

The file begins like this:

```
00000000: c61f bc03 c103 191f 6000 0000 96f8 58dd
```

The first eight bytes (`c6 1f bc 03 c1 03 19 1f`) are the Hermes mark. The next
four (`60 00 00 00`) are the version, read backwards as usual: `0x60`, which is
96. After that comes the SHA-1 of `shop.js`, the source this bundle was compiled
from.

The version matters. It changes as React Native moves on, and instructions
change with it. ELFTrace reads versions 40 to 100. No released compiler writes
100 yet, and ELFTrace reads it as one development build of Hermes writes it
(`64d47e223980`).

### The functions

| Number | Name | Parameters | Registers | Code starts at | Bytes |
|---|---|---|---|---|---|
| 0 | `global` | 1 | 17 | 344 | 110 |
| 1 | `isMember` | 2 | 2 | 454 | 12 |
| 2 | `total` | 3 | 12 | 466 | 41 |
| 3 | `receipt` | 4 | 14 | 507 | 46 |

Function 0, `global`, is the program's top level: everything that is not inside
another function. The parameter count includes `this`, which every JavaScript
function receives, so `isMember(points)` has two.

In a real app there are tens of thousands of functions, and many have no name.

### The strings

`shop.hbc` has ten:

| Number | Text | |
|---|---|---|
| 0 | `. Total: ` | |
| 1 | `Sam` | |
| 2 | `Thanks, ` | |
| 3 | `global` | |
| 4 | `https://api.example.invalid/v1` | |
| 5 | `API` | property name |
| 6 | `isMember` | property name |
| 7 | `receipt` | property name |
| 8 | `print` | property name |
| 9 | `total` | property name |

A *property name* is what comes after a dot, as in `shop.total`. It is shared by
everything that uses that name.

Strings are often the best way into a large app. A web address or an error
message is easy to recognize, and you can ask which functions use it.

## Reading the instructions

Hermes works with **registers**: numbered slots, `r0`, `r1` and so on, that each
function has to itself. An instruction names where its result goes first, then
what it works on.

### A short function

`isMember` is four instructions. The number on the left is the position in the
function, in hexadecimal.

```
0000  LoadParam r1, 1           r1 = the first argument (parameter 0 is `this`)
0003  LoadConstUInt8 r0, 100    r0 = 100
0006  GreaterEq r0, r1, r0      r0 = (r1 >= r0)
000a  Ret r0                    return r0
```

ELFTrace's **Decompile** tab turns it back into JavaScript:

```js
function isMember(arg0) {
  return arg0 >= 100;
}
```

The names of parameters and local variables are not stored, so they come back as
`arg0`, `arg1` and so on.

### A function with a call and a choice

```
0000  LoadParam r1, 1                    r1 = price
0003  GetGlobalObject r0                 r0 = the global object
0005  GetByIdShort r3, r0, 1, "isMember" r3 = r0.isMember
000a  LoadConstUndefined r2              r2 = undefined, the call's `this`
000c  LoadParam r0, 2                    r0 = points
000f  Call2 r0, r3, r2, r0               r0 = isMember(points)
0014  JmpTrue L25, r0                    if true, go to 25 (0019 below)
0017  Ret r1                             return price
0019  LoadConstDouble r0, 0.9            r0 = 0.9
0023  Mul r0, r1, r0                     r0 = price * 0.9
0027  Ret r0                             return r0
```

```js
function total(arg0, arg1) {
  if (globalThis.isMember(arg1)) {
    return arg0 * 0.9;
  } else {
    return arg0;
  }
}
```

Two details that puzzle people at first:

- In `GetByIdShort r3, r0, 1, "isMember"`, the `1` is a slot the engine uses to
  remember where it found the property. You can ignore it.
- A jump's target, such as `L25`, is written in ordinary numbers, while the
  positions on the left are hexadecimal. 25 is `0019`.

### The top level

`global` creates the three functions, stores each as a property of the global
object, and then makes the calls:

```
0014  CreateEnvironment r1
0016  CreateClosure r2, r1, 1          make function 1 (isMember)
001b  GetGlobalObject r0
001d  PutById r0, r2, 1, "isMember"    store it as globalThis.isMember
...
0050  LoadConstString r5, "Sam"
0054  LoadConstUInt8 r4, 50
0057  LoadConstUInt8 r1, 20
005a  Call4 r1, r6, r2, r5, r4, r1     receipt("Sam", 50, 20)
```

When you decompile function 0, the other functions appear as
`/* body not rendered: F1 */`. Open function 1 to read its body.

Decompiled code is a good reading of the bytecode, not the original source. It
may write things differently: here `"Thanks, " + name` comes back as
`` `Thanks, ${arg0}` ``. When something looks odd, check the **Disasm** tab,
which shows what the engine runs.

## How patching works

A patch changes the bundle, not the source. There are two main kinds: change a
piece of text, or change what a function does. We will do both, so that Sam gets
a new greeting and the member's discount.

### Change a piece of text

1. Open `receipt`, go to **Disasm** and tap **Patch String**.
2. Find `Thanks, ` and type `Goodbye, ` (with the space).
3. ELFTrace first shows where the string is used: one place, in `receipt`.

```
before:  LoadConstString r1, "Thanks, "
after:   LoadConstString r1, "Goodbye, "
```

4. Tap **Patch String** again to apply it.

The new text is one letter longer, and with padding the file grows from 816 to
820 bytes.
ELFTrace moves what follows and updates every position that points there.

Check the number of uses before you change a string. One entry is shared by every
place that has the same text.

### Change what a function does

1. Open `isMember`, go to **Disasm** and tap **Edit HASM**. *HASM* is the text
   form of the instructions, as shown above.
2. Replace the four lines with these two:

```
0000  LoadConstTrue r0
0002  Ret r0
```

3. Tap **Apply Patch**.

The function now decompiles to `return true;`. It shrank from 12 bytes to 4, and
the bundle is 812 bytes.

`total` was not touched. It still asks `isMember`, and is now always told yes.
Changing the one function that answers a question is usually simpler than
changing every place that asks it.

If the text cannot be assembled, you get an error and nothing changes.

### The result

With both changes the program prints:

```
Goodbye, Sam. Total: 45 https://api.example.invalid/v1
```

We checked this by building `shop.js` as bytecode 60, making the same two
changes with ELFTrace and running the result in the Hermes engine. For the
version 96 file on this page, we checked that ELFTrace reads the changes back.

### What is taken care of for you

- The file's length and the SHA-1 footer are brought up to date.
- The source fingerprint in the header stays as it was. It names the source the
  bundle was compiled from, not what is in it now.
- Your changes are kept and can be undone. **Export** writes a new file with
  `_patched` in its name and leaves the original alone.

To use the changed bundle, it has to go back into the app, which must then be
signed again: see
[putting a change back into an app](PATCHING_AND_EMULATION.md#putting-a-change-back-into-an-app).
Only change apps that you own or have permission to change.

## The same with an AI assistant

Through [MCP](AI_CLIENTS.md), an assistant uses the same engine:

| To | Tool |
|---|---|
| See the version and counts | `hbc_info` |
| List functions and strings | `hbc_functions`, `hbc_strings` |
| Find which functions use a string | `hbc_string_xrefs` |
| Read a function | `hbc_disasm` (with `hasm` for the editable text), `hbc_decompile` |
| Preview and change a string | `hbc_patch_string` (with `dry_run` first) |
| Replace a function's instructions | `hbc_patch_function` |
| Write the changed bundle | `hbc_save` |
