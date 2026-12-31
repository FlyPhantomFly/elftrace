# Glossary

**ABI.** The rules compiled code follows for one kind of processor. Android's
main one is `arm64-v8a`.

**Address.** The position of an instruction or piece of data, written in hex such
as `0x1c4b0`.

**APK.** The package file that installs an Android app.

**arm64, AArch64.** The 64-bit ARM processor architecture used by most phones.

**Assemble.** To turn written instructions into machine code bytes.

**Basic block.** A run of instructions with no branches into or out of its
middle.

**Branch.** An instruction that jumps elsewhere. A *conditional* branch jumps
only if something is true.

**Bytecode.** Instructions for a virtual machine rather than a real processor.
DEX and Hermes files contain bytecode.

**Call.** An instruction that runs another function and then returns.

**Closure.** A function together with the variables of the function it was made
in.

**Component.** One of the parts an Android app is made of: an activity,
service, receiver or provider.

**Cross-reference (XREF).** A place in the code that points to a given function,
string or piece of data.

**Decompile.** To rebuild readable, source-like code from compiled code.

**DEX.** The file holding an Android app's compiled Java and Kotlin code.

**Disassemble.** To show machine code as written instructions.

**ELF.** The file format of native libraries and programs on Android and Linux.

**Emulator.** A simulated processor used to run code safely.

**Entropy.** A measure of how random data looks. Very high values suggest it is
compressed or encrypted.

**Export.** A function or variable that a library offers to others.

**Frida.** A separate tool for watching and changing a program while it runs.

**Ghidra.** The open source analysis tool whose decompiler ELFTrace uses.

**Hash.** A number calculated from data such as a text. The same data always
gives the same number.

**HASM.** The written form of Hermes bytecode.

**Hermes.** The JavaScript engine used by React Native apps.

**Hex.** Base 16, the usual way to write bytes and addresses.

**Import.** A function a library needs from elsewhere.

**JNI.** The Java Native Interface, through which Java code and native code call
each other.

**Manifest.** The file in an APK that describes the app: its name, permissions
and parts.

**MCP.** Model Context Protocol, a standard for giving AI assistants tools.

**NOP.** "No operation", an instruction that does nothing.

**Obfuscation.** Deliberately making code hard to read.

**Opcode.** The byte or bits of an instruction that say which instruction it is.

**Operand.** What an instruction works on: a register, a number, an address.

**Packer.** A tool that hides or encrypts a program's code until it runs.

**Patch.** A change made to compiled code.

**Register.** A small, fast storage slot inside the processor, such as `x0`.

**Relocation.** A place in a library that the phone fills in with a real
address while loading it.

**Section.** A named part of an ELF file, such as `.text` for code.

**Signature.** For an APK, cryptographic proof of who built it and that it has
not changed. For library names, a fingerprint used to recognize known functions.

**Stripped.** Built with most names removed.

**Stub (PLT).** A tiny piece of code that forwards a call to a function, so the
address can be filled in when the program loads.

**Symbol.** A name attached to an address, usually a function or variable.

**Thumb.** A compact instruction set on 32-bit ARM.

**XOR.** A way of combining two numbers bit by bit, written `^` in C. Doing it
twice with the same number gives back the original, so it is often used to
scramble text.
