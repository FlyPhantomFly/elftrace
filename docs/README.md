# ELFTrace documentation

ELFTrace is an Android app for looking inside compiled code: native libraries
(`.so` files), Android packages (APKs) and React Native bundles. You can read
what a program does, try parts of it out safely, and change it. It can also
hand the same abilities to an AI assistant.

These pages describe **ELFTrace 5.0.0**.

## Start here

| If you want to | Read |
|---|---|
| Install the app and open your first file | [Getting started](GETTING_STARTED.md) |
| Learn by doing, with a small practice library | [Your first exercise](FIRST_EXERCISE.md) |
| Go further, with a library that hides things | [Advanced walkthrough](ADVANCED_WALKTHROUGH.md) |
| Understand what happens behind the screen | [How ELFTrace works](HOW_IT_WORKS.md) |
| Look up a word you don't know | [Glossary](GLOSSARY.md) |

## Guides

| Guide | What it covers |
|---|---|
| [Native libraries](NATIVE_LIBRARIES.md) | Finding functions, reading code, following references, security checks, comparing builds |
| [How an ELF library is put together](ELF_FILES.md) | The parts of a `.so` file, reading its ARM instructions, and how patching works, with worked examples |
| [Running and patching code](PATCHING_AND_EMULATION.md) | The emulator, changing instructions, saving your changes, rebuilding an app |
| [APK and DEX](APK_AND_DEX.md) | Packages, signatures, components, resources, Java and Kotlin bytecode |
| [Hermes bundles](HERMES.md) | The compiled JavaScript inside React Native apps |
| [How Hermes bytecode works](HERMES_BYTECODE.md) | What is in a bundle, how to read the instructions, finding your way in a real app, and the rules for patching, with a worked example |
| [Sample files](examples/README.md) | The small library and bundle the guides use, with their source |
| [AI clients](AI_CLIENTS.md) | Connecting an assistant through MCP |
| [MCP tool reference](MCP_TOOLS.md) | All 86 tools an assistant can call |
| [Desktop server](DESKTOP.md) | The same engine on Linux and macOS, without a phone |
| [Writing plugins](PLUGINS.md) | Your own search rules and scripts |
| [Troubleshooting](TROUBLESHOOTING.md) | Common problems and what to do about them |

## For developers

[Building and testing](TESTING.md), the [changelog](../CHANGELOG.md) and the
[roadmap](../ROADMAP.md).

## Please use it responsibly

Only analyze and modify software that you own or have permission to examine.
Changing an app can break its license terms or the law where you live.
