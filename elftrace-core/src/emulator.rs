//! AArch64, ARM32, x86-64 and i386 function emulation on Unicorn.
//!
//! The file under analysis is never loaded by the host process, so what a
//! function actually returns, or which strings it builds at run time, can only
//! be observed by executing it somewhere else. This module maps the file's
//! `PT_LOAD` segments into a Unicorn instance at a fixed load bias, applies the
//! dynamic relocations it can resolve, points every imported symbol at a
//! per-symbol return stub, and runs one function under both an instruction and a
//! wall-clock budget.
//!
//! Everything here is deliberately bounded: the caller supplies the limits,
//! memory writes are recorded (not replayed), and the report is the only thing
//! that leaves the emulator.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::Mutex;

use object::{
    Object, ObjectSection, ObjectSegment, ObjectSymbol, ObjectSymbolTable, RelocationFlags,
    RelocationTarget,
};
use unicorn_engine::unicorn_const::{
    Arch, HookType, MemType, Mode, Prot, Query, X86Insn, MILLISECOND_SCALE,
};
use unicorn_engine::{RegisterARM, RegisterARM64, RegisterX86, Unicorn};

mod fields;
mod system;
pub use system::syscall_name;
use system::{Recorder, Snapshot, System};

const PAGE: u64 = 0x1000;
/// Load bias for position-independent images; keeps the guest far away from
/// the host's own address space.
const LOAD_BASE: u64 = 0x2_0000_0000;
/// 32-bit guests need a bias below 4 GiB: Unicorn truncates their addresses.
const LOAD_BASE_32: u64 = 0x1000_0000;
const STACK_BASE: u64 = 0x7_0000_0000;
const STACK_BASE_32: u64 = 0x7000_0000;
const STACK_SIZE: u64 = 0x4_0000;
/// Most bytes one run will read back from guest memory (`output_from`).
const MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
/// Bump heap for the allocator imports, mapped right after the stack.
const HEAP_SIZE: u64 = 0x10_0000;
const HEAP_ALIGN: u64 = 16;
/// Receiver allocated for construct-then-call: one page of zeroed heap, the
/// caller's allocation a C++ constructor expects in this/self.
const CONSTRUCT_OBJECT_SIZE: u64 = 0x1000;
/// JNI dispatch tables, mapped right after the heap, in the real JNI shape: a
/// `JavaVM*`/`JNIEnv*` is a handle whose first word points at the interface
/// table, and each table entry is a pointer to a 16-byte `ret` stub. A call
/// through an entry lands in a host hook that answers it, so `JNI_OnLoad` gets
/// a `JavaVM` and a `Java_*` native a `JNIEnv` whose calls do something instead
/// of faulting at null. 240 + 8 stubs fit one page of 16-byte slots.
const JNI_ENV_SLOTS: u64 = 240;
const JNI_VM_SLOTS: u64 = 8;
/// Highest JNI version the dispatch table claims (`JNIEnv::GetVersion`).
const JNI_VERSION_1_6: u64 = 0x0001_0006;
/// `JNI_EVERSION`: the requested JNI version is not supported.
const JNI_EVERSION: u64 = (-3i64) as u64;
/// One 16-byte slot per imported symbol: `ret` plus padding.
const STUB_STRIDE: u64 = 16;
const STUB_SLOTS: u64 = 1024;
/// A PT_LOAD may not span more than this in emulation: everything past it is
/// a hostile p_vaddr/p_memsz that would wrap the mapping arithmetic.
const MAX_EMULATED_SPAN: u64 = 1 << 30;
/// `ret` (ARM64) in little-endian bytes.
const RET_ARM64: [u8; 4] = [0xc0, 0x03, 0x5f, 0xd6];
/// `brk #0`; never executed, the run stops when PC reaches it.
const BRK_ARM64: [u8; 4] = [0x00, 0x00, 0x20, 0xd4];
/// `bx lr` (ARM32, ARM mode).
const RET_ARM: [u8; 4] = [0x1e, 0xff, 0x2f, 0xe1];
/// `bkpt #0` (ARM32, ARM mode).
const BKPT_ARM: [u8; 4] = [0x70, 0x00, 0x20, 0xe1];
/// `bkpt #0` (ARM32, Thumb mode).
const BKPT_THUMB: [u8; 2] = [0x00, 0xbe];
/// `ret` (x86-32 and x86-64).
const RET_X86: [u8; 1] = [0xc3];
/// `ud2`; never executed, the run stops when PC reaches it.
const TRAP_X86: [u8; 2] = [0x0f, 0x0b];
const MAX_ARGS: usize = 8;
/// AAPCS32 register arguments: r0-r3.
const MAX_ARGS_ARM32: usize = 4;
/// Arguments past the registers are passed on the stack, and a Java native
/// routinely takes more than eight (`JNIEnv*`, `jclass`, then the parameters).
const MAX_STACK_ARGS: usize = 4;
/// Stack kept for arguments: the most a call can end up with is the 12 above
/// plus a stack string, an input buffer and a JNI pointer.
const ARGUMENT_AREA: u64 = 128;
const MAX_RECORDED_WRITE_BYTES: u64 = 256 * 1024;
/// Control-flow trace entries kept per run. A loop only raises the count of an
/// address already listed, so this bounds distinct targets, not total hits.
const TRACE_MAX_ENTRIES: usize = 200;
/// Import calls kept in `stub_log`; further calls only bump the import count.
const STUB_LOG_LIMIT: usize = 128;
const MAX_STRINGS: usize = 16;
/// `SHF_EXECINSTR`: the section holds machine instructions.
const SHF_EXECINSTR: u64 = 0x4;
/// ELF segment flag: readable.
const PF_R: u32 = 0x4;
/// ELF segment flag: writable.
const PF_W: u32 = 0x2;
/// ELF segment flag: executable.
const PF_X: u32 = 0x1;

pub const DEFAULT_MAX_INSTRUCTIONS: u64 = 1_000_000;
pub const MAX_INSTRUCTIONS_LIMIT: u64 = 20_000_000;
pub const DEFAULT_TIMEOUT_MS: u64 = 2_000;
pub const MAX_TIMEOUT_MS: u64 = 10_000;
/// Most instructions `instruction_trace` keeps.
pub const MAX_INSTRUCTION_TRACE: usize = 2_000;

/// Unicorn instances cannot run concurrently inside one process: a second
/// `emu_start` while another is executing returns at once without executing a
/// single instruction, which used to surface as a phantom `instruction_limit`
/// whenever two emulations ran on different threads. Runs are serialised here
/// instead of trusting per-instance isolation.
static EMULATION_LOCK: Mutex<()> = Mutex::new(());

// ELF relocation types (AArch64) this loader understands.
const R_AARCH64_ABS64: u32 = 257;
const R_AARCH64_GLOB_DAT: u32 = 1025;
const R_AARCH64_JUMP_SLOT: u32 = 1026;
const R_AARCH64_RELATIVE: u32 = 1027;

// ELF relocation types (ARM32) this loader understands.
const R_ARM_ABS32: u32 = 2;
const R_ARM_GLOB_DAT: u32 = 21;
const R_ARM_JUMP_SLOT: u32 = 22;
const R_ARM_RELATIVE: u32 = 23;

// ELF relocation types (x86-64) this loader understands.
const R_X86_64_64: u32 = 1;
const R_X86_64_GLOB_DAT: u32 = 6;
const R_X86_64_JUMP_SLOT: u32 = 7;
const R_X86_64_RELATIVE: u32 = 8;

// ELF relocation types (i386) this loader understands.
const R_386_32: u32 = 1;
const R_386_GLOB_DAT: u32 = 6;
const R_386_JUMP_SLOT: u32 = 7;
const R_386_RELATIVE: u32 = 8;

/// The instruction set the image is built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ArchKind {
    #[default]
    Arm64,
    Arm32,
    X86_64,
    X86_32,
}

impl ArchKind {
    fn e_machine(self) -> u32 {
        match self {
            ArchKind::Arm64 => 183,
            ArchKind::Arm32 => 40,
            ArchKind::X86_64 => 62,
            ArchKind::X86_32 => 3,
        }
    }

    fn is_32bit(self) -> bool {
        matches!(self, ArchKind::Arm32 | ArchKind::X86_32)
    }
}

/// Which instruction set the emulated function runs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Guest {
    Arm64,
    Arm32 { thumb: bool },
    X86_64,
    X86_32,
}

impl Guest {
    fn kind(self) -> ArchKind {
        match self {
            Guest::Arm64 => ArchKind::Arm64,
            Guest::Arm32 { .. } => ArchKind::Arm32,
            Guest::X86_64 => ArchKind::X86_64,
            Guest::X86_32 => ArchKind::X86_32,
        }
    }

    fn is_arm32(self) -> bool {
        matches!(self, Guest::Arm32 { .. })
    }

    /// Bytes of the synthetic return stub.
    fn ret_bytes(self) -> &'static [u8] {
        match self {
            Guest::Arm64 => &RET_ARM64,
            // Called from both states: the address is even, so an
            // interworking call enters it in ARM state, and `bx lr` returns
            // to the state of the caller.
            Guest::Arm32 { .. } => &RET_ARM,
            Guest::X86_64 | Guest::X86_32 => &RET_X86,
        }
    }

    /// Bytes of the trap the run stops on.
    fn trap_bytes(self) -> &'static [u8] {
        match self {
            Guest::Arm64 => &BRK_ARM64,
            Guest::Arm32 { thumb: false } => &BKPT_ARM,
            Guest::Arm32 { thumb: true } => &BKPT_THUMB,
            Guest::X86_64 | Guest::X86_32 => &TRAP_X86,
        }
    }

    fn max_args(self) -> usize {
        if self.is_arm32() {
            MAX_ARGS_ARM32 + MAX_STACK_ARGS
        } else {
            MAX_ARGS + MAX_STACK_ARGS
        }
    }
}

/// The app a native belongs to, taken from the APK under analysis: what a
/// packer's `Context` is asked for. Only facts the caller read out of the APK go
/// in here, so an answer is never invented.
#[derive(Debug, Clone)]
pub struct JavaEnv {
    pub package_name: String,
    /// Where the APK or base APK sits (`ApplicationInfo.sourceDir`), which is
    /// also what `Context.getPackageCodePath` returns.
    pub code_path: String,
}

/// What to run and under which budget.
#[derive(Debug, Clone)]
pub struct EmulationOptions {
    /// Function arguments: x0..x7 (AArch64), r0..r3 (ARM32), SysV registers or
    /// cdecl stack slots (x86). Ignored (shifted up) when `stack_string` is set.
    pub args: Vec<u64>,
    /// A NUL-terminated copy of this string is placed on the stack and passed
    /// in x0, which covers the common `decrypt(char *out)` shape.
    pub stack_string: Option<String>,
    /// Bytes copied into guest memory and passed as the first argument, so a
    /// routine that decrypts in place (`decrypt(buf, len)`) gets real input.
    /// Mutually exclusive with `stack_string`: whichever is set takes the
    /// first argument slot and the numeric args shift up.
    pub input_buffer: Option<Vec<u8>>,
    /// Read this many bytes back from the input buffer after the run, which
    /// is where an in-place transform leaves its result.
    pub output_len: Option<usize>,
    /// Read this many bytes back from an arbitrary guest address after the run:
    /// `(address, len)`. This is where a routine leaves a result it wrote into
    /// its own buffer (a heap block or carved code page) instead of the input
    /// buffer. `address` may be guest-absolute, as `writes` reports it, or
    /// image-relative, as `function` does; the absolute form is tried first.
    pub output_from: Option<(u64, usize)>,
    pub max_instructions: u64,
    pub timeout_ms: u64,
    pub capture_writes: bool,
    /// Build the receiver before the call: run the class's argument-less C++
    /// constructor (the same image, no faked pointer) and pass the object it
    /// returns as this/self. Only used when `args` and `stack_string` are empty.
    pub construct_this: bool,
    /// Pass a zeroed 4 KiB block as this/self when no arguments are given.
    /// The object is not what the program would build: the report says so.
    pub synthetic_this: bool,
    /// Java strings for the call's parameters: argument slot index → text.
    /// The text is written into guest memory and the slot holds an opaque
    /// `jstring` handle, the same kind `NewStringUTF` hands out, so a native
    /// that reads a `String` parameter with `GetStringUTFChars` finds this text
    /// instead of a null. The index is the raw register/stack slot the same way
    /// `args` numbers them, so a native's second parameter (after `JNIEnv*`) is
    /// index 1.
    pub string_args: Vec<(usize, String)>,
    /// Java object arguments: the slot holds an opaque handle carrying `class`
    /// (`android/content/Context`, `Landroid/app/Application;` and so on), so a
    /// native that needs a `Context`, `Application` or `Object` parameter gets
    /// a non-null one whose class `GetObjectClass` and `IsInstanceOf` report.
    /// Only the class is carried — no Android method is answered from it.
    pub object_args: Vec<(usize, String)>,
    /// The app the native belongs to, for the `Context` methods a packer asks
    /// (`getPackageName`, `getPackageCodePath`). The values come from the APK
    /// the caller is analysing, so none is invented; without this, those calls
    /// are refused rather than answered with a made-up package.
    pub java_env: Option<JavaEnv>,
    /// Stop cleanly when execution reaches this image-relative address, which
    /// is how a crash offset becomes a breakpoint without a debugger.
    pub stop_at: Option<u64>,
    /// Run this call first, in the same image, and keep what it left behind:
    /// carved code pages, the heap, decrypted data and any natives it
    /// registered. A packer's loader (`JNI_OnLoad`) prepares the functions it
    /// hands out this way, so they are only reachable after it has run.
    pub setup: Option<SetupCall>,
    /// Force the JNI dispatch table for the address under test: `env` hands it
    /// a `JNIEnv*`, `vm` a `JavaVM*`. Needed for a native method that
    /// neither a symbol nor a `RegisterNatives` table marks as one, or with `args`.
    pub jni: Option<String>,
    /// Image-relative addresses a `RegisterNatives` table names. Each takes a
    /// `JNIEnv*` first, like a `Java_*` export. [`emulate_in`] fills this in.
    pub registered_natives: Vec<u64>,
    /// Keep the last this many instructions with the registers each changed;
    /// 0 keeps none. Reading the registers makes the run several times slower.
    pub instruction_trace: usize,
    /// Report the memory that is different after the run, stack excluded.
    pub memory_diff: bool,
    /// Import stub overrides: name or wildcard (`*suffix`, `prefix*`, `*`) →
    /// what the stub returns. An exact name wins over a wildcard, and a longer
    /// wildcard over a shorter one. Numbers become the return register; strings are
    /// allocated as C strings on the emulator heap and their pointer returned.
    pub stub_returns: Vec<(String, StubReturn)>,
    /// Record every intercepted import call (arguments, return value, how it
    /// was handled), not just the import counts.
    pub stub_log: bool,
}

/// What an overridden import stub returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StubReturn {
    /// A fixed register value (x0 / r0 / rax).
    Value(u64),
    /// A C string placed on the emulator heap; the stub returns its pointer.
    String(String),
}

/// One import stub call recorded while `stub_log` is on.
#[derive(Debug, Clone)]
pub struct StubCall {
    /// Imported symbol name as the image names it.
    pub name: String,
    /// First arguments (up to four) passed to the import.
    pub args: Vec<u64>,
    /// Value left in the return register; none when the call ended the run.
    pub return_value: Option<u64>,
    /// `override` for stub_returns, `serviced` for a built-in answer,
    /// `unserviced` for the plain 0 fallback, `aborted` when the call stopped
    /// the run.
    pub handled: String,
    /// Text of the heap C string returned by a string override.
    pub return_string: Option<String>,
}

/// A call made before the function under test, in the same loaded image.
#[derive(Debug, Clone, Default)]
pub struct SetupCall {
    /// Image-relative address to run.
    pub address: u64,
    /// Register arguments; a JNI entry point gets its `JavaVM*`/`JNIEnv*`
    /// prepended to these, the same way the function under test does.
    pub args: Vec<u64>,
}

impl Default for EmulationOptions {
    fn default() -> Self {
        Self {
            args: Vec::new(),
            stack_string: None,
            input_buffer: None,
            output_len: None,
            output_from: None,
            max_instructions: DEFAULT_MAX_INSTRUCTIONS,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            capture_writes: true,
            construct_this: false,
            synthetic_this: false,
            string_args: Vec::new(),
            object_args: Vec::new(),
            java_env: None,
            stop_at: None,
            setup: None,
            jni: None,
            registered_natives: Vec::new(),
            instruction_trace: 0,
            memory_diff: false,
            stub_returns: Vec::new(),
            stub_log: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Fault {
    pub access: String,
    pub address: u64,
    /// Image-relative address of the faulting instruction.
    pub pc: u64,
}

/// Result of one bounded run.
#[derive(Debug, Clone, Default)]
pub struct Emulation {
    /// Function address as given by the caller (image-relative).
    pub function: u64,
    arch: ArchKind,
    /// True when the function executed `ret` and reached the trap return.
    pub returned: bool,
    /// `returned`, `instruction_limit`, `timeout`, `unmapped_access`,
    /// `jni_unsupported`, `bad_branch`, `aborted` or `error`.
    pub stop_reason: String,
    pub fault: Option<Fault>,
    /// x0 after the run (the AAPCS64 return value).
    pub return_value: u64,
    /// The argument/return registers after the run (x0..x7 on AArch64,
    /// r0..r3 on ARM32, the return value first on x86).
    pub arg_registers: Vec<u64>,
    pub stack_pointer: u64,
    /// Imported symbols the function called, in first-call order with counts.
    pub imports_called: Vec<(String, u64)>,
    /// Control-flow targets in first-seen order, each with its hit count.
    pub trace: Vec<TraceStep>,
    /// Hits beyond `TRACE_MAX_ENTRIES`, which `trace` does not list.
    pub trace_dropped: u64,
    /// What a serviced import (malloc, memcpy, strlen, ...) could not do:
    /// unreadable source, unwritable destination, or a transfer over the cap.
    pub stub_notes: Vec<String>,
    /// Per-call import log, present when `stub_log` was on (capped at 128).
    pub stub_log: Vec<StubCall>,
    /// Memory writes the run made, merged and capped.
    pub writes: Vec<(u64, u64)>,
    pub write_bytes: u64,
    /// Printable strings the run wrote, plus the string x0 points at.
    pub strings: Vec<String>,
    /// C string at x0, when x0 points at printable memory.
    pub return_string: Option<String>,
    /// Text of the `jstring` x0 stands for, when the function returned one this
    /// run created with `NewStringUTF` (a Java native's return value).
    pub return_jstring: Option<String>,
    /// What the setup call did: what it returned, or why it did not finish.
    pub setup_note: Option<String>,
    /// Address of the caller-supplied input buffer, when one was passed.
    pub buffer_address: Option<u64>,
    /// The bytes at that address after the run, when `output_len` asked for them,
    /// or the bytes at the address `output_from` named.
    pub output: Option<Vec<u8>>,
    /// Guest address `output` was read from, when `output_from` asked for it.
    pub output_address: Option<u64>,
    pub skipped_relocations: u64,
    pub stub_imports: usize,
    /// Object the constructor returned, when `construct_this` built one.
    pub constructed: Option<u64>,
    /// Why the constructor was not used, when `construct_this` asked for one.
    pub construct_note: Option<String>,
    /// Set when another emulation was already running in this process, so this
    /// one had to wait for it; the wait is not part of the emulated function.
    pub lock_note: Option<String>,
    /// The JNI dispatch table handed to a JNI entry point, when the function
    /// under test is `JNI_OnLoad`/`JNI_OnUnload` or a `Java_*` native.
    pub jni: Option<JniDispatch>,
    /// Raw syscalls the run made, by name with counts.
    pub syscalls: Vec<(String, u64)>,
    /// The last instructions, when `instruction_trace` asked for them.
    pub instructions: Option<InstructionTrace>,
    /// What is different in memory, when `memory_diff` asked for it.
    pub memory: Option<MemoryDiff>,
}

/// The tail of a run, instruction by instruction.
#[derive(Debug, Clone, Default)]
pub struct InstructionTrace {
    /// Instructions the function executed; `steps` holds the last of them.
    pub executed: u64,
    pub steps: Vec<TracedIns>,
}

/// One executed instruction and the registers it changed, with their new
/// values.
#[derive(Debug, Clone)]
pub struct TracedIns {
    pub address: u64,
    pub text: String,
    pub changed: Vec<(String, u64)>,
}

/// Memory before and after a run.
#[derive(Debug, Clone, Default)]
pub struct MemoryDiff {
    pub changes: Vec<MemoryChange>,
    /// Changes past the limit, which `changes` does not list.
    pub dropped: u64,
}

/// One changed range. `address` is image-relative in the `image` region, so
/// `disassemble` takes it, and a guest address elsewhere.
#[derive(Debug, Clone)]
pub struct MemoryChange {
    pub region: &'static str,
    pub address: u64,
    pub size: u64,
    /// The first bytes of the range, at most 64.
    pub before: Vec<u8>,
    pub after: Vec<u8>,
}

/// What a JNI entry point received and what its calls did: the interface table
/// it was given, whether a live JVM backs this process, the calls the host
/// answered, and the first call it refused (that one stops the run).
#[derive(Debug, Clone, Default)]
pub struct JniDispatch {
    /// `vm` for `JNI_OnLoad`/`JNI_OnUnload`, `env` for a `Java_*` native.
    pub table: String,
    /// This process runs on a live JVM (the app: the backend's `JNI_OnLoad`).
    pub live_vm: bool,
    /// Interface functions the host answered, in call order with counts.
    pub served: Vec<(String, u64)>,
    /// The first function the host refused, with the reason it cannot serve it.
    pub refused: Option<String>,
}

impl Emulation {
    /// Value of x0-truncated C string, or `None`.
    pub fn summary(&self) -> String {
        match &self.return_string {
            Some(s) => format!("{} (x0 -> \"{}\")", self.return_value, s),
            None => format!("{}", self.return_value),
        }
    }

    /// Explains the common fault where a member function or JNI entry point
    /// was run with no arguments, so this/self (or the JavaVM) is null. Names
    /// the register the image's architecture uses; the panel's stop line owns
    /// the fault address, so the hint stays one line.
    pub fn null_argument_hint(&self, args_given: bool) -> Option<String> {
        let fault = self.fault.as_ref()?;
        if args_given || self.jni.is_some() || fault.address >= PAGE {
            return None;
        }
        let this = match self.arch {
            ArchKind::Arm64 => "x0",
            ArchKind::Arm32 => "r0",
            ArchKind::X86_64 => "rdi",
            ArchKind::X86_32 => "the first stack slot",
        };
        Some(format!(
            "this/self ({}) is null; no arguments were passed",
            this
        ))
    }
}

fn align_down(value: u64) -> u64 {
    value & !(PAGE - 1)
}

fn align_up(value: u64) -> u64 {
    value.saturating_add(PAGE - 1) & !(PAGE - 1)
}

struct SegmentLoad {
    vaddr: u64,
    memsz: u64,
    data: Vec<u8>,
    prot: Prot,
}

#[derive(Default)]
struct HookState {
    /// Stub slot -> number of times that imported symbol was called.
    by_slot: BTreeMap<u64, u64>,
    /// What a serviced import could not do (unreadable source, capped length).
    notes: Vec<String>,
    /// Intercepted import calls, when the run asked for the per-call log.
    stub_log: Vec<StubCall>,
    writes: Vec<(u64, u64)>,
    write_bytes: u64,
    fault: Option<Fault>,
    /// Address of a stub slot that no relocation owns, when the run stopped there.
    bad_branch: Option<u64>,
    /// Name of a call that never returns on a device (`abort`, stack protector,
    /// asserts): the guest would have ended the process there.
    aborted: Option<String>,
    /// Control-flow targets in first-seen order, each with its hit count.
    trace: Vec<TraceStep>,
    /// (address, symbol) -> index in `trace`, so a loop only raises the count.
    trace_seen: BTreeMap<(u64, String), usize>,
    /// Hits that found no room left in `trace`.
    trace_dropped: u64,
    /// Image-relative address of the block being executed, for call attribution.
    last_block: u64,
    /// The `stop_at` address when execution reached it.
    target_hit: Option<u64>,
    /// Set by the cancel hook when the caller asks the run to stop early.
    canceled: bool,
    /// Raw syscalls by name.
    syscalls: BTreeMap<String, u64>,
    /// A processor exception that is not a syscall, such as a breakpoint.
    exception: Option<u32>,
    /// The host's own service code failed.
    failed: bool,
}

impl HookState {
    /// Forget why a constructor or setup call stopped, so the call that follows
    /// is not reported as having stopped for the same reason. A cancel stays.
    fn forget_stop(&mut self) {
        self.fault = None;
        self.bad_branch = None;
        self.aborted = None;
        self.target_hit = None;
        self.exception = None;
        self.failed = false;
    }
}

/// One control-flow target the guest reached, and how often it was hit again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceStep {
    /// Image-relative address: a block start, or the block that made a call.
    pub address: u64,
    /// The symbol covering `address`, when the table names one.
    pub symbol: Option<String>,
    /// `block` for a basic-block start, `call` for a call into an import stub.
    pub kind: &'static str,
    pub count: u64,
}

/// Record one control-flow target. Repeats never grow the list: they raise the
/// count of the entry already there, which keeps a tight loop at a few rows.
fn record_trace(st: &mut HookState, kind: &'static str, address: u64, symbol: Option<String>) {
    let key = (address, symbol.clone().unwrap_or_default());
    if let Some(index) = st.trace_seen.get(&key) {
        st.trace[*index].count += 1;
        return;
    }
    if st.trace.len() >= TRACE_MAX_ENTRIES {
        st.trace_dropped += 1;
        return;
    }
    st.trace_seen.insert(key, st.trace.len());
    st.trace.push(TraceStep {
        address,
        symbol,
        kind,
        count: 1,
    });
}

/// Function symbols as (start, end), image-relative, for naming trace blocks.
fn trace_symbols(raw: &[u8]) -> Vec<(u64, u64, String)> {
    use object::{Object, ObjectSymbol};
    let Ok(obj) = object::File::parse(raw) else {
        return Vec::new();
    };
    let arm32 = obj.architecture() == object::Architecture::Arm;
    let mut syms: Vec<(u64, u64, String)> = obj
        .symbols()
        .chain(obj.dynamic_symbols())
        .filter(|sym| sym.kind() == object::SymbolKind::Text)
        .filter_map(|sym| {
            if sym.address() == 0 || sym.size() == 0 {
                return None;
            }
            let start = if arm32 {
                sym.address() & !1
            } else {
                sym.address()
            };
            sym.name()
                .ok()
                .map(|name| (start, start + sym.size(), name.to_string()))
        })
        .collect();
    syms.sort_by_key(|(start, _, _)| *start);
    syms
}

/// The symbol covering `addr`, as `name` on its first byte and `name+0x8` after.
/// Import-name pattern: exact, `*suffix`, `prefix*`, or `*` for everything.
fn stub_pattern_matches(pattern: &str, name: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix('*') {
        if !suffix.is_empty() {
            return name.ends_with(suffix);
        }
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        if !prefix.is_empty() {
            return name.starts_with(prefix);
        }
    }
    pattern == name
}

/// How closely a pattern that matches `name` names it.
fn stub_pattern_rank(pattern: &str, name: &str) -> usize {
    if pattern == name {
        usize::MAX
    } else {
        pattern.trim_matches('*').len()
    }
}

/// Resolved override for an import name: return value and, for string
/// overrides, the heap pointer's text. The closest pattern answers, whatever
/// order they were given in.
fn match_stub_override<'a>(
    overrides: &'a [(String, StubReturn, Option<u64>)],
    name: &str,
) -> Option<(u64, Option<&'a str>)> {
    let (_, value, pointer) = overrides
        .iter()
        .filter(|(pattern, ..)| stub_pattern_matches(pattern, name))
        .max_by_key(|(pattern, ..)| stub_pattern_rank(pattern, name))?;
    Some(match value {
        StubReturn::Value(fixed) => (*fixed, None),
        StubReturn::String(text) => (pointer.unwrap_or(0), Some(text.as_str())),
    })
}

fn trace_symbol_at(syms: &[(u64, u64, String)], addr: u64) -> Option<String> {
    let index = syms.partition_point(|(start, _, _)| *start <= addr);
    let (start, end, name) = syms.get(index.checked_sub(1)?)?;
    if addr >= *end {
        return None;
    }
    Some(if addr == *start {
        name.clone()
    } else {
        format!("{}+{:#x}", name, addr - start)
    })
}

/// Whether `target` starts a Thumb function. ARM32 code pointers carry the
/// instruction set in bit 0 of `st_value`; `ElfContext::syms_map` masks it off,
/// so emulation re-reads the raw value. Addresses with no symbol at all (a
/// recovered `sub_<addr>`) fall back to the same call walk the decompiler uses.
fn arm32_thumb_mode(obj: &object::File<'_>, segs: &[SegmentLoad], target: u64) -> bool {
    use object::{Object, ObjectSymbol};
    let from_symbol = obj
        .symbols()
        .chain(obj.dynamic_symbols())
        // Mapping symbols (`$a`, `$t`) sit at the even address of Thumb code too.
        .filter(|sym| !sym.name().is_ok_and(|name| name.starts_with('$')))
        .find(|sym| sym.address() & !1 == target && sym.address() != 0)
        .map(|sym| sym.address() & 1 == 1);
    match from_symbol {
        Some(thumb) => thumb,
        None => {
            crate::ghidra::arm32_discovered_thumb(obj, target).unwrap_or(false)
                || thumb_veneer_at(segs, target)
        }
    }
}

/// A linker Thumb veneer: `movw ip, #lo; movt ip, #hi; add ip, pc; bx ip`.
/// It carries no symbol of its own, and its `movw` is a Thumb 32-bit word that
/// an ARM decoder reads as a coprocessor store, so the mode matters.
fn thumb_veneer_at(segs: &[SegmentLoad], target: u64) -> bool {
    let Some(seg) = segs
        .iter()
        .find(|s| target >= s.vaddr && target + 12 <= s.vaddr + s.memsz.max(s.data.len() as u64))
    else {
        return false;
    };
    let at = (target - seg.vaddr) as usize;
    let Some(bytes) = seg.data.get(at..at + 12) else {
        return false;
    };
    let hw = |i: usize| u16::from_le_bytes([bytes[i * 2], bytes[i * 2 + 1]]);
    let movw = hw(0) & 0xffe0 == 0xf240;
    let movt = hw(2) & 0xffe0 == 0xf2c0;
    let add_pc = hw(4) == 0x44fc;
    let bx_ip = hw(5) == 0x4760;
    (movw && movt && add_pc) || (movw && hw(2) == 0x447c && bx_ip)
}

fn elf_segments(raw: &[u8]) -> Result<(Vec<SegmentLoad>, bool, ArchKind), String> {
    let obj = object::File::parse(raw).map_err(|e| format!("Failed to parse ELF: {}", e))?;
    let kind = match obj.architecture() {
        object::Architecture::Aarch64 => ArchKind::Arm64,
        object::Architecture::Arm => ArchKind::Arm32,
        object::Architecture::X86_64 => ArchKind::X86_64,
        object::Architecture::I386 => ArchKind::X86_32,
        other => {
            return Err(format!(
                "emulation runs AArch64, ARM32, x86-64 and i386 code only; this file is {:?}. Run emulate_function on an arm64-v8a, armeabi-v7a, x86_64 or x86 binary.",
                other
            ));
        }
    };
    let is_dynamic = matches!(obj.kind(), object::ObjectKind::Dynamic);
    let mut segs = Vec::new();
    for seg in obj.segments() {
        let data = seg
            .data()
            .map_err(|e| format!("Failed to read segment: {}", e))?
            .to_vec();
        let prot = match seg.flags() {
            object::SegmentFlags::Elf { p_flags, .. } => {
                let mut prot = Prot::NONE;
                if p_flags.0 & PF_R != 0 {
                    prot |= Prot::READ;
                }
                if p_flags.0 & PF_W != 0 {
                    prot |= Prot::WRITE;
                }
                if p_flags.0 & PF_X != 0 {
                    prot |= Prot::EXEC;
                }
                prot
            }
            _ => Prot::READ | Prot::WRITE | Prot::EXEC,
        };
        segs.push(SegmentLoad {
            vaddr: seg.address(),
            memsz: seg.size(),
            data,
            prot,
        });
    }
    if segs.is_empty() {
        return Err("No PT_LOAD segments: the file has no loadable code".to_string());
    }
    Ok((segs, is_dynamic, kind))
}

/// Synthetic return stubs: one per imported name, at a fixed slot each.
///
/// Imported *objects* cannot use a `ret` stub: the guest loads the GOT word and
/// dereferences it as the variable itself, so a code stub hands it the `ret`
/// opcode as a pointer. Those names get a writable word in `data` instead.
struct StubTable {
    base: u64,
    names: Vec<String>,
    by_name: BTreeMap<String, u64>,
    data: u64,
    data_end: u64,
    data_by_name: BTreeMap<String, u64>,
}

/// Imported libc objects, for a `dynsym` that labels them `STT_NOTYPE`.
///
/// `__errno` is deliberately absent: Bionic declares it a function
/// (`int *__errno(void)`), and a data slot would hand the guest the address of
/// the variable where it expects a callable address.
fn is_data_import(name: &str) -> bool {
    matches!(
        name,
        "__progname"
            | "__progname_full"
            | "environ"
            | "stdout"
            | "stderr"
            | "stdin"
            | "optarg"
            | "optind"
            | "_ctype_"
            | "__sF"
            | "__stack_chk_guard"
    )
}

/// Imported objects that hold a `char *` the guest walks as a string.
fn is_string_import(name: &str) -> bool {
    matches!(name, "__progname" | "__progname_full")
}

impl StubTable {
    /// A word for an imported object, zeroed except for the documented
    /// `__progname` strings, which point at a name a real Android app process
    /// would report.
    fn data_slot(
        &mut self,
        emu: &mut Unicorn<'_, ()>,
        name: &str,
        word: usize,
    ) -> Result<u64, String> {
        if let Some(at) = self.data_by_name.get(name) {
            return Ok(*at);
        }
        let span = (word as u64).max(8);
        if self.data + span * 2 > self.data_end {
            return Err("Ran out of room for imported objects".to_string());
        }
        let slot = self.data;
        self.data += span;
        emu.mem_write(slot, &vec![0u8; span as usize])
            .map_err(|e| format!("Failed to write an import slot: {}", e))?;
        if is_string_import(name) {
            let text: &[u8] = if name == "__progname" {
                b"app_process64\0"
            } else {
                b"/system/bin/app_process64\0"
            };
            let at = self.data;
            if at + text.len() as u64 > self.data_end {
                return Err("Ran out of room for imported strings".to_string());
            }
            emu.mem_write(at, text)
                .map_err(|e| format!("Failed to write an imported string: {}", e))?;
            self.data = (at + text.len() as u64 + 7) & !7;
            let ptr = if word == 4 {
                (at as u32).to_le_bytes().to_vec()
            } else {
                at.to_le_bytes().to_vec()
            };
            emu.mem_write(slot, &ptr)
                .map_err(|e| format!("Failed to write an import pointer: {}", e))?;
        }
        self.data_by_name.insert(name.to_string(), slot);
        Ok(slot)
    }

    /// The `ret` stub for `name`, allocated on demand.
    ///
    /// `dlsym` resolves names the image never imported (`open`, `popen`,
    /// `ptrace`). Those get a real slot so the call site reaches the same
    /// serviced-import hook as a relocated one instead of a null pointer.
    fn function_stub(
        &mut self,
        emu: &mut Unicorn<'_, ()>,
        guest: Guest,
        name: &str,
    ) -> Result<Option<u64>, String> {
        if let Some(at) = self.by_name.get(name) {
            return Ok(Some(*at));
        }
        if self.names.len() as u64 >= STUB_SLOTS {
            return Ok(None);
        }
        let at = self.base + self.names.len() as u64 * STUB_STRIDE;
        emu.mem_write(at, guest.ret_bytes())
            .map_err(|e| format!("Failed to write stub: {}", e))?;
        self.names.push(name.to_string());
        self.by_name.insert(name.to_string(), at);
        Ok(Some(at))
    }
}

/// Bump allocator behind `malloc`/`new` and friends. The emulated code gets
/// memory it actually allocated, so a constructor can build an object and the
/// trace stays honest; `free` is a no-op because nothing is reused.
struct Heap {
    next: u64,
    end: u64,
    sizes: BTreeMap<u64, u64>,
}

impl Heap {
    fn new(base: u64, size: u64) -> Heap {
        Heap {
            next: base,
            end: base + size,
            sizes: BTreeMap::new(),
        }
    }

    fn alloc(&mut self, size: u64) -> u64 {
        self.alloc_aligned(size, HEAP_ALIGN)
    }

    fn alloc_aligned(&mut self, size: u64, align: u64) -> u64 {
        let size = size.max(1);
        let align = align.max(HEAP_ALIGN);
        if !align.is_power_of_two() {
            return 0;
        }
        let start = self.next.saturating_add(align - 1) & !(align - 1);
        let end = start.saturating_add(size);
        if end > self.end {
            return 0;
        }
        self.next = end;
        self.sizes.insert(start, size);
        start
    }

    fn size_of(&self, ptr: u64) -> u64 {
        self.sizes.get(&ptr).copied().unwrap_or(0)
    }
}

/// Imports that the emulator services itself. Anything else keeps the plain
/// `ret` stub, so the report names the call and the run continues with whatever
/// the caller left in the return register.
#[derive(Clone, Copy)]
enum AllocCall {
    Malloc,
    Calloc,
    Realloc,
    Free,
    Memset,
    Memcpy,
    Memmove,
    Memcmp,
    Memchr,
    Strlen,
    Strcmp,
    Strncmp,
    Strncpy,
    /// `memset` with the ARM EABI's argument order.
    AeabiMemset,
    AeabiMemclr,
    Strnlen,
    Strcpy,
    Strcat,
    Strchr,
    Strrchr,
    Strstr,
    Strdup,
    Strndup,
    /// `strtol` and its relatives, `atoi` included.
    Number {
        based: bool,
        signed: bool,
    },
    Memalign,
    PosixMemalign,
    UsableSize,
    /// `__cxa_atexit` / `__cxa_finalize`: nothing is ever registered, and
    /// saying so beats pretending to run a destructor.
    Cxa,
}

/// Upper bound on one serviced memory transfer: a garbage length must not turn
/// into a gigabyte read.
const MAX_STUB_XFER: u64 = 0x10_0000;

/// Imports that never return: the function they name ends the process. Running
/// their stub as a normal call would execute code written as unreachable.
fn is_terminating_import(name: &str) -> bool {
    matches!(
        name,
        "abort"
            | "__stack_chk_fail"
            | "__assert2"
            | "__android_log_assert"
            | "_exit"
            | "quick_exit"
            | "__fortify_fatal"
            | "_ZSt9terminatev"
            | "__cxa_pure_virtual"
    )
}

fn allocator_import(name: &str) -> Option<AllocCall> {
    // `new` and `delete` with their size type (`j`, `m`), alignment and
    // `nothrow` spellings; an aligned `new` gets the default alignment.
    for (prefix, call) in [
        ("_Znw", AllocCall::Malloc),
        ("_Zna", AllocCall::Malloc),
        ("_ZdlPv", AllocCall::Free),
        ("_ZdaPv", AllocCall::Free),
    ] {
        if name.starts_with(prefix) {
            return Some(call);
        }
    }
    // __aeabi_memcpy, __aeabi_memcpy4 and __aeabi_memcpy8 differ only in what
    // the caller promises about alignment.
    if let Some(name) = name.strip_prefix("__aeabi_") {
        return Some(match name.trim_end_matches(['4', '8']) {
            "memcpy" => AllocCall::Memcpy,
            "memmove" => AllocCall::Memmove,
            "memset" => AllocCall::AeabiMemset,
            "memclr" => AllocCall::AeabiMemclr,
            _ => return None,
        });
    }
    Some(match name {
        "malloc" | "operator new" | "operator new[]" => AllocCall::Malloc,
        "calloc" => AllocCall::Calloc,
        "realloc" => AllocCall::Realloc,
        "free" | "operator delete" | "operator delete[]" => AllocCall::Free,
        "memset" | "__memset_chk" => AllocCall::Memset,
        "memcpy" | "__memcpy_chk" => AllocCall::Memcpy,
        "memmove" | "__memmove_chk" => AllocCall::Memmove,
        "memcmp" => AllocCall::Memcmp,
        "memchr" | "__memchr_chk" => AllocCall::Memchr,
        "strlen" | "__strlen_chk" => AllocCall::Strlen,
        "strcmp" => AllocCall::Strcmp,
        "strncmp" => AllocCall::Strncmp,
        "strncpy" | "__strncpy_chk" => AllocCall::Strncpy,
        "strnlen" => AllocCall::Strnlen,
        "strcpy" | "__strcpy_chk" => AllocCall::Strcpy,
        "strcat" | "__strcat_chk" => AllocCall::Strcat,
        "strchr" | "__strchr_chk" => AllocCall::Strchr,
        "strrchr" | "__strrchr_chk" => AllocCall::Strrchr,
        "strstr" => AllocCall::Strstr,
        "strdup" => AllocCall::Strdup,
        "strndup" => AllocCall::Strndup,
        "atoi" | "atol" | "atoll" => AllocCall::Number {
            based: false,
            signed: true,
        },
        "strtol" | "strtoll" => AllocCall::Number {
            based: true,
            signed: true,
        },
        "strtoul" | "strtoull" => AllocCall::Number {
            based: true,
            signed: false,
        },
        "memalign" | "aligned_alloc" => AllocCall::Memalign,
        "posix_memalign" => AllocCall::PosixMemalign,
        "malloc_usable_size" => AllocCall::UsableSize,
        "__cxa_atexit" | "__cxa_finalize" | "atexit" => AllocCall::Cxa,
        _ => return None,
    })
}

/// The `printf` family: where its destination, size, format and list live.
#[derive(Clone, Copy)]
struct PrintCall {
    /// Index of the destination buffer, for the forms that write to one.
    dst: Option<usize>,
    /// Index of that buffer's size, for the bounded `snprintf` forms.
    size: Option<usize>,
    /// Index of the format string.
    fmt: usize,
    /// Index of the `va_list`, for the `v*` forms.
    list: Option<usize>,
}

fn print_import(name: &str) -> Option<PrintCall> {
    const PRINTF: PrintCall = PrintCall {
        dst: None,
        size: None,
        fmt: 0,
        list: None,
    };
    const SPRINTF: PrintCall = PrintCall {
        dst: Some(0),
        size: None,
        fmt: 1,
        list: None,
    };
    const SNPRINTF: PrintCall = PrintCall {
        dst: Some(0),
        size: Some(1),
        fmt: 2,
        list: None,
    };
    const VSPRINTF: PrintCall = PrintCall {
        dst: Some(0),
        size: None,
        fmt: 1,
        list: Some(2),
    };
    const VSNPRINTF: PrintCall = PrintCall {
        dst: Some(0),
        size: Some(1),
        fmt: 2,
        list: Some(3),
    };
    // The fortify forms add the flag and the compiler-known buffer size in front.
    const PRINTF_CHK: PrintCall = PrintCall {
        dst: None,
        size: None,
        fmt: 1,
        list: None,
    };
    const SPRINTF_CHK: PrintCall = PrintCall {
        dst: Some(0),
        size: None,
        fmt: 3,
        list: None,
    };
    const SNPRINTF_CHK: PrintCall = PrintCall {
        dst: Some(0),
        size: Some(1),
        fmt: 4,
        list: None,
    };
    const VSPRINTF_CHK: PrintCall = PrintCall {
        dst: Some(0),
        size: None,
        fmt: 3,
        list: Some(4),
    };
    const VSNPRINTF_CHK: PrintCall = PrintCall {
        dst: Some(0),
        size: Some(1),
        fmt: 4,
        list: Some(5),
    };
    Some(match name {
        "printf" => PRINTF,
        "sprintf" => SPRINTF,
        "snprintf" => SNPRINTF,
        "vsprintf" => VSPRINTF,
        "vsnprintf" => VSNPRINTF,
        "__printf_chk" => PRINTF_CHK,
        "__sprintf_chk" => SPRINTF_CHK,
        "__snprintf_chk" => SNPRINTF_CHK,
        "__vsprintf_chk" => VSPRINTF_CHK,
        "__vsnprintf_chk" => VSNPRINTF_CHK,
        _ => return None,
    })
}

/// Where a formatted call's remaining arguments come from.
enum VarArgs {
    /// Registers then stack words: a direct call's `...`.
    Direct {
        guest: Guest,
        index: usize,
        fp: usize,
        stack: u64,
    },
    /// x86-64 System V `va_list`: `gp_offset`, overflow area, register save area.
    X64 { ap: u64 },
    /// AArch64 `va_list`: the general and vector register save areas plus the
    /// next overflow stack word.
    Arm64 {
        stack: u64,
        gr_top: u64,
        gr_offs: i64,
        vr_top: u64,
        vr_offs: i64,
    },
    /// ARM32 and i386: the list is a pointer to the next stack word.
    Words { ptr: u64, align8: bool },
}

impl VarArgs {
    fn next(&mut self, uc: &mut Unicorn<'_, ()>) -> u64 {
        match self {
            VarArgs::Direct {
                guest,
                index,
                stack,
                ..
            } => {
                let value = match guest {
                    // The integer bank is separate from the vector bank, so an
                    // overflow argument's stack slot is counted on its own.
                    Guest::Arm64 if *index >= 8 => {
                        let sp = uc.reg_read(RegisterARM64::SP).unwrap_or(0);
                        let value = read_u64(uc, sp + *stack);
                        *stack += 8;
                        value
                    }
                    Guest::X86_64 if *index >= 6 => {
                        let sp = uc.reg_read(RegisterX86::RSP).unwrap_or(0) + 8;
                        let value = read_u64(uc, sp + *stack);
                        *stack += 8;
                        value
                    }
                    _ => call_arg(uc, *guest, *index),
                };
                *index += 1;
                value
            }
            VarArgs::X64 { ap } => {
                let gp = read_u32(uc, *ap);
                if gp < 48 {
                    let reg_save = read_u64(uc, *ap + 16);
                    let value = read_u64(uc, reg_save + gp as u64);
                    let _ = uc.mem_write(*ap, &(gp + 8).to_le_bytes());
                    value
                } else {
                    let overflow = read_u64(uc, *ap + 8);
                    let value = read_u64(uc, overflow);
                    let _ = uc.mem_write(*ap + 8, &(overflow + 8).to_le_bytes());
                    value
                }
            }
            VarArgs::Arm64 {
                stack,
                gr_top,
                gr_offs,
                ..
            } => {
                if *gr_offs < 0 {
                    let value = read_u64(uc, (*gr_top as i64 + *gr_offs) as u64);
                    *gr_offs += 8;
                    value
                } else {
                    let value = read_u64(uc, *stack);
                    *stack += 8;
                    value
                }
            }
            VarArgs::Words { ptr, .. } => {
                let value = read_u32(uc, *ptr) as u64;
                *ptr += 4;
                value
            }
        }
    }

    /// One integer argument; `pair` is a 64-bit one on a 32-bit target, which
    /// travels in two words like a `double`.
    fn next_int(&mut self, uc: &mut Unicorn<'_, ()>, pair: bool) -> u64 {
        if pair {
            self.next_f64(uc).to_bits()
        } else {
            self.next(uc)
        }
    }

    /// One `double` argument for `%f`/`%e`/`%g`: the vector bank per ABI, then
    /// the overflow area (word pairs for the 32-bit ABIs).
    fn next_f64(&mut self, uc: &mut Unicorn<'_, ()>) -> f64 {
        let bits = match self {
            VarArgs::Direct {
                guest,
                index,
                fp,
                stack,
            } => {
                let value = match *guest {
                    Guest::Arm64 if *fp < 8 => fp_reg(uc, RegisterARM64::Q0 as i32 + *fp as i32),
                    Guest::Arm64 => {
                        let sp = uc.reg_read(RegisterARM64::SP).unwrap_or(0);
                        let value = read_u64(uc, sp + *stack);
                        *stack += 8;
                        value
                    }
                    Guest::X86_64 if *fp < 8 => fp_reg(uc, RegisterX86::XMM0 as i32 + *fp as i32),
                    Guest::X86_64 => {
                        let sp = uc.reg_read(RegisterX86::RSP).unwrap_or(0) + 8;
                        let value = read_u64(uc, sp + *stack);
                        *stack += 8;
                        value
                    }
                    // AAPCS32: the double needs two consecutive core registers;
                    // with fewer free it starts the stack area on an even word
                    // (clang stores it there even when two registers remain).
                    Guest::Arm32 { .. } => {
                        let sp = uc.reg_read(RegisterARM::SP).unwrap_or(0);
                        // AAPCS rounds NCRN up to an even number for a double.
                        if *index < 4 {
                            *index = (*index + 1) & !1;
                        }
                        if *index + 1 < 4 {
                            let lo = call_arg(uc, *guest, *index);
                            let hi = call_arg(uc, *guest, *index + 1);
                            *index += 2;
                            lo | (hi << 32)
                        } else {
                            let mut word = (*index).saturating_sub(4);
                            if word % 2 == 1 {
                                word += 1;
                            }
                            let value = read_u64(uc, sp + 4 * word as u64);
                            *index = 4 + word + 2;
                            value
                        }
                    }
                    // cdecl: the double is two contiguous words, no padding.
                    Guest::X86_32 => {
                        let lo = call_arg(uc, *guest, *index);
                        let hi = call_arg(uc, *guest, *index + 1);
                        *index += 2;
                        lo | (hi << 32)
                    }
                };
                *fp += 1;
                value
            }
            VarArgs::X64 { ap } => {
                let fp_offset = read_u32(uc, *ap + 4);
                if fp_offset < 176 {
                    // `fp_offset` is already measured from the register save
                    // area's start; the first vector slot sits at 48.
                    let reg_save = read_u64(uc, *ap + 16);
                    let value = read_u64(uc, reg_save + fp_offset as u64);
                    let _ = uc.mem_write(*ap + 4, &(fp_offset + 16).to_le_bytes());
                    value
                } else {
                    let overflow = read_u64(uc, *ap + 8);
                    let value = read_u64(uc, overflow);
                    let _ = uc.mem_write(*ap + 8, &(overflow + 8).to_le_bytes());
                    value
                }
            }
            VarArgs::Arm64 {
                stack,
                vr_top,
                vr_offs,
                ..
            } => {
                if *vr_offs < 0 {
                    let value = read_u64(uc, (*vr_top as i64 + *vr_offs) as u64);
                    *vr_offs += 16;
                    value
                } else {
                    let value = read_u64(uc, *stack);
                    *stack += 8;
                    value
                }
            }
            VarArgs::Words { ptr, align8 } => {
                if *align8 && *ptr % 8 != 0 {
                    *ptr += 4;
                }
                let value = read_u64(uc, *ptr);
                *ptr += 8;
                value
            }
        };
        f64::from_bits(bits)
    }
}

fn varargs(uc: &Unicorn<'_, ()>, guest: Guest, call: &PrintCall) -> VarArgs {
    let Some(list_index) = call.list else {
        return VarArgs::Direct {
            guest,
            index: call.fmt + 1,
            fp: 0,
            stack: 0,
        };
    };
    let ap = call_arg(uc, guest, list_index);
    match guest {
        Guest::X86_64 => VarArgs::X64 { ap },
        Guest::Arm64 => VarArgs::Arm64 {
            stack: read_u64(uc, ap),
            gr_top: read_u64(uc, ap + 8),
            gr_offs: read_u32(uc, ap + 24) as i32 as i64,
            vr_top: read_u64(uc, ap + 16),
            vr_offs: read_u32(uc, ap + 28) as i32 as i64,
        },
        // AAPCS32 aligns a `double` in the overflow area on an even word;
        // i386 cdecl packs it with no padding.
        Guest::Arm32 { .. } => VarArgs::Words {
            ptr: ap,
            align8: true,
        },
        Guest::X86_32 => VarArgs::Words {
            ptr: ap,
            align8: false,
        },
    }
}

/// A width or precision larger than one stub transfer would allocate that many
/// bytes for nothing; cap it and say so.
fn clamp_span(value: usize, notes: &mut Vec<String>) -> usize {
    let cap = MAX_STUB_XFER as usize;
    if value > cap {
        notes.push(format!(
            "printf: a width or precision of {value} is clamped to {cap}"
        ));
        cap
    } else {
        value
    }
}

/// The formatter works in characters so padding counts one per column; the
/// guest wants the original bytes back, so map below U+0100 straight through.
fn guest_bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for ch in text.chars() {
        let code = ch as u32;
        if code < 0x100 {
            out.push(code as u8);
        } else {
            let mut buf = [0u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        }
    }
    out
}

/// One numeric conversion, already reduced to a sign, a prefix and digits.
fn pad_number(
    sign: &str,
    prefix: &str,
    digits: &str,
    width: Option<usize>,
    left: bool,
    zero: bool,
) -> String {
    let core = format!("{sign}{prefix}{digits}");
    let Some(width) = width else {
        return core;
    };
    if core.len() >= width {
        return core;
    }
    let pad = width - core.len();
    if left {
        format!("{core}{}", " ".repeat(pad))
    } else if zero {
        format!("{sign}{prefix}{}{digits}", "0".repeat(pad))
    } else {
        format!("{}{core}", " ".repeat(pad))
    }
}

/// One floating conversion, as the C library renders it: sign, digits in the
/// conversion's own notation, exponent normalised to `+dd`/`-dd`.
fn fmt_float(
    value: f64,
    conv: u8,
    precision: Option<usize>,
    plus: bool,
    space: bool,
    alt: bool,
) -> (String, String) {
    let upper = conv.is_ascii_uppercase();
    let sign = if value.is_sign_negative() && !value.is_nan() {
        "-"
    } else if plus {
        "+"
    } else if space {
        " "
    } else {
        ""
    };
    if value.is_nan() {
        return (sign.into(), if upper { "NAN" } else { "nan" }.into());
    }
    if value.is_infinite() {
        return (sign.into(), if upper { "INF" } else { "inf" }.into());
    }
    let magnitude = value.abs();
    let digits = match conv.to_ascii_lowercase() {
        b'f' => {
            let p = precision.unwrap_or(6);
            let text = format!("{magnitude:.p$}");
            if p == 0 && alt {
                format!("{text}.")
            } else {
                text
            }
        }
        b'e' => exp_body(magnitude, precision.unwrap_or(6), upper),
        _ => {
            // %g picks %e when the exponent is below -4 or reaches the
            // significant-digit count, and drops trailing zeros unless '#'.
            let p = match precision {
                // C99: a %g precision of zero is taken as 1.
                Some(0) => 1,
                None => 6,
                Some(p) => p,
            };
            let rounded = format!("{magnitude:.prec$e}", prec = p - 1);
            let x: i32 = rounded
                .split_once('e')
                .and_then(|(_, e)| e.parse().ok())
                .unwrap_or(0);
            let text = if x < -4 || x >= p as i32 {
                exp_body(magnitude, p - 1, upper)
            } else {
                let decimals = (p as i32 - 1 - x).max(0) as usize;
                format!("{magnitude:.decimals$}")
            };
            if alt {
                if precision == Some(0) {
                    format!("{text}.")
                } else {
                    text
                }
            } else {
                strip_g_zeros(text)
            }
        }
    };
    (sign.into(), digits)
}

/// `%.<p>e` with the exponent spelled the C way.
fn exp_body(value: f64, p: usize, upper: bool) -> String {
    let text = format!("{value:.p$e}");
    let (mant, exp) = text.split_once('e').unwrap_or((&text, "0"));
    let e: i32 = exp.parse().unwrap_or(0);
    let (esign, emag) = if e < 0 { ('-', -e) } else { ('+', e) };
    let letter = if upper { 'E' } else { 'e' };
    format!("{mant}{letter}{esign}{emag:02}")
}

fn strip_g_zeros(text: String) -> String {
    // Only the mantissa carries trailing zeros; the exponent must survive the
    // trim ("1.00000e-05" is "1e-05", never "1.00000e-05" cut at the tail).
    let (mantissa, exponent) = match text.split_once(['e', 'E']) {
        Some((m, e)) => (m.to_string(), Some((text.contains('E'), e.to_string()))),
        None => (text.clone(), None),
    };
    let trimmed = if mantissa.contains('.') {
        let body = mantissa.trim_end_matches('0').trim_end_matches('.');
        if body.is_empty() {
            "0".to_string()
        } else {
            body.to_string()
        }
    } else {
        mantissa
    };
    match exponent {
        Some((upper, e)) => format!("{trimmed}{}{e}", if upper { 'E' } else { 'e' }),
        None => trimmed,
    }
}

#[cfg(test)]
mod float_format_tests {
    use super::{fmt_float, thumb_veneer_at, Prot, SegmentLoad};

    /// Every expectation below is glibc `printf` on the same conversion and
    /// value, so the emulator renders a guest `snprintf` the way the guest
    /// would have seen it.
    fn render(value: f64, conv: u8, precision: Option<usize>, alt: bool) -> String {
        let (sign, digits) = fmt_float(value, conv, precision, false, false, alt);
        format!("{sign}{digits}")
    }

    #[test]
    fn fixed_point_matches_c() {
        assert_eq!(render(2.25, b'f', None, false), "2.250000");
        assert_eq!(render(2.25, b'f', Some(0), false), "2");
        assert_eq!(render(2.0, b'f', Some(0), true), "2.");
        assert_eq!(render(-3.25, b'f', Some(3), false), "-3.250");
        assert_eq!(render(-0.0, b'f', None, false), "-0.000000");
        // 0.95 is below the decimal tie in binary, 0.5 rounds to even.
        assert_eq!(render(0.95, b'f', Some(1), false), "0.9");
        assert_eq!(render(0.5, b'f', Some(0), false), "0");
        assert_eq!(render(0.1, b'f', Some(20), false), "0.10000000000000000555");
    }

    #[test]
    fn exponent_matches_c() {
        assert_eq!(render(1e100, b'e', None, false), "1.000000e+100");
        assert_eq!(render(2500.0, b'e', Some(2), false), "2.50e+03");
        assert_eq!(render(0.000123, b'E', None, false), "1.230000E-04");
    }

    #[test]
    fn general_matches_c() {
        assert_eq!(render(1e-5, b'g', None, false), "1e-05");
        assert_eq!(render(100000.0, b'g', None, false), "100000");
        assert_eq!(render(0.0001, b'g', None, false), "0.0001");
        assert_eq!(render(999999.5, b'g', None, false), "1e+06");
        assert_eq!(render(0.0, b'g', None, false), "0");
        assert_eq!(render(123456789.0, b'g', None, false), "1.23457e+08");
        assert_eq!(render(0.1, b'g', None, false), "0.1");
        // Precision zero is one significant digit, and '#' keeps the point.
        assert_eq!(render(1234.0, b'g', Some(0), false), "1e+03");
        assert_eq!(render(2.0, b'g', Some(0), true), "2.");
        assert_eq!(render(1.5, b'g', Some(3), true), "1.50");
        assert_eq!(render(1.5, b'g', Some(3), false), "1.5");
    }

    #[test]
    fn infinities_stay_spelled_out() {
        assert_eq!(render(f64::INFINITY, b'f', None, false), "inf");
        assert_eq!(render(f64::NEG_INFINITY, b'F', None, false), "-INF");
        assert_eq!(render(f64::NAN, b'f', None, false), "nan");
        let (sign, digits) = fmt_float(f64::INFINITY, b'f', None, true, false, false);
        assert_eq!((sign.as_str(), digits.as_str()), ("+", "inf"));
    }

    #[test]
    fn thumb_veneer_is_recognized_by_its_movw_movt_shape() {
        // movw ip,#0x14ac ; movt ip,#0 ; add ip,pc ; bx ip  (Thumb-2)
        let mut bytes = Vec::new();
        for hw in [0xf24cu16, 0x14ac, 0xf2c0, 0x0000, 0x44fc, 0x4760] {
            bytes.extend_from_slice(&hw.to_le_bytes());
        }
        let segs = vec![SegmentLoad {
            vaddr: 0x1000,
            memsz: bytes.len() as u64,
            data: bytes,
            prot: Prot::ALL,
        }];
        assert!(thumb_veneer_at(&segs, 0x1000));
        assert!(!thumb_veneer_at(&segs, 0x1004));
    }
}

/// Format a guest format string against a guest argument list. Anything the
/// formatter cannot honour is named in `notes`; it never guesses silently.
fn format_guest(
    uc: &mut Unicorn<'_, ()>,
    is_32bit: bool,
    fmt: u64,
    args: &mut VarArgs,
    notes: &mut Vec<String>,
) -> String {
    let len = c_str_len(uc, fmt);
    if len == 0 {
        notes.push(format!("printf: format string at {fmt:#x} is unreadable"));
        return String::new();
    }
    let bytes = read_span(uc, fmt, len);
    // A `long long` takes two words where a register holds one.
    let wide = |size: u8| is_32bit && size == 2;
    let mut out = String::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'%' {
            out.push(bytes[i] as char);
            i += 1;
            continue;
        }
        i += 1;
        if bytes.get(i) == Some(&b'%') {
            out.push('%');
            i += 1;
            continue;
        }
        let (mut left, mut zero, mut plus, mut space, mut alt) =
            (false, false, false, false, false);
        loop {
            match bytes.get(i) {
                Some(b'-') => left = true,
                Some(b'0') => zero = true,
                Some(b'+') => plus = true,
                Some(b' ') => space = true,
                Some(b'#') => alt = true,
                _ => break,
            }
            i += 1;
        }
        let mut width: Option<usize> = None;
        if bytes.get(i) == Some(&b'*') {
            i += 1;
            let star = args.next(uc) as i64;
            if star < 0 {
                left = true;
                width = Some(clamp_span(star.unsigned_abs() as usize, notes));
            } else {
                width = Some(clamp_span(star as usize, notes));
            }
        } else {
            let mut value = 0usize;
            let mut any = false;
            while let Some(c) = bytes.get(i) {
                if c.is_ascii_digit() {
                    value = value.saturating_mul(10).saturating_add((c - b'0') as usize);
                    i += 1;
                    any = true;
                } else {
                    break;
                }
            }
            if any {
                width = Some(clamp_span(value, notes));
            }
        }
        let mut precision: Option<usize> = None;
        if bytes.get(i) == Some(&b'.') {
            i += 1;
            if bytes.get(i) == Some(&b'*') {
                i += 1;
                let star = args.next(uc) as i64;
                if star >= 0 {
                    precision = Some(clamp_span(star as usize, notes));
                }
            } else {
                let mut value = 0usize;
                while let Some(c) = bytes.get(i) {
                    if c.is_ascii_digit() {
                        value = value.saturating_mul(10).saturating_add((c - b'0') as usize);
                        i += 1;
                    } else {
                        break;
                    }
                }
                precision = Some(clamp_span(value, notes));
            }
        }
        // 0: int, 1: long, 2: long long/intmax_t, 3: size_t/ptrdiff_t; 4: short, 5: char.
        let mut size = 0u8;
        match bytes.get(i) {
            Some(b'l') => {
                i += 1;
                size = 1;
                if bytes.get(i) == Some(&b'l') {
                    i += 1;
                    size = 2;
                }
            }
            Some(b'z') | Some(b't') => {
                i += 1;
                size = 3;
            }
            // `intmax_t` has 64 bits on every target.
            Some(b'j') => {
                i += 1;
                size = 2;
            }
            Some(b'h') => {
                i += 1;
                size = 4;
                if bytes.get(i) == Some(&b'h') {
                    i += 1;
                    size = 5;
                }
            }
            _ => {}
        }
        let Some(&conv) = bytes.get(i) else {
            out.push('%');
            break;
        };
        i += 1;
        let text = match conv {
            b'd' | b'i' => {
                let raw = args.next_int(uc, wide(size));
                let value = match size {
                    4 => raw as u16 as i16 as i64,
                    5 => raw as u8 as i8 as i64,
                    0 => raw as u32 as i32 as i64,
                    1 | 3 if is_32bit => raw as u32 as i32 as i64,
                    _ => raw as i64,
                };
                let (sign, magnitude) = if value < 0 {
                    ("-", value.unsigned_abs())
                } else if plus {
                    ("+", value as u64)
                } else if space {
                    (" ", value as u64)
                } else {
                    ("", value as u64)
                };
                let mut digits = magnitude.to_string();
                if let Some(p) = precision {
                    while digits.len() < p {
                        digits.insert(0, '0');
                    }
                }
                pad_number(sign, "", &digits, width, left, zero && precision.is_none())
            }
            b'u' | b'x' | b'X' | b'o' => {
                let raw = args.next_int(uc, wide(size));
                let value = match size {
                    4 => raw as u16 as u64,
                    5 => raw as u8 as u64,
                    0 => raw as u32 as u64,
                    _ => raw,
                };
                let digits = match conv {
                    b'u' => value.to_string(),
                    b'o' => format!("{value:o}"),
                    b'X' => format!("{value:X}"),
                    _ => format!("{value:x}"),
                };
                let mut digits = digits;
                if let Some(p) = precision {
                    while digits.len() < p {
                        digits.insert(0, '0');
                    }
                }
                let prefix = if alt && value != 0 {
                    match conv {
                        b'x' => "0x",
                        b'X' => "0X",
                        b'o' => "0",
                        _ => "",
                    }
                } else {
                    ""
                };
                pad_number(
                    "",
                    prefix,
                    &digits,
                    width,
                    left,
                    zero && precision.is_none(),
                )
            }
            b'p' => {
                let value = args.next(uc);
                let digits = format!("{value:x}");
                pad_number("", "0x", &digits, width, left, false)
            }
            b'f' | b'F' | b'e' | b'E' | b'g' | b'G' => {
                let value = args.next_f64(uc);
                let (sign, digits) = fmt_float(value, conv, precision, plus, space, alt);
                let zero = zero && !digits.starts_with(['n', 'N', 'i', 'I']);
                pad_number(&sign, "", &digits, width, left, zero)
            }
            b'c' => {
                let ch = (args.next(uc) & 0xff) as u8 as char;
                let pad = " ".repeat(width.unwrap_or(0).saturating_sub(1));
                if left {
                    format!("{ch}{pad}")
                } else {
                    format!("{pad}{ch}")
                }
            }
            b's' => {
                let addr = args.next(uc);
                if addr == 0 {
                    notes.push("printf: a %s argument is null; printed nothing".into());
                    String::new()
                } else {
                    let text = read_span(uc, addr, c_str_len(uc, addr))
                        .iter()
                        .map(|b| *b as char)
                        .collect::<String>();
                    let text = match precision {
                        Some(p) => text.chars().take(p).collect::<String>(),
                        None => text,
                    };
                    let pad = width.unwrap_or(0).saturating_sub(text.chars().count());
                    if left {
                        format!("{text}{}", " ".repeat(pad))
                    } else {
                        format!("{}{text}", " ".repeat(pad))
                    }
                }
            }
            other => {
                notes.push(format!(
                    "printf: %{} is unsupported; the output after it was not produced",
                    other as char
                ));
                out.push_str(&format!("%{other}", other = other as char));
                break;
            }
        };
        out.push_str(&text);
        if out.chars().count() > MAX_STUB_XFER as usize {
            notes.push(format!(
                "printf: output exceeds the {MAX_STUB_XFER}-byte stub limit; it was cut there"
            ));
            // One char is one guest byte; cutting at a byte offset could split one.
            out = out.chars().take(MAX_STUB_XFER as usize).collect();
            break;
        }
    }
    out
}

/// Serve one `printf`/`sprintf`/`snprintf` call: format over guest memory and
/// leave the character count in the return register.
fn service_print(
    uc: &mut Unicorn<'_, ()>,
    guest: Guest,
    call: &PrintCall,
    notes: &mut Vec<String>,
) {
    let fmt = call_arg(uc, guest, call.fmt);
    let mut args = varargs(uc, guest, call);
    let text = format_guest(uc, guest.kind().is_32bit(), fmt, &mut args, notes);
    let bytes = guest_bytes(&text);
    let total = bytes.len() as u64;
    match call.dst {
        None => notes.push(format!("printf: {text}")),
        Some(dst_index) => {
            let dst = call_arg(uc, guest, dst_index);
            let limit = match call.size {
                Some(index) => call_arg(uc, guest, index),
                None => u64::MAX,
            };
            let cap = if limit == u64::MAX {
                bytes.len()
            } else {
                (limit.saturating_sub(1) as usize).min(bytes.len())
            };
            if cap > 0 {
                let wrote = write_span(uc, dst, &bytes[..cap]);
                if wrote < cap as u64 {
                    notes.push(format!(
                        "printf: no writable memory at {:#x} ({} of {cap} bytes)",
                        dst + wrote,
                        cap as u64 - wrote
                    ));
                }
            }
            if limit == u64::MAX || limit > 0 {
                let end = dst + cap as u64;
                if write_span(uc, end, &[0]) == 0 && limit == u64::MAX {
                    // An unbounded sprintf still terminates; nothing to add.
                }
            }
        }
    }
    set_return(uc, guest, total);
}

/// Argument `index` in the architecture's calling convention: registers first,
/// then the words the caller pushed for a variadic tail.
fn call_arg(uc: &Unicorn<'_, ()>, guest: Guest, index: usize) -> u64 {
    let value = match guest {
        Guest::Arm64 => {
            const ARGS: [RegisterARM64; 8] = [
                RegisterARM64::X0,
                RegisterARM64::X1,
                RegisterARM64::X2,
                RegisterARM64::X3,
                RegisterARM64::X4,
                RegisterARM64::X5,
                RegisterARM64::X6,
                RegisterARM64::X7,
            ];
            if index < ARGS.len() {
                uc.reg_read(ARGS[index])
            } else {
                let sp = uc.reg_read(RegisterARM64::SP).unwrap_or(0);
                Ok(read_u64(
                    uc,
                    sp.wrapping_add(8 * (index - ARGS.len()) as u64),
                ))
            }
        }
        Guest::Arm32 { .. } => {
            const ARGS: [RegisterARM; 4] = [
                RegisterARM::R0,
                RegisterARM::R1,
                RegisterARM::R2,
                RegisterARM::R3,
            ];
            if index < ARGS.len() {
                uc.reg_read(ARGS[index])
            } else {
                let sp = uc.reg_read(RegisterARM::SP).unwrap_or(0);
                Ok(read_u32(uc, sp.wrapping_add(4 * (index - ARGS.len()) as u64)) as u64)
            }
        }
        Guest::X86_64 => {
            const ARGS: [RegisterX86; 6] = [
                RegisterX86::RDI,
                RegisterX86::RSI,
                RegisterX86::RDX,
                RegisterX86::RCX,
                RegisterX86::R8,
                RegisterX86::R9,
            ];
            if index < ARGS.len() {
                uc.reg_read(ARGS[index])
            } else {
                let sp = uc.reg_read(RegisterX86::RSP).unwrap_or(0);
                Ok(read_u64(
                    uc,
                    sp.wrapping_add(8 + 8 * (index - ARGS.len()) as u64),
                ))
            }
        }
        Guest::X86_32 => {
            // cdecl: arguments live on the stack, above the return address.
            let sp = uc.reg_read(RegisterX86::ESP).unwrap_or(0);
            Ok(read_u32(uc, sp.wrapping_add(4 + 4 * index as u64)) as u64)
        }
    };
    value.unwrap_or(0)
}

/// Low 64 bits of a 128-bit vector register (`q0`/`xmm0` hold a double there).
fn fp_reg(uc: &Unicorn<'_, ()>, reg: i32) -> u64 {
    uc.reg_read_long(reg)
        .ok()
        .and_then(|b| {
            b.get(..8)
                .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
        })
        .unwrap_or(0)
}

fn read_u64(uc: &Unicorn<'_, ()>, addr: u64) -> u64 {
    uc.mem_read_as_vec(addr, 8)
        .ok()
        .and_then(|b| b.try_into().ok())
        .map(u64::from_le_bytes)
        .unwrap_or(0)
}

fn read_u32(uc: &Unicorn<'_, ()>, addr: u64) -> u32 {
    uc.mem_read_as_vec(addr, 4)
        .ok()
        .and_then(|b| b.try_into().ok())
        .map(u32::from_le_bytes)
        .unwrap_or(0)
}

/// Serve one allocator import: allocate from the bump heap and leave the
/// pointer in the return register. The stub's own `ret` then returns to the
/// caller.
fn service_allocator(
    uc: &mut Unicorn<'_, ()>,
    guest: Guest,
    heap: &mut Heap,
    call: AllocCall,
    notes: &mut Vec<String>,
) {
    let result = match call {
        AllocCall::Malloc => heap.alloc(call_arg(uc, guest, 0)),
        AllocCall::Calloc => {
            let total = call_arg(uc, guest, 0)
                .saturating_mul(call_arg(uc, guest, 1))
                .min(HEAP_SIZE);
            let ptr = heap.alloc(total);
            if ptr != 0 {
                fill_range(uc, ptr, 0, total, notes);
            }
            ptr
        }
        AllocCall::Realloc => {
            let old = call_arg(uc, guest, 0);
            let size = call_arg(uc, guest, 1);
            if old == 0 {
                heap.alloc(size)
            } else {
                let keep = heap.size_of(old).min(size);
                let ptr = heap.alloc(size);
                if ptr != 0 && keep > 0 {
                    copy_range(uc, ptr, old, keep, notes);
                }
                ptr
            }
        }
        AllocCall::Free => 0,
        AllocCall::Memset => {
            let dst = call_arg(uc, guest, 0);
            let mut len = call_arg(uc, guest, 2);
            if len > MAX_STUB_XFER {
                len = note_capped(notes, "memset", len);
            }
            fill_range(uc, dst, call_arg(uc, guest, 1) as u8, len, notes);
            dst
        }
        AllocCall::Memcpy | AllocCall::Memmove => {
            let dst = call_arg(uc, guest, 0);
            let mut len = call_arg(uc, guest, 2);
            if len > MAX_STUB_XFER {
                len = note_capped(notes, "memcpy", len);
            }
            copy_range(uc, dst, call_arg(uc, guest, 1), len, notes);
            dst
        }
        AllocCall::Memcmp => {
            let (a, b) = (call_arg(uc, guest, 0), call_arg(uc, guest, 1));
            let mut len = call_arg(uc, guest, 2);
            if len > MAX_STUB_XFER {
                len = note_capped(notes, "memcmp", len);
            }
            let x = read_span(uc, a, len);
            let y = read_span(uc, b, len);
            if x.len() < len as usize || y.len() < len as usize {
                notes.push(format!(
                    "memcmp: only {} of {len} bytes are readable at {a:#x}/{b:#x}",
                    x.len().min(y.len())
                ));
            }
            x.cmp(&y) as i8 as i64 as u64
        }
        AllocCall::Memchr => {
            let addr = call_arg(uc, guest, 0);
            let len = call_arg(uc, guest, 2);
            find_byte(uc, addr, call_arg(uc, guest, 1) as u8, len).unwrap_or(0)
        }
        AllocCall::Strlen => c_str_len(uc, call_arg(uc, guest, 0)),
        AllocCall::Strcmp | AllocCall::Strncmp => {
            let (a, b) = (call_arg(uc, guest, 0), call_arg(uc, guest, 1));
            let limit = if matches!(call, AllocCall::Strncmp) {
                call_arg(uc, guest, 2).min(MAX_STUB_XFER)
            } else {
                MAX_STUB_XFER
            };
            let mut diff = 0i64;
            for offset in 0..limit {
                let x = uc.mem_read_as_vec(a + offset, 1).ok().map(|v| v[0]);
                let y = uc.mem_read_as_vec(b + offset, 1).ok().map(|v| v[0]);
                match (x, y) {
                    (Some(x), Some(y)) => {
                        if x != y || x == 0 {
                            diff = x as i64 - y as i64;
                            break;
                        }
                    }
                    _ => {
                        notes.push(format!("compare: memory at {a:#x}/{b:#x} is unreadable"));
                        break;
                    }
                }
            }
            diff as u64
        }
        AllocCall::Strncpy => {
            let dst = call_arg(uc, guest, 0);
            let src = call_arg(uc, guest, 1);
            let mut len = call_arg(uc, guest, 2);
            if len > MAX_STUB_XFER {
                len = note_capped(notes, "strncpy", len);
            }
            let text = c_str_len(uc, src).min(len);
            copy_range(uc, dst, src, text, notes);
            if text < len {
                fill_range(uc, dst + text, 0, len - text, notes);
            }
            dst
        }
        AllocCall::AeabiMemset | AllocCall::AeabiMemclr => {
            let dst = call_arg(uc, guest, 0);
            let mut len = call_arg(uc, guest, 1);
            if len > MAX_STUB_XFER {
                len = note_capped(notes, "memset", len);
            }
            let value = match call {
                AllocCall::AeabiMemset => call_arg(uc, guest, 2) as u8,
                _ => 0,
            };
            fill_range(uc, dst, value, len, notes);
            dst
        }
        AllocCall::Strnlen => {
            let limit = call_arg(uc, guest, 1).min(MAX_STUB_XFER);
            let at = call_arg(uc, guest, 0);
            find_byte(uc, at, 0, limit).map_or(limit, |end| end - at)
        }
        AllocCall::Strcpy | AllocCall::Strcat => {
            let dst = call_arg(uc, guest, 0);
            let src = call_arg(uc, guest, 1);
            let at = match call {
                AllocCall::Strcat => dst.wrapping_add(c_str_len(uc, dst)),
                _ => dst,
            };
            let len = c_str_len(uc, src);
            copy_range(uc, at, src, len, notes);
            fill_range(uc, at.wrapping_add(len), 0, 1, notes);
            dst
        }
        AllocCall::Strchr | AllocCall::Strrchr => {
            let at = call_arg(uc, guest, 0);
            let wanted = call_arg(uc, guest, 1) as u8;
            // The terminator counts as part of the string here.
            let text = read_span(uc, at, c_str_len(uc, at) + 1);
            let found = match call {
                AllocCall::Strchr => text.iter().position(|b| *b == wanted),
                _ => text.iter().rposition(|b| *b == wanted),
            };
            found.map_or(0, |offset| at + offset as u64)
        }
        AllocCall::Strstr => {
            let (at, wanted) = (call_arg(uc, guest, 0), call_arg(uc, guest, 1));
            let text = read_span(uc, at, c_str_len(uc, at));
            let wanted = read_span(uc, wanted, c_str_len(uc, wanted));
            if wanted.is_empty() {
                at
            } else {
                memchr::memmem::find(&text, &wanted).map_or(0, |offset| at + offset as u64)
            }
        }
        AllocCall::Strdup | AllocCall::Strndup => {
            let src = call_arg(uc, guest, 0);
            let mut len = c_str_len(uc, src);
            if matches!(call, AllocCall::Strndup) {
                len = len.min(call_arg(uc, guest, 1));
            }
            let ptr = heap.alloc(len + 1);
            if ptr != 0 {
                copy_range(uc, ptr, src, len, notes);
                fill_range(uc, ptr + len, 0, 1, notes);
            }
            ptr
        }
        AllocCall::Number { based, signed } => {
            let at = call_arg(uc, guest, 0);
            let text = read_span(uc, at, c_str_len(uc, at).min(256));
            let base = if based {
                call_arg(uc, guest, 2) as u32
            } else {
                10
            };
            let bits = if guest.kind().is_32bit() { 32 } else { 64 };
            let (value, used) = parse_number(&text, base, signed, bits);
            let end = if based { call_arg(uc, guest, 1) } else { 0 };
            if end != 0 {
                let bytes = (at + used as u64).to_le_bytes();
                write_span(uc, end, &bytes[..bits as usize / 8]);
            }
            value
        }
        AllocCall::Memalign => {
            let align = call_arg(uc, guest, 0);
            heap.alloc_aligned(call_arg(uc, guest, 1), align)
        }
        AllocCall::PosixMemalign => {
            let align = call_arg(uc, guest, 1);
            let ptr = heap.alloc_aligned(call_arg(uc, guest, 2), align);
            if ptr == 0 {
                12 // ENOMEM; this function returns the error itself
            } else {
                let width = if guest.kind().is_32bit() { 4 } else { 8 };
                let at = call_arg(uc, guest, 0);
                write_span(uc, at, &ptr.to_le_bytes()[..width]);
                0
            }
        }
        AllocCall::UsableSize => heap.size_of(call_arg(uc, guest, 0)),
        AllocCall::Cxa => 0,
    };
    set_return(uc, guest, result);
}

/// `strtol`: the value, clamped to `bits`, and how many bytes were used.
fn parse_number(text: &[u8], base: u32, signed: bool, bits: u32) -> (u64, usize) {
    let mut at = text
        .iter()
        .take_while(|b| b.is_ascii_whitespace() || **b == 0x0b)
        .count();
    let negative = text.get(at) == Some(&b'-');
    if matches!(text.get(at), Some(b'-' | b'+')) {
        at += 1;
    }
    let is_hex = text.get(at) == Some(&b'0')
        && matches!(text.get(at + 1), Some(b'x' | b'X'))
        && text.get(at + 2).is_some_and(u8::is_ascii_hexdigit);
    let base = match base {
        0 | 16 if is_hex => {
            at += 2;
            16
        }
        0 if text.get(at) == Some(&b'0') => 8,
        0 => 10,
        2..=36 => base,
        _ => return (0, 0),
    };
    let first = at;
    let mut value = 0u128;
    while let Some(digit) = text.get(at).and_then(|b| (*b as char).to_digit(base)) {
        value = (value * u128::from(base) + u128::from(digit)).min(1 << 65);
        at += 1;
    }
    if at == first {
        return (0, 0);
    }
    let value = match (signed, negative) {
        (true, false) => value.min((1 << (bits - 1)) - 1) as u64,
        (true, true) => (value.min(1 << (bits - 1)) as u64).wrapping_neg(),
        (false, _) if value >> bits != 0 => u64::MAX >> (64 - bits),
        (false, false) => value as u64,
        (false, true) => (value as u64).wrapping_neg(),
    };
    (value, at)
}

fn note_capped(notes: &mut Vec<String>, what: &str, len: u64) -> u64 {
    notes.push(format!(
        "{what}: {len} bytes exceeds the {MAX_STUB_XFER}-byte stub limit; only the first {MAX_STUB_XFER} were touched"
    ));
    MAX_STUB_XFER
}

/// Read up to `len` bytes from the guest, returning whatever was readable.
/// Unicorn refuses a request that runs off the end of a mapping, so a failed
/// chunk is retried smaller; a string that ends just before a segment boundary
/// still reads.
fn read_span(uc: &Unicorn<'_, ()>, addr: u64, len: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let mut done = 0;
    while done < len {
        let mut step = (len - done).min(0x1000);
        loop {
            match uc.mem_read_as_vec(addr + done, step as usize) {
                Ok(bytes) => {
                    out.extend_from_slice(&bytes);
                    done += step;
                    break;
                }
                Err(_) if step > 1 => step = (step / 8).max(1),
                Err(_) => return out,
            }
        }
    }
    out
}

/// Write `bytes` to the guest, retrying a failed chunk smaller for the same
/// reason as `read_span`. Returns how many bytes landed.
fn write_span(uc: &mut Unicorn<'_, ()>, addr: u64, bytes: &[u8]) -> u64 {
    let mut done = 0usize;
    while done < bytes.len() {
        let mut step = (bytes.len() - done).min(0x1000);
        loop {
            match uc.mem_write(addr + done as u64, &bytes[done..done + step]) {
                Ok(()) => {
                    done += step;
                    break;
                }
                Err(_) if step > 1 => step = (step / 8).max(1),
                Err(_) => return done as u64,
            }
        }
    }
    done as u64
}

/// Copy inside the guest. A failed read or write is reported, never papered
/// over.
fn copy_range(uc: &mut Unicorn<'_, ()>, dst: u64, src: u64, len: u64, notes: &mut Vec<String>) {
    let mut done = 0;
    while done < len {
        let step = (len - done).min(0x1000);
        let bytes = read_span(uc, src + done, step);
        if bytes.is_empty() {
            notes.push(format!(
                "copy stopped: no readable memory at {:#x} ({step} bytes)",
                src + done
            ));
            return;
        }
        let wrote = write_span(uc, dst + done, &bytes);
        if wrote < bytes.len() as u64 {
            notes.push(format!(
                "copy stopped: no writable memory at {:#x} ({} of {} bytes)",
                dst + done + wrote,
                wrote,
                bytes.len()
            ));
            return;
        }
        if bytes.len() as u64 != step {
            notes.push(format!(
                "copy stopped: readable memory ends at {:#x}",
                src + done + bytes.len() as u64
            ));
            return;
        }
        done += step;
    }
}

fn fill_range(uc: &mut Unicorn<'_, ()>, dst: u64, value: u8, len: u64, notes: &mut Vec<String>) {
    let block = [value; 0x1000];
    let mut done = 0;
    while done < len {
        let step = (len - done).min(block.len() as u64);
        let wrote = write_span(uc, dst + done, &block[..step as usize]);
        if wrote < step {
            notes.push(format!(
                "fill stopped: no writable memory at {:#x} ({} of {step} bytes)",
                dst + done + wrote,
                step - wrote
            ));
            return;
        }
        done += step;
    }
}

/// First address in `[addr, addr+len)` holding `byte`.
fn find_byte(uc: &Unicorn<'_, ()>, addr: u64, byte: u8, len: u64) -> Option<u64> {
    let mut done = 0;
    while done < len {
        let step = (len - done).min(0x40);
        let bytes = read_span(uc, addr + done, step);
        if bytes.is_empty() {
            return None;
        }
        if let Some(offset) = bytes.iter().position(|b| *b == byte) {
            return Some(addr + done + offset as u64);
        }
        done += bytes.len() as u64;
    }
    None
}

/// Length of the C string at `addr`, or 0 when it is unreadable.
fn c_str_len(uc: &Unicorn<'_, ()>, addr: u64) -> u64 {
    let mut done = 0;
    while done < MAX_STUB_XFER {
        let step = (MAX_STUB_XFER - done).min(0x40);
        let bytes = read_span(uc, addr + done, step);
        if bytes.is_empty() {
            return 0;
        }
        if let Some(offset) = bytes.iter().position(|b| *b == 0) {
            return done + offset as u64;
        }
        done += bytes.len() as u64;
    }
    done
}

/// Write the return register for the architecture.
fn set_return(uc: &mut Unicorn<'_, ()>, guest: Guest, value: u64) {
    let _ = match guest {
        Guest::Arm64 => uc.reg_write(RegisterARM64::X0, value),
        Guest::Arm32 { .. } => uc.reg_write(RegisterARM::R0, value),
        Guest::X86_64 => uc.reg_write(RegisterX86::RAX, value),
        // In 32-bit mode RAX is not the return register; writing it is a no-op.
        Guest::X86_32 => uc.reg_write(RegisterX86::EAX, value),
    };
}

/// Which JNI interface table a guest call goes through.
#[derive(Clone, Copy, PartialEq, Eq)]
enum JniTable {
    /// `JNINativeInterface_`: what a `JNIEnv*` points at.
    Env,
    /// `JNIInvokeInterface_`: what a `JavaVM*` points at.
    Vm,
}

/// What the dispatch tables answered during one run.
#[derive(Default)]
struct JniCalls {
    served: BTreeMap<String, u64>,
    refused: Option<String>,
    /// Guest addresses handed out for `NewStringUTF`, indexed by handle.
    /// A handle is an opaque, unmapped value: the string itself stays the
    /// guest's own bytes, so no character data is ever copied or invented.
    strings: Vec<u64>,
    /// Class names `FindClass` handed out, indexed by class handle.
    classes: Vec<String>,
    /// Method and field names `GetMethodID`/`GetFieldID` handed out, as
    /// `(class, name, signature)`; name and signature are kept apart because a
    /// signature starts with a letter too (`MODEL` + `Ljava/lang/String;`).
    members: Vec<(String, String, String)>,
    /// Arrays handed out, indexed by handle.
    arrays: Vec<JniArray>,
    /// Class name each object handle was handed out as, indexed by handle.
    objects: Vec<String>,
    /// The app the native belongs to, when the caller supplied one.
    java_env: Option<JavaEnv>,
    /// Field values the run stored, by holder and field.
    fields: BTreeMap<(String, String), u64>,
    /// Bump allocator for array elements inside the arena mapped at load.
    array_next: u64,
    array_end: u64,
    /// Things worth reporting that are not a call count.
    notes: Vec<String>,
}

/// One array: its length, element width, and the guest memory holding the
/// elements. The elements are the guest's own bytes, never a host copy.
struct JniArray {
    len: u64,
    elem: u64,
    data: u64,
}

/// First handle value for a guest string. Distinct from any mapped address and
/// from null (so a 32-bit guest keeps all 32 bits of it), and it stays unmapped
/// so reading through it faults honestly.
/// They have 16 bits of index, so they get a block of their own: a base shared
/// with the other handles made the 4097th string read as the first class.
const JNI_STRING_HANDLE_BASE: u64 = 0xE1F1_0000;
/// First handle for a `jclass`. Unmapped like the string handles, so passing it
/// somewhere the emulator does not recognise fails instead of reading memory.
const JNI_CLASS_HANDLE_BASE: u64 = 0xE1F0_1000;
/// First handle for a `jmethodID` or `jfieldID`.
const JNI_MEMBER_HANDLE_BASE: u64 = 0xE1F0_2000;
/// First handle for an array.
const JNI_ARRAY_HANDLE_BASE: u64 = 0xE1F0_3000;
/// First handle for a Java object (a `Context`, `Application` or `Object`
/// parameter). Each one remembers the class it was handed out as, so
/// `GetObjectClass` and `IsInstanceOf` answer from that class and not from a
/// made-up Android object.
const JNI_OBJECT_HANDLE_BASE: u64 = 0xE1F0_4000;
/// The superclasses the emulator knows for `IsInstanceOf`. Only the shapes a
/// `(Context, Application, Object)` signature needs, and each is a real
/// inheritance edge: an `Application` *is* a `Context`, so a native that asks
/// `IsInstanceOf(application, Context)` must see true.
const JNI_CLASS_PARENTS: [(&str, &[&str]); 4] = [
    (
        "Landroid/app/Application;",
        &[
            "Landroid/content/ContextWrapper;",
            "Landroid/content/Context;",
        ],
    ),
    (
        "Landroid/content/ContextWrapper;",
        &["Landroid/content/Context;"],
    ),
    ("Landroid/app/Activity;", &["Landroid/content/Context;"]),
    (
        "Ljava/lang/String;",
        &["Ljava/lang/Object;", "Ljava/lang/CharSequence;"],
    ),
];
/// Element size of a Java array type, in jni.h's slot order (Boolean through
/// Double): `New<Type>Array`, `Get<Type>ArrayElements` and the region calls all
/// follow the same order, so one table names and sizes them.
const JNI_ARRAY_TYPES: [(&str, u64); 8] = [
    ("Boolean", 1),
    ("Byte", 1),
    ("Char", 2),
    ("Short", 2),
    ("Int", 4),
    ("Long", 8),
    ("Float", 4),
    ("Double", 8),
];
/// Guest memory an array's elements live in: zeroed, so a fresh array reads as
/// the zeros a real JVM would hand out.
const JNI_ARRAY_ARENA: u64 = 1 << 20;
/// Highest index of the other handle kinds. Also their index mask, so it must
/// be all ones: 0xEFF lost every handle with bit 8 set.
const JNI_HANDLE_LIMIT: u64 = 0xFFF;
const JNI_STRING_HANDLE_TAG: u64 = 0xFFFF_0000;

/// The dispatch table a JNI entry point takes as its first argument, when
/// `address` is one: `JNI_OnLoad`/`JNI_OnUnload` take the `JavaVM`, a `Java_*`
/// native and one in `registered` take the `JNIEnv`.
fn jni_entry_table(raw: &[u8], address: u64, registered: &[u64]) -> Option<JniTable> {
    use object::{Architecture, Object, ObjectSymbol};

    let obj = object::File::parse(raw).ok();
    let arm32 = obj
        .as_ref()
        .is_some_and(|o| o.architecture() == Architecture::Arm);
    let from_symbols = obj.as_ref().and_then(|obj| {
        obj.symbols()
            .chain(obj.dynamic_symbols())
            .filter(|sym| {
                let at = sym.address();
                at != 0 && (at == address || (arm32 && at & !1 == address))
            })
            .filter_map(|sym| sym.name().ok())
            .find_map(jni_table_for_name)
    });
    from_symbols
        .or_else(|| {
            dynamic_symbol_name(raw, address)
                .as_deref()
                .and_then(jni_table_for_name)
        })
        .or_else(|| {
            let plain = if arm32 { address & !1 } else { address };
            registered.contains(&plain).then_some(JniTable::Env)
        })
}

fn jni_table_for_name(name: &str) -> Option<JniTable> {
    if name.starts_with("JNI_") {
        Some(JniTable::Vm)
    } else if name.starts_with("Java_") {
        Some(JniTable::Env)
    } else {
        None
    }
}

/// Resolve a symbol name through `PT_DYNAMIC` when the section headers are
/// unusable.
///
/// Packers wipe or corrupt the section header table, but a loader still has to
/// run, so `DT_SYMTAB`/`DT_STRTAB` stay intact. Reading them through the
/// `PT_LOAD` mapping recovers names `object` cannot see without `.dynsym`.
fn dynamic_symbol_name(raw: &[u8], address: u64) -> Option<String> {
    let tables = parse_dynamic_tables(raw)?;
    let is64 = *raw.get(4)? == 2;
    let at32 = |o: usize| -> Option<u32> {
        Some(u32::from_le_bytes(raw.get(o..)?.get(..4)?.try_into().ok()?))
    };
    for i in 1..tables.count {
        let entry = tables
            .symtab
            .checked_add(i.checked_mul(tables.syment)?)
            .filter(|entry| *entry < raw.len())?;
        let Some(rest) = raw.get(entry..) else {
            continue;
        };
        let value = if is64 {
            u64::from_le_bytes(rest.get(8..16)?.try_into().ok()?)
        } else {
            u64::from(at32(entry.saturating_add(4))?)
        };
        if value == address || (!is64 && value & !1 == address) {
            if let Some(name) = c_str_at(raw, tables.strtab.saturating_add(at32(entry)? as usize)) {
                if !name.is_empty() {
                    return Some(name);
                }
            }
        }
    }
    None
}

/// Name the interface entry a refusal is about, so the message says which call
/// the emulator could not make honestly.
fn jni_slot_name(table: JniTable, slot: u64) -> String {
    if table == JniTable::Env {
        if let Some(field) = fields::FieldCall::from_slot(slot) {
            return format!("{} (slot {})", field.name(), slot);
        }
        if let Some(name) = jni_array_slot_name(slot) {
            return name;
        }
    }
    let name = match (table, slot) {
        (JniTable::Env, 4) => "GetVersion",
        (JniTable::Env, 5) => "DefineClass",
        (JniTable::Env, 6) => "FindClass",
        (JniTable::Env, 14) => "ThrowNew",
        (JniTable::Env, 15) => "ExceptionOccurred",
        (JniTable::Env, 21) => "NewGlobalRef",
        (JniTable::Env, 22) => "DeleteGlobalRef",
        (JniTable::Env, 23) => "DeleteLocalRef",
        (JniTable::Env, 24) => "IsSameObject",
        (JniTable::Env, 25) => "NewLocalRef",
        (JniTable::Env, 26) => "EnsureLocalCapacity",
        (JniTable::Env, 31) => "GetObjectClass",
        (JniTable::Env, 33) => "GetMethodID",
        (JniTable::Env, 34) => "CallObjectMethod",
        (JniTable::Env, 94) => "GetFieldID",
        (JniTable::Env, 163) => "NewString",
        (JniTable::Env, 164) => "GetStringLength",
        (JniTable::Env, 167) => "NewStringUTF",
        (JniTable::Env, 168) => "GetStringUTFLength",
        (JniTable::Env, 169) => "GetStringUTFChars",
        (JniTable::Env, 170) => "ReleaseStringUTFChars",
        (JniTable::Env, 171) => "GetArrayLength",
        (JniTable::Env, 184) => "GetByteArrayElements",
        (JniTable::Env, 219) => "GetJavaVM",
        (JniTable::Env, 228) => "ExceptionCheck",
        (JniTable::Env, 230) => "GetDirectBufferAddress",
        (JniTable::Vm, 3) => "DestroyJavaVM",
        (JniTable::Vm, 4) => "AttachCurrentThread",
        (JniTable::Vm, 5) => "DetachCurrentThread",
        (JniTable::Vm, 6) => "GetEnv",
        (JniTable::Vm, 7) => "AttachCurrentThreadAsDaemon",
        _ => {
            return match table {
                JniTable::Env => format!("function slot {}", slot),
                JniTable::Vm => format!("invoke slot {}", slot),
            }
        }
    };
    format!("{} (slot {})", name, slot)
}

/// Name one of the array slots, which follow jni.h's order in groups of eight.
fn jni_array_slot_name(slot: u64) -> Option<String> {
    let (index, group) = match slot {
        171 => return Some("GetArrayLength (slot 171)".to_string()),
        172 => return Some("NewObjectArray (slot 172)".to_string()),
        173 => return Some("GetObjectArrayElement (slot 173)".to_string()),
        174 => return Some("SetObjectArrayElement (slot 174)".to_string()),
        175..=182 => (slot - 175, "New"),
        183..=190 => (slot - 183, "GetElements"),
        191..=198 => (slot - 191, "ReleaseElements"),
        199..=206 => (slot - 199, "GetRegion"),
        207..=214 => (slot - 207, "SetRegion"),
        _ => return None,
    };
    let ty = JNI_ARRAY_TYPES[index as usize].0;
    let name = match group {
        "New" => format!("New{}Array", ty),
        "GetElements" => format!("Get{}ArrayElements", ty),
        "ReleaseElements" => format!("Release{}ArrayElements", ty),
        "GetRegion" => format!("Get{}ArrayRegion", ty),
        _ => format!("Set{}ArrayRegion", ty),
    };
    Some(format!("{} (slot {})", name, slot))
}

/// Write a pointer through argument `index` (an out-parameter such as
/// `GetEnv`'s `JNIEnv**`).
fn write_pointer_arg(
    uc: &mut Unicorn<'_, ()>,
    guest: Guest,
    index: usize,
    value: u64,
) -> Result<(), String> {
    let at = call_arg(uc, guest, index);
    if at == 0 {
        return Err(format!("argument {} is a null out-pointer", index));
    }
    let written = if guest.kind().is_32bit() {
        uc.mem_write(at, &(value as u32).to_le_bytes())
    } else {
        uc.mem_write(at, &value.to_le_bytes())
    };
    written.map_err(|e| format!("writing {:#x} to {:#x} failed: {}", value, at, e))
}

/// Answer one call into a dispatch table. `Err` names the entry the host cannot
/// serve honestly; the caller stops the run with that text.
fn service_jni(
    uc: &mut Unicorn<'_, ()>,
    guest: Guest,
    table: JniTable,
    slot: u64,
    env_handle: u64,
    vm_handle: u64,
    calls: &mut JniCalls,
) -> Result<(), String> {
    let field = match table {
        JniTable::Env => fields::FieldCall::from_slot(slot),
        JniTable::Vm => None,
    };
    if let Some(call) = field {
        let name = match fields::serve(uc, guest, call, calls)? {
            Some(name) => Some(name),
            // `Build` strings and SDK_INT have a documented value below.
            None if matches!(slot, 145 | 150) => None,
            None => Some(fields::default(uc, guest, call, calls)?),
        };
        if let Some(name) = name {
            *calls.served.entry(name).or_insert(0) += 1;
            return Ok(());
        }
    }
    let (name, value) = match (table, slot) {
        (JniTable::Env, 4) => ("GetVersion".to_string(), JNI_VERSION_1_6),
        (JniTable::Env, 15) => ("ExceptionOccurred".to_string(), 0),
        (JniTable::Env, 16) => ("ExceptionDescribe".to_string(), 0),
        (JniTable::Env, 17) => ("ExceptionClear".to_string(), 0),
        (JniTable::Env, 228) => ("ExceptionCheck".to_string(), 0),
        // jni.h slot 167: the string stays the guest's own bytes, so the handle
        // is opaque and the characters are never copied into a host object.
        (JniTable::Env, 167) => {
            let at = call_arg(uc, guest, 1);
            if at == 0 {
                return Err("JNI NewStringUTF is not available: the char* argument is null".into());
            }
            let len = c_str_len(uc, at);
            let buf = read_span(uc, at, len);
            // The whole modified-UTF-8 string must be readable, NUL included.
            if (buf.len() as u64) < len || read_span(uc, at + len, 1).len() != 1 {
                return Err(format!(
                    "JNI NewStringUTF is not available: the char* at {:#x} is unreadable",
                    at
                ));
            }
            let index = calls.strings.len() as u64;
            if index >= 0xFFFF {
                return Err(
                    "JNI NewStringUTF is not available: too many strings in one run".into(),
                );
            }
            calls.strings.push(at);
            ("NewStringUTF".to_string(), JNI_STRING_HANDLE_BASE | index)
        }
        (JniTable::Env, 168) | (JniTable::Env, 164) => {
            let handle = call_arg(uc, guest, 1);
            let name = if slot == 168 {
                "GetStringUTFLength"
            } else {
                "GetStringLength"
            };
            let at = jni_string_ptr(calls, handle).map_err(|e| format!("{}: {}", name, e))?;
            let buf = read_span(uc, at, c_str_len(uc, at));
            let length = if slot == 168 {
                // UTF-8 byte count.
                buf.len() as u64
            } else {
                // `GetStringLength` counts UTF-16 units: two for a non-BMP char.
                String::from_utf8_lossy(&buf)
                    .chars()
                    .map(|c| c.len_utf16() as u64)
                    .sum()
            };
            (name.to_string(), length)
        }
        (JniTable::Env, 169) => {
            let handle = call_arg(uc, guest, 1);
            let at =
                jni_string_ptr(calls, handle).map_err(|e| format!("GetStringUTFChars: {}", e))?;
            // `isCopy` is the third argument and is one byte wide; the returned
            // pointer is the guest's own buffer, so the flag says "not a copy".
            if call_arg(uc, guest, 2) != 0 {
                write_bool_arg(uc, guest, 2, false)?;
            }
            ("GetStringUTFChars (the guest's own buffer)".to_string(), at)
        }
        (JniTable::Env, 170) => (
            "ReleaseStringUTFChars (nothing to free: the pointer is the guest's own)".to_string(),
            0,
        ),
        // Arrays live in a zeroed arena mapped at load. Elements are the guest's
        // own memory, so a write through `Get<Type>ArrayElements` is visible to
        // the array without a copy-back, and no values are invented.
        (JniTable::Env, 171) => {
            let array = jni_array(calls, call_arg(uc, guest, 1))?;
            (format!("GetArrayLength ({})", array.len), array.len)
        }
        (JniTable::Env, 172) => {
            let len = call_arg(uc, guest, 1);
            let width = if guest.kind().is_32bit() { 4 } else { 8 };
            let handle = jni_new_array(calls, len, width, "NewObjectArray")?;
            (format!("NewObjectArray ({} elements)", len), handle)
        }
        (JniTable::Env, 173) => {
            let array = jni_array(calls, call_arg(uc, guest, 1))?;
            let index = call_arg(uc, guest, 2);
            let at = jni_object_element(array, index)?;
            let bytes = read_span(uc, at, array.elem);
            let value = match bytes.len() as u64 {
                4 => u32::from_le_bytes(bytes.try_into().unwrap()) as u64,
                8 => u64::from_le_bytes(bytes.try_into().unwrap()),
                _ => {
                    return Err(format!(
                        "JNI GetObjectArrayElement is not available: {:#x} elements at {:#x} are unreadable",
                        array.elem, at
                    ))
                }
            };
            (format!("GetObjectArrayElement ({})", index), value)
        }
        (JniTable::Env, 174) => {
            let array = jni_array(calls, call_arg(uc, guest, 1))?;
            let index = call_arg(uc, guest, 2);
            let handle = call_arg(uc, guest, 3);
            let at = jni_object_element(array, index)?;
            let bytes: Vec<u8> = if array.elem == 4 {
                (handle as u32).to_le_bytes().to_vec()
            } else {
                handle.to_le_bytes().to_vec()
            };
            uc.mem_write(at, &bytes)
                .map_err(|e| format!("JNI SetObjectArrayElement cannot write {:#x}: {}", at, e))?;
            (format!("SetObjectArrayElement ({})", index), 0)
        }
        (JniTable::Env, 175..=182) => {
            let (ty, width) = JNI_ARRAY_TYPES[(slot - 175) as usize];
            let len = call_arg(uc, guest, 1);
            let handle = jni_new_array(calls, len, width, &format!("New{}Array", ty))?;
            (format!("New{}Array ({} elements)", ty, len), handle)
        }
        (JniTable::Env, 183..=190) => {
            let ty = JNI_ARRAY_TYPES[(slot - 183) as usize].0;
            let array = jni_array(calls, call_arg(uc, guest, 1))?;
            // `isCopy`: the pointer is the array's own memory, not a copy.
            if call_arg(uc, guest, 2) != 0 {
                write_bool_arg(uc, guest, 2, false)?;
            }
            (
                format!("Get{}ArrayElements (the array's own memory)", ty),
                array.data,
            )
        }
        (JniTable::Env, 191..=198) => {
            let ty = JNI_ARRAY_TYPES[(slot - 191) as usize].0;
            (
                format!(
                    "Release{}ArrayElements (nothing to copy: the pointer is the array itself)",
                    ty
                ),
                0,
            )
        }
        (JniTable::Env, 199..=206) => {
            let (ty, _) = JNI_ARRAY_TYPES[(slot - 199) as usize];
            let handle = call_arg(uc, guest, 1);
            let start = call_arg(uc, guest, 2);
            let count = call_arg(uc, guest, 3);
            let buf = call_arg(uc, guest, 4);
            jni_array_region(uc, calls, handle, start, count, buf, true, ty)?;
            (format!("Get{}ArrayRegion ({}+{})", ty, start, count), 0)
        }
        (JniTable::Env, 207..=214) => {
            let (ty, _) = JNI_ARRAY_TYPES[(slot - 207) as usize];
            let handle = call_arg(uc, guest, 1);
            let start = call_arg(uc, guest, 2);
            let count = call_arg(uc, guest, 3);
            let buf = call_arg(uc, guest, 4);
            jni_array_region(uc, calls, handle, start, count, buf, false, ty)?;
            (format!("Set{}ArrayRegion ({}+{})", ty, start, count), 0)
        }
        // References are the caller's own values: keeping or dropping one is a
        // bookkeeping no-op, and nothing is read through the handle.
        (JniTable::Env, 21) => {
            let handle = call_arg(uc, guest, 1);
            (format!("NewGlobalRef ({:#x})", handle), handle)
        }
        (JniTable::Env, 22) => (
            format!("DeleteGlobalRef ({:#x})", call_arg(uc, guest, 1)),
            0,
        ),
        (JniTable::Env, 23) => (format!("DeleteLocalRef ({:#x})", call_arg(uc, guest, 1)), 0),
        (JniTable::Env, 24) => (
            "IsSameObject".to_string(),
            u64::from(call_arg(uc, guest, 1) == call_arg(uc, guest, 2)),
        ),
        (JniTable::Env, 25) => {
            let handle = call_arg(uc, guest, 1);
            (format!("NewLocalRef ({:#x})", handle), handle)
        }
        (JniTable::Env, 26) => ("EnsureLocalCapacity".to_string(), 0),
        (JniTable::Env, 19) => ("PushLocalFrame".to_string(), 0),
        // The result survives the frame, and no frame is kept here.
        (JniTable::Env, 20) => ("PopLocalFrame".to_string(), call_arg(uc, guest, 1)),
        (JniTable::Env, 217) => ("MonitorEnter".to_string(), 0),
        (JniTable::Env, 218) => ("MonitorExit".to_string(), 0),
        (JniTable::Env, 222) => {
            let data = jni_array(calls, call_arg(uc, guest, 1))?.data;
            if call_arg(uc, guest, 2) != 0 {
                write_bool_arg(uc, guest, 2, false)?;
            }
            ("GetPrimitiveArrayCritical".to_string(), data)
        }
        (JniTable::Env, 223) => ("ReleasePrimitiveArrayCritical".to_string(), 0),
        // A class handle is a name in a registry, not an object: nothing is
        // read through it, so handing one out cannot invent state.
        (JniTable::Env, 6) => {
            let at = call_arg(uc, guest, 1);
            let name = guest_c_str(uc, at, "FindClass")?;
            let index = calls.classes.len() as u64;
            if index > JNI_HANDLE_LIMIT {
                return Err("JNI FindClass is not available: too many classes in one run".into());
            }
            calls.classes.push(name.clone());
            (
                format!("FindClass ({})", name),
                JNI_CLASS_HANDLE_BASE | index,
            )
        }
        // A class handle is the name of the object's class, so a native that
        // asks for the object's class and then its name reads a real name.
        (JniTable::Env, 31) => {
            let object = call_arg(uc, guest, 1);
            let name = jni_object_class(calls, object).unwrap_or_else(|| "(object)".to_string());
            let handle = class_handle(calls, &name)
                .map_err(|e| format!("JNI GetObjectClass is not available: {}", e))?;
            (format!("GetObjectClass ({})", name), handle)
        }
        // Answered from the class the handle was given, plus the inheritance
        // edges in `JNI_CLASS_PARENTS`. An object the run never made has no
        // class, and that is reported rather than guessed.
        (JniTable::Env, 32) => {
            let object = call_arg(uc, guest, 1);
            let class_at = call_arg(uc, guest, 2);
            let target = jni_class_name(calls, class_at);
            let Some(class) = jni_object_class(calls, object) else {
                return Err(format!(
                    "JNI IsInstanceOf is not available: {:#x} is not an object this run made \
                     (string, object or array arguments are the ones it can carry)",
                    object
                ));
            };
            let answer = class_matches(&class, &target);
            (
                format!("IsInstanceOf ({}, {})", class, target),
                u64::from(answer),
            )
        }
        // The Java methods a packer asks a `Context` or `Application` for: the
        // values are the ones the caller passed in `java_env` (read from the
        // APK), so nothing here is invented. A method outside this list is
        // refused by class and name, with the reason.
        (JniTable::Env, 34) => {
            let object = call_arg(uc, guest, 1);
            let member_at = call_arg(uc, guest, 2);
            let (_, name, signature) = jni_member(calls, member_at).ok_or_else(|| {
                format!(
                    "JNI CallObjectMethod is not available: {:#x} is not a method id this run \
                     handed out (ask GetMethodID first)",
                    member_at
                )
            })?;
            let class = jni_object_class(calls, object).ok_or_else(|| {
                format!(
                    "JNI CallObjectMethod is not available: {:#x} is not an object this run made",
                    object
                )
            })?;
            // A `jclass` receiver answers about the class it stands for, not
            // about `java.lang.Class`.
            let class_of_receiver = handle_index(object, JNI_CLASS_HANDLE_BASE)
                .and_then(|index| calls.classes.get(index).cloned());
            let answer = match (name.as_str(), signature.as_str()) {
                ("getClass", "()Ljava/lang/Class;") => {
                    let target = class_of_receiver.clone().unwrap_or_else(|| class.clone());
                    let handle = class_handle(calls, &target)?;
                    (format!("CallObjectMethod {}.getClass()", class), handle)
                }
                ("getName", "()Ljava/lang/String;") => {
                    let Some(target) = class_of_receiver else {
                        return Err(format!(
                            "JNI CallObjectMethod is not available: getName() on {} — only a \
                             java.lang.Class receiver answers it",
                            class
                        ));
                    };
                    let text = target.replace('/', ".");
                    let handle = jni_new_string(calls, uc, &text, "CallObjectMethod")?;
                    (
                        format!("CallObjectMethod Class.getName() = {}", text),
                        handle,
                    )
                }
                ("getApplicationContext", "()Landroid/content/Context;") => (
                    format!(
                        "CallObjectMethod {}.getApplicationContext() (the same Context)",
                        class
                    ),
                    object,
                ),
                ("getPackageName", "()Ljava/lang/String;")
                | ("getPackageCodePath", "()Ljava/lang/String;") => {
                    let env = calls.java_env.clone().ok_or_else(|| {
                        format!(
                            "JNI CallObjectMethod is not available: {}.{}() — pass java_env \
                             (package_name, code_path) from the APK to answer it",
                            class, name
                        )
                    })?;
                    let text = if name == "getPackageName" {
                        env.package_name.clone()
                    } else {
                        env.code_path.clone()
                    };
                    let handle = jni_new_string(calls, uc, &text, "CallObjectMethod")?;
                    (
                        format!("CallObjectMethod {}.{}() = {}", class, name, text),
                        handle,
                    )
                }
                _ => {
                    return Err(format!(
                        "JNI CallObjectMethod is not available: {}.{}{} is outside the Java \
                         methods this run answers (getClass, Class.getName, getApplicationContext, \
                         getPackageName, getPackageCodePath)",
                        class, name, signature
                    ))
                }
            };
            answer
        }
        (JniTable::Env, 33) | (JniTable::Env, 113) | (JniTable::Env, 94) | (JniTable::Env, 144) => {
            let class_at = call_arg(uc, guest, 1);
            let name_at = call_arg(uc, guest, 2);
            let sig_at = call_arg(uc, guest, 3);
            let member = guest_c_str(uc, name_at, "GetMethodID")?;
            let signature = guest_c_str(uc, sig_at, "GetMethodID")?;
            let class = jni_class_name(calls, class_at);
            let index = calls.members.len() as u64;
            if index > JNI_HANDLE_LIMIT {
                return Err(
                    "JNI method and field lookups are not available: too many in one run".into(),
                );
            }
            calls.members.push((class, member, signature));
            let name = match slot {
                33 => "GetMethodID",
                113 => "GetStaticMethodID",
                94 => "GetFieldID",
                _ => "GetStaticFieldID",
            };
            let (class, member, signature) = &calls.members[index as usize];
            (
                format!("{} ({}.{}{})", name, class, member, signature),
                JNI_MEMBER_HANDLE_BASE | index,
            )
        }
        // A static `String` field, the way code reads `Build.MODEL`: there is
        // no live JVM to ask, so the value comes from the documented Android
        // build profile and every assumed value is reported.
        (JniTable::Env, 145) => {
            let handle = call_arg(uc, guest, 2);
            let index = handle.wrapping_sub(JNI_MEMBER_HANDLE_BASE) as usize;
            let (class, field, signature) = calls
                .members
                .get(index)
                .cloned()
                .unwrap_or_else(|| (String::new(), String::new(), String::new()));
            let member = format!("{}.{}{}", class, field, signature);
            let value = if signature == "Ljava/lang/String;" {
                android_build_string(&class, &field)
            } else {
                None
            };
            match value {
                Some(text) => {
                    let string = jni_new_string(calls, uc, text, "GetStaticObjectField")?;
                    calls.notes.push(format!(
                        "GetStaticObjectField {} -> \"{}\" (Android build value assumed)",
                        member, text
                    ));
                    (format!("GetStaticObjectField ({})", member), string)
                }
                None => {
                    calls.notes.push(format!(
                        "GetStaticObjectField {} -> null (no assumed value for this field)",
                        member
                    ));
                    (format!("GetStaticObjectField ({})", member), 0)
                }
            }
        }
        (JniTable::Env, 150) => {
            let handle = call_arg(uc, guest, 2);
            let index = handle.wrapping_sub(JNI_MEMBER_HANDLE_BASE) as usize;
            let member = calls
                .members
                .get(index)
                .map(|(class, name, signature)| format!("{}.{}{}", class, name, signature))
                .unwrap_or_default();
            let value = if member.ends_with(".SDK_INTI") { 34 } else { 0 };
            calls.notes.push(format!(
                "GetStaticIntField {} -> {} (assumed value)",
                member, value
            ));
            (format!("GetStaticIntField ({})", member), value)
        }
        (JniTable::Env, 215) => {
            let methods = call_arg(uc, guest, 2);
            let count = call_arg(uc, guest, 3);
            if count > 0 {
                let ptr = if guest.kind().is_32bit() { 4u64 } else { 8 };
                let read_ptr = |at: u64| -> u64 {
                    if ptr == 4 {
                        u64::from(read_u32(uc, at))
                    } else {
                        read_u64(uc, at)
                    }
                };
                let read_name = |at: u64| -> Option<String> {
                    if at == 0 {
                        return None;
                    }
                    let len = c_str_len(uc, at);
                    if len == 0 {
                        return None;
                    }
                    Some(String::from_utf8_lossy(&read_span(uc, at, len)).into_owned())
                };
                let limit = count.min(256);
                for i in 0..limit {
                    let entry = methods + i * 3 * ptr;
                    let (Some(name), Some(sig)) =
                        (read_name(read_ptr(entry)), read_name(read_ptr(entry + ptr)))
                    else {
                        continue;
                    };
                    let at = read_ptr(entry + 2 * ptr);
                    calls
                        .notes
                        .push(format!("RegisterNatives: {} {} at {:#x}", name, sig, at));
                }
                if count > limit {
                    calls.notes.push(format!(
                        "RegisterNatives: {} further methods not recorded (limit {})",
                        count - limit,
                        limit
                    ));
                }
            }
            (format!("RegisterNatives ({} methods)", count), 0)
        }
        (JniTable::Env, 219) => {
            write_pointer_arg(uc, guest, 1, vm_handle)?;
            ("GetJavaVM".to_string(), 0)
        }
        (JniTable::Vm, 4) | (JniTable::Vm, 7) => {
            write_pointer_arg(uc, guest, 1, env_handle)?;
            let name = if slot == 4 {
                "AttachCurrentThread"
            } else {
                "AttachCurrentThreadAsDaemon"
            };
            (name.to_string(), 0)
        }
        (JniTable::Vm, 5) => (
            "DetachCurrentThread (ignored: the host thread stays attached)".to_string(),
            0,
        ),
        (JniTable::Vm, 6) => {
            let version = call_arg(uc, guest, 2);
            if version > JNI_VERSION_1_6 {
                (
                    format!("GetEnv ({:#010x}: JNI_EVERSION)", version),
                    JNI_EVERSION,
                )
            } else {
                write_pointer_arg(uc, guest, 1, env_handle)?;
                (format!("GetEnv ({:#010x})", version), 0)
            }
        }
        _ => {
            return Err(format!(
                "JNI {} is not available in the emulator: it needs a real class, method or \
                 object from a live JVM",
                jni_slot_name(table, slot)
            ))
        }
    };
    set_return(uc, guest, value);
    *calls.served.entry(name).or_insert(0) += 1;
    Ok(())
}

/// Read a C string the guest passed to a JNI entry, refusing an unreadable one.
fn guest_c_str(uc: &Unicorn<'_, ()>, at: u64, called: &str) -> Result<String, String> {
    if at == 0 {
        return Err(format!(
            "JNI {} is not available: a name argument is null",
            called
        ));
    }
    let len = c_str_len(uc, at);
    if len == 0 || read_span(uc, at + len, 1).len() != 1 {
        return Err(format!(
            "JNI {} is not available: the name at {:#x} is unreadable",
            called, at
        ));
    }
    Ok(String::from_utf8_lossy(&read_span(uc, at, len)).into_owned())
}

/// Look up an array handle this run handed out.
fn jni_array(calls: &JniCalls, handle: u64) -> Result<&JniArray, String> {
    if handle == 0 {
        return Err(
            "JNI array operation is not available: the array argument was null".to_string(),
        );
    }
    if (JNI_ARRAY_HANDLE_BASE..=JNI_ARRAY_HANDLE_BASE + JNI_HANDLE_LIMIT).contains(&handle) {
        if let Some(array) = calls.arrays.get((handle - JNI_ARRAY_HANDLE_BASE) as usize) {
            return Ok(array);
        }
    }
    Err(format!(
        "JNI array operation is not available: {:#x} is not an array this run created",
        handle
    ))
}

/// The Android `Build` values assumed for a field read. These are the AOSP
/// emulator's API 34 values, published so code that inspects the build gets a
/// plausible, consistent answer; each use is reported as assumed.
fn android_build_string(class: &str, field: &str) -> Option<&'static str> {
    let class = class.rsplit('/').next().unwrap_or(class);
    match (class, field) {
        ("Build", "MANUFACTURER") => Some("Google"),
        ("Build", "BRAND") => Some("google"),
        ("Build", "MODEL") => Some("sdk_gphone64_arm64"),
        ("Build", "DEVICE") => Some("emu64a"),
        ("Build", "PRODUCT") => Some("sdk_gphone64_arm64"),
        ("Build", "HARDWARE") => Some("ranchu"),
        ("Build", "BOARD") => Some("goldfish_arm64"),
        ("Build", "FINGERPRINT") => {
            Some("google/sdk_gphone64_arm64/emu64a:14/UE1A.230829.036/10832105:userdebug/dev-keys")
        }
        ("Build", "ID") => Some("UE1A.230829.036"),
        ("Build", "DISPLAY") => Some("UE1A.230829.036"),
        ("Build", "TAGS") => Some("dev-keys"),
        ("Build", "TYPE") => Some("userdebug"),
        ("Build", "SERIAL") => Some("EMULATOR64"),
        ("Build", "USER") => Some("android-build"),
        ("Build", "HOST") => Some("abfarm-release"),
        ("Build$VERSION", "RELEASE") => Some("14"),
        ("Build$VERSION", "INCREMENTAL") => Some("10832105"),
        ("Build$VERSION", "CODENAME") => Some("REL"),
        ("Build$VERSION", "SECURITY_PATCH") => Some("2023-09-05"),
        _ => None,
    }
}

/// Give `text` a block of the arena and a string handle, so a String the
/// emulator itself produces reads back through the ordinary string slots.
fn jni_new_string(
    calls: &mut JniCalls,
    uc: &mut Unicorn<'_, ()>,
    text: &str,
    called: &str,
) -> Result<u64, String> {
    let index = calls.strings.len() as u64;
    if index >= 0xFFFF {
        return Err(format!(
            "JNI {} is not available: too many strings in one run",
            called
        ));
    }
    let bytes = text.as_bytes();
    let at = calls.array_next;
    let end = at + bytes.len() as u64 + 1;
    if end > calls.array_end {
        return Err(format!(
            "JNI {} is not available: the string arena is full",
            called
        ));
    }
    uc.mem_write(at, bytes)
        .map_err(|e| format!("JNI {}: storing the string failed: {}", called, e))?;
    uc.mem_write(end - 1, &[0])
        .map_err(|e| format!("JNI {}: storing the string failed: {}", called, e))?;
    calls.array_next = end;
    calls.strings.push(at);
    Ok(JNI_STRING_HANDLE_BASE | index)
}

/// Address of one element of an object array, bounds-checked.
fn jni_object_element(array: &JniArray, index: u64) -> Result<u64, String> {
    if index >= array.len {
        return Err(format!(
            "JNI object array element is not available: index {} of an array of {}",
            index, array.len
        ));
    }
    Ok(array.data + index * array.elem)
}

/// Give a new array a zeroed block of the arena and a handle.
fn jni_new_array(calls: &mut JniCalls, len: u64, elem: u64, called: &str) -> Result<u64, String> {
    let index = calls.arrays.len() as u64;
    if index > JNI_HANDLE_LIMIT {
        return Err(format!(
            "JNI {} is not available: too many arrays in one run",
            called
        ));
    }
    let bytes = len.checked_mul(elem).ok_or_else(|| {
        format!(
            "JNI {} is not available: {} elements of {} bytes overflow",
            called, len, elem
        )
    })?;
    let fits = calls
        .array_next
        .checked_add(bytes)
        .map(|end| end <= calls.array_end)
        .unwrap_or(false);
    if !fits {
        return Err(format!(
            "JNI {} is not available: a {} element array does not fit the emulator's {} KiB array arena",
            called,
            len,
            JNI_ARRAY_ARENA / 1024
        ));
    }
    let data = calls.array_next;
    // The arena is mapped once and never reused, so it is still zeroed here.
    calls.array_next += bytes;
    calls.arrays.push(JniArray { len, elem, data });
    Ok(JNI_ARRAY_HANDLE_BASE | index)
}

/// Copy one `Get/Set<Type>ArrayRegion` between the array and a guest buffer,
/// refusing a range past the end or a buffer the guest cannot read or write.
#[allow(clippy::too_many_arguments)]
fn jni_array_region(
    uc: &mut Unicorn<'_, ()>,
    calls: &JniCalls,
    handle: u64,
    start: u64,
    count: u64,
    buf: u64,
    from_array: bool,
    ty: &str,
) -> Result<(), String> {
    let array = jni_array(calls, handle)?;
    let op = if from_array { "Get" } else { "Set" };
    let end = start.checked_add(count).ok_or_else(|| {
        format!(
            "JNI {}{}ArrayRegion is not available: {}+{} overflows",
            op, ty, start, count
        )
    })?;
    if end > array.len || buf == 0 && count != 0 {
        return Err(format!(
            "JNI {}{}ArrayRegion is not available: elements {}+{} run past the end of an array of {} (buffer {:#x})",
            op,
            ty,
            start,
            count,
            array.len,
            buf
        ));
    }
    let bytes = count * array.elem;
    let at = array.data + start * array.elem;
    let (src, dst) = if from_array { (at, buf) } else { (buf, at) };
    let data = read_span(uc, src, bytes);
    if data.len() as u64 != bytes {
        return Err(format!(
            "JNI {}{}ArrayRegion is not available: {} bytes at {:#x} are unreadable",
            op, ty, bytes, src
        ));
    }
    uc.mem_write(dst, &data)
        .map_err(|e| format!("JNI {}{}ArrayRegion cannot write {:#x}: {}", op, ty, dst, e))
}

/// The class a handle handed out at `base` belongs to, when `handle` is one of
/// them. Every handle base shares its upper half, so comparing that half alone
/// (as the class lookup first did) matches handles of every kind; the base is
/// compared whole instead, with the index bits masked off.
fn handle_index(handle: u64, base: u64) -> Option<usize> {
    if handle & !JNI_HANDLE_LIMIT == base & !JNI_HANDLE_LIMIT {
        Some((handle & JNI_HANDLE_LIMIT) as usize)
    } else {
        None
    }
}

/// The class a handle stands for, in the slash form `FindClass` uses: a string
/// is `java/lang/String`, an object keeps the class it was handed out as, and a
/// `jclass` is an instance of `java/lang/Class`. `None` for anything else, so
/// the caller reports an unknown handle instead of inventing a class for it.
fn jni_object_class(calls: &JniCalls, handle: u64) -> Option<String> {
    if jni_string_ptr(calls, handle).is_ok() {
        return Some("java/lang/String".to_string());
    }
    if let Some(index) = handle_index(handle, JNI_OBJECT_HANDLE_BASE) {
        return calls.objects.get(index).cloned();
    }
    if let Some(index) = handle_index(handle, JNI_CLASS_HANDLE_BASE) {
        if calls.classes.get(index).is_some() {
            return Some("java/lang/Class".to_string());
        }
    }
    None
}

/// Name the class a `jclass` handle was created for, or say it is not one of
/// ours. An object handle is named by its class, so `GetMethodID` on one still
/// reports a real class.
fn jni_class_name(calls: &JniCalls, handle: u64) -> String {
    if let Some(index) = handle_index(handle, JNI_CLASS_HANDLE_BASE) {
        if let Some(name) = calls.classes.get(index) {
            return name.clone();
        }
    }
    match jni_object_class(calls, handle) {
        Some(name) => name,
        None => format!("class {:#x}", handle),
    }
}

/// Hand out a class handle for `name`, so `GetObjectClass`, `getClass` and the
/// method calls agree on one class table.
fn class_handle(calls: &mut JniCalls, name: &str) -> Result<u64, String> {
    let index = calls.classes.len() as u64;
    if index > JNI_HANDLE_LIMIT {
        return Err("JNI is not available: too many classes in one run".to_string());
    }
    calls.classes.push(name.to_string());
    Ok(JNI_CLASS_HANDLE_BASE | index)
}

/// The `(class, name, signature)` behind a member handle this run handed out.
fn jni_member(calls: &JniCalls, handle: u64) -> Option<(String, String, String)> {
    let index = handle_index(handle, JNI_MEMBER_HANDLE_BASE)?;
    calls.members.get(index).cloned()
}

/// Strip a class name to the slash form `FindClass` uses, so
/// `Landroid/content/Context;` and `android.content.Context` both become
/// `android/content/Context`.
fn normalise_class_name(name: &str) -> String {
    let name = name.trim();
    let inner = name
        .strip_prefix('L')
        .filter(|rest| rest.ends_with(';'))
        .map(|rest| &rest[..rest.len() - 1]);
    inner.unwrap_or(name).replace('.', "/")
}

/// True when `class` is `target` or inherits from it, using the edges in
/// `JNI_CLASS_PARENTS`: an `Application` is a `Context`, and a `String` is an
/// `Object`. Anything outside that table is only itself.
fn class_matches(class: &str, target: &str) -> bool {
    let class = normalise_class_name(class);
    let target = normalise_class_name(target);
    if class == target {
        return true;
    }
    let mut queue = vec![class];
    while let Some(name) = queue.pop() {
        let key = format!("L{};", name);
        for (child, parents) in JNI_CLASS_PARENTS {
            if *child != key {
                continue;
            }
            for parent in parents {
                let parent = normalise_class_name(parent);
                if parent == target {
                    return true;
                }
                queue.push(parent);
            }
        }
    }
    false
}

/// Resolve a `jstring` handle to the guest address it stands for. Anything the
/// run did not create is refused: the emulator has no string objects of its own.
fn jni_string_ptr(calls: &JniCalls, handle: u64) -> Result<u64, String> {
    // The index lives in the low 16 bits, so the base is compared with them
    // cleared; comparing them too made every string past the first unresolvable.
    if handle & JNI_STRING_HANDLE_TAG == JNI_STRING_HANDLE_BASE & JNI_STRING_HANDLE_TAG {
        if let Some(at) = calls
            .strings
            .get((handle & !JNI_STRING_HANDLE_TAG) as usize)
        {
            return Ok(*at);
        }
    }
    Err(format!(
        "JNI string operation is not available: {:#x} is not a string this run created \
         (it has {} of them, indexed from {:#x})",
        handle,
        calls.strings.len(),
        JNI_STRING_HANDLE_BASE
    ))
}

/// Write one `jboolean` (a single byte) at the address argument `index` holds.
fn write_bool_arg(
    uc: &mut Unicorn<'_, ()>,
    guest: Guest,
    index: usize,
    value: bool,
) -> Result<(), String> {
    let at = call_arg(uc, guest, index);
    if at == 0 {
        return Err(format!("argument {} is a null jboolean*", index));
    }
    uc.mem_write(at, &[value as u8])
        .map_err(|e| format!("writing {} to {:#x} failed: {}", value as u8, at, e))
}

/// Apply the dynamic relocations the loader can resolve. Returns the number of
/// relocations left alone (unsupported type or target outside the image).
/// The `PT_DYNAMIC` tables a loader needs when the section header table is
/// gone: the symbol table, the string table and the relocation arrays.
struct DynamicTables {
    symtab: usize,
    strtab: usize,
    syment: usize,
    count: usize,
    rela: Vec<(usize, usize)>,
}

fn parse_dynamic_tables(raw: &[u8]) -> Option<DynamicTables> {
    let is64 = *raw.get(4)? == 2;
    if *raw.get(5)? != 1 {
        return None;
    }
    let at16 = |o: usize| -> Option<u16> {
        Some(u16::from_le_bytes(raw.get(o..)?.get(..2)?.try_into().ok()?))
    };
    let at32 = |o: usize| -> Option<u32> {
        Some(u32::from_le_bytes(raw.get(o..)?.get(..4)?.try_into().ok()?))
    };
    let at64 = |o: usize| -> Option<u64> {
        Some(u64::from_le_bytes(raw.get(o..)?.get(..8)?.try_into().ok()?))
    };
    let word = |o: usize| -> Option<u64> {
        if is64 {
            at64(o)
        } else {
            at32(o).map(u64::from)
        }
    };
    let phoff = word(if is64 { 32 } else { 28 })? as usize;
    let phentsize = at16(if is64 { 54 } else { 42 })? as usize;
    let phnum = at16(if is64 { 56 } else { 44 })? as usize;
    let mut loads = Vec::new();
    let mut dynamic = None;
    for i in 0..phnum {
        let p = phoff.checked_add(i.checked_mul(phentsize)?)?;
        let ty = at32(p)?;
        // Elf64_Phdr has p_flags second, Elf32_Phdr near the end.
        let (off_at, vaddr_at, filesz_at) = if is64 { (8, 16, 32) } else { (4, 8, 16) };
        let off = word(p.saturating_add(off_at))?;
        let vaddr = word(p.saturating_add(vaddr_at))?;
        let filesz = word(p.saturating_add(filesz_at))?;
        match ty {
            1 => loads.push((vaddr, off, filesz)),
            2 => dynamic = Some((off, filesz)),
            _ => {}
        }
    }
    let (dyn_off, dyn_sz) = dynamic?;
    let va_to_off = |va: u64| -> Option<usize> {
        loads
            .iter()
            .find(|(start, _, len)| {
                start
                    .checked_add(*len)
                    .is_some_and(|end| va >= *start && va < end)
            })
            .and_then(|(start, off, _)| (va - start).checked_add(*off))
            .map(|off| off as usize)
            .filter(|off| *off < raw.len())
    };
    let entsize = if is64 { 16 } else { 8 };
    let mut symtab = None;
    let mut strtab = None;
    let mut syment = if is64 { 24 } else { 16 };
    let mut hash = None;
    let mut rela = None;
    let mut relasz = None;
    let mut jmprel = None;
    let mut pltrelsz = None;
    let dyn_end = (dyn_off as usize).checked_add(dyn_sz as usize);
    let mut o = dyn_off as usize;
    while o
        .checked_add(entsize)
        .zip(dyn_end)
        .is_some_and(|(next, end)| next <= end)
    {
        let tag = word(o)?;
        let val = word(o + entsize / 2)?;
        match tag {
            2 => pltrelsz = Some(val),
            4 => hash = Some(val),
            5 => strtab = Some(val),
            6 => symtab = Some(val),
            7 => rela = Some(val),
            8 => relasz = Some(val),
            11 => syment = val as usize,
            23 => jmprel = Some(val),
            _ => {}
        }
        o += entsize;
    }
    let symtab = va_to_off(symtab?)?;
    let strtab = va_to_off(strtab?)?;
    if syment < entsize {
        return None;
    }
    let count = match hash.and_then(va_to_off) {
        Some(h) => at32(h.saturating_add(4))?.min(200_000) as usize,
        None => (strtab.saturating_sub(symtab) / syment).min(200_000),
    };
    let mut rela_entries = Vec::new();
    if let (Some(off), Some(sz)) = (rela.and_then(va_to_off), relasz) {
        rela_entries.push((off, sz as usize));
    }
    if let (Some(off), Some(sz)) = (jmprel.and_then(va_to_off), pltrelsz) {
        if !rela_entries
            .iter()
            .any(|(known, size)| *known == off && *size == sz as usize)
        {
            rela_entries.push((off, sz as usize));
        }
    }
    Some(DynamicTables {
        symtab,
        strtab,
        syment,
        count: count.min(200_000),
        rela: rela_entries,
    })
}

fn c_str_at(raw: &[u8], at: usize) -> Option<String> {
    let len = raw.get(at..)?.iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&raw[at..at + len]).into_owned())
}

/// Apply `DT_RELA`/`DT_JMPREL` when `object` cannot see them.
///
/// Without a section header table `object` reports no relocations at all, so
/// every GOT slot keeps its on-disk value and the first `blr` through one
/// lands in zeroed memory. Only the 64-bit `RELATIVE`/`GLOB_DAT`/`JUMP_SLOT`
/// forms are handled here; 32-bit targets fall back to the section path.
fn apply_dynamic_relocations(
    raw: &[u8],
    emu: &mut Unicorn<'_, ()>,
    guest: Guest,
    bias: u64,
    stubs: &mut StubTable,
    mapped: &[(u64, u64)],
) -> Result<u64, String> {
    let Some(tables) = parse_dynamic_tables(raw) else {
        return Ok(0);
    };
    let arm64 = matches!(guest, Guest::Arm64);
    let x64 = matches!(guest, Guest::X86_64);
    if !(arm64 || x64) {
        return Ok(0);
    }
    let at32 = |o: usize| -> Option<u32> {
        Some(u32::from_le_bytes(raw.get(o..)?.get(..4)?.try_into().ok()?))
    };
    let at64 = |o: usize| -> Option<u64> {
        Some(u64::from_le_bytes(raw.get(o..)?.get(..8)?.try_into().ok()?))
    };
    let mut skipped = 0u64;
    for (off, size) in &tables.rela {
        let Some(end) = off.checked_add(*size) else {
            continue;
        };
        let mut o = *off;
        while o.checked_add(24).is_some_and(|next| next <= end) {
            let (Some(r_offset), Some(r_info), Some(addend)) = (at64(o), at64(o + 8), at64(o + 16))
            else {
                break;
            };
            o += 24;
            let target = bias.wrapping_add(r_offset);
            if !mapped
                .iter()
                .any(|(start, end)| target >= *start && target < *end)
            {
                skipped += 1;
                continue;
            }
            let r_type = (r_info & 0xffff_ffff) as u32;
            let value = match (arm64, r_type) {
                (true, R_AARCH64_RELATIVE) | (false, R_X86_64_RELATIVE) => {
                    bias.wrapping_add(addend)
                }
                (true, R_AARCH64_ABS64 | R_AARCH64_GLOB_DAT | R_AARCH64_JUMP_SLOT)
                | (false, R_X86_64_64 | R_X86_64_GLOB_DAT | R_X86_64_JUMP_SLOT) => {
                    let index = (r_info >> 32) as usize;
                    // S + A: the addend matters for a pointer into an object.
                    let entry = tables
                        .symtab
                        .checked_add(index.saturating_mul(tables.syment))
                        .filter(|entry| *entry < raw.len());
                    let st_value = entry
                        .and_then(|entry| at64(entry.saturating_add(8)))
                        .unwrap_or(0);
                    if st_value != 0 {
                        bias.wrapping_add(st_value).wrapping_add(addend)
                    } else {
                        let name_off = entry.and_then(&at32).unwrap_or(0) as usize;
                        let name = c_str_at(raw, tables.strtab.saturating_add(name_off))
                            .unwrap_or_else(|| format!("<import {}>", stubs.names.len()));
                        let sym_type = entry
                            .and_then(|entry| at32(entry.saturating_add(4)))
                            .unwrap_or(0) as u8
                            & 0xf;
                        let object_import =
                            sym_type == 1 || (sym_type != 2 && is_data_import(&name));
                        if object_import {
                            stubs.data_slot(emu, &name, 8)?
                        } else {
                            match stubs.by_name.get(&name) {
                                Some(at) => *at,
                                None => {
                                    if stubs.names.len() as u64 >= STUB_SLOTS {
                                        skipped += 1;
                                        continue;
                                    }
                                    let at = stubs.base + stubs.names.len() as u64 * STUB_STRIDE;
                                    emu.mem_write(at, guest.ret_bytes())
                                        .map_err(|e| format!("Failed to write stub: {}", e))?;
                                    stubs.names.push(name.clone());
                                    stubs.by_name.insert(name, at);
                                    at
                                }
                            }
                        }
                    }
                }
                _ => {
                    skipped += 1;
                    continue;
                }
            };
            emu.mem_write(target, &value.to_le_bytes())
                .map_err(|e| format!("Failed to apply relocation at {:#x}: {}", target, e))?;
        }
    }
    Ok(skipped)
}

/// Every defined dynamic symbol, as `(name, st_value)`.
///
/// `dlsym` in a packed loader resolves the image's own functions by name, so
/// the shim answers from `PT_DYNAMIC` instead of returning a bare stub.
fn dynamic_symbol_values(raw: &[u8]) -> Vec<(String, u64)> {
    let Some(tables) = parse_dynamic_tables(raw) else {
        return Vec::new();
    };
    let is64 = *raw.get(4).unwrap_or(&1) == 2;
    let mut out = Vec::new();
    for i in 1..tables.count {
        let entry = tables
            .symtab
            .checked_add(i.saturating_mul(tables.syment))
            .filter(|entry| *entry < raw.len());
        let Some(entry) = entry else {
            break;
        };
        let Some(name_off) = raw
            .get(entry..entry.saturating_add(4))
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes)
        else {
            break;
        };
        let value = if is64 {
            raw.get(entry.saturating_add(8)..entry.saturating_add(16))
                .and_then(|b| b.try_into().ok())
                .map(u64::from_le_bytes)
                .unwrap_or(0)
        } else {
            raw.get(entry.saturating_add(4)..entry.saturating_add(8))
                .and_then(|b| b.try_into().ok())
                .map(u32::from_le_bytes)
                .map(u64::from)
                .unwrap_or(0)
        };
        // An import can carry a value (its PLT entry); only a section index says
        // that this image defines the symbol.
        let section_at = entry.saturating_add(if is64 { 6 } else { 14 });
        let undefined = raw
            .get(section_at..section_at.saturating_add(2))
            .is_none_or(|index| index == [0, 0]);
        if value == 0 || undefined {
            continue;
        }
        if let Some(name) = c_str_at(raw, tables.strtab.saturating_add(name_off as usize)) {
            if !name.is_empty() {
                out.push((name, value));
            }
        }
    }
    out
}

fn guest_c_str_opt(uc: &Unicorn<'_, ()>, at: u64) -> Option<String> {
    if at == 0 {
        return None;
    }
    let len = c_str_len(uc, at);
    if len == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&read_span(uc, at, len)).into_owned())
}

/// Answer the linker calls a self-unpacking loader makes.
#[allow(clippy::too_many_arguments)]
fn service_linker(
    uc: &mut Unicorn<'_, ()>,
    guest: Guest,
    name: &str,
    symbols: &[(String, u64)],
    stubs: &mut StubTable,
    bias: u64,
    tls_base: u64,
    notes: &mut Vec<String>,
) {
    match name {
        "dlopen" => {
            set_return(uc, guest, 1);
            notes.push("dlopen -> 1 (synthetic handle)".to_string());
        }
        "dlsym" => {
            let Some(wanted) = guest_c_str_opt(uc, call_arg(uc, guest, 1)) else {
                set_return(uc, guest, 0);
                return;
            };
            // The image's own exports win, then whatever the linker already
            // bound that name to: a loader that resolves `mprotect` or `open`
            // through `dlsym` must reach the same serviced import as a
            // relocated call site. A name the image never imported gets a stub
            // of its own, so it is serviced (or reported) instead of null.
            let found =
                if let Some((_, value)) = symbols.iter().find(|(symbol, _)| *symbol == wanted) {
                    Some(bias.wrapping_add(*value))
                } else if let Some(at) = stubs
                    .by_name
                    .get(&wanted)
                    .or_else(|| stubs.data_by_name.get(&wanted))
                    .copied()
                {
                    Some(at)
                } else if is_data_import(&wanted) {
                    let word = if guest.kind().is_32bit() { 4 } else { 8 };
                    match stubs.data_slot(uc, &wanted, word) {
                        Ok(at) => Some(at),
                        Err(reason) => {
                            notes.push(format!("dlsym {} -> null ({})", wanted, reason));
                            None
                        }
                    }
                } else {
                    match stubs.function_stub(uc, guest, &wanted) {
                        Ok(at) => at,
                        Err(reason) => {
                            notes.push(format!("dlsym {} -> null ({})", wanted, reason));
                            None
                        }
                    }
                };
            match found {
                Some(at) => {
                    set_return(uc, guest, at);
                    notes.push(format!("dlsym {} -> {:#x}", wanted, at));
                }
                None => {
                    set_return(uc, guest, 0);
                    notes.push(format!("dlsym {} -> null", wanted));
                }
            }
        }
        // Bionic: `int *__errno(void)`, a TLS slot. Zeroed like the rest of the
        // block, so a guest that stores through the result has somewhere real.
        "__errno" | "__errno_location" => {
            set_return(uc, guest, tls_base + 8);
        }
        _ => {}
    }
}

fn apply_relocations(
    emu: &mut Unicorn<'_, ()>,
    obj: &object::File<'_>,
    raw: &[u8],
    guest: Guest,
    bias: u64,
    stubs: &mut StubTable,
    mapped: &[(u64, u64)],
) -> Result<u64, String> {
    let mut skipped = 0u64;
    let relocs: Vec<_> = obj
        .dynamic_relocations()
        .map(|relocs| relocs.collect())
        .unwrap_or_default();
    if relocs.is_empty() {
        return apply_dynamic_relocations(raw, emu, guest, bias, stubs, mapped);
    }
    for (offset, reloc) in relocs {
        let target = bias.saturating_add(offset);
        if !mapped.iter().any(|(s, e)| target >= *s && target < *e) {
            skipped += 1;
            continue;
        }
        let r_type = match reloc.flags() {
            RelocationFlags::Elf { r_type } => r_type.0,
            _ => {
                skipped += 1;
                continue;
            }
        };
        let mut addend = reloc.addend() as u64;
        if guest.kind().is_32bit() && reloc.has_implicit_addend() {
            // `.rel.dyn` on 32-bit targets keeps the addend in the relocated word.
            if let Ok(bytes) = emu.mem_read_as_vec(target, 4) {
                if let Ok(word) = <[u8; 4]>::try_from(&bytes[..]) {
                    addend = u32::from_le_bytes(word) as u64;
                }
            }
        }
        let value = match (guest.kind(), r_type) {
            (ArchKind::Arm64, R_AARCH64_RELATIVE)
            | (ArchKind::Arm32, R_ARM_RELATIVE)
            | (ArchKind::X86_64, R_X86_64_RELATIVE)
            | (ArchKind::X86_32, R_386_RELATIVE) => bias.wrapping_add(addend),
            (ArchKind::Arm64, R_AARCH64_ABS64 | R_AARCH64_GLOB_DAT | R_AARCH64_JUMP_SLOT)
            | (ArchKind::Arm32, R_ARM_ABS32 | R_ARM_GLOB_DAT | R_ARM_JUMP_SLOT)
            | (ArchKind::X86_64, R_X86_64_64 | R_X86_64_GLOB_DAT | R_X86_64_JUMP_SLOT)
            | (ArchKind::X86_32, R_386_32 | R_386_GLOB_DAT | R_386_JUMP_SLOT) => {
                match reloc.target() {
                    // A relocation's symbol index is an index into `.dynsym`.
                    // `symbol_by_index` reads `.symtab` whenever the file has
                    // one, which turns imports into section-address symbols, so
                    // the stub is never written and the PLT branches into data.
                    RelocationTarget::Symbol(index) => {
                        let sym = obj
                            .dynamic_symbol_table()
                            .and_then(|table| table.symbol_by_index(index).ok());
                        match sym {
                            Some(sym) => {
                                let defined = !sym.is_undefined() && sym.address() != 0;
                                if defined {
                                    // S + A. The word a 32-bit GOT slot holds
                                    // before relocation is not an addend.
                                    let slot_word = guest.kind().is_32bit()
                                        && !matches!(
                                            (guest.kind(), r_type),
                                            (ArchKind::Arm32, R_ARM_ABS32)
                                                | (ArchKind::X86_32, R_386_32)
                                        );
                                    let addend = if slot_word { 0 } else { addend };
                                    bias.wrapping_add(sym.address()).wrapping_add(addend)
                                } else {
                                    // Undefined (imported) symbol: one `ret` stub
                                    // per name, so the report can name calls.
                                    let name = if sym.name().unwrap_or("").is_empty() {
                                        format!("<import {}>", stubs.names.len())
                                    } else {
                                        sym.name().unwrap_or("").to_string()
                                    };
                                    let object_import = match sym.kind() {
                                        object::SymbolKind::Data => true,
                                        object::SymbolKind::Text => false,
                                        _ => is_data_import(&name),
                                    };
                                    if object_import {
                                        let word = if guest.kind().is_32bit() { 4 } else { 8 };
                                        let at = stubs.data_slot(emu, &name, word)?;
                                        emu.mem_write(target, &at.to_le_bytes()[..word]).map_err(
                                            |e| {
                                                format!(
                                                    "Failed to apply relocation at {:#x}: {}",
                                                    target, e
                                                )
                                            },
                                        )?;
                                        continue;
                                    }
                                    let slot = if let Some(addr) = stubs.by_name.get(&name) {
                                        *addr
                                    } else {
                                        if stubs.names.len() as u64 >= STUB_SLOTS {
                                            skipped += 1;
                                            continue;
                                        }
                                        let addr =
                                            stubs.base + stubs.names.len() as u64 * STUB_STRIDE;
                                        emu.mem_write(addr, guest.ret_bytes())
                                            .map_err(|e| format!("Failed to write stub: {}", e))?;
                                        stubs.names.push(name.clone());
                                        stubs.by_name.insert(name, addr);
                                        addr
                                    };
                                    slot
                                }
                            }
                            _ => {
                                skipped += 1;
                                continue;
                            }
                        }
                    }
                    // Relative-style target with an explicit addend.
                    _ => bias.wrapping_add(addend),
                }
            }
            _ => {
                skipped += 1;
                continue;
            }
        };
        if guest.kind().is_32bit() {
            emu.mem_write(target, &value.to_le_bytes()[..4])
                .map_err(|e| format!("Failed to apply relocation at {:#x}: {}", target, e))?;
        } else {
            emu.mem_write(target, &value.to_le_bytes())
                .map_err(|e| format!("Failed to apply relocation at {:#x}: {}", target, e))?;
        }
    }
    Ok(skipped)
}

/// Code ranges a function may start in: executable sections when the file has
/// them, else executable segments.
fn executable_ranges(obj: &object::File<'_>, segs: &[SegmentLoad]) -> Vec<(u64, u64)> {
    let mut ranges: Vec<(u64, u64)> = obj
        .sections()
        .filter(|s| s.address() != 0 && s.size() != 0)
        .filter(|s| {
            matches!(
                s.flags(),
                object::SectionFlags::Elf { sh_flags, .. }
                    if sh_flags.0 & SHF_EXECINSTR != 0
            )
        })
        .map(|s| (s.address(), s.address() + s.size()))
        .collect();
    if ranges.is_empty() {
        ranges = segs
            .iter()
            .filter(|s| s.prot.0 & Prot::EXEC.0 != 0)
            .map(|s| (s.vaddr, s.vaddr + s.memsz))
            .collect();
    }
    merge_ranges(ranges)
}

/// Truncate at the first NUL and keep it only when the bytes look like text.
fn c_string_at(emu: &Unicorn<'_, ()>, addr: u64) -> Option<String> {
    // In pieces: the string may end just before the end of its mapping.
    let bytes = read_span(emu, addr, 256);
    let end = bytes.iter().position(|b| *b == 0)?;
    if end < 4 {
        return None;
    }
    let text = &bytes[..end];
    if text.iter().all(|b| *b >= 0x20 && *b < 0x7f) {
        Some(String::from_utf8_lossy(text).to_string())
    } else {
        None
    }
}

/// Scan written bytes for printable C strings.
fn strings_in(emu: &Unicorn<'_, ()>, ranges: &[(u64, u64)]) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut budget = MAX_RECORDED_WRITE_BYTES;
    for (addr, len) in ranges {
        if budget == 0 || found.len() >= MAX_STRINGS {
            break;
        }
        let take = (*len).min(budget.min(4096));
        budget -= take;
        let Ok(bytes) = emu.mem_read_as_vec(*addr, take as usize) else {
            continue;
        };
        let mut current = String::new();
        for byte in bytes {
            if (0x20..0x7f).contains(&byte) {
                current.push(byte as char);
                if current.len() > 120 {
                    current.clear();
                }
            } else if byte == 0 {
                if current.len() >= 4 && !found.contains(&current) {
                    found.push(current.clone());
                    if found.len() >= MAX_STRINGS {
                        return found;
                    }
                }
                current.clear();
            } else {
                current.clear();
            }
        }
    }
    found
}

/// Merge `(start, end)` ranges (end exclusive), absorbing overlapping and
/// adjacent ones.
fn merge_ranges(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (start, end) in ranges {
        match merged.last_mut() {
            Some((_, last_end)) if start <= *last_end => {
                if end > *last_end {
                    *last_end = end;
                }
            }
            _ => merged.push((start, end)),
        }
    }
    merged
}

/// `opts.jni` as a dispatch table, refusing any name other than `env`/`vm`.
fn forced_jni_table(choice: Option<&str>) -> Result<Option<JniTable>, String> {
    match choice.map(|text| text.trim().to_ascii_lowercase()) {
        None => Ok(None),
        Some(text) if text == "env" => Ok(Some(JniTable::Env)),
        Some(text) if text == "vm" => Ok(Some(JniTable::Vm)),
        Some(text) => Err(format!("jni must be \"env\" or \"vm\", not {:?}", text)),
    }
}

fn program_counter(uc: &Unicorn<'_, ()>, guest: Guest) -> u64 {
    match guest {
        Guest::Arm32 { .. } => uc.reg_read(RegisterARM::PC),
        Guest::Arm64 => uc.reg_read(RegisterARM64::PC),
        Guest::X86_64 => uc.reg_read(RegisterX86::RIP),
        Guest::X86_32 => uc.reg_read(RegisterX86::EIP),
    }
    .unwrap_or(0)
}

/// [`emulate_function`] on an open library, whose `RegisterNatives` tables say
/// which nameless functions are native methods.
pub fn emulate_in(
    ctx: &crate::elf_parser::ElfContext,
    address: u64,
    opts: &EmulationOptions,
) -> Result<Emulation, String> {
    let options = EmulationOptions {
        registered_natives: ctx
            .syms_map
            .values()
            .filter(|symbol| crate::elf_parser::registered_native(symbol).is_some())
            .map(|symbol| symbol.value)
            .collect(),
        ..opts.clone()
    };
    emulate_function(&ctx.raw[..], address, &options)
}

/// Run one function from `raw`'s image. `address` is the image-relative
/// virtual address (the value tools report, without any load bias).
pub fn emulate_function(
    raw: &[u8],
    address: u64,
    opts: &EmulationOptions,
) -> Result<Emulation, String> {
    if opts.max_instructions == 0 || opts.max_instructions > MAX_INSTRUCTIONS_LIMIT {
        return Err(format!(
            "max_instructions must be between 1 and {}",
            MAX_INSTRUCTIONS_LIMIT
        ));
    }
    if opts.timeout_ms == 0 || opts.timeout_ms > MAX_TIMEOUT_MS {
        return Err(format!(
            "timeout_ms must be between 1 and {}",
            MAX_TIMEOUT_MS
        ));
    }
    let arg_limit = MAX_ARGS + MAX_STACK_ARGS;
    if opts.args.len() > arg_limit {
        return Err(format!(
            "at most {arg_limit} arguments are supported ({} in registers, the rest on the stack)",
            MAX_ARGS
        ));
    }
    let forced_table = forced_jni_table(opts.jni.as_deref())?;
    if forced_table.is_some() && opts.args.len() >= arg_limit {
        return Err(format!(
            "a forced JNI table takes the first register, so at most {} arguments fit",
            arg_limit - 1
        ));
    }
    if let Some(setup) = &opts.setup {
        if setup.args.len() > arg_limit {
            return Err(format!("at most {arg_limit} arguments are supported",));
        }
    }
    if let Some(setup) = &opts.setup {
        if setup.args.len() > MAX_ARGS {
            return Err(format!(
                "at most {} register arguments are supported",
                MAX_ARGS
            ));
        }
    }

    // Held for the whole run: Unicorn must not have two instances executing at
    // once in the same process (see `EMULATION_LOCK`). A contended start is
    // recorded so the caller knows the extra wall time was the wait.
    let mut waited_for_lock = false;
    let _exclusive = match EMULATION_LOCK.try_lock() {
        Ok(guard) => guard,
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => {
            waited_for_lock = true;
            EMULATION_LOCK.lock().unwrap_or_else(|e| e.into_inner())
        }
    };

    let (segs, is_dynamic, kind) = elf_segments(raw)?;
    // A hostile p_vaddr/p_memsz (near u64::MAX) makes the mapping arithmetic
    // below wrap; cap every segment span well inside the address space first.
    for seg in &segs {
        let span = seg
            .vaddr
            .saturating_add(seg.memsz.max(seg.data.len() as u64));
        if span > MAX_EMULATED_SPAN {
            return Err(format!(
                "PT_LOAD at {:#x} spans {:#x} bytes, above the {:#x} emulation cap",
                seg.vaddr, span, MAX_EMULATED_SPAN
            ));
        }
    }
    let obj = object::File::parse(raw).map_err(|e| format!("Failed to parse ELF: {}", e))?;
    let exec_ranges = executable_ranges(&obj, &segs);
    // ARM32 uses bit 0 of a code pointer to select Thumb; the other bits are
    // alignment. AArch64 instructions are 4-byte aligned; x86 has neither.
    let target = match kind {
        ArchKind::Arm32 => address & !1,
        ArchKind::Arm64 => address & !3,
        ArchKind::X86_64 | ArchKind::X86_32 => address,
    };
    let guest = match kind {
        ArchKind::Arm64 => Guest::Arm64,
        ArchKind::Arm32 => Guest::Arm32 {
            thumb: address & 1 != 0 || arm32_thumb_mode(&obj, &segs, target),
        },
        ArchKind::X86_64 => Guest::X86_64,
        ArchKind::X86_32 => Guest::X86_32,
    };
    if opts.args.len() > guest.max_args() {
        return Err(format!(
            "at most {} register arguments are supported for this architecture",
            guest.max_args()
        ));
    }
    let target_is_static = exec_ranges
        .iter()
        .any(|(start, end)| target >= *start && target < *end);
    // A setup call can carve the function's code into fresh pages, so a target
    // outside the image is only a mistake once the setup has run.
    if !target_is_static && opts.setup.is_none() {
        let ranges: Vec<String> = exec_ranges
            .iter()
            .map(|(start, end)| format!("{:#x}-{:#x}", start, end))
            .collect();
        return Err(format!(
            "{:#x} is not inside an executable segment or code section (executable ranges: {})",
            address,
            if ranges.is_empty() {
                "none".to_string()
            } else {
                ranges.join(", ")
            }
        ));
    }

    let bias = if !is_dynamic {
        0
    } else if kind.is_32bit() {
        LOAD_BASE_32
    } else {
        LOAD_BASE
    };

    let image_end = segs
        .iter()
        .map(|s| bias + s.vaddr + s.memsz.max(s.data.len() as u64))
        .max()
        .unwrap_or(0);
    let stub_base = align_up(image_end + PAGE);
    let stub_end = stub_base + STUB_SLOTS * STUB_STRIDE;
    // Imported objects (`__progname` and friends) need readable storage next to
    // the code stubs, so a guest that loads the GOT word can dereference it.
    let data_base = align_up(stub_end);
    let data_end = data_base + PAGE;
    let trap_page = align_up(data_end + PAGE);
    let stack_base = if kind.is_32bit() {
        STACK_BASE_32
    } else {
        STACK_BASE
    }
    .max(align_up(trap_page + PAGE));

    // Union of per-page protections across overlapping segments.
    let mut pages: BTreeMap<u64, u32> = BTreeMap::new();
    for seg in &segs {
        let start = align_down(bias + seg.vaddr);
        let end = align_up(bias + seg.vaddr + seg.memsz.max(seg.data.len() as u64));
        let mut page = start;
        while page < end {
            let prot = pages.entry(page).or_insert(0);
            *prot |= seg.prot.0;
            page += PAGE;
        }
    }
    let mut runs: Vec<(u64, u64, Prot)> = Vec::new();
    for (page, prot) in &pages {
        match runs.last_mut() {
            Some((_, end, last_prot)) if *end == *page && last_prot.0 == *prot => {
                *end = page + PAGE;
            }
            _ => runs.push((*page, *page + PAGE, Prot(*prot))),
        }
    }

    let mut emu: Unicorn<'_, ()> = Unicorn::new(
        match kind {
            ArchKind::Arm64 => Arch::ARM64,
            ArchKind::Arm32 => Arch::ARM,
            ArchKind::X86_64 => Arch::X86,
            ArchKind::X86_32 => Arch::X86,
        },
        match kind {
            ArchKind::Arm64 | ArchKind::Arm32 => Mode::LITTLE_ENDIAN,
            ArchKind::X86_64 => Mode::MODE_64,
            ArchKind::X86_32 => Mode::MODE_32,
        },
    )
    .map_err(|e| format!("Failed to start the emulator: {}", e))?;

    // Map writable first so segment data and relocations can be written; the
    // real protections are applied once loading is done.
    for (start, end, _) in &runs {
        emu.mem_map(*start, end - start, Prot::ALL)
            .map_err(|e| format!("Failed to map {:#x}-{:#x}: {}", start, end, e))?;
    }
    for seg in &segs {
        if !seg.data.is_empty() {
            emu.mem_write(bias + seg.vaddr, &seg.data)
                .map_err(|e| format!("Failed to write segment data: {}", e))?;
        }
    }

    emu.mem_map(
        stub_base,
        stub_end - stub_base,
        Prot::READ | Prot::WRITE | Prot::EXEC,
    )
    .map_err(|e| format!("Failed to map import stubs: {}", e))?;
    emu.mem_map(data_base, data_end - data_base, Prot::READ | Prot::WRITE)
        .map_err(|e| format!("Failed to map the import data: {}", e))?;
    emu.mem_map(trap_page, PAGE, Prot::READ | Prot::WRITE | Prot::EXEC)
        .map_err(|e| format!("Failed to map return trap: {}", e))?;
    emu.mem_write(trap_page, guest.trap_bytes())
        .map_err(|e| format!("Failed to write return trap: {}", e))?;
    emu.mem_map(stack_base, STACK_SIZE, Prot::READ | Prot::WRITE)
        .map_err(|e| format!("Failed to map stack: {}", e))?;
    let heap_base = align_up(stack_base + STACK_SIZE + PAGE);
    emu.mem_map(heap_base, HEAP_SIZE, Prot::READ | Prot::WRITE)
        .map_err(|e| format!("Failed to map the heap: {}", e))?;

    // The caller's input buffer gets its own span past the heap, so a bump
    // allocation cannot run into it and the read-back range is always mapped.
    let buffer_size = opts
        .input_buffer
        .as_ref()
        .map(|bytes| align_up(bytes.len() as u64 + 2 * PAGE))
        .unwrap_or(0);
    let buffer_base = align_up(heap_base + HEAP_SIZE);
    if buffer_size > 0 {
        emu.mem_map(buffer_base, buffer_size, Prot::READ | Prot::WRITE)
            .map_err(|e| format!("Failed to map the input buffer: {}", e))?;
    }

    // The JNI dispatch layout, in the shape real firmware has: two handles
    // (`JavaVM*`, `JNIEnv*`), each whose first word points at its interface
    // table, each table entry pointing at a 16-byte `ret` stub the hook below
    // answers. Five pages: handle, vm table, handle, env table, stubs.
    let jni_base = align_up(buffer_base + buffer_size);
    let jni_vm_handle = jni_base;
    let jni_vm_table = jni_base + PAGE;
    let jni_env_handle = jni_base + 2 * PAGE;
    let jni_env_table = jni_base + 3 * PAGE;
    let jni_stub_base = jni_base + 4 * PAGE;
    let jni_end = jni_stub_base + PAGE;
    let entry = if guest.kind().is_32bit() { 4u64 } else { 8 };
    emu.mem_map(
        jni_base,
        jni_end - jni_base,
        Prot::READ | Prot::WRITE | Prot::EXEC,
    )
    .map_err(|e| format!("Failed to map the JNI tables: {}", e))?;
    let write_word = |emu: &mut Unicorn<'_, ()>, at: u64, value: u64| -> Result<(), String> {
        let written = if entry == 4 {
            emu.mem_write(at, &(value as u32).to_le_bytes())
        } else {
            emu.mem_write(at, &value.to_le_bytes())
        };
        written.map_err(|e| format!("Failed to write the JNI tables at {:#x}: {}", at, e))
    };
    write_word(&mut emu, jni_vm_handle, jni_vm_table)?;
    write_word(&mut emu, jni_env_handle, jni_env_table)?;
    for index in 0..JNI_ENV_SLOTS {
        write_word(
            &mut emu,
            jni_env_table + index * entry,
            jni_stub_base + index * STUB_STRIDE,
        )?;
    }
    for index in 0..JNI_VM_SLOTS {
        write_word(
            &mut emu,
            jni_vm_table + index * entry,
            jni_stub_base + (JNI_ENV_SLOTS + index) * STUB_STRIDE,
        )?;
    }
    for slot in 0..(JNI_ENV_SLOTS + JNI_VM_SLOTS) {
        emu.mem_write(jni_stub_base + slot * STUB_STRIDE, guest.ret_bytes())
            .map_err(|e| format!("Failed to write a JNI stub: {}", e))?;
    }

    // A thread-local block: the stack-protector canary and errno live at
    // tpidr_el0/fs_base + offset, and a function that reads them with no thread
    // pointer faults at a small address before it does anything else. The block
    // is zeroed, so the canary reads as 0 and every canary check compares equal.
    let tls_base = align_up(jni_end);
    // JNI array elements: zeroed, so a fresh array reads as the zeros a real
    // JVM hands out, and the guest writes into its own bytes.
    let array_base = align_up(tls_base + PAGE);
    emu.mem_map(array_base, JNI_ARRAY_ARENA, Prot::READ | Prot::WRITE)
        .map_err(|e| format!("Failed to map the JNI array arena: {}", e))?;
    // `mmap` hands out memory from here on; nothing is mapped before it does.
    let system = Rc::new(RefCell::new(System::new(
        align_up(array_base + JNI_ARRAY_ARENA + PAGE),
        tls_base + 8,
    )));
    emu.mem_map(tls_base, PAGE, Prot::READ | Prot::WRITE)
        .map_err(|e| format!("Failed to map the thread-local block: {}", e))?;
    let tls = match guest {
        Guest::Arm64 => emu.reg_write(RegisterARM64::TPIDR_EL0, tls_base),
        Guest::Arm32 { .. } => emu.reg_write(RegisterARM::C13_C0_3, tls_base),
        Guest::X86_64 => emu.reg_write(RegisterX86::FS_BASE, tls_base),
        Guest::X86_32 => emu.reg_write(RegisterX86::GS_BASE, tls_base),
    };
    let mut tls_note: Option<String> = None;
    if let Err(e) = tls {
        tls_note = Some(format!(
            "no thread pointer for this architecture: {}; a stack-protector canary read will fault",
            e
        ));
    } else if matches!(guest, Guest::X86_32) {
        // Unicorn takes GS_BASE in 32-bit mode but leaves the base at 0 (it
        // reports that register as a no-op), so the i386 guest has no thread
        // pointer to read; say so rather than let the block look usable.
        tls_note = Some(
            "i386 has no settable thread pointer here: %gs still points at 0, so a canary read faults at its offset"
                .to_string(),
        );
    }

    if matches!(guest, Guest::Arm32 { .. }) {
        // AArch32 gates every VFP/NEON instruction on FPEXC.EN, which resets
        // clear; without it the translator treats `vmov`/`vldr` as undefined.
        emu.reg_write(RegisterARM::FPEXC, 0x4000_0000u64)
            .map_err(|e| format!("Failed to enable the ARM32 floating-point unit: {}", e))?;
    }

    let mapped: Vec<(u64, u64)> = runs.iter().map(|(s, e, _)| (*s, *e)).collect();
    let mut stubs = StubTable {
        base: stub_base,
        names: Vec::new(),
        by_name: BTreeMap::new(),
        data: data_base,
        data_end,
        data_by_name: BTreeMap::new(),
    };
    let skipped_relocations =
        apply_relocations(&mut emu, &obj, raw, guest, bias, &mut stubs, &mapped)?;

    // Now that loading is finished, give every image page its real protection.
    for (start, end, prot) in &runs {
        if prot.0 != 0 {
            emu.mem_protect(*start, end - start, *prot)
                .map_err(|e| format!("Failed to protect {:#x}-{:#x}: {}", start, end, e))?;
        }
    }

    let trap = trap_page;
    let stack_top = stack_base + STACK_SIZE;
    // Stack arguments are written upwards from here; see `ARGUMENT_AREA`.
    let mut sp = stack_top - ARGUMENT_AREA;

    // Assemble the argument list; a stack string takes the first argument
    // slot and the numeric args move up one.
    let mut registers: Vec<u64> = opts.args.clone();
    if let Some(text) = &opts.stack_string {
        let mut bytes = text.as_bytes().to_vec();
        bytes.push(0);
        // Above the argument area, so neither the arguments nor the callee's
        // own frame run over the text.
        let len = align_up(bytes.len() as u64);
        if len > STACK_SIZE / 2 {
            return Err("the stack string does not fit on the stack".to_string());
        }
        let ptr = stack_top - len;
        emu.mem_write(ptr, &bytes)
            .map_err(|e| format!("Failed to write the stack string: {}", e))?;
        sp = ptr - ARGUMENT_AREA;
        registers.insert(0, ptr);
    }
    let mut buffer_address: Option<u64> = None;
    let mut buffer_capacity = 0u64;
    if let Some(bytes) = &opts.input_buffer {
        let ptr = buffer_base + PAGE;
        emu.mem_write(ptr, bytes)
            .map_err(|e| format!("Failed to write the input buffer: {}", e))?;
        // One page of headroom on each side, so a routine that reads or writes
        // a terminator past the end does not fault on the boundary.
        buffer_capacity = buffer_size.saturating_sub(2 * PAGE);
        registers.insert(0, ptr);
        buffer_address = Some(ptr);
    }
    let synthetic = opts.synthetic_this && registers.is_empty() && !opts.construct_this;
    if synthetic {
        registers.push(heap_base);
    }
    // Java string arguments: the text goes into the array arena (unused until
    // the guest asks for an array) and the slot holds the handle, so the guest
    // passes it back to the JNI table and reads this text. Slot placement waits
    // until the JNI pointer is in place, so an index is the final register.
    let mut arg_strings: Vec<u64> = Vec::new();
    let mut arg_string_handles: Vec<(usize, u64)> = Vec::new();
    let mut arg_string_bytes = 0u64;
    for (index, text) in &opts.string_args {
        let mut bytes = text.as_bytes().to_vec();
        bytes.push(0);
        let at = array_base + arg_string_bytes;
        arg_string_bytes = align_up(arg_string_bytes + bytes.len() as u64);
        if arg_string_bytes > JNI_ARRAY_ARENA {
            return Err("string_args do not fit in the JNI arena".to_string());
        }
        if *index >= MAX_ARGS + MAX_STACK_ARGS {
            return Err(format!(
                "string argument {} is past the {} slots a call takes",
                index,
                MAX_ARGS + MAX_STACK_ARGS
            ));
        }
        emu.mem_write(at, &bytes)
            .map_err(|e| format!("Failed to write the string argument: {}", e))?;
        let handle = JNI_STRING_HANDLE_BASE | arg_strings.len() as u64;
        arg_strings.push(at);
        arg_string_handles.push((*index, handle));
    }
    // Loads one call's registers, stack and return trap onto `emu`. Used twice
    // for construct-then-call: once for the constructor, once for the target.
    // Java object arguments: a handle that carries only the class it was asked
    // for. Nothing is read through it, so no Android state is invented, and the
    // class is what `GetObjectClass` and `IsInstanceOf` answer from.
    let mut arg_objects: Vec<String> = Vec::new();
    for (index, class) in &opts.object_args {
        if *index >= MAX_ARGS + MAX_STACK_ARGS {
            return Err(format!(
                "object argument {} is past the {} slots a call takes",
                index,
                MAX_ARGS + MAX_STACK_ARGS
            ));
        }
        if arg_objects.len() as u64 > JNI_HANDLE_LIMIT {
            return Err("object_args do not fit in one run".to_string());
        }
        let handle = JNI_OBJECT_HANDLE_BASE | arg_objects.len() as u64;
        arg_objects.push(normalise_class_name(class));
        arg_string_handles.push((*index, handle));
    }
    let set_up = |emu: &mut Unicorn<'_, ()>,
                  guest: Guest,
                  registers: &[u64],
                  sp: u64|
     -> Result<(), String> {
        // An argument slot the caller leaves out reads as zero, never the value
        // an earlier call (the constructor or setup call) left there.
        emu.mem_write(sp, &[0u8; ARGUMENT_AREA as usize])
            .map_err(|e| format!("Failed to clear the stack arguments: {}", e))?;
        match guest {
            Guest::Arm32 { .. } => {
                const ARMV7_ARGS: [RegisterARM; 4] = [
                    RegisterARM::R0,
                    RegisterARM::R1,
                    RegisterARM::R2,
                    RegisterARM::R3,
                ];
                for (index, value) in registers.iter().enumerate().take(MAX_ARGS_ARM32) {
                    emu.reg_write(ARMV7_ARGS[index], *value)
                        .map_err(|e| format!("Failed to set r{}: {}", index, e))?;
                }
                // A parameter the caller did not supply is 0, never whatever an
                // earlier call (the setup call) left in the register.
                for (index, reg) in ARMV7_ARGS
                    .iter()
                    .enumerate()
                    .skip(registers.len().min(MAX_ARGS_ARM32))
                {
                    emu.reg_write(*reg, 0u64)
                        .map_err(|e| format!("Failed to set r{}: {}", index, e))?;
                }
                // AAPCS32: arguments past r3 live at [sp], [sp+4], ...
                for (index, value) in registers.iter().enumerate().skip(MAX_ARGS_ARM32) {
                    emu.mem_write(
                        sp + 4 * (index - MAX_ARGS_ARM32) as u64,
                        &(*value as u32).to_le_bytes(),
                    )
                    .map_err(|e| format!("Failed to set stack argument {}: {}", index, e))?;
                }
                emu.reg_write(RegisterARM::SP, sp)
                    .map_err(|e| format!("Failed to set SP: {}", e))?;
                emu.reg_write(RegisterARM::LR, trap)
                    .map_err(|e| format!("Failed to set LR: {}", e))?;
            }
            Guest::Arm64 => {
                for (index, value) in registers.iter().enumerate().take(MAX_ARGS) {
                    let reg = [
                        RegisterARM64::X0,
                        RegisterARM64::X1,
                        RegisterARM64::X2,
                        RegisterARM64::X3,
                        RegisterARM64::X4,
                        RegisterARM64::X5,
                        RegisterARM64::X6,
                        RegisterARM64::X7,
                    ][index];
                    emu.reg_write(reg, *value)
                        .map_err(|e| format!("Failed to set x{}: {}", index, e))?;
                }
                // A parameter the caller did not supply is 0, never whatever an
                // earlier call (the setup call) left in the register.
                for index in registers.len().min(MAX_ARGS)..MAX_ARGS {
                    let reg = [
                        RegisterARM64::X0,
                        RegisterARM64::X1,
                        RegisterARM64::X2,
                        RegisterARM64::X3,
                        RegisterARM64::X4,
                        RegisterARM64::X5,
                        RegisterARM64::X6,
                        RegisterARM64::X7,
                    ][index];
                    emu.reg_write(reg, 0u64)
                        .map_err(|e| format!("Failed to set x{}: {}", index, e))?;
                }
                // AAPCS64: arguments past x7 live at [sp], [sp+8], ...
                for (index, value) in registers.iter().enumerate().skip(MAX_ARGS) {
                    emu.mem_write(sp + 8 * (index - MAX_ARGS) as u64, &value.to_le_bytes())
                        .map_err(|e| format!("Failed to set stack argument {}: {}", index, e))?;
                }
                emu.reg_write(RegisterARM64::SP, sp)
                    .map_err(|e| format!("Failed to set SP: {}", e))?;
                emu.reg_write(RegisterARM64::X30, trap)
                    .map_err(|e| format!("Failed to set LR: {}", e))?;
            }
            Guest::X86_64 | Guest::X86_32 => {
                let is_32 = matches!(guest, Guest::X86_32);
                let top = (stack_top - 16) & !15;
                let mut cur = top;
                let push = |emu: &mut Unicorn<'_, ()>, addr: u64, value: u64| {
                    if is_32 {
                        emu.mem_write(addr, &(value as u32).to_le_bytes())
                    } else {
                        emu.mem_write(addr, &value.to_le_bytes())
                    }
                    .map_err(|e| format!("Failed to set up the stack: {}", e))
                };
                // cdecl: push the arguments last-to-first, then the return address.
                if is_32 {
                    for value in registers.iter().rev() {
                        cur -= 4;
                        push(emu, cur, *value)?;
                    }
                    cur -= 4;
                    push(emu, cur, trap)?;
                } else {
                    cur -= 8;
                    push(emu, cur, trap)?;
                }
                if is_32 {
                    emu.reg_write(RegisterX86::ESP, cur)
                        .map_err(|e| format!("Failed to set ESP: {}", e))?;
                } else {
                    const SYSV_ARGS: [RegisterX86; 6] = [
                        RegisterX86::RDI,
                        RegisterX86::RSI,
                        RegisterX86::RDX,
                        RegisterX86::RCX,
                        RegisterX86::R8,
                        RegisterX86::R9,
                    ];
                    for (index, value) in registers.iter().enumerate().take(guest.max_args()) {
                        if index < SYSV_ARGS.len() {
                            emu.reg_write(SYSV_ARGS[index], *value)
                                .map_err(|e| format!("Failed to set argument {}: {}", index, e))?;
                        } else {
                            push(emu, cur + 8 + 8 * (index - SYSV_ARGS.len()) as u64, *value)?;
                        }
                    }
                    for (index, reg) in SYSV_ARGS
                        .iter()
                        .enumerate()
                        .skip(registers.len().min(SYSV_ARGS.len()))
                    {
                        emu.reg_write(*reg, 0u64)
                            .map_err(|e| format!("Failed to set argument {}: {}", index, e))?;
                    }
                    emu.reg_write(RegisterX86::RSP, cur)
                        .map_err(|e| format!("Failed to set RSP: {}", e))?;
                }
            }
        }
        Ok(())
    };

    let state = Rc::new(RefCell::new(HookState::default()));
    if let Some(note) = tls_note {
        state.borrow_mut().notes.push(note);
    }

    // Name the stubs the function calls, in order, and serve the allocator
    // imports from the bump heap so a constructor can build an object.
    let calls = Rc::clone(&state);
    let heap_start = if synthetic {
        heap_base + PAGE
    } else {
        heap_base
    };
    let heap = Rc::new(RefCell::new(Heap::new(heap_start, HEAP_SIZE)));
    let dyn_symbols = dynamic_symbol_values(raw);
    let stubs = Rc::new(RefCell::new(stubs));
    // String stub overrides live on the emulator heap for the whole run, so
    // every call returning one hands back a valid pointer to read.
    let mut stub_overrides: Vec<(String, StubReturn, Option<u64>)> = Vec::new();
    for (pattern, value) in &opts.stub_returns {
        match value {
            StubReturn::Value(_) => stub_overrides.push((pattern.clone(), value.clone(), None)),
            StubReturn::String(text) => {
                let mut bytes = text.as_bytes().to_vec();
                bytes.push(0);
                let ptr = heap.borrow_mut().alloc(bytes.len() as u64);
                if ptr == 0 {
                    return Err(
                        "stub_returns: the emulator heap has no room for the return string"
                            .to_string(),
                    );
                }
                emu.mem_write(ptr, &bytes)
                    .map_err(|e| format!("Failed to write stub return string: {}", e))?;
                stub_overrides.push((pattern.clone(), value.clone(), Some(ptr)));
            }
        }
    }
    let stub_log_enabled = opts.stub_log;
    if !stubs.borrow().names.is_empty() {
        let heap = Rc::clone(&heap);
        let stubs = Rc::clone(&stubs);
        let system = Rc::clone(&system);
        let guard = Rc::clone(&state);
        let serve_import = move |uc: &mut Unicorn<'_, ()>, addr: u64| {
            let slot = (addr - stub_base) / STUB_STRIDE;
            let name = stubs.borrow().names.get(slot as usize).cloned();
            let Some(name) = name else {
                // Nothing was relocated to this slot: the branch here came from
                // a bad pointer, so stop now instead of walking zero padding.
                let mut st = calls.borrow_mut();
                st.notes.push(format!(
                    "reached import stub slot {} at {:#x}, which no relocation targets; the branch came from a bad pointer",
                    slot, addr
                ));
                st.bad_branch = Some(addr);
                let _ = uc.emu_stop();
                return;
            };
            let mut st = calls.borrow_mut();
            *st.by_slot.entry(slot).or_insert(0) += 1;
            // Attribute the call to the block it was made from: the stub's own
            // address is synthetic, so it is no jump target for the UI.
            let caller = st.last_block;
            record_trace(&mut st, "call", caller, Some(name.clone()));
            // Arguments as the caller passed them, before any handler writes
            // the return register (which is x0/r0/rax, the first argument too).
            let log_args: Option<Vec<u64>> =
                if stub_log_enabled && st.stub_log.len() < STUB_LOG_LIMIT {
                    Some((0..4).map(|index| call_arg(uc, guest, index)).collect())
                } else {
                    None
                };
            // A caller override answers the call before any built-in handler,
            // so it can replace fgets/strlen, or let abort return normally.
            if let Some((ret, text)) = match_stub_override(&stub_overrides, &name) {
                set_return(uc, guest, ret);
                if let Some(args) = log_args {
                    st.stub_log.push(StubCall {
                        name: name.clone(),
                        args,
                        return_value: Some(ret),
                        handled: "override".to_string(),
                        return_string: text.map(str::to_string),
                    });
                }
                return;
            }
            if is_terminating_import(&name) {
                // These never return on a device. Letting one fall through would
                // run code written as unreachable and can loop until the cap.
                st.notes.push(format!(
                    "the guest called {}; on a device the process would have ended here",
                    name
                ));
                st.aborted = Some(name.clone());
                if let Some(args) = log_args {
                    st.stub_log.push(StubCall {
                        name: name.clone(),
                        args,
                        return_value: None,
                        handled: "aborted".to_string(),
                        return_string: None,
                    });
                }
                let _ = uc.emu_stop();
                return;
            }
            if let Some(call) = allocator_import(&name) {
                let mut heap = heap.borrow_mut();
                service_allocator(uc, guest, &mut heap, call, &mut st.notes);
            } else if let Some(call) = print_import(&name) {
                service_print(uc, guest, &call, &mut st.notes);
            } else if matches!(
                name.as_str(),
                "dlopen" | "dlsym" | "__errno" | "__errno_location"
            ) {
                service_linker(
                    uc,
                    guest,
                    &name,
                    &dyn_symbols,
                    &mut stubs.borrow_mut(),
                    bias,
                    tls_base,
                    &mut st.notes,
                );
            } else if let Some((answer, called)) = {
                let mut system = system.borrow_mut();
                if name == "syscall" {
                    let (known, number, args) = system::indirect_syscall(uc, guest);
                    let called = known.map_or_else(|| format!("syscall {number}"), str::to_string);
                    system::serve(uc, guest, &mut system, &called, &args, &mut st.notes)
                        .map(|answer| (answer, called))
                } else {
                    let args = std::array::from_fn(|index| call_arg(uc, guest, index));
                    system::serve(uc, guest, &mut system, &name, &args, &mut st.notes)
                        .map(|answer| (answer, name.clone()))
                }
            } {
                if system::return_libc(uc, guest, &system.borrow(), answer) {
                    system::note(
                        &mut st.notes,
                        format!("the guest called {called}; on a device the process would have ended here"),
                    );
                    st.aborted = Some(called);
                    let _ = uc.emu_stop();
                }
            } else {
                // Not modelled. Leaving x0 as its first argument reads as
                // success — `fgets` then looks like it filled the buffer, and a
                // `while (fgets(..))` loop never ends. Answer failure instead and
                // say which name is missing, once each.
                const NOTE_LIMIT: usize = 12;
                let note = format!("{} is not serviced; it returns 0", name);
                if st.notes.len() < NOTE_LIMIT && !st.notes.contains(&note) {
                    st.notes.push(note);
                }
                set_return(uc, guest, 0);
                if let Some(args) = log_args {
                    st.stub_log.push(StubCall {
                        name: name.clone(),
                        args,
                        return_value: Some(0),
                        handled: "unserviced".to_string(),
                        return_string: None,
                    });
                }
                return;
            }
            if let Some(args) = log_args {
                let (return_value, handled) = if st.aborted.is_some() {
                    (None, "aborted")
                } else {
                    (Some(call_arg(uc, guest, 0)), "serviced")
                };
                st.stub_log.push(StubCall {
                    name: name.clone(),
                    args,
                    return_value,
                    handled: handled.to_string(),
                    return_string: None,
                });
            }
        };
        emu.add_code_hook(stub_base, stub_end, move |uc, addr, _size| {
            system::guarded(uc, &guard, |uc| serve_import(uc, addr));
        })
        .map_err(|e| format!("Failed to hook import stubs: {}", e))?;
    }

    // Raw syscalls. x86-64 has an instruction hook of its own for them; the
    // others raise an exception, as a breakpoint does, which still ends the run.
    let on_syscall = {
        let state = Rc::clone(&state);
        let system = Rc::clone(&system);
        move |uc: &mut Unicorn<'_, ()>| {
            let mut st = state.borrow_mut();
            let (name, ended) =
                system::serve_syscall(uc, guest, &mut system.borrow_mut(), &mut st.notes);
            *st.syscalls.entry(name.clone()).or_insert(0) += 1;
            let caller = st.last_block;
            record_trace(&mut st, "call", caller, Some(format!("{name} (syscall)")));
            if ended {
                system::note(
                    &mut st.notes,
                    format!("the guest made the {name} syscall; on a device the process would have ended here"),
                );
                st.aborted = Some(name);
                let _ = uc.emu_stop();
            }
        }
    };
    if matches!(guest, Guest::X86_64) {
        let hook = on_syscall.clone();
        let guard = Rc::clone(&state);
        emu.add_insn_sys_hook(X86Insn::SYSCALL, 1, 0, move |uc| {
            system::guarded(uc, &guard, &hook);
        })
        .map_err(|e| format!("Failed to hook syscalls: {}", e))?;
    }
    {
        let state = Rc::clone(&state);
        emu.add_intr_hook(move |uc, number| {
            let is_syscall = match guest {
                Guest::Arm64 | Guest::Arm32 { .. } => number == 2,
                Guest::X86_32 => number == 0x80,
                Guest::X86_64 => false,
            };
            if is_syscall {
                system::guarded(uc, &state, &on_syscall);
            } else {
                state.borrow_mut().exception = Some(number);
                let _ = uc.emu_stop();
            }
        })
        .map_err(|e| format!("Failed to hook exceptions: {}", e))?;
    }

    // Answer calls into the JNI dispatch tables: the `JavaVM` a `JNI_OnLoad`
    // asks for and the `JNIEnv` a `Java_*` native is handed, so the interface
    // calls they make are answered instead of faulting at null.
    let jni_calls = Rc::new(RefCell::new(JniCalls {
        array_next: array_base + arg_string_bytes,
        array_end: array_base + JNI_ARRAY_ARENA,
        strings: arg_strings,
        objects: arg_objects,
        java_env: opts.java_env.clone(),
        ..JniCalls::default()
    }));
    {
        let jni_calls = Rc::clone(&jni_calls);
        let jni_state = Rc::clone(&state);
        let guard = Rc::clone(&state);
        let serve_table = move |uc: &mut Unicorn<'_, ()>, addr: u64| {
            let (table, slot) = match (addr - jni_stub_base) / STUB_STRIDE {
                slot if slot < JNI_ENV_SLOTS => (JniTable::Env, slot),
                slot => (JniTable::Vm, slot - JNI_ENV_SLOTS),
            };
            let mut calls = jni_calls.borrow_mut();
            if calls.refused.is_some() {
                return;
            }
            if let Err(reason) = service_jni(
                uc,
                guest,
                table,
                slot,
                jni_env_handle,
                jni_vm_handle,
                &mut calls,
            ) {
                jni_state.borrow_mut().notes.push(reason.clone());
                calls.refused = Some(reason);
                let _ = uc.emu_stop();
            }
        };
        emu.add_code_hook(jni_stub_base, jni_end, move |uc, addr, _size| {
            system::guarded(uc, &guard, |uc| serve_table(uc, addr));
        })
        .map_err(|e| format!("Failed to hook the JNI tables: {}", e))?;
    }

    if opts.capture_writes {
        let writes = Rc::clone(&state);
        emu.add_mem_hook(
            HookType::MEM_WRITE,
            0,
            u64::MAX,
            move |_uc, _access, addr, size, _value| {
                let mut st = writes.borrow_mut();
                st.write_bytes = st.write_bytes.saturating_add(size as u64);
                if st.write_bytes <= MAX_RECORDED_WRITE_BYTES {
                    st.writes.push((addr, size as u64));
                }
                true
            },
        )
        .map_err(|e| format!("Failed to hook memory writes: {}", e))?;
    }

    let unmapped = Rc::clone(&state);
    let fault_guest = guest;
    let fault_bias = bias;
    emu.add_mem_hook(
        HookType::MEM_READ_UNMAPPED
            | HookType::MEM_WRITE_UNMAPPED
            | HookType::MEM_FETCH_UNMAPPED
            | HookType::MEM_READ_PROT
            | HookType::MEM_WRITE_PROT
            | HookType::MEM_FETCH_PROT,
        0,
        u64::MAX,
        move |uc, access, addr, _size, _value| {
            let pc = program_counter(uc, fault_guest);
            let mut st = unmapped.borrow_mut();
            if st.fault.is_none() {
                st.fault = Some(Fault {
                    access: match access {
                        MemType::READ
                        | MemType::READ_UNMAPPED
                        | MemType::READ_PROT
                        | MemType::READ_AFTER => "read".to_string(),
                        MemType::WRITE | MemType::WRITE_UNMAPPED | MemType::WRITE_PROT => {
                            "write".to_string()
                        }
                        MemType::FETCH | MemType::FETCH_UNMAPPED | MemType::FETCH_PROT => {
                            "fetch".to_string()
                        }
                    },
                    address: addr,
                    pc: pc.wrapping_sub(fault_bias),
                });
            }
            // Stop the run: the guest asked for memory the image never mapped.
            false
        },
    )
    .map_err(|e| format!("Failed to hook unmapped memory: {}", e))?;

    // Control-flow trace: one row per basic block the guest enters, named from
    // the symbol table. Code the guest unpacked to other memory counts too;
    // only the stub and JNI pages are synthetic, and their calls are recorded
    // by their own hooks above.
    let trace_syms = trace_symbols(raw);
    let synthetic_code = move |addr: u64| {
        (stub_base..stub_end).contains(&addr) || (jni_base..jni_end).contains(&addr)
    };
    {
        let traced = Rc::clone(&state);
        emu.add_block_hook(1, 0, move |_uc, addr, _size| {
            if synthetic_code(addr) {
                return;
            }
            let at = addr.wrapping_sub(bias);
            let symbol = trace_symbol_at(&trace_syms, at);
            let mut st = traced.borrow_mut();
            st.last_block = at;
            record_trace(&mut st, "block", at, symbol);
        })
        .map_err(|e| format!("Failed to hook the code trace: {}", e))?;
        // The cancel hook is a separate block hook so the trace hook keeps its
        // own state: stopping the run from inside the same hook would drop the
        // trace rows for the block that is about to execute.
        let canceled = Rc::clone(&state);
        emu.add_block_hook(1, 0, move |uc, _addr, _size| {
            if crate::request::stopped() {
                canceled.borrow_mut().canceled = true;
                let _ = uc.emu_stop();
            }
        })
        .map_err(|e| format!("Failed to hook the emulator cancel: {}", e))?;
    }

    // Targeted stop: a code hook on the one instruction keeps `stop_at` exact
    // even when the target sits in the middle of a basic block.
    if let Some(target) = opts.stop_at {
        let guest = target.wrapping_add(bias);
        let stop_bias = bias;
        let mut hooked = false;
        for (start, end, prot) in &runs {
            if prot.0 & PF_X == 0 || guest < *start || guest >= *end {
                continue;
            }
            let hit = Rc::clone(&state);
            emu.add_code_hook(guest, guest + 4, move |uc, addr, _size| {
                hit.borrow_mut().target_hit = Some(addr.wrapping_sub(stop_bias));
                let _ = uc.emu_stop();
            })
            .map_err(|e| format!("Failed to hook stop_at: {}", e))?;
            hooked = true;
            break;
        }
        if !hooked {
            return Err(format!(
                "stop_at 0x{:x} is not inside an executable segment",
                target
            ));
        }
    }

    // Construct-then-call: run the class's argument-less constructor first and
    // hand the object it returns to the function as this/self. The constructor
    // is real code from this image allocating from the same heap, so the
    // receiver is built, not invented.
    let mut constructed = None;
    let mut construct_note = None;
    if opts.construct_this {
        if !registers.is_empty() {
            construct_note =
                Some("construct_this ignored: arguments given, first is this/self".to_string());
        } else if let Some((ctor, ctor_name)) = constructor_for(raw, target) {
            // A C++ constructor expects the caller's allocation in this/self
            // (its own `new` lives at the call site), so allocate one here: real
            // zeroed heap memory the constructor writes into.
            let receiver = heap.borrow_mut().alloc(CONSTRUCT_OBJECT_SIZE);
            let ctor_start = bias
                + ctor
                + u64::from(
                    matches!(guest, Guest::Arm32 { .. }) && arm32_thumb_mode(&obj, &segs, ctor),
                );
            if receiver == 0 {
                construct_note = Some(format!(
                    "construct_this: no heap space for a {} byte object; this/self stays null",
                    CONSTRUCT_OBJECT_SIZE
                ));
            } else {
                set_up(&mut emu, guest, &[receiver], sp)?;
                let ctor_result = emu.emu_start(
                    ctor_start,
                    trap,
                    opts.timeout_ms * MILLISECOND_SCALE,
                    opts.max_instructions as usize,
                );
                let ctor_fault = state.borrow_mut().fault.take();
                constructed = Some(receiver);
                registers.insert(0, receiver);
                match (ctor_result, ctor_fault) {
                    (Ok(()), None) => {}
                    (Err(e), _) => {
                        construct_note = Some(format!(
                            "constructor {} did not finish ({}); object partly built",
                            ctor_name, e
                        ));
                    }
                    (_, Some(fault)) => {
                        construct_note = Some(format!(
                            "constructor {} faulted: {} at {:#x}; object partly built",
                            ctor_name, fault.access, fault.address
                        ));
                    }
                }
            }
            // The report below describes the function under test, not the
            // constructor: keep the heap, drop the constructor's trace.
            let mut st = state.borrow_mut();
            st.writes.clear();
            st.write_bytes = 0;
            st.by_slot.clear();
            st.stub_log.clear();
            st.syscalls.clear();
            st.notes.clear();
            st.trace.clear();
            st.trace_seen.clear();
            st.trace_dropped = 0;
            st.last_block = 0;
            st.forget_stop();
        } else {
            construct_note = Some(format!(
                "construct_this: no argument-less C++ constructor in the symbol table for {:#x}; \
                 this/self stays null",
                target
            ));
        }
    }

    // A JNI entry point takes a `JavaVM`/`JNIEnv` the image never had; hand it
    // the dispatch table so its interface calls are answered, not faults. An
    // explicit argument list wins: the caller may be passing a real table.
    let mut jni = None;
    if let Some(table) =
        forced_table.or_else(|| jni_entry_table(raw, target, &opts.registered_natives))
    {
        // A forced table means the caller named this entry point's kind (a
        // `RegisterNatives` target has no symbol saying so), so its pointer is
        // handed over first and any arguments follow, as Java calls them.
        if forced_table.is_some() || registers.is_empty() {
            let pointer = match table {
                JniTable::Vm => jni_vm_handle,
                JniTable::Env => jni_env_handle,
            };
            registers.insert(0, pointer);
            jni = Some(JniDispatch {
                table: match table {
                    JniTable::Vm => "vm".to_string(),
                    JniTable::Env => "env".to_string(),
                },
                live_vm: crate::jni_bridge::has_live_vm(),
                served: Vec::new(),
                refused: None,
            });
        } else {
            state.borrow_mut().notes.push(format!(
                "JNI table not supplied: arguments were given, so the first one is the {} pointer",
                if table == JniTable::Vm {
                    "JavaVM"
                } else {
                    "JNIEnv"
                }
            ));
        }
    }

    // String arguments go into their slots last, so an index counts the same
    // slots the guest sees once the JNI pointer is in place.
    for (index, handle) in arg_string_handles {
        if index < registers.len() {
            registers[index] = handle;
        } else {
            registers.resize(index, 0);
            registers.push(handle);
        }
    }

    // Setup call: a packer's loader (`JNI_OnLoad`) carves and decrypts the
    // functions it hands out, so run it first in this same image and keep what
    // it left behind. Its trace describes the loader, not the function under
    // test, so the report starts clean after it.
    let mut setup_note = None;
    if let Some(setup) = &opts.setup {
        let at = setup.address;
        if at == 0 {
            return Err(
                "setup 0x0 is the image base, where the ELF header sits, not an entry point; \
                 give the loader's address (JNI_OnLoad or the symbol it runs)"
                    .to_string(),
            );
        }
        let executable = runs.iter().any(|(start, end, prot)| {
            prot.0 & PF_X != 0 && bias + at >= *start && bias + at < *end
        });
        if !executable {
            return Err(format!(
                "setup 0x{:x} is not inside an executable segment",
                at
            ));
        }
        // The loader has its own instruction set: a Thumb target says nothing
        // about it, and bit 0 of the address is the mode, not an offset.
        let (at, thumb) = match kind {
            ArchKind::Arm32 => (
                at & !1,
                at & 1 != 0 || arm32_thumb_mode(&obj, &segs, at & !1),
            ),
            _ => (at, false),
        };
        let mut args = setup.args.clone();
        if let Some(table) = jni_entry_table(raw, at, &opts.registered_natives) {
            args.insert(
                0,
                match table {
                    JniTable::Vm => jni_vm_handle,
                    JniTable::Env => jni_env_handle,
                },
            );
        }
        set_up(&mut emu, guest, &args, sp)?;
        let started = bias + at + u64::from(thumb);
        let outcome = emu.emu_start(
            started,
            trap,
            opts.timeout_ms * MILLISECOND_SCALE,
            opts.max_instructions as usize,
        );
        let fault = state.borrow_mut().fault.take();
        let returned = match guest {
            Guest::Arm64 => emu.reg_read(RegisterARM64::X0).unwrap_or(0),
            Guest::Arm32 { .. } => emu.reg_read(RegisterARM::R0).unwrap_or(0),
            Guest::X86_64 => emu.reg_read(RegisterX86::RAX).unwrap_or(0),
            Guest::X86_32 => emu.reg_read(RegisterX86::EAX).unwrap_or(0),
        };
        let back = program_counter(&emu, guest) == trap;
        let stopped = {
            let st = state.borrow();
            match (&st.aborted, &jni_calls.borrow().refused) {
                (Some(name), _) => format!("it called {name}"),
                (None, Some(reason)) => reason.clone(),
                _ => "it was stopped before it returned".to_string(),
            }
        };
        setup_note = Some(match (outcome, fault) {
            (Ok(()), None) if back => format!("setup 0x{:x} returned {:#x}", at, returned),
            (Ok(()), None) => format!("setup 0x{:x} did not finish ({})", at, stopped),
            (Err(e), _) => format!("setup 0x{:x} did not finish ({})", at, e),
            (_, Some(f)) => format!(
                "setup 0x{:x} faulted at {:#x} ({})",
                at, f.address, f.access
            ),
        });
        let mut st = state.borrow_mut();
        st.writes.clear();
        st.write_bytes = 0;
        st.by_slot.clear();
        st.stub_log.clear();
        st.syscalls.clear();
        st.notes.clear();
        st.trace.clear();
        st.trace_seen.clear();
        st.trace_dropped = 0;
        st.last_block = 0;
        st.forget_stop();
        drop(st);
        let mut calls = jni_calls.borrow_mut();
        let registered: Vec<String> = calls
            .notes
            .iter()
            .filter(|note| note.starts_with("RegisterNatives: "))
            .cloned()
            .collect();
        calls.served.clear();
        calls.notes.clear();
        calls.refused = None;
        drop(calls);
        // What the loader registered is the point of running it, so keep it in
        // the report even though the rest of its trace is dropped.
        if !registered.is_empty() {
            if let Some(note) = &mut setup_note {
                note.push_str(&format!("; {}", registered.join("; ")));
            }
        }
    }

    // The setup call is what maps a carved function, so check the target is
    // readable only once it has run.
    if opts.setup.is_some() && !target_is_static {
        let mut word = [0u8; 4];
        if emu.mem_read(bias + target, &mut word).is_err() {
            return Err(format!(
                "{:#x} is not mapped after the setup call returned ({})",
                address,
                setup_note.as_deref().unwrap_or("no setup note")
            ));
        }
    }

    set_up(&mut emu, guest, &registers, sp)?;

    // Both describe the function under test, so they start after a constructor
    // and a setup call have run.
    let recorder = (opts.instruction_trace > 0).then(|| {
        let limit = opts.instruction_trace.min(MAX_INSTRUCTION_TRACE);
        Rc::new(RefCell::new(Recorder::new(guest, limit)))
    });
    if let Some(recorder) = &recorder {
        let recorder = Rc::clone(recorder);
        emu.add_code_hook(1, 0, move |uc, addr, size| {
            if !synthetic_code(addr) {
                recorder.borrow_mut().record(uc, addr, size);
            }
        })
        .map_err(|e| format!("Failed to hook the instruction trace: {}", e))?;
    }
    let region_ends = || {
        BTreeMap::from([
            ("heap", heap.borrow().next),
            ("java", jni_calls.borrow().array_next),
            ("mmap", system.borrow().mapped().1),
        ])
    };
    let snapshot = opts.memory_diff.then(|| {
        let ends = region_ends();
        let image = runs.iter().map(|(start, end, _)| ("image", *start, *end));
        Snapshot::take(
            &emu,
            image.chain([
                ("imports", data_base, data_end),
                ("heap", heap_base, ends["heap"]),
                ("buffer", buffer_base, buffer_base + buffer_size),
                ("java", array_base, ends["java"]),
                ("mmap", system.borrow().mapped().0, ends["mmap"]),
            ]),
        )
    });

    // Bit 0 tells Unicorn to start in Thumb state; PC itself stays even.
    let start = bias + target + u64::from(matches!(guest, Guest::Arm32 { thumb: true }));
    let result = emu.emu_start(
        start,
        trap,
        opts.timeout_ms * MILLISECOND_SCALE,
        opts.max_instructions as usize,
    );

    let pc;
    let arg_registers: Vec<u64>;
    let stack_pointer;
    match guest {
        Guest::Arm32 { .. } => {
            pc = emu.reg_read(RegisterARM::PC).unwrap_or(0);
            arg_registers = [
                RegisterARM::R0,
                RegisterARM::R1,
                RegisterARM::R2,
                RegisterARM::R3,
            ]
            .iter()
            .map(|reg| emu.reg_read(*reg).unwrap_or(0))
            .collect();
            stack_pointer = emu.reg_read(RegisterARM::SP).unwrap_or(0);
        }
        Guest::Arm64 => {
            pc = emu.reg_read(RegisterARM64::PC).unwrap_or(0);
            arg_registers = [
                RegisterARM64::X0,
                RegisterARM64::X1,
                RegisterARM64::X2,
                RegisterARM64::X3,
                RegisterARM64::X4,
                RegisterARM64::X5,
                RegisterARM64::X6,
                RegisterARM64::X7,
            ]
            .iter()
            .map(|reg| emu.reg_read(*reg).unwrap_or(0))
            .collect();
            stack_pointer = emu.reg_read(RegisterARM64::SP).unwrap_or(0);
        }
        Guest::X86_64 => {
            pc = emu.reg_read(RegisterX86::RIP).unwrap_or(0);
            arg_registers = [RegisterX86::RAX, RegisterX86::RDX, RegisterX86::RCX]
                .iter()
                .map(|reg| emu.reg_read(*reg).unwrap_or(0))
                .collect();
            stack_pointer = emu.reg_read(RegisterX86::RSP).unwrap_or(0);
        }
        Guest::X86_32 => {
            pc = emu.reg_read(RegisterX86::EIP).unwrap_or(0);
            arg_registers = [RegisterX86::EAX, RegisterX86::EDX, RegisterX86::ECX]
                .iter()
                .map(|reg| emu.reg_read(*reg).unwrap_or(0))
                .collect();
            stack_pointer = emu.reg_read(RegisterX86::ESP).unwrap_or(0);
        }
    }

    let (
        st_calls,
        st_writes,
        st_fault,
        st_write_bytes,
        st_notes,
        st_stub_log,
        st_trace,
        st_trace_dropped,
    ) = {
        let st = state.borrow();
        (
            st.by_slot.clone(),
            st.writes.clone(),
            st.fault.clone(),
            st.write_bytes,
            st.notes.clone(),
            st.stub_log.clone(),
            st.trace.clone(),
            st.trace_dropped,
        )
    };
    let stubs = stubs.borrow();
    let imports_called: Vec<(String, u64)> = st_calls
        .iter()
        .map(|(slot, count)| {
            (
                stubs
                    .names
                    .get(*slot as usize)
                    .cloned()
                    .unwrap_or_else(|| format!("<import {}>", slot)),
                *count,
            )
        })
        .collect();

    let (output, output_address) = match opts.output_from {
        Some((address, len)) => {
            let len = len.clamp(1, MAX_OUTPUT_BYTES);
            let read = |ptr: u64| -> Option<Vec<u8>> {
                let mut bytes = vec![0u8; len];
                emu.mem_read(ptr, &mut bytes).ok().map(|_| bytes)
            };
            // A caller reads these addresses off `writes` or a previous run, so
            // guest-absolute wins; image-relative is the second chance.
            match read(address) {
                Some(bytes) => (Some(bytes), Some(address)),
                None => match (bias != 0).then(|| read(bias + address)).flatten() {
                    Some(bytes) => (Some(bytes), Some(bias + address)),
                    None => (None, Some(address)),
                },
            }
        }
        None => {
            let bytes = match (buffer_address, opts.output_len) {
                (Some(ptr), Some(len)) if len > 0 => {
                    let mut bytes = vec![0u8; len.min(buffer_capacity as usize)];
                    emu.mem_read(ptr, &mut bytes).ok().map(|_| bytes)
                }
                _ => None,
            };
            (bytes, None)
        }
    };

    let write_spans = st_writes
        .iter()
        .map(|(addr, len)| (*addr, addr.saturating_add(*len)))
        .collect::<Vec<_>>();
    let merged = merge_ranges(write_spans);
    let write_ranges: Vec<(u64, u64)> = merged.iter().map(|(s, e)| (*s, e - s)).collect();
    let mut strings = strings_in(&emu, &write_ranges);
    let return_string = c_string_at(&emu, arg_registers[0]);
    if let Some(text) = &return_string {
        if !strings.contains(text) {
            strings.insert(0, text.clone());
        }
    }
    // A Java native returns a `jstring` handle, not a pointer, so resolve the
    // handle back to the text `NewStringUTF` was given.
    let return_jstring = jni_string_ptr(&jni_calls.borrow(), arg_registers[0])
        .ok()
        .and_then(|at| c_string_at(&emu, at));
    if let Some(text) = &return_jstring {
        if !strings.contains(text) {
            strings.insert(0, text.clone());
        }
    }

    let mut jni_notes: Vec<String> = Vec::new();
    let jni = jni.map(|mut dispatch| {
        let calls = jni_calls.borrow();
        dispatch.served = calls
            .served
            .iter()
            .map(|(name, count)| (name.clone(), *count))
            .collect();
        dispatch.refused = calls.refused.clone();
        jni_notes = calls.notes.clone();
        dispatch
    });
    let jni_refused = jni.as_ref().map(|d| d.refused.is_some()).unwrap_or(false);

    let (stop_reason, returned) = match result {
        Ok(()) => {
            if state.borrow().canceled {
                ("cancelled".to_string(), false)
            } else if let Some(target) = state.borrow().target_hit {
                (format!("reached target 0x{:x}", target), false)
            } else if jni_refused {
                ("jni_unsupported".to_string(), false)
            } else if st_fault.is_some() {
                ("unmapped_access".to_string(), false)
            } else if state.borrow().bad_branch.is_some() {
                ("bad_branch".to_string(), false)
            } else if state.borrow().aborted.is_some() {
                ("aborted".to_string(), false)
            } else if pc == trap {
                ("returned".to_string(), true)
            } else if emu.query(Query::TIMEOUT).is_ok_and(|expired| expired != 0) {
                // Unicorn ends a run that used up its time without an error.
                ("timeout".to_string(), false)
            } else {
                ("instruction_limit".to_string(), false)
            }
        }
        Err(err) => {
            let text = format!("{:?}", err);
            if text.contains("TIMEOUT") {
                ("timeout".to_string(), false)
            } else {
                (format!("error: {}", text), false)
            }
        }
    };
    let (stop_reason, returned) = match state.borrow().exception {
        _ if state.borrow().failed => ("error: internal failure".to_string(), false),
        // Not a syscall: a breakpoint or a trap ends the run where it is.
        Some(number) => (format!("error: EXCEPTION ({number})"), false),
        None => (stop_reason, returned),
    };
    let syscalls = state.borrow().syscalls.clone().into_iter().collect();
    let mut st_notes = st_notes;
    let memory = snapshot.map(|before| {
        if before.skipped {
            st_notes.push("memory_diff leaves out regions past its 64 MiB limit".to_string());
        }
        let (changes, dropped) = before.diff(&emu, &region_ends(), bias);
        MemoryDiff { changes, dropped }
    });
    let instructions = recorder.map(|recorder| {
        // The hook in `emu` keeps its own handle, so take the contents.
        let recorder = recorder.replace(Recorder::new(guest, 1));
        InstructionTrace {
            executed: recorder.executed,
            steps: recorder.finish(&emu, guest, bias),
        }
    });
    for note in jni_notes {
        if !st_notes.contains(&note) {
            st_notes.push(note);
        }
    }
    if synthetic {
        st_notes.insert(
            0,
            format!(
                "this/self is a synthetic zeroed 4 KiB block at {:#x}; field reads return 0",
                heap_base
            ),
        );
    }
    // VFP runs (FPEXC.EN is set at load), so an invalid instruction here is a
    // genuinely unsupported encoding, or a Thumb veneer entered in ARM mode.
    if guest.kind() == ArchKind::Arm32 && stop_reason.contains("INSN_INVALID") {
        st_notes
            .push("ARM32: unsupported instruction encoding, not VFP (which does run)".to_string());
    }

    Ok(Emulation {
        function: target,
        arch: guest.kind(),
        returned,
        stop_reason,
        fault: st_fault,
        return_value: arg_registers[0],
        arg_registers,
        stack_pointer,
        imports_called,
        trace: st_trace,
        trace_dropped: st_trace_dropped,
        stub_notes: st_notes,
        stub_log: st_stub_log,
        writes: merged,
        write_bytes: st_write_bytes,
        strings: strings.into_iter().take(MAX_STRINGS).collect(),
        return_string,
        return_jstring,
        setup_note,
        buffer_address,
        output,
        output_address,
        skipped_relocations,
        stub_imports: stubs.names.len(),
        constructed,
        construct_note,
        lock_note: waited_for_lock
            .then(|| "waited for the emulation lock; wait time excluded".to_string()),
        jni,
        syscalls,
        instructions,
        memory,
    })
}

/// The argument-less constructor of the C++ class that owns `address`, found
/// by mangled name: `_ZN7DiscordD1Ev` looks for `_ZN7DiscordC1Ev` (or `C2`).
/// Returns `(address, symbol name)`, or `None` when the symbol table has no
/// name for the address or the class has no constructor without arguments.
pub fn constructor_for(raw: &[u8], address: u64) -> Option<(u64, String)> {
    use object::{Object, ObjectSymbol};

    use object::Architecture;

    let obj = object::File::parse(raw).ok()?;
    // Only ARM32 puts the instruction set in bit 0 of `st_value` (Thumb); on
    // x86 an odd address is just an odd address.
    let arm32 = obj.architecture() == Architecture::Arm;
    let addresses_symbol =
        |sym: u64| sym == address || (arm32 && sym & !1 == address && sym & 1 == 1);
    let target = obj
        .symbols()
        .chain(obj.dynamic_symbols())
        .filter(|s| addresses_symbol(s.address()))
        .filter_map(|s| s.name().ok().map(str::to_string))
        .find(|name| name.starts_with("_ZN"))?;
    let mut best: Option<(u64, String)> = None;
    for sym in obj.symbols().chain(obj.dynamic_symbols()) {
        let Ok(name) = sym.name() else { continue };
        let Some(prefix) = name
            .strip_suffix("C2Ev")
            .or_else(|| name.strip_suffix("C1Ev"))
        else {
            continue;
        };
        if !target.starts_with(prefix) || target.len() <= prefix.len() {
            continue;
        }
        let next = target.as_bytes()[prefix.len()];
        // The class prefix must end on a member boundary, not inside a name.
        if next.is_ascii_digit() || next == b'C' || next == b'D' {
            // On ARM32 the Thumb bit is bit 0; the caller re-derives Thumb mode
            // from the table, so hand back the even address.
            let raw = sym.address();
            let addr = if arm32 { raw & !1 } else { raw };
            if addr != 0 && addr != address {
                let better = best
                    .as_ref()
                    .map(|(_, n)| !n.ends_with("C1Ev"))
                    .unwrap_or(true);
                if better {
                    best = Some((addr, name.to_string()));
                }
            }
        }
    }
    best
}

#[cfg(test)]
mod sectionless_tests {
    use super::*;

    #[test]
    fn dynamic_tables_survive_a_wiped_section_header_table() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/jni_sample.so");
        let mut raw = std::fs::read(path).expect("fixture is committed");
        let address = {
            use object::{Object, ObjectSymbol};
            let obj = object::File::parse(&*raw).expect("fixture parses");
            obj.dynamic_symbols()
                .chain(obj.symbols())
                .find(|sym| sym.name() == Ok("JNI_OnLoad"))
                .expect("fixture exports JNI_OnLoad")
                .address()
        };
        raw[0x28..0x30].fill(0);
        raw[0x3a..0x40].fill(0);
        assert_eq!(
            dynamic_symbol_name(&raw, address).as_deref(),
            Some("JNI_OnLoad")
        );
        assert!(matches!(
            jni_entry_table(&raw, address, &[]),
            Some(JniTable::Vm)
        ));
    }

    /// A PT_DYNAMIC whose p_offset sits past EOF must read as "no tables",
    /// not overflow `o + entsize` / `dyn_off + dyn_sz` (debug panic).
    #[test]
    fn dynamic_walk_survives_an_out_of_range_offset() {
        let mut raw = vec![0u8; 0x140];
        raw[0..4].copy_from_slice(b"\x7fELF");
        raw[4] = 2;
        raw[5] = 1;
        raw[16..18].copy_from_slice(&3u16.to_le_bytes());
        raw[18..20].copy_from_slice(&183u16.to_le_bytes());
        raw[32..40].copy_from_slice(&64u64.to_le_bytes());
        raw[54..56].copy_from_slice(&56u16.to_le_bytes());
        raw[56..58].copy_from_slice(&2u16.to_le_bytes());
        let ph = |i: usize| 64 + i * 56;
        // PT_LOAD: vaddr 0x1000, offset 0x100, filesz 0x40.
        raw[ph(0)..ph(0) + 4].copy_from_slice(&1u32.to_le_bytes());
        raw[ph(0) + 8..ph(0) + 16].copy_from_slice(&0x100u64.to_le_bytes());
        raw[ph(0) + 16..ph(0) + 24].copy_from_slice(&0x1000u64.to_le_bytes());
        raw[ph(0) + 32..ph(0) + 40].copy_from_slice(&0x40u64.to_le_bytes());
        raw[ph(0) + 40..ph(0) + 48].copy_from_slice(&0x40u64.to_le_bytes());
        // PT_DYNAMIC: p_offset = 0xFFFFFFFFFFFFFFF0, p_filesz = 0x20.
        raw[ph(1)..ph(1) + 4].copy_from_slice(&2u32.to_le_bytes());
        raw[ph(1) + 8..ph(1) + 16].copy_from_slice(&0xFFFFFFFFFFFFFFF0u64.to_le_bytes());
        raw[ph(1) + 16..ph(1) + 24].copy_from_slice(&0x1000u64.to_le_bytes());
        raw[ph(1) + 32..ph(1) + 40].copy_from_slice(&0x20u64.to_le_bytes());

        assert_eq!(dynamic_symbol_name(&raw, 0x1000), None);
        assert!(dynamic_symbol_values(&raw).is_empty());
    }

    /// A DT_SYMTAB at the top of the address space, inside a PT_LOAD whose
    /// vaddr + filesz overflows u64, must not overflow `start + len` in
    /// va_to_off.
    #[test]
    fn dtsymtab_past_the_address_space_reads_as_no_symbols() {
        let mut raw = vec![0u8; 0x140];
        raw[0..4].copy_from_slice(b"\x7fELF");
        raw[4] = 2;
        raw[5] = 1;
        raw[16..18].copy_from_slice(&3u16.to_le_bytes());
        raw[18..20].copy_from_slice(&183u16.to_le_bytes());
        raw[32..40].copy_from_slice(&64u64.to_le_bytes());
        raw[54..56].copy_from_slice(&56u16.to_le_bytes());
        raw[56..58].copy_from_slice(&3u16.to_le_bytes());
        let ph = |i: usize| 64 + i * 56;
        // PT_LOAD #0: hostile — vaddr 0xFFFFFFFFFFFFFFF0, filesz 0x20.
        raw[ph(0)..ph(0) + 4].copy_from_slice(&1u32.to_le_bytes());
        raw[ph(0) + 16..ph(0) + 24].copy_from_slice(&0xFFFFFFFFFFFFFFF0u64.to_le_bytes());
        raw[ph(0) + 32..ph(0) + 40].copy_from_slice(&0x20u64.to_le_bytes());
        raw[ph(0) + 40..ph(0) + 48].copy_from_slice(&0x20u64.to_le_bytes());
        // PT_LOAD #1: maps the dynamic array (file offset 0x100, vaddr 0x1000).
        raw[ph(1)..ph(1) + 4].copy_from_slice(&1u32.to_le_bytes());
        raw[ph(1) + 8..ph(1) + 16].copy_from_slice(&0x100u64.to_le_bytes());
        raw[ph(1) + 16..ph(1) + 24].copy_from_slice(&0x1000u64.to_le_bytes());
        raw[ph(1) + 32..ph(1) + 40].copy_from_slice(&0x40u64.to_le_bytes());
        raw[ph(1) + 40..ph(1) + 48].copy_from_slice(&0x40u64.to_le_bytes());
        // PT_DYNAMIC at file offset 0x100: DT_SYMTAB = 0xFFFFFFFFFFFFFFF8,
        // DT_STRTAB = 0x1000, DT_NULL.
        raw[ph(2)..ph(2) + 4].copy_from_slice(&2u32.to_le_bytes());
        raw[ph(2) + 8..ph(2) + 16].copy_from_slice(&0x100u64.to_le_bytes());
        raw[ph(2) + 16..ph(2) + 24].copy_from_slice(&0x1000u64.to_le_bytes());
        raw[ph(2) + 32..ph(2) + 40].copy_from_slice(&0x30u64.to_le_bytes());
        raw[0x100..0x108].copy_from_slice(&6u64.to_le_bytes());
        raw[0x108..0x110].copy_from_slice(&0xFFFFFFFFFFFFFFF8u64.to_le_bytes());
        raw[0x110..0x118].copy_from_slice(&5u64.to_le_bytes());
        raw[0x118..0x120].copy_from_slice(&0x1000u64.to_le_bytes());

        assert_eq!(dynamic_symbol_name(&raw, 0x1000), None);
        assert!(dynamic_symbol_values(&raw).is_empty());
    }

    /// emulate_function must refuse a PT_LOAD whose vaddr + memsz wraps the
    /// address space instead of wrapping the mapping arithmetic itself.
    #[test]
    fn emulate_function_refuses_a_wrapping_pt_load() {
        let mut raw = vec![0u8; 0x1000];
        raw[0..4].copy_from_slice(b"\x7fELF");
        raw[4] = 2;
        raw[5] = 1;
        raw[6] = 1;
        raw[16..18].copy_from_slice(&2u16.to_le_bytes());
        raw[18..20].copy_from_slice(&62u16.to_le_bytes());
        raw[20..24].copy_from_slice(&1u32.to_le_bytes());
        raw[24..32].copy_from_slice(&0x400000u64.to_le_bytes());
        raw[32..40].copy_from_slice(&64u64.to_le_bytes());
        raw[54..56].copy_from_slice(&56u16.to_le_bytes());
        raw[56..58].copy_from_slice(&1u16.to_le_bytes());
        // One PT_LOAD: R+X, offset 0x80, vaddr 0x400000, memsz past the
        // address space.
        raw[64..68].copy_from_slice(&1u32.to_le_bytes());
        raw[68..72].copy_from_slice(&5u32.to_le_bytes());
        raw[72..80].copy_from_slice(&0x80u64.to_le_bytes());
        raw[80..88].copy_from_slice(&0x400000u64.to_le_bytes());
        raw[96..104].copy_from_slice(&0x400u64.to_le_bytes());
        raw[104..112].copy_from_slice(&0xFFFFFFFFFFFFFFF0u64.to_le_bytes());

        let error = super::emulate_function(&raw, 0x400000, &EmulationOptions::default())
            .expect_err("a wrapping PT_LOAD must be refused, not emulated");
        assert!(
            error.contains("above the") || error.contains("cap"),
            "expected the span cap error, got: {error}"
        );
    }
}

#[cfg(test)]
mod merge_ranges_tests {
    use super::*;

    #[test]
    fn merge_ranges_takes_start_end_pairs_not_lengths() {
        // A contained range is absorbed, not re-based by its start.
        assert_eq!(
            merge_ranges(vec![(0x1000, 0x2000), (0x1000, 0x1100)]),
            vec![(0x1000, 0x2000)]
        );
        // Overlap extends the tail; disjoint ranges stay separate.
        assert_eq!(
            merge_ranges(vec![(0x100, 0x200), (0x150, 0x400), (0x900, 0xa00)]),
            vec![(0x100, 0x400), (0x900, 0xa00)]
        );
        // Adjacent ranges merge into one.
        assert_eq!(
            merge_ranges(vec![(0x100, 0x200), (0x200, 0x300)]),
            vec![(0x100, 0x300)]
        );
    }
}

#[cfg(test)]
mod guest_tests {
    use super::*;

    const DATA: u64 = 0x1000_0000;

    fn guest_memory(bytes: &[u8]) -> Unicorn<'static, ()> {
        let mut uc = Unicorn::new(Arch::ARM, Mode::LITTLE_ENDIAN).unwrap();
        uc.mem_map(DATA, 0x40_0000, Prot::ALL).unwrap();
        uc.mem_write(DATA, bytes).unwrap();
        uc
    }

    fn format(bytes: &[u8], words: &[u32]) -> (String, Vec<String>) {
        let mut uc = guest_memory(bytes);
        let list = DATA + 0x20_0000;
        for (index, word) in words.iter().enumerate() {
            uc.mem_write(list + 4 * index as u64, &word.to_le_bytes())
                .unwrap();
        }
        let mut args = VarArgs::Words {
            ptr: list,
            align8: true,
        };
        let mut notes = Vec::new();
        let text = format_guest(&mut uc, true, DATA, &mut args, &mut notes);
        (text, notes)
    }

    #[test]
    fn a_long_long_takes_two_words_and_a_long_keeps_its_sign_on_32_bit() {
        let value = (-5_000_000_000i64) as u64;
        let (text, _) = format(
            b"%d %lld %ld|%jx\0",
            // One word of padding: a 64-bit argument starts on an even word.
            &[
                1,
                0,
                value as u32,
                (value >> 32) as u32,
                -7i32 as u32,
                0,
                2,
                1,
            ],
        );
        assert_eq!(text, "1 -5000000000 -7|100000002");
    }

    /// The cut used to be made at a byte offset of the UTF-8 text, which panics
    /// inside a character, and so inside a C callback.
    #[test]
    fn over_long_output_is_cut_between_characters() {
        let mut text = b"x".to_vec();
        text.extend(std::iter::repeat_n(0xE9, MAX_STUB_XFER as usize - 1));
        text.extend_from_slice(b"\0");
        let at = 0x10;
        let mut memory = b"a%s\0".to_vec();
        memory.resize(at, 0);
        memory.extend(text);
        let (out, notes) = format(&memory, &[DATA as u32 + at as u32]);
        assert_eq!(guest_bytes(&out).len(), MAX_STUB_XFER as usize);
        assert_eq!(notes.len(), 1, "{notes:?}");
    }

    #[test]
    fn every_handle_index_resolves_to_its_own_entry() {
        let mut calls = JniCalls {
            strings: (0..5000).collect(),
            ..JniCalls::default()
        };
        for index in 0..=JNI_HANDLE_LIMIT {
            let name = format!("c/K{index}");
            let handle = class_handle(&mut calls, &name).unwrap();
            assert_eq!(jni_class_name(&calls, handle), name);
            assert!(jni_string_ptr(&calls, handle).is_err());
        }
        assert!(class_handle(&mut calls, "one/TooMany").is_err());
        assert_eq!(
            jni_string_ptr(&calls, JNI_STRING_HANDLE_BASE | 4999),
            Ok(4999)
        );
    }

    #[test]
    fn the_dynamic_table_of_a_32_bit_file_is_read() {
        for file in ["arm32_sample.so", "x86_sample32.so", "emu_sample.so"] {
            let path = format!("{}/tests/fixtures/{file}", env!("CARGO_MANIFEST_DIR"));
            let raw = std::fs::read(path).unwrap();
            let obj = object::File::parse(&raw[..]).unwrap();
            let mut wanted: Vec<(String, u64)> = obj
                .dynamic_symbols()
                .filter(|symbol| symbol.address() != 0 && !symbol.is_undefined())
                .map(|symbol| (symbol.name().unwrap().to_string(), symbol.address()))
                .collect();
            let mut found = dynamic_symbol_values(&raw);
            wanted.sort();
            found.sort();
            assert!(!wanted.is_empty(), "{file}");
            assert_eq!(found, wanted, "{file}");
        }
    }
}
