//! What the emulated code gets from the operating system: memory mappings,
//! thread bookkeeping, time and the calls a self-protecting library makes,
//! reached through libc or as raw syscalls.
//!
//! Nothing outside the emulator is touched. A call that needs the device (a
//! file, a socket, another process) fails the way it fails on a device that
//! does not have it, and the report says so.

use super::*;
use std::collections::VecDeque;

/// Guest memory `mmap` may hand out in one run.
pub(super) const MAP_SPAN: u64 = 64 << 20;
/// Different notes one run may add here.
const MAX_NOTES: usize = 64;
/// The process and user a run pretends to be.
const PID: u64 = 10_000;
const PARENT_PID: u64 = 800;
const UID: u64 = 10_123;
/// Where the clock starts. It moves with each reading and each sleep, never
/// with the host, so a run gives the same answer every time.
const CLOCK_START_NS: u64 = 1_700_000_000 * 1_000_000_000;
const CLOCK_STEP_NS: u64 = 1_000;

/// `mmap_min_addr`.
const LOWEST_MAPPING: u64 = 0x1_0000;

const EPERM: u32 = 1;
const ESRCH: u32 = 3;
const EBADF: u32 = 9;
const ENOMEM: u32 = 12;
const EINVAL: u32 = 22;
const ENOENT: u32 = 2;
const ENOSYS: u32 = 38;

/// Syscall numbers: name, AArch64, ARM32, x86-64, i386. 0 is "none here",
/// except for `read`, which is 0 on x86-64.
const SYSCALLS: &[(&str, u32, u32, u32, u32)] = &[
    ("read", 63, 3, 0, 3),
    ("readv", 65, 145, 19, 145),
    ("write", 64, 4, 1, 4),
    ("open", 0, 5, 2, 5),
    ("openat", 56, 322, 257, 295),
    ("close", 57, 6, 3, 6),
    ("lseek", 62, 19, 8, 19),
    ("access", 0, 33, 21, 33),
    ("faccessat", 48, 334, 269, 307),
    ("readlinkat", 78, 332, 267, 305),
    ("newfstatat", 79, 327, 262, 300),
    ("fstat", 80, 197, 5, 197),
    ("ioctl", 29, 54, 16, 54),
    ("exit", 93, 1, 60, 1),
    ("exit_group", 94, 248, 231, 252),
    ("futex", 98, 240, 202, 240),
    ("nanosleep", 101, 162, 35, 162),
    ("clock_gettime", 113, 263, 228, 265),
    ("ptrace", 117, 26, 101, 26),
    ("sched_yield", 124, 158, 24, 158),
    ("kill", 129, 37, 62, 37),
    ("tkill", 130, 238, 200, 238),
    ("tgkill", 131, 268, 234, 270),
    ("rt_sigaction", 134, 174, 13, 174),
    ("rt_sigprocmask", 135, 175, 14, 175),
    ("prctl", 167, 172, 157, 172),
    ("gettimeofday", 169, 78, 96, 78),
    ("getpid", 172, 20, 39, 20),
    ("getppid", 173, 64, 110, 64),
    ("getuid", 174, 199, 102, 199),
    ("geteuid", 175, 201, 107, 201),
    ("getgid", 176, 200, 104, 200),
    ("getegid", 177, 202, 108, 202),
    ("gettid", 178, 224, 186, 224),
    ("munmap", 215, 91, 11, 91),
    ("clone", 220, 120, 56, 120),
    ("execve", 221, 11, 59, 11),
    ("mmap", 222, 0, 9, 0),
    ("mmap2", 0, 192, 0, 192),
    ("mprotect", 226, 125, 10, 125),
    ("madvise", 233, 220, 28, 219),
    ("wait4", 260, 114, 61, 114),
    ("process_vm_readv", 270, 376, 310, 347),
    ("getrandom", 278, 384, 318, 355),
    ("memfd_create", 279, 385, 319, 356),
    ("cacheflush", 0, 0x0f_0002, 0, 0),
];

/// Name of a syscall number on an architecture (`e_machine`).
pub fn syscall_name(e_machine: u32, number: u64) -> Option<&'static str> {
    let number = u32::try_from(number).ok()?;
    if e_machine == 62 && number == 0 {
        return Some("read");
    }
    if number == 0 {
        return None;
    }
    SYSCALLS
        .iter()
        .find(|row| {
            number
                == match e_machine {
                    183 => row.1,
                    40 => row.2,
                    62 => row.3,
                    3 => row.4,
                    _ => 0,
                }
        })
        .map(|row| row.0)
}

/// How a call was answered.
pub(super) enum Answer {
    Value(u64),
    Errno(u32),
    /// The process ends here on a device.
    Ends,
    /// Continue at a guest function, which returns to the caller itself.
    Jump(u64),
}
use Answer::{Ends, Errno, Jump, Value};

/// What one run changed in its pretended system.
pub(super) struct System {
    map_base: u64,
    map_next: u64,
    map_end: u64,
    /// Bytes mapped at addresses the guest chose.
    fixed: u64,
    now_ns: u64,
    keys: BTreeMap<u64, u64>,
    next_key: u64,
    threads: u64,
    random: u64,
    errno: u64,
}

impl System {
    pub(super) fn new(map_base: u64, errno: u64) -> System {
        System {
            map_base,
            map_next: map_base,
            map_end: map_base + MAP_SPAN,
            fixed: 0,
            now_ns: CLOCK_START_NS,
            keys: BTreeMap::new(),
            next_key: 1,
            threads: 0,
            random: 0x9e37_79b9_7f4a_7c15,
            errno,
        }
    }

    /// The part of the mapping area in use, as `(start, end)`.
    pub(super) fn mapped(&self) -> (u64, u64) {
        (self.map_base, self.map_next)
    }

    fn tick(&mut self) -> u64 {
        self.now_ns = self.now_ns.saturating_add(CLOCK_STEP_NS);
        self.now_ns
    }

    fn sleep(&mut self, ns: u64) -> Answer {
        self.now_ns = self.now_ns.saturating_add(ns);
        Value(0)
    }
}

/// Run the body of a hook. A panic cannot unwind through the emulator's C
/// frames, so one that got out would end the app: it ends the run instead.
pub(super) fn guarded(
    uc: &mut Unicorn<'_, ()>,
    state: &RefCell<HookState>,
    body: impl FnOnce(&mut Unicorn<'_, ()>),
) {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(uc)));
    if outcome.is_err() {
        if let Ok(mut state) = state.try_borrow_mut() {
            state.failed = true;
        }
        let _ = uc.emu_stop();
    }
}

pub(super) fn note(notes: &mut Vec<String>, text: String) {
    if notes.len() < MAX_NOTES && !notes.contains(&text) {
        notes.push(text);
    }
}

fn word(guest: Guest) -> u64 {
    if guest.kind().is_32bit() {
        4
    } else {
        8
    }
}

fn read_word(uc: &Unicorn<'_, ()>, guest: Guest, at: u64) -> u64 {
    if word(guest) == 4 {
        u64::from(read_u32(uc, at))
    } else {
        read_u64(uc, at)
    }
}

fn write_word(uc: &mut Unicorn<'_, ()>, guest: Guest, at: u64, value: u64) -> bool {
    let bytes = value.to_le_bytes();
    uc.mem_write(at, &bytes[..word(guest) as usize]).is_ok()
}

fn protection(flags: u64) -> Prot {
    let mut prot = Prot::NONE;
    if flags & 1 != 0 {
        prot |= Prot::READ;
    }
    if flags & 2 != 0 {
        prot |= Prot::WRITE;
    }
    if flags & 4 != 0 {
        prot |= Prot::EXEC;
    }
    prot
}

fn mprotect(uc: &mut Unicorn<'_, ()>, args: &[u64; 6], notes: &mut Vec<String>) -> Answer {
    let (at, len, flags) = (args[0], args[1], args[2]);
    let start = align_down(at);
    let end = at.saturating_add(len).saturating_add(PAGE - 1) & !(PAGE - 1);
    match uc.mem_protect(start, end.saturating_sub(start).max(1), protection(flags)) {
        Ok(()) => {
            note(notes, format!("mprotect {at:#x}+{len:#x} -> {flags}"));
            Value(0)
        }
        Err(e) => {
            note(notes, format!("mprotect {at:#x}+{len:#x} failed: {e}"));
            Errno(ENOMEM)
        }
    }
}

/// Give `start..end` zeroed pages with this protection: what is mapped there
/// (the image, an earlier mapping) is cleared, and each gap becomes one new
/// region. Mapping page by page makes the emulator lay out its memory again
/// for every page, which takes minutes for a large range.
fn map_fixed(uc: &mut Unicorn<'_, ()>, start: u64, end: u64, prot: Prot) -> Option<()> {
    let mut mapped: Vec<(u64, u64)> = uc
        .mem_regions()
        .ok()?
        .iter()
        // A region ends with its last byte.
        .map(|region| (region.begin.max(start), (region.end + 1).min(end)))
        .filter(|(from, to)| from < to)
        .collect();
    mapped.sort_unstable();
    let mut at = start;
    for (from, to) in mapped {
        if at < from {
            uc.mem_map(at, from - at, prot).ok()?;
        }
        uc.mem_write(from, &vec![0; (to - from) as usize]).ok()?;
        uc.mem_protect(from, to - from, prot).ok()?;
        at = to;
    }
    if at < end {
        uc.mem_map(at, end - at, prot).ok()?;
    }
    Some(())
}

fn mmap(
    uc: &mut Unicorn<'_, ()>,
    system: &mut System,
    args: &[u64; 6],
    notes: &mut Vec<String>,
) -> Answer {
    const MAP_FIXED: u64 = 0x10;
    const MAP_ANONYMOUS: u64 = 0x20;
    let (hint, len, flags) = (args[0], args[1], args[3]);
    if len == 0 {
        return Errno(EINVAL);
    }
    if flags & MAP_ANONYMOUS == 0 {
        note(
            notes,
            format!(
                "mmap of file descriptor {} fails: there are no files here",
                args[4] as i32
            ),
        );
        return Errno(EBADF);
    }
    if len > MAP_SPAN {
        note(
            notes,
            format!("mmap of {len:#x} bytes fails: over the {MAP_SPAN:#x}-byte limit of a run"),
        );
        return Errno(ENOMEM);
    }
    let span = align_up(len);
    let prot = protection(args[2]);
    if flags & MAP_FIXED != 0 {
        if hint & (PAGE - 1) != 0 || hint.checked_add(span).is_none() {
            return Errno(EINVAL);
        }
        // As on a device, so that a null pointer still faults.
        if hint < LOWEST_MAPPING {
            return Errno(EPERM);
        }
        system.fixed += span;
        if system.fixed > MAP_SPAN {
            note(
                notes,
                format!("mmap at {hint:#x} fails: fixed mappings reached their limit"),
            );
            return Errno(ENOMEM);
        }
        if map_fixed(uc, hint, hint + span, prot).is_none() {
            return Errno(ENOMEM);
        }
        note(notes, format!("mmap {hint:#x}+{len:#x} (fixed)"));
        return Value(hint);
    }
    let at = system.map_next;
    if at + span > system.map_end || uc.mem_map(at, span, prot).is_err() {
        note(
            notes,
            format!("mmap of {len:#x} bytes fails: this run has no room left"),
        );
        return Errno(ENOMEM);
    }
    system.map_next = at + span;
    note(notes, format!("mmap {len:#x} bytes -> {at:#x}"));
    Value(at)
}

fn write_time(uc: &mut Unicorn<'_, ()>, guest: Guest, at: u64, seconds: u64, rest: u64) {
    if at != 0 {
        write_word(uc, guest, at, seconds);
        write_word(uc, guest, at.wrapping_add(word(guest)), rest);
    }
}

fn no_file(uc: &Unicorn<'_, ()>, name: &str, path: u64, notes: &mut Vec<String>) -> Answer {
    let path = guest_c_str_opt(uc, path).unwrap_or_else(|| "(unreadable path)".to_string());
    note(
        notes,
        format!("{name} \"{path}\" fails: there are no files here"),
    );
    Errno(ENOENT)
}

fn signal(name: &str, target: u64, signal: u64, notes: &mut Vec<String>) -> Answer {
    // Signal 0 only asks whether the process exists.
    let own = [0, PID].contains(&target);
    match (own, signal) {
        (true, 0) => Value(0),
        (true, _) => {
            note(
                notes,
                format!("the guest sent itself signal {signal} with {name}"),
            );
            Ends
        }
        (false, _) => Errno(ESRCH),
    }
}

/// Answer a libc call or a syscall. `None` when it is not modelled here.
pub(super) fn serve(
    uc: &mut Unicorn<'_, ()>,
    guest: Guest,
    system: &mut System,
    name: &str,
    args: &[u64; 6],
    notes: &mut Vec<String>,
) -> Option<Answer> {
    let int = |value: u64| i64::from(value as i32);
    Some(match name {
        "mmap" | "mmap64" | "mmap2" => mmap(uc, system, args, notes),
        "mprotect" => mprotect(uc, args, notes),
        // The pages stay, without access, so a later use is still a fault.
        "munmap" => {
            let start = args[0];
            let end = start.saturating_add(args[1]).saturating_add(PAGE - 1) & !(PAGE - 1);
            if start & (PAGE - 1) != 0 || end <= start {
                return Some(Errno(EINVAL));
            }
            let (low, high) = system.mapped();
            if start >= low && end <= high {
                let _ = uc.mem_protect(start, end - start, Prot::NONE);
            } else {
                note(
                    notes,
                    format!("munmap {start:#x} is ignored: only mappings of this run end"),
                );
            }
            Value(0)
        }
        "madvise" | "mlock" | "munlock" | "msync" | "__clear_cache" | "cacheflush" => Value(0),

        "ptrace" => match args[0] {
            0 => {
                note(
                    notes,
                    "ptrace(PTRACE_TRACEME) returns 0: no debugger is attached".to_string(),
                );
                Value(0)
            }
            request => {
                note(
                    notes,
                    format!("ptrace request {request} fails: there is no process to trace"),
                );
                Errno(ESRCH)
            }
        },
        // PR_GET_DUMPABLE is 1 for a debuggable app; everything else is 0.
        "prctl" => Value(u64::from(args[0] == 3)),
        "getpid" | "gettid" => Value(PID),
        "getppid" => Value(PARENT_PID),
        "getuid" | "geteuid" | "getgid" | "getegid" => Value(UID),
        "kill" | "tkill" => signal(name, args[0], args[1], notes),
        "tgkill" => signal(name, args[0], args[2], notes),
        "raise" => signal(name, 0, args[0], notes),
        "pthread_kill" => signal(name, 0, args[1], notes),
        "sigaction" | "rt_sigaction" | "sigprocmask" | "rt_sigprocmask" | "pthread_sigmask"
        | "signal" | "bsd_signal" | "sigaltstack" => {
            if name.ends_with("sigaction") && args[1] != 0 {
                note(
                    notes,
                    format!(
                        "a handler for signal {} is accepted but never runs",
                        args[0]
                    ),
                );
            }
            Value(0)
        }

        "time" => {
            let seconds = system.tick() / 1_000_000_000;
            if args[0] != 0 {
                write_word(uc, guest, args[0], seconds);
            }
            Value(seconds)
        }
        "gettimeofday" => {
            let now = system.tick();
            write_time(
                uc,
                guest,
                args[0],
                now / 1_000_000_000,
                now % 1_000_000_000 / 1_000,
            );
            Value(0)
        }
        "clock_gettime" => {
            let now = system.tick();
            write_time(uc, guest, args[1], now / 1_000_000_000, now % 1_000_000_000);
            Value(0)
        }
        "clock" => Value(system.tick() / 1_000 % 1_000_000_000),
        "sleep" => system.sleep((args[0] as u32 as u64) * 1_000_000_000),
        "usleep" => system.sleep((args[0] as u32 as u64) * 1_000),
        "nanosleep" => {
            let seconds = read_word(uc, guest, args[0]);
            let rest = read_word(uc, guest, args[0].wrapping_add(word(guest)));
            system.sleep(seconds.saturating_mul(1_000_000_000).saturating_add(rest))
        }
        "sched_yield" | "futex" => Value(0),

        // A static local or a `call_once` runs its initialiser the first time.
        "__cxa_guard_acquire" => {
            let done = uc.mem_read_as_vec(args[0], 1).is_ok_and(|b| b[0] != 0);
            Value(u64::from(!done))
        }
        "__cxa_guard_release" => {
            let _ = uc.mem_write(args[0], &[1]);
            Value(0)
        }
        "__cxa_guard_abort" => Value(0),
        "pthread_once" => {
            if read_u32(uc, args[0]) != 0 {
                return Some(Value(0));
            }
            let _ = uc.mem_write(args[0], &2u32.to_le_bytes());
            Jump(args[1])
        }
        "pthread_create" => {
            system.threads += 1;
            write_word(uc, guest, args[0], system.threads);
            note(
                notes,
                format!(
                    "pthread_create: the thread at {:#x} is not started; emulate it on its own",
                    args[2]
                ),
            );
            Value(0)
        }
        "pthread_self" => Value(PID),
        "pthread_equal" => Value(u64::from(args[0] == args[1])),
        "pthread_key_create" => {
            let key = system.next_key;
            system.next_key += 1;
            let _ = uc.mem_write(args[0], &(key as u32).to_le_bytes());
            Value(0)
        }
        "pthread_key_delete" => {
            system.keys.remove(&args[0]);
            Value(0)
        }
        "pthread_setspecific" => {
            system.keys.insert(args[0], args[1]);
            Value(0)
        }
        "pthread_getspecific" => Value(system.keys.get(&args[0]).copied().unwrap_or(0)),
        // One thread runs, so every lock is free and every wait is over.
        "pthread_join" | "pthread_detach" | "pthread_setname_np" | "sem_init" | "sem_destroy"
        | "sem_post" | "sem_wait" => Value(0),
        _ if [
            "pthread_mutex_",
            "pthread_mutexattr_",
            "pthread_cond_",
            "pthread_condattr_",
            "pthread_rwlock_",
            "pthread_rwlockattr_",
            "pthread_attr_",
            "pthread_spin_",
        ]
        .iter()
        .any(|family| name.starts_with(family)) =>
        {
            Value(0)
        }

        "open" | "open64" | "__open_2" | "creat" | "access" | "stat" | "lstat" | "readlink"
        | "unlink" | "mkdir" | "opendir" | "fopen" | "fopen64" => {
            let failed = no_file(uc, name, args[0], notes);
            // These report failure as a null pointer, not as -1.
            if matches!(name, "opendir" | "fopen" | "fopen64") {
                let _ = uc.mem_write(system.errno, &ENOENT.to_le_bytes());
                return Some(Value(0));
            }
            failed
        }
        "openat" | "__openat_2" | "faccessat" | "fstatat" | "newfstatat" | "readlinkat" => {
            no_file(uc, name, args[1], notes)
        }
        "write" => {
            let len = args[2].min(MAX_STUB_XFER);
            if !(1..=2).contains(&args[0]) {
                return Some(Errno(EBADF));
            }
            let bytes = read_span(uc, args[1], len.min(200));
            note(
                notes,
                format!(
                    "write to descriptor {}: {:?}",
                    args[0],
                    String::from_utf8_lossy(&bytes)
                ),
            );
            Value(len)
        }
        "close" if int(args[0]) >= 0 => Value(0),
        "read" | "pread64" | "pread" | "lseek" | "lseek64" | "fstat" | "ioctl" | "close"
        | "readv" => Errno(EBADF),

        "getrandom" | "arc4random_buf" | "getentropy" => {
            let (at, len) = match name {
                "getrandom" => (args[0], args[1]),
                _ => (args[0], args[1]),
            };
            let len = len.min(MAX_STUB_XFER);
            let mut bytes = Vec::with_capacity(len as usize + 8);
            while (bytes.len() as u64) < len {
                bytes.extend_from_slice(&next_random(system).to_le_bytes());
            }
            bytes.truncate(len as usize);
            write_span(uc, at, &bytes);
            note(notes, format!("{name}: the same bytes in every run"));
            Value(if name == "getrandom" { len } else { 0 })
        }
        "arc4random" | "rand" | "random" | "lrand48" => {
            note(notes, format!("{name}: the same numbers in every run"));
            Value(next_random(system) & 0x7fff_ffff)
        }
        "srand" | "srandom" | "srand48" => Value(0),
        "getenv" | "secure_getenv" => Value(0),
        "__system_property_get" => {
            let property = guest_c_str_opt(uc, args[0]).unwrap_or_default();
            let _ = uc.mem_write(args[1], &[0]);
            note(
                notes,
                format!("system property \"{property}\" is not set here"),
            );
            Value(0)
        }
        "exit" | "_Exit" | "exit_group" => Ends,
        _ => return None,
    })
}

/// SplitMix64: the values only have to look unlike each other.
fn next_random(system: &mut System) -> u64 {
    system.random = system.random.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = system.random;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Leave a libc answer in the return register. `true` when the process ended.
pub(super) fn return_libc(
    uc: &mut Unicorn<'_, ()>,
    guest: Guest,
    system: &System,
    answer: Answer,
) -> bool {
    match answer {
        Value(value) => set_return(uc, guest, value),
        Errno(code) => {
            let _ = uc.mem_write(system.errno, &code.to_le_bytes());
            set_return(uc, guest, u64::MAX);
        }
        Jump(to) => {
            let _ = match guest {
                Guest::Arm64 => uc.reg_write(RegisterARM64::PC, to),
                Guest::Arm32 { .. } => uc.reg_write(RegisterARM::PC, to),
                Guest::X86_64 => uc.reg_write(RegisterX86::RIP, to),
                Guest::X86_32 => uc.reg_write(RegisterX86::EIP, to),
            };
        }
        Ends => return true,
    }
    false
}

/// The number and arguments of the syscall the guest is making.
fn syscall_frame(uc: &Unicorn<'_, ()>, guest: Guest) -> (u64, [u64; 6]) {
    let read = |reg: i32| uc.reg_read(reg).unwrap_or(0);
    let (number, args): (i32, [i32; 6]) = match guest {
        Guest::Arm64 => (
            RegisterARM64::X8 as i32,
            [
                RegisterARM64::X0 as i32,
                RegisterARM64::X1 as i32,
                RegisterARM64::X2 as i32,
                RegisterARM64::X3 as i32,
                RegisterARM64::X4 as i32,
                RegisterARM64::X5 as i32,
            ],
        ),
        Guest::Arm32 { .. } => (
            RegisterARM::R7 as i32,
            [
                RegisterARM::R0 as i32,
                RegisterARM::R1 as i32,
                RegisterARM::R2 as i32,
                RegisterARM::R3 as i32,
                RegisterARM::R4 as i32,
                RegisterARM::R5 as i32,
            ],
        ),
        Guest::X86_64 => (
            RegisterX86::RAX as i32,
            [
                RegisterX86::RDI as i32,
                RegisterX86::RSI as i32,
                RegisterX86::RDX as i32,
                RegisterX86::R10 as i32,
                RegisterX86::R8 as i32,
                RegisterX86::R9 as i32,
            ],
        ),
        Guest::X86_32 => (
            RegisterX86::EAX as i32,
            [
                RegisterX86::EBX as i32,
                RegisterX86::ECX as i32,
                RegisterX86::EDX as i32,
                RegisterX86::ESI as i32,
                RegisterX86::EDI as i32,
                RegisterX86::EBP as i32,
            ],
        ),
    };
    (read(number), args.map(read))
}

/// Answer the syscall the guest is making: its name, and whether the process
/// ends there.
pub(super) fn serve_syscall(
    uc: &mut Unicorn<'_, ()>,
    guest: Guest,
    system: &mut System,
    notes: &mut Vec<String>,
) -> (String, bool) {
    let (number, args) = syscall_frame(uc, guest);
    let known = syscall_name(guest.kind().e_machine(), number);
    let name = known.map_or_else(|| format!("syscall {number}"), str::to_string);
    let answer = serve(uc, guest, system, &name, &args, notes).unwrap_or_else(|| {
        note(
            notes,
            format!("{name} (raw syscall) is not serviced; it fails with ENOSYS"),
        );
        Errno(ENOSYS)
    });
    match answer {
        Value(value) => set_return(uc, guest, value),
        Errno(code) => set_return(uc, guest, (-i64::from(code)) as u64),
        Ends => return (name, true),
        // Only libc functions take a routine to run.
        Jump(_) => {}
    }
    (name, false)
}

/// The arguments of libc's `syscall(number, ...)`, moved into place.
pub(super) fn indirect_syscall(
    uc: &Unicorn<'_, ()>,
    guest: Guest,
) -> (Option<&'static str>, u64, [u64; 6]) {
    let number = call_arg(uc, guest, 0);
    let args = std::array::from_fn(|index| call_arg(uc, guest, index + 1));
    (syscall_name(guest.kind().e_machine(), number), number, args)
}

/// One executed instruction of the opt-in trace.
struct Step {
    address: u64,
    bytes: Vec<u8>,
    registers: Vec<u64>,
}

/// The last instructions of a run with the registers each one changed.
pub(super) struct Recorder {
    limit: usize,
    steps: VecDeque<Step>,
    pub(super) executed: u64,
    registers: Vec<(String, i32)>,
}

impl Recorder {
    pub(super) fn new(guest: Guest, limit: usize) -> Recorder {
        let registers = match guest {
            Guest::Arm64 => (0..29)
                .map(|n| (format!("x{n}"), RegisterARM64::X0 as i32 + n))
                .chain([
                    ("x29".to_string(), RegisterARM64::X29 as i32),
                    ("x30".to_string(), RegisterARM64::X30 as i32),
                    ("sp".to_string(), RegisterARM64::SP as i32),
                ])
                .collect(),
            Guest::Arm32 { .. } => (0..13)
                .map(|n| (format!("r{n}"), RegisterARM::R0 as i32 + n))
                .chain([
                    ("sp".to_string(), RegisterARM::SP as i32),
                    ("lr".to_string(), RegisterARM::LR as i32),
                ])
                .collect(),
            Guest::X86_64 => [
                ("rax", RegisterX86::RAX),
                ("rbx", RegisterX86::RBX),
                ("rcx", RegisterX86::RCX),
                ("rdx", RegisterX86::RDX),
                ("rsi", RegisterX86::RSI),
                ("rdi", RegisterX86::RDI),
                ("rbp", RegisterX86::RBP),
                ("rsp", RegisterX86::RSP),
                ("r8", RegisterX86::R8),
                ("r9", RegisterX86::R9),
                ("r10", RegisterX86::R10),
                ("r11", RegisterX86::R11),
                ("r12", RegisterX86::R12),
                ("r13", RegisterX86::R13),
                ("r14", RegisterX86::R14),
                ("r15", RegisterX86::R15),
            ]
            .map(|(name, reg)| (name.to_string(), reg as i32))
            .to_vec(),
            Guest::X86_32 => [
                ("eax", RegisterX86::EAX),
                ("ebx", RegisterX86::EBX),
                ("ecx", RegisterX86::ECX),
                ("edx", RegisterX86::EDX),
                ("esi", RegisterX86::ESI),
                ("edi", RegisterX86::EDI),
                ("ebp", RegisterX86::EBP),
                ("esp", RegisterX86::ESP),
            ]
            .map(|(name, reg)| (name.to_string(), reg as i32))
            .to_vec(),
        };
        Recorder {
            limit,
            steps: VecDeque::new(),
            executed: 0,
            registers,
        }
    }

    fn read(&self, uc: &Unicorn<'_, ()>) -> Vec<u64> {
        self.registers
            .iter()
            .map(|(_, reg)| uc.reg_read(*reg).unwrap_or(0))
            .collect()
    }

    pub(super) fn record(&mut self, uc: &Unicorn<'_, ()>, address: u64, size: u32) {
        self.executed += 1;
        if self.steps.len() == self.limit {
            self.steps.pop_front();
        }
        // An undecodable x86 instruction has a marker for a size.
        let size = if size > 16 { 1 } else { size as usize };
        let step = Step {
            address,
            bytes: uc.mem_read_as_vec(address, size).unwrap_or_default(),
            registers: self.read(uc),
        };
        self.steps.push_back(step);
    }

    /// The recorded steps as text, oldest first. The registers a step changed
    /// are the difference to the next step.
    pub(super) fn finish(self, uc: &Unicorn<'_, ()>, guest: Guest, bias: u64) -> Vec<TracedIns> {
        let last = self.read(uc);
        let machine = guest.kind().e_machine();
        let mut decoded: BTreeMap<(u64, Vec<u8>), String> = BTreeMap::new();
        (0..self.steps.len())
            .map(|index| {
                let step = &self.steps[index];
                let after = self
                    .steps
                    .get(index + 1)
                    .map_or(&last, |next| &next.registers);
                let text = decoded
                    .entry((step.address, step.bytes.clone()))
                    .or_insert_with(|| {
                        let at = step.address.wrapping_sub(bias);
                        decode(&step.bytes, at, machine, guest)
                    })
                    .clone();
                let changed = self
                    .registers
                    .iter()
                    .zip(step.registers.iter().zip(after))
                    .filter(|(_, (before, after))| before != after)
                    .map(|((name, _), (_, after))| (name.clone(), *after))
                    .collect();
                TracedIns {
                    address: step.address.wrapping_sub(bias),
                    text,
                    changed,
                }
            })
            .collect()
    }
}

fn decode(bytes: &[u8], at: u64, machine: u32, guest: Guest) -> String {
    let thumb = matches!(guest, Guest::Arm32 { .. }) && bytes.len() == 2;
    let modes: &[bool] = match guest {
        // A 4-byte step is an ARM or a wide Thumb instruction; the function
        // that was started says which is likelier.
        Guest::Arm32 { thumb: started } if !thumb => &[started, !started],
        _ => &[thumb],
    };
    for mode in modes {
        let decoded = crate::disasm::disassemble(bytes, at, bytes.len() as u64, machine, *mode);
        if let Some(ins) = decoded.ok().and_then(|code| code.data.into_iter().next()) {
            return format!("{} {}", ins.mnemonic, ins.op_str)
                .trim()
                .to_string();
        }
    }
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("(undecoded {hex})")
}

/// Bytes a snapshot may hold.
const MAX_SNAPSHOT: u64 = 64 << 20;
/// Rows and bytes per row of a memory diff.
const MAX_CHANGES: usize = 64;
const MAX_CHANGE_BYTES: usize = 64;
/// Equal bytes that still belong to one change.
const CHANGE_GAP: usize = 8;

/// Guest memory before a run, to say afterwards what is different.
pub(super) struct Snapshot {
    regions: Vec<(&'static str, u64, Vec<u8>)>,
    pub(super) skipped: bool,
}

impl Snapshot {
    pub(super) fn take(
        uc: &Unicorn<'_, ()>,
        regions: impl IntoIterator<Item = (&'static str, u64, u64)>,
    ) -> Snapshot {
        let mut left = MAX_SNAPSHOT;
        let mut skipped = false;
        let mut kept = Vec::new();
        for (name, start, end) in regions {
            let len = end.saturating_sub(start);
            if len > left {
                skipped = true;
                continue;
            }
            left -= len;
            kept.push((
                name,
                start,
                uc.mem_read_as_vec(start, len as usize).unwrap_or_default(),
            ));
        }
        Snapshot {
            regions: kept,
            skipped,
        }
    }

    /// What changed, and how many further changes did not fit. `ends` are the
    /// regions' ends now: memory handed out during the run started as zeros.
    pub(super) fn diff(
        &self,
        uc: &Unicorn<'_, ()>,
        ends: &BTreeMap<&'static str, u64>,
        bias: u64,
    ) -> (Vec<MemoryChange>, u64) {
        let mut changes = Vec::new();
        let mut dropped = 0;
        for (name, start, before) in &self.regions {
            let len = ends
                .get(name)
                .map_or(before.len(), |end| end.saturating_sub(*start) as usize)
                .max(before.len());
            let after = uc.mem_read_as_vec(*start, len).unwrap_or_default();
            let old = |at: usize| before.get(at).copied().unwrap_or(0);
            let mut at = 0;
            while at < after.len() {
                if old(at) == after[at] {
                    at += 1;
                    continue;
                }
                let (first, mut last) = (at, at);
                while at < after.len() && at - last <= CHANGE_GAP {
                    if old(at) != after[at] {
                        last = at;
                    }
                    at += 1;
                }
                at = last + 1;
                if changes.len() == MAX_CHANGES {
                    dropped += 1;
                    continue;
                }
                let shown = first..=last.min(first + MAX_CHANGE_BYTES - 1);
                let address = start + first as u64;
                changes.push(MemoryChange {
                    region: name,
                    address: if *name == "image" {
                        address - bias
                    } else {
                        address
                    },
                    size: (last + 1 - first) as u64,
                    before: shown.clone().map(old).collect(),
                    after: after[shown].to_vec(),
                });
            }
        }
        (changes, dropped)
    }
}
