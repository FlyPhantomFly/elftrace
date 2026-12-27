//! Read a crash report: an Android tombstone, or the stack trace logcat
//! prints, and match its frames to the open library.
//!
//! Each frame line names a program counter, the file it was in and, on
//! Android 10 and later, that file's build ID. The `pc` debuggerd prints is
//! relative to the library's load address, which for a shared library is the
//! virtual address in the ELF file, so a frame of the open library is a place
//! in its code. A frame is matched by build ID when both have one, or else by
//! the library's file name; a different build ID under the same name is
//! reported, because its offsets point at other code.

use object::Object;
use serde::Serialize;

use crate::elf_parser::ElfContext;

/// Largest report read.
pub const MAX_TEXT: usize = 4 * 1024 * 1024;
/// Stacks kept: a tombstone holds one for every thread.
const MAX_STACKS: usize = 64;
/// Frames kept in one stack.
const MAX_FRAMES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Frame {
    pub index: u32,
    pub pc: String,
    pub library: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    /// How it was matched to the open library: `build_id` or `name`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub r#match: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(skip)]
    address: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Stack {
    pub frames: Vec<Frame>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Library {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub library: Library,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub abort: Option<String>,
    /// Frames read, all stacks together.
    pub frames: usize,
    /// Frames of the open library.
    pub matched: usize,
    /// A frame names the open library but another build of it.
    pub different_build: bool,
    pub stacks: Vec<Stack>,
}

/// The GNU build ID of `ctx`, in the lower-case hex debuggerd prints.
pub fn build_id(ctx: &ElfContext) -> Option<String> {
    let file = object::File::parse(&ctx.raw[..]).ok()?;
    let id = file.build_id().ok()??;
    Some(id.iter().map(|b| format!("{b:02x}")).collect())
}

/// The last part of a path, and of the member after `!` in `base.apk!libfoo.so`.
fn base_name(path: &str) -> &str {
    let path = path.rsplit('!').next().unwrap_or(path);
    path.rsplit('/').next().unwrap_or(path)
}

/// The groups in parentheses that follow the file name, balanced, so a C++
/// symbol such as `(foo(int)+12)` stays whole.
fn groups(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, c) in text.char_indices() {
        match c {
            '(' => {
                if depth == 0 {
                    start = i + 1;
                }
                depth += 1;
            }
            ')' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    out.push(&text[start..i]);
                }
            }
            _ => {}
        }
    }
    out
}

/// One frame line, such as
/// `#00 pc 000000000006bc98  /data/app/…/libfoo.so (Java_a_b+24) (BuildId: 1f…)`.
fn frame(line: &str) -> Option<Frame> {
    let at = line.find('#')?;
    let rest = &line[at + 1..];
    let digits = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if digits == 0 {
        return None;
    }
    let index: u32 = rest[..digits].parse().ok()?;
    let mut rest = rest[digits..].trim_start();
    if let Some(after) = rest.strip_prefix("pc") {
        rest = after.trim_start();
    } else {
        return None;
    }
    let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    let hex = rest[..end].trim_start_matches("0x");
    let address = u64::from_str_radix(hex, 16).ok()?;
    let rest = rest[end..].trim();
    // The file name runs to the first group; `[anon:…]` names may hold spaces.
    let split = rest.find(" (").unwrap_or(rest.len());
    let library = rest[..split].trim().to_string();
    let mut symbol = None;
    let mut build_id = None;
    for group in groups(&rest[split..]) {
        let group = group.trim();
        if let Some(id) = group.strip_prefix("BuildId:") {
            build_id = Some(id.trim().to_lowercase());
        } else if group.starts_with("offset 0x") || group.starts_with("deleted") {
            continue;
        } else if symbol.is_none() && !group.is_empty() {
            symbol = Some(group.to_string());
        }
    }
    Some(Frame {
        index,
        pc: format!("0x{address:x}"),
        library,
        symbol,
        build_id,
        r#match: None,
        function: None,
        function_address: None,
        offset: None,
        address,
    })
}

/// Read `text` and name the frames that are in `ctx`. `name` is the file name
/// the user knows the library by, when the open file is a copy.
pub fn read(ctx: &ElfContext, text: &str, name: &str) -> Result<Report, String> {
    if text.len() > MAX_TEXT {
        return Err(format!(
            "the report is {} MB; at most {} MB are read",
            text.len() / 1_000_000,
            MAX_TEXT / 1_000_000
        ));
    }
    let soname = ctx.get_info().map(|info| info.soname).unwrap_or_default();
    let mut names: Vec<String> = [name, soname.as_str(), base_name(&ctx.path)]
        .iter()
        .map(|n| base_name(n.trim()).to_string())
        .filter(|n| !n.is_empty())
        .collect();
    names.dedup();
    let own = build_id(ctx);
    let mut report = Report {
        library: Library {
            name: names.first().cloned().unwrap_or_default(),
            build_id: own.clone(),
        },
        ..Default::default()
    };
    for line in text.lines() {
        crate::request::check()?;
        let trimmed = line.trim();
        if let Some(found) = frame(trimmed) {
            if found.index == 0 || report.stacks.is_empty() {
                if report.stacks.len() >= MAX_STACKS {
                    break;
                }
                report.stacks.push(Stack::default());
            }
            let stack = report.stacks.last_mut().expect("a stack");
            if stack.frames.len() < MAX_FRAMES {
                stack.frames.push(found);
                report.frames += 1;
            }
            continue;
        }
        // Lines debuggerd writes before the stacks, also with a logcat prefix.
        let field = |key: &str| trimmed.find(key).map(|at| trimmed[at + key.len()..].trim());
        if report.signal.is_none() {
            if let Some(at) = trimmed.find("signal ") {
                let signal = &trimmed[at..];
                if signal.contains("(SIG") {
                    report.signal = Some(signal.to_string());
                }
            }
        }
        if report.abort.is_none() {
            if let Some(message) = field("Abort message:") {
                report.abort = Some(message.trim_matches('\'').to_string());
            }
        }
        if report.process.is_none() {
            if let Some(start) = trimmed.find(">>> ") {
                if let Some(end) = trimmed.rfind(" <<<") {
                    if end > start + 4 {
                        report.process = Some(trimmed[start + 4..end].to_string());
                    }
                }
            } else if let Some(cmdline) = field("Cmdline:") {
                report.process = Some(cmdline.to_string());
            }
        }
    }
    if report.frames == 0 {
        return Err(
            "no stack frames found: paste the lines that start with #00 pc, from a tombstone or logcat"
                .to_string(),
        );
    }
    for stack in &mut report.stacks {
        for frame in &mut stack.frames {
            let same_name = names.iter().any(|n| n == base_name(&frame.library));
            let how = match (&own, &frame.build_id) {
                (Some(own), Some(theirs)) if own == theirs => Some("build_id"),
                (Some(_), Some(_)) => {
                    if same_name {
                        report.different_build = true;
                    }
                    None
                }
                _ if same_name => Some("name"),
                _ => None,
            };
            let Some(how) = how else { continue };
            let range = crate::decompiler::find_function_range(ctx, frame.address);
            frame.r#match = Some(how);
            report.matched += 1;
            if range.size > 0 && frame.address >= range.start {
                frame.function = Some(range.name);
                frame.function_address = Some(format!("0x{:x}", range.start));
                frame.offset = Some(frame.address - range.start);
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_lines_of_every_kind_are_read() {
        let f = frame("#00 pc 000000000006bc98  /data/app/~~Zx==/com.a-1/lib/arm64/libfoo.so (Java_a_b(int)+24) (BuildId: 1F2E)").unwrap();
        assert_eq!((f.index, f.pc.as_str()), (0, "0x6bc98"));
        assert_eq!(base_name(&f.library), "libfoo.so");
        assert_eq!(f.symbol.as_deref(), Some("Java_a_b(int)+24"));
        assert_eq!(f.build_id.as_deref(), Some("1f2e"));

        let f = frame(
            "F DEBUG   :       #01 pc 00012345  /data/app/x/base.apk!libbar.so (offset 0x8000)",
        )
        .unwrap();
        assert_eq!(base_name(&f.library), "libbar.so");
        assert_eq!(f.symbol, None);

        let f = frame("  #02  pc 0x1000  [anon:dalvik-jit code cache] (deleted)").unwrap();
        assert_eq!(f.library, "[anon:dalvik-jit code cache]");
        assert_eq!(f.address, 0x1000);

        assert!(frame("#include <stdio.h>").is_none());
        assert!(frame("issue #12 is fixed").is_none());
    }
}
