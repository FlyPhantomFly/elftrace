//! Files that come with the desktop `elftrace-mcp`.
//!
//! The release archive has the program, the Ghidra helper and its library in
//! one folder, and `share/` with the SLEIGH specs, plugins and signature
//! libraries. The program finds them from its own location, so it can be
//! unpacked anywhere and started through a symlink or from `PATH`.

use std::path::PathBuf;

/// The folder of the running `elftrace-mcp`; `None` in any other process.
pub fn dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
    if exe.file_stem()? != "elftrace-mcp" {
        return None;
    }
    exe.parent().map(PathBuf::from)
}

/// `share/<name>` beside the program, if it is there.
pub fn share(name: &str) -> Option<PathBuf> {
    dir()
        .map(|dir| dir.join("share").join(name))
        .filter(|dir| dir.is_dir())
}
