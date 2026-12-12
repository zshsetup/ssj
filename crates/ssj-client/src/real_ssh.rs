//! The `ssh` that `ssj` runs when `ssj` itself is installed as `ssh`.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Returns the first `ssh` in `PATH` that is not this program, if the first one is this program.
/// Otherwise plain `ssh` finds the right one, and the answer is `None`.
pub fn find() -> Option<PathBuf> {
    let me = std::env::current_exe().ok()?.canonicalize().ok()?;
    let path = std::env::var_os("PATH")?;
    let mut candidates = std::env::split_paths(&path)
        .map(|dir| dir.join("ssh"))
        .filter(|file| executable(file));
    let first = candidates.next()?;
    if !same_file(&first, &me) {
        return None;
    }
    candidates.find(|file| !same_file(file, &me))
}

fn executable(file: &Path) -> bool {
    std::fs::metadata(file)
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

fn same_file(file: &Path, me: &Path) -> bool {
    file.canonicalize().is_ok_and(|real| real == me)
}
