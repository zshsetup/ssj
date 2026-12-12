//! The `ssh` that `ssj` runs when `ssj` itself is installed as `ssh`.

use std::ffi::OsStr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Returns the first `ssh` in `PATH` that is not this program, if the first one is this program.
/// Otherwise plain `ssh` finds the right one, and the answer is `None`.
pub fn find() -> Option<PathBuf> {
    let me = this_program()?;
    let path = std::env::var_os("PATH")?;
    let mut candidates = all_in(&path);
    let first = candidates.next()?;
    if !same_file(&first, &me) {
        return None;
    }
    candidates.find(|file| !same_file(file, &me))
}

/// Returns this program with every link resolved.
pub fn this_program() -> Option<PathBuf> {
    std::env::current_exe().ok()?.canonicalize().ok()
}

/// Lists every executable `ssh` in the directories of `path`, in their order.
pub fn all_in(path: &OsStr) -> impl Iterator<Item = PathBuf> {
    std::env::split_paths(path)
        .map(|dir| dir.join("ssh"))
        .filter(|file| executable(file))
}

fn executable(file: &Path) -> bool {
    std::fs::metadata(file)
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

/// Checks whether `file`, with its links resolved, is `me`, which is resolved already.
pub fn same_file(file: &Path, me: &Path) -> bool {
    file.canonicalize().is_ok_and(|real| real == me)
}

/// Replaces this process with `ssh_command` and `words`, and returns the exit code of `ssh` (255)
/// only when that fails.
pub fn exec(ssh_command: &[String], words: &[String]) -> u8 {
    use std::os::unix::process::CommandExt;
    let Some((program, first)) = ssh_command.split_first() else {
        eprintln!("ssj: the ssh command is empty");
        return 255;
    };
    let err = std::process::Command::new(program)
        .args(first)
        .args(words)
        .exec();
    eprintln!("ssj: cannot run {program}: {err}");
    255
}
