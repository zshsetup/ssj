//! The real `ssh` when `ssj` is installed as `ssh`.

use std::ffi::OsStr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Returns the first `ssh` in `PATH` that is not `ssj`, or `None` if the first one is real.
pub fn find() -> Option<PathBuf> {
    let me = this_program()?;
    let path = std::env::var_os("PATH")?;
    let mut candidates = all_in(&path);
    let first = candidates.next()?;
    if !is_ssj(&first, &me) {
        return None;
    }
    candidates.find(|file| !is_ssj(file, &me))
}

/// Whether `file` is `ssj`: a link to this program, or anything that answers `-V` as `ssj`.
pub fn is_ssj(file: &Path, me: &Path) -> bool {
    same_file(file, me) || answers_as_ssj(file)
}

/// Whether `file -V` answers as `ssj` within 2 seconds.
fn answers_as_ssj(file: &Path) -> bool {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let Ok(mut child) = Command::new(file)
        .arg("-V")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    else {
        return false;
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
    // OpenSSH answers on stderr and `ssj` on stdout, with one short line.
    let mut answer = String::new();
    for stream in [
        child.stdout.take().map(|s| Box::new(s) as Box<dyn Read>),
        child.stderr.take().map(|s| Box::new(s) as Box<dyn Read>),
    ]
    .into_iter()
    .flatten()
    {
        let _ = stream.take(4096).read_to_string(&mut answer);
    }
    answer.starts_with("ssj ")
}

/// Returns this program with every link resolved.
pub fn this_program() -> Option<PathBuf> {
    std::env::current_exe().ok()?.canonicalize().ok()
}

/// Returns every executable `ssh` in the directories of `path`, in order.
pub fn all_in(path: &OsStr) -> impl Iterator<Item = PathBuf> {
    std::env::split_paths(path)
        .map(|dir| dir.join("ssh"))
        .filter(|file| executable(file))
}

fn executable(file: &Path) -> bool {
    std::fs::metadata(file)
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

/// Whether `file` resolves to `me`, which is resolved already.
pub fn same_file(file: &Path, me: &Path) -> bool {
    file.canonicalize().is_ok_and(|real| real == me)
}

/// Replaces this process with `ssh_command` and `words`, and returns the error on failure.
pub fn exec(ssh_command: &[String], words: &[String]) -> String {
    use std::os::unix::process::CommandExt;
    let Some((program, first)) = ssh_command.split_first() else {
        return "the ssh command is empty".to_owned();
    };
    let err = std::process::Command::new(program)
        .args(first)
        .args(words)
        .exec();
    format!("cannot run {program}: {err}")
}
