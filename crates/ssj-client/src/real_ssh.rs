//! The `ssh` that `ssj` runs when `ssj` itself is installed as `ssh`.

use std::ffi::OsStr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Returns the first `ssh` in `PATH` that is not `ssj`, if the first one is `ssj`. Otherwise plain
/// `ssh` finds the right one, and the answer is `None`.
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

/// Checks whether `file` is `ssj`: a link to this program, or anything that answers `-V` as
/// `ssj` does, such as a copy of it or a script that runs it.
pub fn is_ssj(file: &Path, me: &Path) -> bool {
    same_file(file, me) || answers_as_ssj(file)
}

/// Runs `file -V`, which makes no connection, and checks whether the answer is that of `ssj`.
/// An `ssh` that does not answer within 2 seconds counts as a real one.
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
    // OpenSSH answers on stderr, `ssj` (through `clap`) on stdout; the answers are one short line.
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
