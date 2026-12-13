//! `ssjs dropin`: a link named `ssh` to this program.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use crate::real_ssh::{all_in, is_ssj, same_file};

/// Returns the default directory of the link, `~/.local/bin`.
pub fn default_dir() -> Result<PathBuf, String> {
    std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .map(|home| Path::new(&home).join(".local/bin"))
        .ok_or_else(|| "HOME is not set; give the directory with --dir".to_owned())
}

/// Makes `dir/ssh` a link to `me`, and returns the messages for the user.
///
/// # Errors
///
/// Returns `Err` when `path` has no real `ssh`, another file is in the way, or the link fails.
pub fn enable(dir: &Path, me: &Path, path: &OsStr) -> Result<Vec<String>, String> {
    let link = dir.join("ssh");
    let real = all_in(path)
        .find(|file| !is_ssj(file, me))
        .ok_or("there is no other ssh in PATH, and ssj needs it for its connections")?;
    let mut said = Vec::new();
    if link.symlink_metadata().is_ok() {
        if !is_ours(&link, me) {
            return Err(format!(
                "{} exists and is not ssj; it is left alone",
                link.display()
            ));
        }
        said.push(format!("{} is ssj already", link.display()));
    } else {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        std::os::unix::fs::symlink(me, &link).map_err(|e| format!("{}: {e}", link.display()))?;
        said.push(format!(
            "{} is now ssj, which runs {} for its connections",
            link.display(),
            real.display()
        ));
    }
    let resolved = dir.canonicalize().ok();
    let in_path = std::env::split_paths(path)
        .any(|entry| entry == dir || (resolved.is_some() && entry.canonicalize().ok() == resolved));
    if !in_path {
        said.push(format!(
            "note: {} is not in PATH; put it before {}",
            dir.display(),
            real.parent().unwrap_or(&real).display()
        ));
    } else if all_in(path).next().is_some_and(|first| !is_ssj(&first, me)) {
        // the link has no effect behind the real ssh in PATH.
        said.push(format!(
            "note: {} comes before {} in PATH, so ssh is still the real one",
            real.display(),
            dir.display()
        ));
    }
    Ok(said)
}

/// Removes `dir/ssh` if it links to `ssj`, and returns the message for the user.
pub fn disable(dir: &Path, me: &Path) -> Result<String, String> {
    let link = dir.join("ssh");
    if link.symlink_metadata().is_err() {
        return Ok(format!("there is no {}; nothing to do", link.display()));
    }
    if !is_ours(&link, me) {
        return Err(format!(
            "{} is not a link to ssj; it is left alone",
            link.display()
        ));
    }
    std::fs::remove_file(&link).map_err(|e| format!("{}: {e}", link.display()))?;
    Ok(format!(
        "removed {}; ssh is the real one again",
        link.display()
    ))
}

/// Whether `link` points to this program or another `ssj`.
fn is_ours(link: &Path, me: &Path) -> bool {
    let is_link = link
        .symlink_metadata()
        .is_ok_and(|meta| meta.file_type().is_symlink());
    is_link
        && (same_file(link, me)
            || link
                .canonicalize()
                .is_ok_and(|target| target.file_name() == Some(OsStr::new("ssj"))))
}

/// Runs `ssjs dropin`, and returns the exit code.
pub fn run(enable_it: bool, dir: Option<&Path>) -> u8 {
    let done = (|| {
        let dir = match dir {
            Some(dir) => dir.to_owned(),
            None => default_dir()?,
        };
        let me = crate::real_ssh::this_program().ok_or("cannot find this program")?;
        if enable_it {
            let path = std::env::var_os("PATH").unwrap_or_default();
            enable(&dir, &me, &path)
        } else {
            disable(&dir, &me).map(|line| vec![line])
        }
    })();
    match done {
        Ok(lines) => {
            for line in lines {
                println!("{line}");
            }
            0
        }
        Err(message) => {
            eprintln!("ssjs: {message}");
            1
        }
    }
}
