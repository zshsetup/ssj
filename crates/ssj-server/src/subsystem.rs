//! The subsystems of `-s` (`sftp` for `sftp`, `scp`, and sshfs): what sshd would run for one, found
//! in its config, so that `ssj-server` runs the same in a session that survives a lost
//! connection.
//!
//! Whoever runs `ssj-server` has a shell and could start the program by hand, so running it for
//! them passes no rule of sshd by. A user whom sshd allows only SFTP cannot start `ssj-server`.

use std::path::{Path, PathBuf};

/// Where sshd reads its config.
pub const SSHD_CONFIG: &str = "/etc/ssh/sshd_config";

/// Where `sftp-server` is, by system: Debian and Ubuntu, RHEL and Fedora, macOS, and Arch.
const SFTP_SERVERS: [&str; 4] = [
    "/usr/lib/openssh/sftp-server",
    "/usr/libexec/openssh/sftp-server",
    "/usr/libexec/sftp-server",
    "/usr/lib/ssh/sftp-server",
];

/// Files of `Include` that are followed, against a loop of them.
const MAX_FILES: usize = 64;

/// Returns the command line that runs the subsystem `name`, for the shell of the user as sshd
/// gives it (`$SHELL -c`). `config` is the config of sshd. `None` when sshd would not know the
/// subsystem either, or no program is there for it.
pub fn find(name: &str, config: &Path) -> Option<String> {
    let mut files = 0;
    let found = read_config(config, name, &mut files);
    let command = match found {
        Found::Command(command) => command,
        Found::Missing => return None,
        // `sftp` is there on every system that has sshd.
        Found::Unreadable if name == "sftp" => "internal-sftp".to_owned(),
        Found::Unreadable => return None,
    };
    // `internal-sftp` runs inside sshd, and `sftp-server` is the same code as a program, which
    // takes the same arguments.
    match command.strip_prefix("internal-sftp") {
        Some(rest) if rest.is_empty() || rest.starts_with([' ', '\t']) => {
            let server = SFTP_SERVERS.iter().find(|path| Path::new(path).exists())?;
            Some(format!("{server}{rest}"))
        }
        _ => Some(command),
    }
}

/// What a config says about a subsystem.
#[derive(Debug, PartialEq, Eq)]
enum Found {
    Command(String),
    /// The config is read and has no such subsystem.
    Missing,
    /// The config, or a file that it includes, cannot be read.
    Unreadable,
}

/// Reads `path` and the files of its `Include` lines, in order, for the first `Subsystem` line of
/// `name`, as sshd takes the first value of a setting. The lines of a `Match` block are skipped:
/// only `sshd -T` with root knows which apply.
fn read_config(path: &Path, name: &str, files: &mut usize) -> Found {
    *files += 1;
    if *files > MAX_FILES {
        return Found::Unreadable;
    }
    let Ok(text) = std::fs::read_to_string(path) else {
        return Found::Unreadable;
    };
    let mut unreadable = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (keyword, rest) = line
            .split_once([' ', '\t', '='])
            .map_or((line, ""), |(keyword, rest)| (keyword, rest.trim()));
        let rest = rest.trim_start_matches('=').trim();
        match keyword.to_ascii_lowercase().as_str() {
            "match" => break,
            "subsystem" => {
                let (subsystem, command) = rest.split_once([' ', '\t']).unwrap_or((rest, ""));
                if subsystem == name && !command.trim().is_empty() {
                    return Found::Command(command.trim().to_owned());
                }
            }
            "include" => {
                for pattern in rest.split_whitespace() {
                    for file in expand(pattern) {
                        match read_config(&file, name, files) {
                            Found::Command(command) => return Found::Command(command),
                            Found::Unreadable => unreadable = true,
                            Found::Missing => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
    // a file that could not be read may have had the line.
    if unreadable {
        Found::Unreadable
    } else {
        Found::Missing
    }
}

/// Returns the files of an `Include` pattern, sorted as sshd sorts them. A relative path is in
/// `/etc/ssh`, and `*` and `?` stand in the name of the file only.
fn expand(pattern: &str) -> Vec<PathBuf> {
    let path = if pattern.starts_with('/') {
        PathBuf::from(pattern)
    } else {
        Path::new("/etc/ssh").join(pattern)
    };
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !name.contains(['*', '?']) {
        return vec![path];
    }
    let Some(dir) = path.parent() else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .filter(|entry| wildcard(&name, &entry.file_name().to_string_lossy()))
        .map(|entry| entry.path())
        .collect();
    files.sort();
    files
}

/// Whether `text` matches `pattern`, in which `*` stands for any run of characters and `?` for
/// one. A name that starts with a dot matches only a pattern that does, as in a shell.
pub fn wildcard(pattern: &str, text: &str) -> bool {
    if text.starts_with('.') && !pattern.starts_with('.') {
        return false;
    }
    let (pattern, text): (Vec<char>, Vec<char>) =
        (pattern.chars().collect(), text.chars().collect());
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        match pattern.get(p) {
            Some('*') => {
                star = Some((p, t));
                p += 1;
            }
            Some(&c) if c == '?' || c == text[t] => {
                p += 1;
                t += 1;
            }
            _ => match star {
                Some((at, from)) => {
                    p = at + 1;
                    t = from + 1;
                    star = Some((at, from + 1));
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards_match_as_in_a_shell() {
        assert!(wildcard("*.conf", "50-cloud.conf"));
        assert!(wildcard("a?c", "abc"));
        assert!(wildcard("*", "x"));
        assert!(!wildcard("*.conf", "50-cloud.conf.bak"));
        assert!(!wildcard("*.conf", ".hidden.conf"));
        assert!(!wildcard("a?c", "ac"));
    }
}
