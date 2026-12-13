//! What the config of sshd says that `ssj-server` follows: the subsystems of `-s` (`sftp` for
//! `sftp`, `scp`, and sshfs), and the variables of the client that a session takes
//! (`AcceptEnv`), so that a session that survives a lost connection gets what one of sshd would.
//!
//! Whoever runs `ssj-server` has a shell and could start a subsystem by hand, so running it for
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
pub fn subsystem(name: &str, config: &Path) -> Option<String> {
    let read = read(config);
    // a `Match` block may run another program for the subsystem, which only sshd knows.
    let named = |lines: &[(String, String)]| {
        lines.iter().any(|(keyword, rest)| {
            keyword == "subsystem" && rest.split_whitespace().next() == Some(name)
        })
    };
    if named(&read.in_match) {
        return None;
    }
    // sshd takes the first value of a setting.
    let found = read.lines.iter().find_map(|(keyword, rest)| {
        let (subsystem, command) = rest.split_once([' ', '\t'])?;
        (keyword == "subsystem" && subsystem == name && !command.trim().is_empty())
            .then(|| command.trim().to_owned())
    });
    let command = match found {
        Some(command) => command,
        // a file that could not be read may have had the line; `sftp` is there on every system
        // that has sshd.
        None if read.unreadable && name == "sftp" => "internal-sftp".to_owned(),
        None => return None,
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

/// Returns the patterns of the variables that sshd takes from a client (`AcceptEnv`, whose lines
/// add up), or `None` when a file of the config cannot be read.
pub fn accept_env(config: &Path) -> Option<Vec<String>> {
    let read = read(config);
    if read.unreadable {
        return None;
    }
    let patterns = read
        .lines
        .iter()
        .filter(|(keyword, _)| keyword == "acceptenv")
        .flat_map(|(_, rest)| rest.split_whitespace().map(str::to_owned))
        .collect();
    Some(patterns)
}

/// Container for the lines of a config, with those of its `Include` files in their place.
#[derive(Default)]
struct Read {
    /// The lowercase keyword and the rest of each line, outside the `Match` blocks.
    lines: Vec<(String, String)>,
    /// The lines of the `Match` blocks: only `sshd -T` with root knows which of those apply.
    in_match: Vec<(String, String)>,
    /// A file of the config, or one that it includes, cannot be read.
    unreadable: bool,
}

fn read(path: &Path) -> Read {
    let mut read = Read::default();
    let mut files = 0;
    read_into(path, &mut read, &mut files, false);
    read
}

/// Reads the lines of `path` into `read`. A `Match` block lasts to the end of the file, as in
/// sshd, and so does a block that a file which a block includes begins.
fn read_into(path: &Path, read: &mut Read, files: &mut usize, mut in_match: bool) {
    *files += 1;
    if *files > MAX_FILES {
        read.unreadable = true;
        return;
    }
    let Ok(text) = std::fs::read_to_string(path) else {
        read.unreadable = true;
        return;
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (keyword, rest) = line
            .split_once([' ', '\t', '='])
            .map_or((line, ""), |(keyword, rest)| (keyword, rest.trim()));
        let rest = rest.trim_start_matches('=').trim();
        let keyword = keyword.to_ascii_lowercase();
        match keyword.as_str() {
            "match" => in_match = true,
            "include" => {
                for pattern in rest.split_whitespace() {
                    for file in expand(pattern) {
                        read_into(&file, read, files, in_match);
                    }
                }
            }
            _ if in_match => read.in_match.push((keyword, rest.to_owned())),
            _ => read.lines.push((keyword, rest.to_owned())),
        }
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
