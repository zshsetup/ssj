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

/// Container for what sshd checks a `Match` line against, as far as `ssj-server` knows it: the
/// user and its groups, and the addresses of the login from `SSH_CONNECTION`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Login {
    pub user: Option<String>,
    pub groups: Vec<String>,
    /// The address of the client and the local address and port, as sshd writes them, which is
    /// `UNKNOWN` for a login over a `ProxyCommand`.
    pub address: Option<String>,
    pub local_address: Option<String>,
    pub local_port: Option<String>,
}

impl Login {
    /// The login that started this server: `USER` and `SSH_CONNECTION`, which sshd sets, and the
    /// groups of the user from `/etc/group`.
    pub fn current() -> Self {
        let user = std::env::var("USER")
            .or_else(|_| std::env::var("LOGNAME"))
            .ok();
        let connection = std::env::var("SSH_CONNECTION").unwrap_or_default();
        let fields: Vec<&str> = connection.split_whitespace().collect();
        let field = |i: usize| (fields.len() == 4).then(|| fields[i].to_owned());
        Self {
            groups: groups_of(user.as_deref()),
            user,
            address: field(0),
            local_address: field(2),
            local_port: field(3),
        }
    }
}

/// The names of the groups of `user`: its primary group and those that `/etc/group` lists it in.
fn groups_of(user: Option<&str>) -> Vec<String> {
    let primary = rustix::process::getgid().as_raw();
    let Ok(text) = std::fs::read_to_string("/etc/group") else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let (name, _, gid, members) = (
                fields.next()?,
                fields.next()?,
                fields.next()?,
                fields.next()?,
            );
            let member = user.is_some_and(|user| members.split(',').any(|m| m == user));
            (gid.parse() == Ok(primary) || member).then(|| name.to_owned())
        })
        .collect()
}

/// Whether a `Match` block applies to the login.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Applies {
    /// Outside the `Match` blocks.
    Always,
    Yes,
    No,
    /// A criterion that only sshd can check, such as `Host` (the name of the client).
    Unknown,
}

/// Container for the lines of a config of sshd as they apply to a login.
#[derive(Default)]
pub struct SshdConfig {
    /// The lowercase keyword, the rest of the line, and whether it applies.
    lines: Vec<(String, String, Applies)>,
    /// A file of the config, or one that it includes, cannot be read.
    unreadable: bool,
}

impl SshdConfig {
    /// Reads `path` and the files of its `Include` lines for `login`.
    pub fn read(path: &Path, login: &Login) -> Self {
        let mut config = Self::default();
        let mut files = 0;
        config.read_into(path, login, &mut files, Applies::Always);
        config
    }

    /// The values of `keyword` in the blocks that only sshd can check.
    fn unknown_values<'a>(&'a self, keyword: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.lines
            .iter()
            .filter(move |(k, _, applies)| k == keyword && *applies == Applies::Unknown)
            .map(|(_, rest, _)| rest.as_str())
    }

    fn read_into(&mut self, path: &Path, login: &Login, files: &mut usize, mut applies: Applies) {
        *files += 1;
        if *files > MAX_FILES {
            self.unreadable = true;
            return;
        }
        let Ok(text) = std::fs::read_to_string(path) else {
            self.unreadable = true;
            return;
        };
        for line in text.lines() {
            // a comment may follow a value, after a blank.
            let line = line.split(" #").next().unwrap_or_default();
            let line = line.split("\t#").next().unwrap_or_default().trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (keyword, rest) = line
                .split_once([' ', '\t', '='])
                .map_or((line, ""), |(keyword, rest)| (keyword, rest.trim()));
            let rest = rest.trim_start_matches('=').trim();
            let keyword = keyword.to_ascii_lowercase();
            match keyword.as_str() {
                // a block lasts to the next one or the end of the file, as in sshd.
                "match" => applies = match_line(rest, login),
                "include" => {
                    for pattern in rest.split_whitespace() {
                        for file in expand(pattern) {
                            self.read_into(&file, login, files, applies);
                        }
                    }
                }
                _ => self.lines.push((keyword, rest.to_owned(), applies)),
            }
        }
    }
}

/// Checks a `Match` line (its criteria and patterns) against the login. A criterion that does not
/// hold decides; one that only sshd can check leaves it open.
fn match_line(criteria: &str, login: &Login) -> Applies {
    let mut words = criteria.split_whitespace();
    let mut result = Applies::Yes;
    while let Some(criterion) = words.next() {
        let criterion = criterion.to_ascii_lowercase();
        if criterion == "all" {
            continue;
        }
        let Some(patterns) = words.next() else {
            return Applies::Unknown;
        };
        let holds = match criterion.as_str() {
            "user" => login
                .user
                .as_deref()
                .map(|user| list_matches(patterns, user)),
            "group" => Some(
                login
                    .groups
                    .iter()
                    .any(|group| list_matches(patterns, group)),
            ),
            "address" => login
                .address
                .as_deref()
                .map(|a| address_matches(patterns, a)),
            "localaddress" => login
                .local_address
                .as_deref()
                .map(|a| address_matches(patterns, a)),
            "localport" => login
                .local_port
                .as_deref()
                .map(|port| list_matches(patterns, port)),
            _ => None,
        };
        match holds {
            Some(true) => {}
            Some(false) => return Applies::No,
            None => result = Applies::Unknown,
        }
    }
    result
}

/// Whether `text` matches a list of patterns with commas, as sshd matches one: a negated pattern
/// (`!`) that matches rules it out, else a pattern that matches lets it in. Names of users and
/// groups match with their case, as in sshd.
fn list_matches(patterns: &str, text: &str) -> bool {
    let mut matched = false;
    for pattern in patterns.split(',') {
        match pattern.strip_prefix('!') {
            Some(negated) if wildcard(negated, text) => return false,
            Some(_) => {}
            None => matched |= wildcard(pattern, text),
        }
    }
    matched
}

/// Whether an address matches a list of patterns, which may be networks (`10.0.0.0/8`).
fn address_matches(patterns: &str, address: &str) -> bool {
    let mut matched = false;
    for pattern in patterns.split(',') {
        let (negated, pattern) = match pattern.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, pattern),
        };
        let hit = in_network(pattern, address).unwrap_or_else(|| wildcard_case(pattern, address));
        if hit && negated {
            return false;
        }
        matched |= hit && !negated;
    }
    matched
}

/// Whether `address` is in the network `pattern` (`ADDRESS/BITS`), or `None` for a pattern that
/// is no network.
fn in_network(pattern: &str, address: &str) -> Option<bool> {
    let (network, bits) = pattern.split_once('/')?;
    let bits: u32 = bits.parse().ok()?;
    let network: std::net::IpAddr = network.parse().ok()?;
    let Ok(address) = address.parse::<std::net::IpAddr>() else {
        return Some(false);
    };
    let within = |network: u128, address: u128, width: u32| {
        bits <= width && (bits == 0 || (network ^ address) >> (width - bits) == 0)
    };
    Some(match (network, address) {
        (std::net::IpAddr::V4(n), std::net::IpAddr::V4(a)) => {
            within(u32::from(n).into(), u32::from(a).into(), 32)
        }
        (std::net::IpAddr::V6(n), std::net::IpAddr::V6(a)) => within(n.into(), a.into(), 128),
        _ => false,
    })
}

fn wildcard_case(pattern: &str, text: &str) -> bool {
    wildcard(&pattern.to_ascii_lowercase(), &text.to_ascii_lowercase())
}

/// Returns the command line that runs the subsystem `name`, for the shell of the user as sshd
/// gives it (`$SHELL -c`). `config` is the config of sshd. `None` when sshd would not know the
/// subsystem either, no program is there for it, or a block that only sshd can check names it.
pub fn subsystem(name: &str, config: &SshdConfig) -> Option<String> {
    let named = |rest: &str| rest.split_whitespace().next() == Some(name);
    if config.unknown_values("subsystem").any(named) {
        return None;
    }
    // the first line of the name in a block that applies, else in the main config.
    let line = |pick: &dyn Fn(Applies) -> bool| {
        config.lines.iter().find_map(|(keyword, rest, applies)| {
            let (subsystem, command) = rest.split_once([' ', '\t'])?;
            (keyword == "subsystem"
                && subsystem == name
                && pick(*applies)
                && !command.trim().is_empty())
            .then(|| command.trim().to_owned())
        })
    };
    let found = line(&|applies| applies == Applies::Yes)
        .or_else(|| line(&|applies| applies == Applies::Always));
    let command = match found {
        Some(command) => command,
        // a file that could not be read may have had the line; `sftp` is there on every system
        // that has sshd.
        None if config.unreadable && name == "sftp" => "internal-sftp".to_owned(),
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
/// add up, in the main config and the blocks that apply), or `None` when a file of the config
/// cannot be read.
pub fn accept_env(config: &SshdConfig) -> Option<Vec<String>> {
    if config.unreadable {
        return None;
    }
    let patterns = config
        .lines
        .iter()
        .filter(|(keyword, _, applies)| {
            keyword == "acceptenv" && matches!(applies, Applies::Always | Applies::Yes)
        })
        .flat_map(|(_, rest, _)| rest.split_whitespace().map(str::to_owned))
        .collect();
    Some(patterns)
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
    fn match_lines_check_lists_networks_and_negations_as_sshd() {
        assert!(list_matches("alice,b*", "bob") && !list_matches("alice,b*", "carol"));
        assert!(!list_matches("*,!root", "root") && list_matches("*,!root", "ROOT"));
        assert_eq!(in_network("10.0.0.0/8", "10.1.2.3"), Some(true));
        assert_eq!(in_network("10.0.0.0/8", "11.0.0.1"), Some(false));
        assert_eq!(in_network("2001:db8::/32", "2001:db8:1::5"), Some(true));
        assert_eq!(in_network("0.0.0.0/0", "192.0.2.1"), Some(true));
        assert_eq!(in_network("192.0.2.1", "192.0.2.1"), None);
        // over a `ProxyCommand` sshd knows no address, and nothing matches it.
        assert!(!address_matches("127.0.0.1,10.0.0.0/8", "UNKNOWN"));
        let login = Login {
            user: Some("me".to_owned()),
            ..Login::default()
        };
        assert_eq!(match_line("User me", &login), Applies::Yes);
        assert_eq!(
            match_line("User me Address 10.0.0.1", &login),
            Applies::Unknown
        );
        assert_eq!(match_line("User you Host anything", &login), Applies::No);
        assert_eq!(match_line("all", &login), Applies::Yes);
    }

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
