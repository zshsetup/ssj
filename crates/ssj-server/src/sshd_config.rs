//! Settings of the sshd config that `ssj-server` follows: subsystems, `AcceptEnv`, and forwards.
//!
//! Running a subsystem bypasses no rule of sshd, since the user has a shell anyway. A user whom
//! sshd allows only SFTP cannot start `ssj-server`.

use std::path::{Path, PathBuf};

/// Default path of the sshd config.
pub const SSHD_CONFIG: &str = "/etc/ssh/sshd_config";

/// Paths of `sftp-server` on Debian, RHEL, macOS, and Arch.
const SFTP_SERVERS: [&str; 4] = [
    "/usr/lib/openssh/sftp-server",
    "/usr/libexec/openssh/sftp-server",
    "/usr/libexec/sftp-server",
    "/usr/lib/ssh/sftp-server",
];

/// Maximum number of included files, which stops `Include` loops.
const MAX_FILES: usize = 64;

/// Container for the login properties that `Match` lines test.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Login {
    pub user: Option<String>,
    pub groups: Vec<String>,
    /// Client address from `SSH_CONNECTION`, `UNKNOWN` over a `ProxyCommand`.
    pub address: Option<String>,
    pub local_address: Option<String>,
    pub local_port: Option<String>,
}

impl Login {
    /// Returns the login of this server from `USER`, `SSH_CONNECTION`, and `/etc/group`.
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

/// Returns the primary group and the `/etc/group` groups of `user`.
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

/// Applicability of a `Match` block to the login.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Applies {
    /// Outside of `Match` blocks.
    Always,
    Yes,
    No,
    /// A criterion that only sshd can check, such as `Host`.
    Unknown,
}

/// Container for the lines of an sshd config as they apply to a login.
#[derive(Default)]
pub struct SshdConfig {
    /// Lowercase keyword, value, and whether the line applies.
    lines: Vec<(String, String, Applies)>,
    /// Whether the config or an included file is unreadable.
    unreadable: bool,
}

impl SshdConfig {
    /// Reads `path` and its included files for `login`.
    pub fn read(path: &Path, login: &Login) -> Self {
        let mut config = Self::default();
        let mut files = 0;
        config.read_into(path, login, &mut files, Applies::Always);
        config
    }

    /// Returns the value of `keyword` as sshd takes it: the first in an applying block, else the
    /// first in the main config. With `unknown`, blocks that only sshd can check count too.
    fn value(&self, keyword: &str, unknown: bool) -> Option<&str> {
        let counts =
            |applies: Applies| applies == Applies::Yes || (unknown && applies == Applies::Unknown);
        let first = |pick: &dyn Fn(Applies) -> bool| {
            self.lines
                .iter()
                .find(|(k, _, applies)| k == keyword && pick(*applies))
                .map(|(_, rest, _)| rest.as_str())
        };
        first(&counts).or_else(|| first(&|applies| applies == Applies::Always))
    }

    /// Returns the values of `keyword` in blocks that only sshd can check.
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
            // a trailing comment.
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
                // a block lasts to the next one or the end of the file.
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

/// Checks the criteria of a `Match` line against the login.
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

/// Whether `text` matches a comma list of patterns, where a matching `!` pattern excludes it.
/// Matching is case sensitive, as for user and group names in sshd.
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

/// Whether `address` matches a list of patterns or networks (`10.0.0.0/8`).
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

/// Returns whether `address` is in the network `pattern`, or `None` if it is no network.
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

/// Returns the command that runs subsystem `name` through `$SHELL -c`.
///
/// Returns `None` when sshd does not know the subsystem, no program exists for it, or a block that
/// only sshd can check names it.
pub fn subsystem(name: &str, config: &SshdConfig) -> Option<String> {
    let named = |rest: &str| rest.split_whitespace().next() == Some(name);
    if config.unknown_values("subsystem").any(named) {
        return None;
    }
    // the first line in an applying block, else in the main config.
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
        // an unreadable file may hold the line, and every sshd system has `sftp`.
        None if config.unreadable && name == "sftp" => "internal-sftp".to_owned(),
        None => return None,
    };
    // `sftp-server` is the program form of `internal-sftp`, with the same arguments.
    match command.strip_prefix("internal-sftp") {
        Some(rest) if rest.is_empty() || rest.starts_with([' ', '\t']) => {
            let server = SFTP_SERVERS.iter().find(|path| Path::new(path).exists())?;
            Some(format!("{server}{rest}"))
        }
        _ => Some(command),
    }
}

/// Forward directions that sshd allows: `local` for `-L`, `-D`, and `-W`, and `remote` for `-R`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Allow {
    All,
    Local,
    Remote,
    No,
}

impl Allow {
    fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "yes" | "all" => Some(Self::All),
            "local" => Some(Self::Local),
            "remote" => Some(Self::Remote),
            "no" => Some(Self::No),
            _ => None,
        }
    }

    fn local(self) -> bool {
        matches!(self, Self::All | Self::Local)
    }

    fn remote(self) -> bool {
        matches!(self, Self::All | Self::Remote)
    }

    /// Returns what both allow.
    fn and(self, other: Self) -> Self {
        match (
            self.local() && other.local(),
            self.remote() && other.remote(),
        ) {
            (true, true) => Self::All,
            (true, false) => Self::Local,
            (false, true) => Self::Remote,
            (false, false) => Self::No,
        }
    }
}

/// Value of `PermitOpen` or `PermitListen`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Permit {
    Any,
    /// Hosts and ports, where port `None` is `*`.
    List(Vec<(String, Option<u16>)>),
}

impl Permit {
    /// Parses `any`, `none`, or a list of `HOST:PORT` or `[HOST]:PORT`, and for `listen` also
    /// `PORT`, which sshd reads as `*:PORT`.
    ///
    /// Returns `None` for a list that sshd would refuse.
    fn parse(value: &str, listen: bool) -> Option<Self> {
        let mut entries = Vec::new();
        for word in value.split_whitespace() {
            match word.to_ascii_lowercase().as_str() {
                "any" => return Some(Self::Any),
                "none" => return Some(Self::List(Vec::new())),
                _ => {}
            }
            let (host, port) = match word.rsplit_once(':') {
                Some((host, port)) => (host.trim_start_matches('[').trim_end_matches(']'), port),
                None if listen => ("*", word),
                None => return None,
            };
            let port = match port {
                "*" => None,
                port => Some(port.parse().ok().filter(|p| *p != 0)?),
            };
            entries.push((host.to_owned(), port));
        }
        Some(Self::List(entries))
    }

    /// Whether an entry with a host that `host_ok` accepts permits `port`. Port 0 needs an entry
    /// for any port, as in sshd.
    fn lets(&self, port: u16, host_ok: impl Fn(&str) -> bool) -> bool {
        let Self::List(entries) = self else {
            return true;
        };
        entries
            .iter()
            .any(|(host, p)| p.is_none_or(|p| p == port) && host_ok(host))
    }

    /// Whether `PermitOpen` permits `host` and `port`: the host is `*` or equal, as in sshd.
    fn lets_open(&self, host: &str, port: u16) -> bool {
        self.lets(port, |entry| entry == "*" || entry == host)
    }

    /// Whether `PermitListen` permits a listener at `host` and `port`, where no host is
    /// `localhost` and `*` is empty, as in sshd.
    fn lets_listen(&self, host: Option<&str>, port: u16) -> bool {
        let host = match host {
            None => "localhost".to_owned(),
            Some("*") => String::new(),
            Some(host) => host.to_ascii_lowercase(),
        };
        self.lets(port, |entry| glob(entry, &host))
    }
}

/// Container for the forwarding rules of sshd for a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forwarding {
    pub tcp: Allow,
    pub unix: Allow,
    pub open: Permit,
    pub listen: Permit,
}

/// Reason that sshd gives for a refused forward.
const PROHIBITED: &str = "administratively prohibited";

impl Forwarding {
    /// Returns the default of sshd, which allows all.
    pub fn all() -> Self {
        Self {
            tcp: Allow::All,
            unix: Allow::All,
            open: Permit::Any,
            listen: Permit::Any,
        }
    }

    /// Returns rules that allow no forward.
    pub fn none() -> Self {
        Self {
            tcp: Allow::No,
            unix: Allow::No,
            open: Permit::List(Vec::new()),
            listen: Permit::List(Vec::new()),
        }
    }

    /// Checks a stream that the client opens to `target`.
    ///
    /// # Errors
    ///
    /// Returns the reason of sshd when it is not allowed.
    pub fn may_open(&self, target: &ssj_proto::stream::Target) -> Result<(), &'static str> {
        use ssj_proto::stream::Target;
        let allowed = match target {
            Target::Tcp { host, port } => self.tcp.local() && self.open.lets_open(host, *port),
            Target::Unix(_) => self.unix.local(),
            // only the server opens these.
            Target::Forward(_) => false,
        };
        allowed.then_some(()).ok_or(PROHIBITED)
    }

    /// Checks a remote forward listener at `at`, where no host means `localhost`.
    ///
    /// # Errors
    ///
    /// Returns the reason of sshd when it is not allowed.
    pub fn may_listen(&self, at: &ssj_proto::stream::ListenAt) -> Result<(), &'static str> {
        use ssj_proto::stream::ListenAt;
        let allowed = match at {
            ListenAt::Tcp { host, port } => {
                self.tcp.remote() && self.listen.lets_listen(host.as_deref(), *port)
            }
            ListenAt::Unix(_) => self.unix.remote(),
        };
        allowed.then_some(()).ok_or(PROHIBITED)
    }
}

/// Returns the forwarding rules of sshd for the login.
///
/// A block that only sshd can check counts with what it allows least. An unreadable config allows
/// everything, as sshd does by default.
pub fn forwarding(config: &SshdConfig) -> Forwarding {
    if config.unreadable {
        return Forwarding::all();
    }
    let off = |keyword: &str| {
        config
            .value(keyword, false)
            .is_some_and(|v| v.eq_ignore_ascii_case("yes"))
            || config
                .unknown_values(keyword)
                .any(|v| v.eq_ignore_ascii_case("yes"))
    };
    if off("disableforwarding") {
        return Forwarding::none();
    }
    let allow = |keyword: &str| {
        let known = config
            .value(keyword, false)
            .and_then(Allow::parse)
            .unwrap_or(Allow::All);
        config
            .unknown_values(keyword)
            .filter_map(Allow::parse)
            .fold(known, Allow::and)
    };
    let permit = |keyword: &str, listen: bool| {
        if config.unknown_values(keyword).next().is_some() {
            return Permit::List(Vec::new());
        }
        let value = config.value(keyword, false);
        // a list that sshd would refuse permits nothing.
        value.map_or(Permit::Any, |v| {
            Permit::parse(v, listen).unwrap_or(Permit::List(Vec::new()))
        })
    };
    Forwarding {
        tcp: allow("allowtcpforwarding"),
        unix: allow("allowstreamlocalforwarding"),
        open: permit("permitopen", false),
        listen: permit("permitlisten", true),
    }
}

/// Returns the `AcceptEnv` patterns of the main config and applying blocks.
///
/// Returns `None` when a config file is unreadable.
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

/// Returns the sorted files of an `Include` pattern, relative to `/etc/ssh`, with wildcards in the
/// file name only.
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

/// Whether `text` matches the shell `pattern` with `*` and `?`, where a leading dot must match
/// literally.
pub fn wildcard(pattern: &str, text: &str) -> bool {
    (!text.starts_with('.') || pattern.starts_with('.')) && glob(pattern, text)
}

/// Whether `text` matches `pattern` with `*` and `?`, as `match_pattern` of OpenSSH.
fn glob(pattern: &str, text: &str) -> bool {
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
        // sshd knows no address over a `ProxyCommand`.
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
