//! The config file `server.toml`.
//!
//! Flags on the command line override the file ([`Config::with`]), except `accept_env`, which only
//! the file sets: the command line is built by the client, and the client must not choose its own
//! filter.

use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::time::Duration;

use ssj_config::parsed;
use ssj_config::serde::Deserializer;
use ssj_config::serde::de::{Error, Unexpected, Visitor};
use ssj_net::{Compress, Congestion};
use ssj_proto::EnvFilter;

use crate::cli::{
    Settings, Timeout, check_live_backlog, check_replay_capacity, parse_away_after,
    parse_port_range,
};
use crate::session::SlowClient;

/// Settings of ssj-server, read when a session starts. Flags of the client override them.
#[derive(Clone, Debug, confique::Config)]
#[config(layer_attr(serde(deny_unknown_fields)))]
pub struct Config {
    /// UDP ports the server may use, "0" for any.
    #[config(default = "60000:61000", deserialize_with = port_range)]
    pub port_range: RangeInclusive<u16>,
    /// Seconds without a client, or "none".
    #[config(default = "none", deserialize_with = timeout)]
    pub detached_timeout: Timeout,
    /// Limit in seconds even after a deliberate detach, or "none".
    #[config(default = "none", deserialize_with = timeout)]
    pub max_detached: Timeout,
    /// Bytes of output kept for a client that is away.
    #[config(default = 4194304, deserialize_with = replay_capacity)]
    pub replay_capacity: usize,
    /// Seconds a silent client may block the output (wait).
    #[config(default = 10, deserialize_with = away_after)]
    pub away_after: Duration,
    /// What happens to output that a connected client is too slow to take. "drop": the job never
    /// waits for the link, and the oldest output is skipped with a notice. "wait": the job slows
    /// down, as with ssh.
    #[config(default = "drop")]
    pub slow_client: SlowClient,
    /// Bytes that may wait for a connected client (drop).
    #[config(default = 1048576, deserialize_with = live_backlog)]
    pub live_backlog: usize,
    /// "off" or "auto": compress output when the link is the limit.
    #[config(default = "off")]
    pub compress: Compress,
    /// "auto", "bbr", or "cubic".
    #[config(default = "auto")]
    pub congestion: Congestion,
    /// Absolute path of the shell, such as "/bin/zsh". Default: $SHELL.
    #[config(deserialize_with = shell)]
    pub shell: Option<PathBuf>,
    /// Absolute path of the config of sshd, where the subsystems of -s and AcceptEnv are found.
    /// Default: "/etc/ssh/sshd_config".
    #[config(deserialize_with = shell)]
    pub sshd_config: Option<PathBuf>,
    /// Variables of the client that the shell gets, as patterns. Default: AcceptEnv of the
    /// config of sshd and TERM, or TERM, LANG, and LC_* where it cannot be read. Only the file
    /// sets it.
    #[config(deserialize_with = accept_env)]
    pub accept_env: Option<EnvFilter>,
    /// Whether the client may forward connections through the server (-L, -D, and -R), as
    /// AllowTcpForwarding of sshd. Only the file sets it.
    #[config(default = true)]
    pub forwarding: bool,
}

parsed!(port_range, String => RangeInclusive<u16>, |s| parse_port_range(&s));
parsed!(replay_capacity, usize => usize, check_replay_capacity);
parsed!(away_after, u64 => Duration, |n| parse_away_after(&n.to_string()));
parsed!(live_backlog, usize => usize, check_live_backlog);
parsed!(shell, String => PathBuf, |s| {
    if s.starts_with('/') { Ok(PathBuf::from(s)) } else { Err("must be an absolute path".to_owned()) }
});
/// The variables of the client that a session takes where the config of sshd cannot be read.
const DEFAULT_ACCEPT_ENV: [&str; 3] = ["TERM", "LANG", "LC_*"];

parsed!(accept_env, Vec<String> => EnvFilter, |p| EnvFilter::new(p).map_err(|e| format!("{e:?}")));

/// Reads a number of seconds, where `0` and `"none"` mean no limit.
fn timeout<'de, D: Deserializer<'de>>(d: D) -> Result<Timeout, D::Error> {
    struct Seconds;
    impl Visitor<'_> for Seconds {
        type Value = Timeout;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a number of seconds or \"none\"")
        }

        fn visit_i64<E: Error>(self, secs: i64) -> Result<Timeout, E> {
            let secs = u64::try_from(secs)
                .map_err(|_| E::invalid_value(Unexpected::Signed(secs), &self))?;
            Ok((secs > 0).then(|| Duration::from_secs(secs)))
        }

        fn visit_u64<E: Error>(self, secs: u64) -> Result<Timeout, E> {
            Ok((secs > 0).then(|| Duration::from_secs(secs)))
        }

        fn visit_str<E: Error>(self, word: &str) -> Result<Timeout, E> {
            if word == "none" {
                Ok(None)
            } else {
                Err(E::invalid_value(Unexpected::Str(word), &self))
            }
        }
    }
    d.deserialize_any(Seconds)
}

impl Default for Config {
    fn default() -> Self {
        Self::from_text("").expect("the defaults are valid")
    }
}

impl Config {
    /// Parses the text of a config file and rejects unknown keys and bad values.
    pub fn from_text(text: &str) -> Result<Self, String> {
        ssj_config::parse(text)
    }

    /// Returns the variables of the client that a session takes: those of the file, else what
    /// sshd takes (`AcceptEnv`) and `TERM`, which `ssh` passes with the terminal and not as a
    /// variable.
    pub fn accept_env(&self) -> EnvFilter {
        if let Some(filter) = &self.accept_env {
            return filter.clone();
        }
        let patterns = match crate::sshd_config::accept_env(self.sshd_config()) {
            Some(mut patterns) => {
                patterns.push("TERM".to_owned());
                patterns
            }
            None => DEFAULT_ACCEPT_ENV.map(str::to_owned).to_vec(),
        };
        EnvFilter::new(patterns).unwrap_or_else(|_| {
            EnvFilter::new(DEFAULT_ACCEPT_ENV.map(str::to_owned).to_vec()).expect("valid")
        })
    }

    /// Returns the path of the config of sshd.
    pub fn sshd_config(&self) -> &std::path::Path {
        self.sshd_config
            .as_deref()
            .unwrap_or_else(|| std::path::Path::new(crate::sshd_config::SSHD_CONFIG))
    }

    /// Reads `$XDG_CONFIG_HOME/ssj/server.toml` if it exists.
    pub fn load() -> Result<Self, String> {
        match ssj_config::read_file("server.toml")? {
            None => Ok(Self::default()),
            Some((path, text)) => {
                Self::from_text(&text).map_err(|e| format!("{}: {e}", path.display()))
            }
        }
    }

    /// The text a new file starts with.
    pub fn template() -> String {
        ssj_config::template::<Self>()
    }

    /// Returns the settings with those of the command line in place of the ones of the file.
    pub fn with(mut self, flags: &Settings) -> Self {
        let flags = flags.clone();
        self.port_range = flags.port_range.unwrap_or(self.port_range);
        self.detached_timeout = flags.detached_timeout.unwrap_or(self.detached_timeout);
        self.max_detached = flags.max_detached.unwrap_or(self.max_detached);
        self.replay_capacity = flags.replay_capacity.unwrap_or(self.replay_capacity);
        self.away_after = flags.away_after.unwrap_or(self.away_after);
        self.slow_client = flags.slow_client.unwrap_or(self.slow_client);
        self.live_backlog = flags.live_backlog.unwrap_or(self.live_backlog);
        self.compress = flags.compress.unwrap_or(self.compress);
        self.congestion = flags.congestion.unwrap_or(self.congestion);
        self.shell = flags.shell.or(self.shell);
        self.sshd_config = flags.sshd_config.or(self.sshd_config);
        self
    }
}
