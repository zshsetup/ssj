//! Settings of `ssj` from `SSJ_*` variables, which the flags override.

use clap::ValueEnum;
use ssj_net::Congestion;

use crate::cli::{LocalEcho, Relay, Transport, parse_detach_key};
use crate::options::parse_ssh_command;

/// What to do when the server is not installed on the host.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum AutoInstall {
    /// Ask on a terminal. Without a terminal, do not install.
    #[default]
    Ask,
    /// Install without asking.
    Always,
    /// Never install; say how to do it by hand.
    Never,
}

/// A byte typed at the terminal, or `None` for none.
type Key = Option<u8>;

/// Variables with their values and descriptions, for the man page.
pub const VARIABLES: [(&str, &str, &str); 8] = [
    (
        "SSJ_AUTO_INSTALL",
        "ask, always, or never",
        "what to do when the host has no server (default: ask)",
    ),
    (
        "SSJ_DETACH_KEY",
        "KEY",
        "a key such as ctrl-] that detaches anywhere, or none (default: ctrl-\\)",
    ),
    (
        "SSJ_SSH_COMMAND",
        "COMMAND",
        "replaces ssh, such as \"ssh -J jump\" (default: ssh)",
    ),
    (
        "SSJ_TRANSPORT",
        "auto, udp, or stdio",
        "how to reach the server (default: auto)",
    ),
    (
        "SSJ_RELAY",
        "none, auto, or first",
        "whether UDP goes to the first jump host, which passes it on over ssh (default: auto)",
    ),
    (
        "SSJ_AUTO_ATTACH",
        "yes or no",
        "whether ssj host joins the only session without a client (default: no)",
    ),
    (
        "SSJ_LOCAL_ECHO",
        "off or auto",
        "whether typed characters show before the server echoes them (default: off)",
    ),
    (
        "SSJ_CONGESTION",
        "auto, bbr, or cubic",
        "how fast to send (default: the server decides)",
    ),
];

/// Settings of ssj, read at every start. Flags on the command line override them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub auto_install: AutoInstall,
    /// Detach key, or `None` for none.
    pub detach_key: Key,
    /// Command that replaces `ssh`.
    pub ssh_command: Vec<String>,
    pub transport: Transport,
    pub relay: Relay,
    /// Whether `ssj host` joins the only session without a client.
    pub auto_attach: bool,
    pub local_echo: LocalEcho,
    /// Congestion control, or `None` for the choice of the server.
    pub congestion: Option<Congestion>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            auto_install: AutoInstall::Ask,
            detach_key: Some(crate::cli::DEFAULT_DETACH_KEY),
            ssh_command: vec!["ssh".to_owned()],
            transport: Transport::Auto,
            relay: Relay::Auto,
            auto_attach: false,
            local_echo: LocalEcho::Off,
            congestion: None,
        }
    }
}

/// Parses a [`ValueEnum`] word, as the flag of the same name takes it.
fn choice<T: ValueEnum>(text: &str) -> Result<T, String> {
    T::from_str(text, true).map_err(|_| {
        let words: Vec<String> = T::value_variants()
            .iter()
            .filter_map(|v| v.to_possible_value().map(|p| p.get_name().to_owned()))
            .collect();
        format!("expected {}", words.join(", "))
    })
}

/// Parses `yes` or `no`.
fn yes_no(text: &str) -> Result<bool, String> {
    match text.to_ascii_lowercase().as_str() {
        "yes" => Ok(true),
        "no" => Ok(false),
        _ => Err("expected yes or no".to_owned()),
    }
}

impl Config {
    /// Reads the `SSJ_*` variables, where an empty variable counts as unset.
    pub fn from_env() -> Result<Self, String> {
        Self::from_vars(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
    }

    /// Reads the settings from `var`, which returns the value of a variable.
    pub fn from_vars(var: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let mut config = Self::default();
        for (name, _, _) in VARIABLES {
            let Some(text) = var(name) else {
                continue;
            };
            let text = text.trim();
            let set = match name {
                "SSJ_AUTO_INSTALL" => choice(text).map(|v| config.auto_install = v),
                "SSJ_DETACH_KEY" => parse_detach_key(text).map(|v| config.detach_key = v),
                "SSJ_SSH_COMMAND" => parse_ssh_command(text)
                    .map(|v| config.ssh_command = v)
                    .map_err(str::to_owned),
                "SSJ_TRANSPORT" => choice(text).map(|v| config.transport = v),
                "SSJ_RELAY" => choice(text).map(|v| config.relay = v),
                "SSJ_AUTO_ATTACH" => yes_no(text).map(|v| config.auto_attach = v),
                "SSJ_LOCAL_ECHO" => choice(text).map(|v| config.local_echo = v),
                "SSJ_CONGESTION" => choice(text).map(|v| config.congestion = Some(v)),
                _ => unreachable!("every variable is read"),
            };
            set.map_err(|message| format!("{name}={text:?}: {message}"))?;
        }
        Ok(config)
    }
}
