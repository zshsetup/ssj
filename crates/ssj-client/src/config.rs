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

/// Description of an `SSJ_*` variable, with the parser that applies it.
pub struct Variable {
    pub name: &'static str,
    /// Accepted values, for the man page.
    pub values: &'static str,
    pub description: &'static str,
    set: fn(&mut Config, &str) -> Result<(), String>,
}

/// Variables that `ssj` reads, in the order of the man page.
pub const VARIABLES: [Variable; 8] = [
    Variable {
        name: "SSJ_AUTO_INSTALL",
        values: "ask, always, or never",
        description: "what to do when the host has no server (default: ask)",
        set: |config, text| choice(text).map(|v| config.auto_install = v),
    },
    Variable {
        name: "SSJ_DETACH_KEY",
        values: "KEY",
        description: "a key such as ctrl-] that detaches anywhere, or none (default: ctrl-\\)",
        set: |config, text| parse_detach_key(text).map(|v| config.detach_key = v),
    },
    Variable {
        name: "SSJ_SSH_COMMAND",
        values: "COMMAND",
        description: "replaces ssh, such as \"ssh -J jump\" (default: ssh)",
        set: |config, text| {
            config.ssh_command = parse_ssh_command(text)?;
            Ok(())
        },
    },
    Variable {
        name: "SSJ_TRANSPORT",
        values: "auto, udp, or stdio",
        description: "how to reach the server (default: auto)",
        set: |config, text| choice(text).map(|v| config.transport = v),
    },
    Variable {
        name: "SSJ_RELAY",
        values: "none, auto, or first",
        description: "whether UDP goes through the first jump host (default: auto)",
        set: |config, text| choice(text).map(|v| config.relay = v),
    },
    Variable {
        name: "SSJ_AUTO_ATTACH",
        values: "yes or no",
        description: "whether ssj host joins the only session without a client (default: no)",
        set: |config, text| yes_no(text).map(|v| config.auto_attach = v),
    },
    Variable {
        name: "SSJ_LOCAL_ECHO",
        values: "off or auto",
        description: "whether typed characters show before the server echoes them (default: off)",
        set: |config, text| choice(text).map(|v| config.local_echo = v),
    },
    Variable {
        name: "SSJ_CONGESTION",
        values: "auto, bbr, or cubic",
        description: "how fast to send (default: the server decides)",
        set: |config, text| choice(text).map(|v| config.congestion = Some(v)),
    },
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
        for variable in &VARIABLES {
            if let Some(text) = var(variable.name) {
                let text = text.trim();
                (variable.set)(&mut config, text)
                    .map_err(|message| format!("{}={text:?}: {message}", variable.name))?;
            }
        }
        Ok(config)
    }
}
