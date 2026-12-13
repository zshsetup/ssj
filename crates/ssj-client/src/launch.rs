//! Program and terminal of a new session, by the rules of `ssh`.

use ssj_proto::bootstrap::{Launch, MAX_COMMAND_LEN, Program};

use crate::cli::Args;
use crate::tunnel::SshConfig;

/// Terminal request from `-T`, `-t`, `-tt`, or `RequestTTY`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RequestTty {
    No,
    Yes,
    Force,
    /// A terminal for a shell on a terminal, and none for a command.
    #[default]
    Auto,
}

impl RequestTty {
    /// Parses the value that `ssh -G` prints.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "false" | "no" => Some(Self::No),
            "true" | "yes" => Some(Self::Yes),
            "force" => Some(Self::Force),
            "auto" => Some(Self::Auto),
            _ => None,
        }
    }
}

/// Decides the launch of a new session from the command line and the ssh config.
///
/// The command line wins over the config. Returns the warning of `ssh` too, when a terminal is
/// requested without one.
pub fn decide(
    args: &Args,
    config: Option<&SshConfig>,
    input_terminal: bool,
) -> Result<(Launch, Option<&'static str>), String> {
    let compress = config.is_some_and(|c| c.compression);
    let nothing = Launch {
        program: Program::Nothing,
        terminal: false,
        compress,
    };
    if args.no_command || config.is_some_and(|c| c.no_session) {
        return Ok((nothing, None));
    }
    let configured = config.and_then(|c| c.remote_command.clone());
    let command = match (&args.remote_command, configured) {
        (Some(_), Some(_)) => {
            return Err("Cannot execute command-line and remote command.".to_owned());
        }
        (Some(command), None) => Some(command.clone()),
        (None, configured) => configured,
    };
    if command.as_ref().is_some_and(|c| c.len() > MAX_COMMAND_LEN) {
        return Err(format!(
            "the command is longer than {MAX_COMMAND_LEN} bytes"
        ));
    }
    let request = if args.no_tty {
        RequestTty::No
    } else if args.tty >= 2 {
        RequestTty::Force
    } else if args.tty == 1 {
        RequestTty::Yes
    } else {
        config.map_or(RequestTty::Auto, |c| c.request_tty)
    };
    let (terminal, warning) = match request {
        RequestTty::No => (false, None),
        RequestTty::Force => (true, None),
        RequestTty::Yes if input_terminal => (true, None),
        RequestTty::Yes => (
            false,
            Some("ssj: no terminal on the host, because stdin is not a terminal (-tt forces one)"),
        ),
        RequestTty::Auto => (command.is_none() && input_terminal, None),
    };
    let subsystem = args.subsystem || config.is_some_and(|c| c.subsystem);
    let program = match command {
        Some(name) if subsystem => Program::Subsystem(name),
        Some(command) => Program::Command(command),
        None if subsystem => return Err("-s needs the name of a subsystem".to_owned()),
        None => Program::Shell,
    };
    if program != Program::Shell && (args.name.is_some() || args.auto_attach) {
        return Err(
            "a command cannot be combined with --name or --auto-attach, since a session that runs \
             already would not run it"
                .to_owned(),
        );
    }
    let launch = Launch {
        program,
        terminal,
        compress,
    };
    Ok((launch, warning))
}
