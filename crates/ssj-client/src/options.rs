//! The command lines of `ssj` and `ssjs` as `clap` sees them, which `ssj-assets` also turns into
//! the completions and the man pages.

use std::path::PathBuf;

use clap::{Args, CommandFactory, Parser, Subcommand, ValueHint};
use ssj_net::{Compress, Congestion};
use ssj_proto::SessionName;

use crate::cli::{LocalEcho, Relay, Transport, parse_detach_key};

/// A control byte, or `None` for no key.
type Key = Option<u8>;
/// The words of a command.
type Words = Vec<String>;

/// The command line of `ssj` (also as `ssh`) for parsing, the help, the man page, and the
/// completions. A repeated option takes the last value, except those of `ssh` that repeat.
pub fn command() -> clap::Command {
    Cli::command()
}

/// The command line of `ssjs` (also as `ssj-sessions`), the commands for the sessions of a host.
pub fn sessions_command() -> clap::Command {
    SessionsCli::command().mut_subcommands(|sub| sub.args_override_self(true))
}

/// Container for the command line of `ssj`, which is the one of `ssh` with options of its own.
///
/// Every word after the destination belongs to the command that runs instead of the shell,
/// options included, as with `ssh`: `ssj host ls -l`. Options may stand after the destination
/// too, up to the first word of the command.
#[derive(Parser, Debug)]
#[command(
    name = "ssj",
    version,
    about = "A roaming remote shell that survives jumps",
    long_about = None,
    arg_required_else_help = true,
    args_override_self = true
)]
pub struct Cli {
    #[command(flatten)]
    pub ssh_options: SshOptions,
    #[command(flatten)]
    pub ssh: SsjSsh,
    #[command(flatten)]
    pub server: Server,
    #[command(flatten)]
    pub upload: Upload,
    #[command(flatten)]
    pub session: Session,
    #[command(flatten)]
    pub connection: Connection,
    /// [user@]host[:port] or ssh://[user@]host[:port]
    #[arg(value_name = "DESTINATION", value_hint = ValueHint::Hostname)]
    pub destination: String,
    /// A command to run instead of the shell
    #[arg(
        value_name = "COMMAND",
        num_args = 0..,
        trailing_var_arg = true,
        allow_hyphen_values = true,
        value_hint = ValueHint::AnyPath
    )]
    pub command: Vec<String>,
}

/// Container for the options of `ssh` that `ssj` takes. They reach every `ssh` to the destination;
/// `-F`, `-4`, and `-6` also reach the `ssh` to a jump host, as `ssh -J` passes them on. The
/// forwards (`-L`, `-R`, `-D`, and `-g`) only reach `ssh -G`, and `ssj` makes them.
#[derive(Args, Debug)]
#[command(next_help_heading = "Options of ssh")]
pub struct SshOptions {
    /// Use protocol 2, the only one (accepted, as by ssh)
    #[arg(short = '2')]
    pub protocol_2: bool,
    /// Use IPv4 addresses only
    #[arg(short = '4', overrides_with = "ipv6")]
    pub ipv4: bool,
    /// Use IPv6 addresses only
    #[arg(short = '6', overrides_with = "ipv4")]
    pub ipv6: bool,
    /// Bind to the address of this interface
    #[arg(short = 'B', value_name = "INTERFACE")]
    pub bind_interface: Option<String>,
    /// Bind to this local address
    #[arg(short = 'b', value_name = "ADDRESS")]
    pub bind_address: Option<String>,
    /// Ciphers of ssh
    #[arg(short = 'c', value_name = "CIPHERS")]
    pub ciphers: Option<String>,
    /// Compression of ssh
    #[arg(short = 'C')]
    pub ssh_compression: bool,
    /// Forward the connections to a local port, over SOCKS, to the targets they name (repeatable)
    #[arg(short = 'D', value_name = "[BIND:]PORT", action = clap::ArgAction::Append)]
    pub dynamic_forward: Vec<String>,
    /// Log file of ssh, which gets the -v output of ssj as well
    #[arg(short = 'E', value_name = "FILE", value_hint = ValueHint::FilePath)]
    pub ssh_log_file: Option<PathBuf>,
    /// Config file of ssh
    #[arg(short = 'F', value_name = "FILE", value_hint = ValueHint::FilePath)]
    pub config_file: Option<PathBuf>,
    /// Let remote hosts connect to the local forwarded ports
    #[arg(short = 'g')]
    pub gateway_ports: bool,
    /// PKCS#11 library of ssh
    #[arg(short = 'I', value_name = "LIBRARY", value_hint = ValueHint::FilePath)]
    pub pkcs11: Option<PathBuf>,
    /// Identity file (repeatable)
    #[arg(short = 'i', value_name = "FILE", value_hint = ValueHint::FilePath, action = clap::ArgAction::Append)]
    pub identity: Vec<PathBuf>,
    /// Jump hosts, separated by commas
    #[arg(short = 'J', value_name = "DESTINATION", value_hint = ValueHint::Hostname)]
    pub jump: Option<String>,
    /// Delegate GSSAPI credentials
    #[arg(short = 'K', overrides_with = "no_gssapi")]
    pub gssapi: bool,
    /// Do not delegate GSSAPI credentials
    #[arg(short = 'k', overrides_with = "gssapi")]
    pub no_gssapi: bool,
    /// Forward a local port or socket to a target that the host reaches (repeatable)
    #[arg(short = 'L', value_name = "[BIND:]PORT:HOST:HOSTPORT", action = clap::ArgAction::Append)]
    pub local_forward: Vec<String>,
    /// User on the host
    #[arg(short = 'l', value_name = "USER")]
    pub login: Option<String>,
    /// MACs of ssh
    #[arg(short = 'm', value_name = "MACS")]
    pub macs: Option<String>,
    /// Option in the format of the ssh config (repeatable)
    #[arg(short = 'o', value_name = "OPTION", action = clap::ArgAction::Append)]
    pub option: Vec<String>,
    /// Tag for Match tagged in the ssh config
    #[arg(short = 'P', value_name = "TAG")]
    pub tag: Option<String>,
    /// Port of the ssh server
    #[arg(short = 'p', value_name = "PORT")]
    pub port: Option<u16>,
    /// Forward a port or socket of the host to a target that your machine reaches (repeatable)
    #[arg(short = 'R', value_name = "[BIND:]PORT:HOST:HOSTPORT", action = clap::ArgAction::Append)]
    pub remote_forward: Vec<String>,
    /// Control socket of ssh
    #[arg(short = 'S', value_name = "PATH", value_hint = ValueHint::FilePath)]
    pub control_path: Option<String>,
    /// No X11 forwarding (there is none anyway)
    #[arg(short = 'x')]
    pub no_x11: bool,
    /// Log of ssh to syslog
    #[arg(short = 'y')]
    pub syslog: bool,
    /// Escape character: only none, since ssj has the detach key instead
    #[arg(short = 'e', value_name = "CHAR", value_parser = ["none"])]
    pub escape: Option<String>,
    /// Read nothing from stdin, which is /dev/null
    #[arg(short = 'n')]
    pub null_input: bool,
    /// Run no command: the session only carries the forwards
    #[arg(short = 'N')]
    pub no_command: bool,
    /// Go to the background once the session runs, after any password (implies -n)
    #[arg(short = 'f')]
    pub fork: bool,
    /// Run the subsystem that the command names, such as sftp
    #[arg(short = 's')]
    pub subsystem: bool,
    /// Be the master of the clients of the control socket (-S, ControlPath)
    #[arg(short = 'M', action = clap::ArgAction::Count)]
    pub master: u8,
    /// The process of `-f` that waits in the foreground for this one
    #[arg(long, hide = true, value_name = "PID")]
    pub foreground_pid: Option<u32>,
    /// Forward stdin and stdout to a host and port, or a socket, that the host reaches
    #[arg(short = 'W', value_name = "HOST:PORT")]
    pub stdio_forward: Vec<String>,
}

/// Container for the command line of `ssjs`.
#[derive(Parser, Debug)]
#[command(
    name = "ssjs",
    version,
    about = "The sessions of ssj on a host",
    long_about = None,
    disable_help_subcommand = true,
    arg_required_else_help = true
)]
pub struct SessionsCli {
    #[command(subcommand)]
    pub command: Option<CommandLine>,

    /// Print the cached session names for tab completion, of one host or of all
    #[arg(long, value_name = "HOST", num_args = 0..=1, default_missing_value = "", hide = true)]
    pub complete: Option<String>,

    /// With --complete: only the sessions that have a client
    #[arg(long, hide = true)]
    pub connected: bool,
}

/// The commands of `ssjs`.
#[derive(Subcommand, Debug)]
pub enum CommandLine {
    /// List the sessions of a host
    ///
    /// Each line has the id, the state, the age, the protocol, and the name of a session. A
    /// terminal gets a header.
    List {
        #[command(flatten)]
        ssh: Ssh,
        #[command(flatten)]
        server: Server,
        /// Print the sessions as JSON
        #[arg(long)]
        json: bool,
        /// Never prompt, give up after 2 seconds (for background refreshes)
        #[arg(long, hide = true)]
        batch: bool,
        #[command(flatten)]
        host: Host,
    },
    /// Join a running session
    ///
    /// ID is an id or a name. Without it the only session is joined, and with several a menu asks
    /// which one.
    Attach {
        #[command(flatten)]
        ssh: Ssh,
        #[command(flatten)]
        server: Server,
        #[command(flatten)]
        upload: Upload,
        #[command(flatten)]
        session: Session,
        #[command(flatten)]
        host: Host,
        /// The id or the name of a session
        #[arg(value_name = "ID", value_parser = selector)]
        id: Option<String>,
    },
    /// End sessions
    ///
    /// Each ID is an id or a name. Without an ID the only session is ended after a question, and
    /// with several sessions a menu asks which one. A name that is also the id of another session
    /// gets a menu as well.
    Kill {
        #[command(flatten)]
        ssh: Ssh,
        #[command(flatten)]
        server: Server,
        /// Do not ask before ending the only session of the host
        #[arg(short = 'f', long)]
        force: bool,
        #[command(flatten)]
        host: Host,
        /// The ids or the names of sessions
        #[arg(id = "id", value_name = "ID", value_parser = selector)]
        ids: Vec<String>,
    },
    /// Make the clients of sessions leave
    ///
    /// The sessions keep running. Each ID is an id or a name. Without an ID the only session that
    /// has a client is detached, and with several a menu asks which one.
    Detach {
        #[command(flatten)]
        ssh: Ssh,
        #[command(flatten)]
        server: Server,
        #[command(flatten)]
        host: Host,
        /// The ids or the names of sessions
        #[arg(id = "id", value_name = "ID", value_parser = selector)]
        ids: Vec<String>,
    },
    /// Put the server file on a host
    ///
    /// The file is downloaded from the release of this version, or given with --server-binary.
    Install {
        #[command(flatten)]
        ssh: Ssh,
        #[command(flatten)]
        upload: Upload,
        #[command(flatten)]
        host: Host,
    },
    /// Edit client.toml, or server.toml on a host
    ///
    /// The editor is $EDITOR. The text is checked before it is saved, server.toml by the server
    /// on the host.
    Edit {
        #[command(flatten)]
        ssh: Ssh,
        #[command(flatten)]
        server: Server,
        /// [user@]host[:port], or ssh://[user@]host[:port]
        #[arg(value_name = "DESTINATION", value_hint = ValueHint::Hostname)]
        destination: Option<String>,
    },
    /// Make ssh this program, or plain ssh again
    ///
    /// enable makes a link named ssh to ssj in DIR (default ~/.local/bin), which must come
    /// before the real ssh in PATH; ssj then runs the real one for its connections. disable
    /// removes the link. A file that is not a link to ssj is never touched.
    Dropin {
        /// Whether to make the link or to remove it
        #[arg(value_name = "ACTION")]
        action: DropinAction,
        /// The directory of the link
        #[arg(long, value_name = "DIR", value_hint = ValueHint::DirPath)]
        dir: Option<PathBuf>,
    },
}

/// What `ssjs dropin` does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum DropinAction {
    /// Make the link named ssh
    Enable,
    /// Remove the link
    Disable,
}

/// Container for the destination of a command.
#[derive(Args, Debug)]
pub struct Host {
    /// [user@]host[:port], or ssh://[user@]host[:port]
    #[arg(value_name = "DESTINATION", value_hint = ValueHint::Hostname)]
    pub destination: String,
}

/// Container for the options of `ssj` that reach a host. Its log file is `-E`, as for `ssh`.
#[derive(Args, Debug)]
pub struct SsjSsh {
    /// Print what is happening: -v for the steps, -vv for details, -vvv for every frame
    #[arg(short = 'v', long = "verbose", action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// Command that replaces ssh, split at whitespace
    #[arg(
        long,
        value_name = "COMMAND",
        allow_hyphen_values = true,
        value_parser = parse_ssh_command
    )]
    pub ssh_command: Option<Words>,
}

/// Container for the options of every command of `ssjs` that reaches a host.
#[derive(Args, Debug)]
pub struct Ssh {
    /// Print what is happening: -v for the steps, -vv for details, -vvv for every frame
    #[arg(short = 'v', long = "verbose", action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// Write the -v output to this file and not to the terminal
    #[arg(long, value_name = "FILE", value_hint = ValueHint::FilePath)]
    pub log_file: Option<PathBuf>,

    /// Command that replaces ssh, split at whitespace
    #[arg(
        long,
        value_name = "COMMAND",
        allow_hyphen_values = true,
        value_parser = parse_ssh_command
    )]
    pub ssh_command: Option<Words>,
}

/// Container for the options of the commands that run the server on the host.
#[derive(Args, Debug)]
pub struct Server {
    /// Path of the server file on the host
    #[arg(long, value_name = "PATH", value_hint = ValueHint::AnyPath)]
    pub server_path: Option<String>,

    /// Extra argument for ssj-server (repeatable)
    #[arg(long, value_name = "ARG", allow_hyphen_values = true)]
    pub server_arg: Vec<String>,
}

/// Container for where the server file comes from when it is installed.
#[derive(Args, Debug)]
pub struct Upload {
    /// Where the release files are, such as https://host/owner/ssj/releases/download/v0.2.1
    #[arg(long, value_name = "URL")]
    pub download_url: Option<String>,

    /// The server file to upload instead of the one from the release
    #[arg(long, value_name = "FILE", value_hint = ValueHint::FilePath)]
    pub server_binary: Option<PathBuf>,
}

/// Container for the options of a client in a session.
#[derive(Args, Debug)]
pub struct Session {
    /// Do not print the lines about connecting, disconnecting, and detaching
    #[arg(short = 'q', long)]
    pub quiet: bool,

    /// How to reach the server
    #[arg(long, value_name = "WAY")]
    pub transport: Option<Transport>,

    /// Whether UDP goes to the first jump host, which passes it on over ssh (default: none)
    #[arg(long, value_name = "WAY")]
    pub relay: Option<Relay>,

    /// Show typed characters before the server echoes them
    #[arg(long, value_name = "WHEN")]
    pub local_echo: Option<LocalEcho>,

    /// How fast to send (default: auto)
    #[arg(long, value_name = "WAY")]
    pub congestion: Option<Congestion>,

    /// Compress input and output while the link is the limit
    #[arg(long, value_name = "WHEN")]
    pub compress: Option<Compress>,

    /// UDP ports the server may use, such as 60000-61000, or 0 for any
    #[arg(long, value_name = "RANGE")]
    pub port_range: Option<String>,

    /// Install the server on the host without asking
    #[arg(long, overrides_with = "no_install")]
    pub install: bool,

    /// Never install the server
    #[arg(long, overrides_with = "install")]
    pub no_install: bool,

    /// Host name or address for UDP when it differs from the destination
    #[arg(long, value_name = "HOST", value_hint = ValueHint::Hostname)]
    pub udp_host: Option<String>,

    /// A key that detaches anywhere, such as ctrl-] (default: ctrl-\\)
    #[arg(long, value_name = "KEY", value_parser = parse_detach_key)]
    pub detach_key: Option<Key>,
}

/// Container for the options of a new session.
#[derive(Args, Debug)]
pub struct Connection {
    /// Give a command a terminal on the host; twice also when the input is not a terminal
    #[arg(short = 't', action = clap::ArgAction::Count, overrides_with = "no_tty")]
    pub tty: u8,

    /// Give the session no terminal: every byte passes unchanged
    #[arg(short = 'T', overrides_with = "tty")]
    pub no_tty: bool,

    /// Join the session of this name, or start it
    #[arg(long, value_name = "NAME", value_parser = parse_name)]
    pub name: Option<SessionName>,

    /// Join the only session without a client
    #[arg(long, overrides_with = "no_auto_attach")]
    pub auto_attach: bool,

    /// Always start a new session (the default)
    #[arg(long, overrides_with = "auto_attach")]
    pub no_auto_attach: bool,

    /// Let programs on the host use your ssh agent, as ForwardAgent of ssh
    #[arg(short = 'A', overrides_with = "no_forward_agent")]
    pub forward_agent: bool,

    /// Do not forward the agent, whatever ForwardAgent of ssh says
    #[arg(short = 'a', overrides_with = "forward_agent")]
    pub no_forward_agent: bool,

    /// How long a session lives without a client
    #[arg(long, value_name = "TIME")]
    pub detached_timeout: Option<String>,
}

fn selector(text: &str) -> Result<String, &'static str> {
    if ssj_proto::is_selector(text) {
        Ok(text.to_owned())
    } else {
        Err("not a valid session id or name")
    }
}

fn parse_name(text: &str) -> Result<SessionName, &'static str> {
    SessionName::parse(text).ok_or("1 to 32 characters of letters, digits, '.', '_', '-'")
}

/// Splits the command at whitespace.
pub fn parse_ssh_command(text: &str) -> Result<Words, &'static str> {
    let words: Words = text.split_whitespace().map(str::to_owned).collect();
    if words.is_empty() {
        Err("is empty")
    } else {
        Ok(words)
    }
}
