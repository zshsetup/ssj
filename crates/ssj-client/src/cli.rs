//! Command line of `ssj`.

use std::path::PathBuf;

use clap::FromArgMatches;
use ssj_proto::{PROTOCOL, SessionName};

use crate::config::AutoInstall;
use crate::options::{
    Cli, CommandLine, Connection, Server, Session, SessionsCli, Ssh, SshOptions, SsjSsh, Upload,
};

/// Where the server file is, as seen on the remote host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerPath {
    /// `~/.local/share/ssj/bin/ssj-server-p<N>` following `XDG_DATA_HOME`, expanded remotely.
    Default,
    /// Taken literally and quoted for the remote shell.
    Custom(String),
}

/// How the client reaches the server.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum Transport {
    /// UDP first, then the `ssh` channel itself.
    #[default]
    Auto,
    Udp,
    Stdio,
}

/// Whether UDP goes to the first jump host and from there over `ssh`, for a destination behind one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum Relay {
    /// Everything goes over the `ssh` channel through the jump host.
    #[default]
    None,
    /// A relay on the first jump host if it has the server, else as `none`, without asking.
    Auto,
    /// A relay on the first jump host; if it lacks the server, ask to install it (see
    /// `auto_install`), and use the `ssh` channel if that is declined.
    First,
}

/// Whether typed characters are shown before the server has echoed them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum LocalEcho {
    /// Typed characters appear when the server echoes them.
    #[default]
    Off,
    /// Typed characters appear at once, faint, until the server echoes them.
    Auto,
}

/// What the client is asked to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Start a new session.
    Connect,
    /// Join a running session as a new client.
    Attach(Option<String>),
    /// Print the sessions on the host.
    List,
    /// Put the server on the host.
    Install,
    /// End a session on the host.
    /// The ids or names to end; none means the only session, or a choice from a menu.
    Kill(Vec<String>),
    /// Make the client of a session on the host leave; the session keeps running.
    /// The ids or names to detach; none means the only session, or a choice from a menu.
    Detach(Vec<String>),
    /// Edit `server.toml` on the host.
    Edit,
    /// Make `ssh` a link to this program, or remove the link.
    Dropin { enable: bool, dir: Option<PathBuf> },
    /// Run the real `ssh` with these words.
    Ssh(Vec<String>),
    /// Print the cached session names of a host, or of all hosts, for tab completion.
    Complete {
        host: Option<String>,
        /// Only the sessions that have a client.
        connected: bool,
    },
}

/// Container for the parsed command line of `ssj`.
#[derive(Clone, Debug)]
pub struct Args {
    pub command: Command,
    /// `[user@]host` for `ssh`: the destination without the port and without brackets.
    pub destination: String,
    /// Port of the `ssh` server, when the destination names one.
    pub ssh_port: Option<u16>,
    /// Name of the session: it is joined if it runs and started otherwise.
    pub name: Option<SessionName>,
    /// Command that replaces `ssh`, split at whitespace.
    pub ssh_command: Vec<String>,
    /// `ssh` options of the command line for every `ssh` to the destination.
    pub ssh_options: Vec<String>,
    /// Options that `ssh -J` passes to a jump host: `-F`, `-4`, and `-6`.
    pub jump_options: Vec<String>,
    /// Options for `ssh -G` only, such as the forwards.
    pub forward_options: Vec<String>,
    /// Words without the long options of `ssj`, for the real `ssh`.
    pub ssh_words: Vec<String>,
    pub server_path: ServerPath,
    /// Extra arguments for `ssj-server`.
    pub server_args: Vec<String>,
    /// A command to run in the session instead of the shell, as `ssh host command` does.
    pub remote_command: Option<String>,
    /// Whether the session runs on pipes, without a terminal.
    pub raw: bool,
    /// Whether the session runs no command (`-N`).
    pub no_command: bool,
    /// Whether `ssj` goes to the background once the session runs (`-f`).
    pub fork: bool,
    /// Whether the command names a subsystem (`-s`).
    pub subsystem: bool,
    /// Whether `ssj` is a master of the control socket (`-M`).
    pub master: bool,
    /// Foreground process of `-f`, in the background process.
    pub foreground_pid: Option<u32>,
    /// Target of stdin and stdout (`-W`).
    pub stdio_forward: Option<ssj_proto::stream::Target>,
    /// Number of `-t` options.
    pub tty: u8,
    /// Whether `-T` is given.
    pub no_tty: bool,
    /// Whether stdin is `/dev/null` (`-n`).
    pub null_input: bool,
    /// Host name or address for the UDP connection when it differs from the destination.
    pub udp_host: Option<String>,
    /// Overrides `SSJ_AUTO_INSTALL`.
    pub auto_install: Option<AutoInstall>,
    /// Where the release files are; the default comes from the repository of the package.
    pub download_url: Option<String>,
    /// The server file to upload instead of the one from the release.
    pub server_binary: Option<PathBuf>,
    /// A control byte that detaches wherever it is typed; `None` turns it off.
    pub detach_key: Option<u8>,
    pub transport: Transport,
    pub relay: Relay,
    /// Join the only session without a client instead of starting another one.
    pub auto_attach: bool,
    pub local_echo: LocalEcho,
    /// `None` leaves it to the files and the default.
    pub congestion: Option<ssj_net::Congestion>,
    /// `list` prints JSON.
    pub json: bool,
    /// How much to tell (`-v` counted), 0 to 3.
    pub verbose: u8,
    /// No lines about connecting, disconnecting, and detaching (`-q`).
    pub quiet: bool,
    /// `kill` does not ask before it ends the only session of the host (`-f`).
    pub force: bool,
    /// Where the output of `-v` goes instead of the terminal.
    pub log_file: Option<PathBuf>,
    /// Never prompt and give up early: for refreshes that nobody waits for.
    pub batch: bool,
    /// Settings that the command line set, which the `SSJ_*` variables do not replace.
    pub explicit: Explicit,
}

/// Container for the flags that mark settings of the command line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Explicit {
    pub ssh_command: bool,
    pub detach_key: bool,
    pub transport: bool,
    pub relay: bool,
    pub auto_attach: bool,
    pub local_echo: bool,
}

impl Args {
    /// The arguments before the command line fills them in.
    fn blank() -> Self {
        Self {
            command: Command::Connect,
            destination: String::new(),
            ssh_port: None,
            name: None,
            ssh_command: vec!["ssh".to_owned()],
            ssh_options: Vec::new(),
            jump_options: Vec::new(),
            forward_options: Vec::new(),
            ssh_words: Vec::new(),
            server_path: ServerPath::Default,
            server_args: Vec::new(),
            remote_command: None,
            raw: false,
            no_command: false,
            stdio_forward: None,
            fork: false,
            foreground_pid: None,
            subsystem: false,
            master: false,
            tty: 0,
            no_tty: false,
            null_input: false,
            udp_host: None,
            auto_install: None,
            download_url: None,
            server_binary: None,
            detach_key: Some(DEFAULT_DETACH_KEY),
            transport: Transport::Auto,
            relay: Relay::Auto,
            auto_attach: false,
            local_echo: LocalEcho::Off,
            congestion: None,
            json: false,
            verbose: 0,
            quiet: false,
            force: false,
            log_file: None,
            batch: false,
            explicit: Explicit::default(),
        }
    }

    /// Fills in the settings that the command line left open.
    pub fn apply_config(&mut self, config: &crate::config::Config) {
        if !self.explicit.ssh_command {
            self.ssh_command = config.ssh_command.clone();
        }
        if !self.explicit.detach_key {
            self.detach_key = config.detach_key;
        }
        if !self.explicit.auto_attach {
            self.auto_attach = config.auto_attach;
        }
        if self.congestion.is_none() {
            self.congestion = config.congestion;
        }
        if !self.explicit.local_echo {
            self.local_echo = config.local_echo;
        }
        if !self.explicit.transport {
            self.transport = config.transport;
        }
        if !self.explicit.relay {
            self.relay = config.relay;
        }
        if self.auto_install.is_none() {
            self.auto_install = Some(config.auto_install);
        }
    }

    /// The options that tell `ssh` the port, to go before the destination.
    pub fn ssh_port_args(&self) -> Vec<String> {
        self.ssh_port
            .map_or_else(Vec::new, |port| vec!["-p".to_owned(), port.to_string()])
    }

    /// Host part of the destination, without the user.
    pub fn host(&self) -> &str {
        self.destination
            .rsplit_once('@')
            .map_or(&self.destination, |(_, host)| host)
    }
}

/// The detach key when none is chosen: `ctrl-\\`.
pub const DEFAULT_DETACH_KEY: u8 = 0x1c;

/// A control key as `ctrl-]` or `^]` (letters in either case, and `[ \ ] ^ _`), or `none`. Enter,
/// Tab, and Escape are refused, since they are part of every line and every key sequence.
pub fn parse_detach_key(text: &str) -> Result<Option<u8>, String> {
    if text == "none" {
        return Ok(None);
    }
    let key = text.strip_prefix('^').or_else(|| {
        text.get(..5)
            .filter(|p| p.eq_ignore_ascii_case("ctrl-"))
            .map(|_| &text[5..])
    });
    let error = || "expected ctrl-A to ctrl-Z, ctrl-\\, ctrl-], ctrl-^, ctrl-_, or none".to_owned();
    let [byte] = key.ok_or_else(error)?.as_bytes() else {
        return Err(error());
    };
    let byte = match byte.to_ascii_uppercase() {
        letter @ b'A'..=b'Z' => letter - b'@',
        symbol @ (b'\\' | b']' | b'^' | b'_') => symbol - b'@',
        _ => return Err(error()),
    };
    if matches!(byte, 0x09 | 0x0a | 0x0d) {
        return Err("Tab and Enter cannot detach".to_owned());
    }
    Ok(Some(byte))
}

/// Options for which the real `ssh` runs: the letter, the purpose, and whether it takes a value.
pub const PASSED_ON: [(char, &str, bool); 7] = [
    ('Q', "what this ssh supports", true),
    ('G', "the configuration of a host", false),
    ('w', "tunnel devices", true),
    ('X', "X11 forwarding", false),
    ('Y', "X11 forwarding", false),
    ('O', "connection sharing", true),
    ('Z', "listing the keys", false),
];

/// Returns the message of a `clap` error, or exits for help and version.
fn clap_error(error: clap::Error) -> String {
    if error.use_stderr() {
        error.render().to_string().trim_end().to_owned()
    } else {
        error.exit()
    }
}

/// Container for the words of `ssj`, split as `ssh` splits them.
struct Line {
    /// Options as `-xVALUE` and `--long=VALUE`.
    options: Vec<String>,
    destination: Option<String>,
    /// Words of the remote command.
    command: Vec<String>,
    /// Whether an option of [`PASSED_ON`] is given.
    passed_on: bool,
    /// Words without the long options of `ssj`, for the real `ssh`.
    ssh_words: Vec<String>,
}

/// Splits the words into options, destination, and command, as `ssh` does.
///
/// Options may follow the destination up to the first other word or `--`. They return joined with
/// their values, so a value with a leading dash stays a value.
fn split_line(command: &clap::Command, words: &[String]) -> Result<Line, String> {
    let mut line = Line {
        options: Vec::new(),
        destination: None,
        command: Vec::new(),
        passed_on: false,
        ssh_words: Vec::new(),
    };
    let mut i = 0;
    while i < words.len() {
        let word = &words[i];
        i += 1;
        if word == "--" {
            line.ssh_words.extend_from_slice(&words[i - 1..]);
            if line.destination.is_none() {
                line.destination = words.get(i).cloned();
                i += 1;
            }
            line.command = words.get(i..).unwrap_or_default().to_vec();
            break;
        }
        if !word.starts_with('-') || word == "-" {
            if line.destination.is_some() {
                line.ssh_words.extend_from_slice(&words[i - 1..]);
                line.command = words[i - 1..].to_vec();
                break;
            }
            line.ssh_words.push(word.clone());
            line.destination = Some(word.clone());
            continue;
        }
        if let Some(long) = word.strip_prefix("--") {
            let name = long.split('=').next().unwrap_or_default();
            let takes_value = command
                .get_arguments()
                .find(|arg| arg.get_long() == Some(name))
                .is_some_and(|arg| arg.get_action().takes_values());
            match words.get(i) {
                Some(value) if takes_value && !long.contains('=') => {
                    line.options.push(format!("--{name}={value}"));
                    i += 1;
                }
                _ => line.options.push(word.clone()),
            }
            continue;
        }
        let first = i - 1;
        let cluster: Vec<char> = word[1..].chars().collect();
        for (at, letter) in cluster.iter().enumerate() {
            let passed = PASSED_ON.iter().find(|(c, _, _)| c == letter);
            line.passed_on |= passed.is_some();
            let takes_value = match passed {
                Some((_, _, takes_value)) => *takes_value,
                None => command
                    .get_arguments()
                    .find(|arg| arg.get_short() == Some(*letter))
                    .is_some_and(|arg| arg.get_action().takes_values()),
            };
            if !takes_value {
                line.options.push(format!("-{letter}"));
                continue;
            }
            let rest: String = cluster[at + 1..].iter().collect();
            let value = if rest.is_empty() {
                let value = words
                    .get(i)
                    .cloned()
                    .ok_or_else(|| format!("-{letter} needs a value"))?;
                i += 1;
                value
            } else {
                rest
            };
            line.options.push(format!("-{letter}{value}"));
            break;
        }
        line.ssh_words.extend_from_slice(&words[first..i]);
    }
    Ok(line)
}

/// Parses the arguments of `ssj` with the grammar of `ssh`.
pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let words: Vec<String> = args.into_iter().collect();
    let command = crate::options::command();
    let Line {
        options,
        destination,
        command: remote,
        passed_on,
        ssh_words,
    } = split_line(&command, &words)?;
    if passed_on {
        // the real `ssh` runs, with only `--ssh-command` of the `ssj` options.
        let mut args = Args::blank();
        if let Some(value) = options
            .iter()
            .find_map(|o| o.strip_prefix("--ssh-command="))
        {
            args.ssh_command = crate::options::parse_ssh_command(value)?;
        }
        args.command = Command::Ssh(ssh_words);
        return Ok(args);
    }
    let line_for_ssh = ssh_words;
    let mut line = vec!["ssj".to_owned()];
    line.extend(options);
    if let Some(destination) = destination {
        line.push("--".to_owned());
        line.push(destination);
    }
    let cli = command
        .try_get_matches_from(line)
        .and_then(|matches| Cli::from_arg_matches(&matches))
        .map_err(clap_error)?;
    let mut args = Args::blank();
    args.ssh_words = line_for_ssh;
    if !remote.is_empty() {
        let command = remote.join(" ");
        if command.trim().is_empty() {
            return Err("the command is empty".to_owned());
        }
        if cli.connection.name.is_some() || cli.connection.auto_attach {
            return Err(
                "a command cannot be combined with --name or --auto-attach, since a session that \
                 runs already would not run it"
                    .to_owned(),
            );
        }
        args.remote_command = Some(command);
    }
    cli.ssh.apply(&mut args);
    cli.server.apply(&mut args);
    cli.upload.apply(&mut args);
    cli.session.apply(&mut args);
    cli.connection.apply(&mut args)?;
    let parsed = ssj_proto::destination::parse(&cli.destination)
        .map_err(|e| format!("invalid destination {:?}: {e}", cli.destination))?;
    (args.destination, args.ssh_port) = (parsed.target(), parsed.port);
    cli.ssh_options.apply(&mut args)?;
    if args.no_command && (args.name.is_some() || args.auto_attach) {
        return Err(
            "-N and -W cannot be combined with --name or --auto-attach, since a session without \
             a terminal cannot be joined"
                .to_owned(),
        );
    }
    Ok(args)
}

/// Whether `name` is a name of `ssjs`.
pub fn is_sessions_name(name: &str) -> bool {
    matches!(name, "ssjs" | "ssj-sessions")
}

/// Parses the arguments of `ssjs`.
pub fn parse_sessions(args: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let words = std::iter::once("ssjs".to_owned()).chain(args);
    let cli = crate::options::sessions_command()
        .try_get_matches_from(words)
        .and_then(|matches| SessionsCli::from_arg_matches(&matches))
        .map_err(clap_error)?;
    let mut args = Args::blank();
    let Some(line) = cli.command else {
        args.command = Command::Complete {
            host: cli.complete.filter(|host| !host.is_empty()),
            connected: cli.connected,
        };
        return Ok(args);
    };
    let destination = match line {
        CommandLine::List {
            ssh,
            server,
            json,
            batch,
            host,
        } => {
            ssh.apply(&mut args);
            server.apply(&mut args);
            (args.command, args.json, args.batch) = (Command::List, json, batch);
            Some(host.destination)
        }
        CommandLine::Attach {
            ssh,
            server,
            upload,
            session,
            host,
            id,
        } => {
            ssh.apply(&mut args);
            server.apply(&mut args);
            upload.apply(&mut args);
            session.apply(&mut args);
            args.command = Command::Attach(id);
            Some(host.destination)
        }
        CommandLine::Kill {
            ssh,
            server,
            force,
            host,
            ids,
        } => {
            ssh.apply(&mut args);
            server.apply(&mut args);
            (args.command, args.force) = (Command::Kill(ids), force);
            Some(host.destination)
        }
        CommandLine::Detach {
            ssh,
            server,
            host,
            ids,
        } => {
            ssh.apply(&mut args);
            server.apply(&mut args);
            args.command = Command::Detach(ids);
            Some(host.destination)
        }
        CommandLine::Install { ssh, upload, host } => {
            ssh.apply(&mut args);
            upload.apply(&mut args);
            args.command = Command::Install;
            Some(host.destination)
        }
        CommandLine::Edit { ssh, server, host } => {
            ssh.apply(&mut args);
            server.apply(&mut args);
            args.command = Command::Edit;
            Some(host.destination)
        }
        CommandLine::Dropin { action, dir } => {
            let enable = action == crate::options::DropinAction::Enable;
            args.command = Command::Dropin { enable, dir };
            None
        }
    };
    if let Some(destination) = destination {
        let parsed = ssj_proto::destination::parse(&destination)
            .map_err(|e| format!("invalid destination {destination:?}: {e}"))?;
        (args.destination, args.ssh_port) = (parsed.target(), parsed.port);
    }
    Ok(args)
}

/// Appends `flag` and `value` to `words`.
fn pair(words: &mut Vec<String>, flag: &str, value: String) {
    words.extend([flag.to_owned(), value]);
}

/// Returns `path` as a word.
fn word(path: &std::path::Path) -> String {
    path.to_string_lossy().into_owned()
}

impl SshOptions {
    /// Applies the `ssh` options to `args`.
    fn apply(self, args: &mut Args) -> Result<(), String> {
        if let Some(user) = &self.login {
            args.destination = format!("{user}@{}", args.host());
        }
        // `-p` wins over the port of an `ssh://` destination.
        if let Some(port) = self.port {
            args.ssh_port = Some(port);
        }
        (args.ssh_options, args.jump_options) = self.ssh_words();
        args.forward_options.extend(self.forward_words());
        // `-E` gets the `-v` output of `ssj` too.
        args.log_file = self.ssh_log_file;
        // `-f` implies `-n`, as with `ssh`.
        args.null_input = self.null_input || self.fork;
        args.no_command = self.no_command;
        (args.fork, args.foreground_pid) = (self.fork, self.foreground_pid);
        args.subsystem = self.subsystem;
        args.master = self.master > 0;
        if self.stdio_forward.len() > 1 {
            return Err("stdio forward already specified".to_owned());
        }
        if let Some(spec) = self.stdio_forward.into_iter().next() {
            let target = crate::forward::parse_stdio_target(&spec)
                .ok_or_else(|| format!("Bad stdio forwarding specification '{spec}'"))?;
            // `-W` implies `-N`, and `ssh -G` applies its forward settings.
            args.forward_options.extend(["-W".to_owned(), spec]);
            (args.stdio_forward, args.no_command) = (Some(target), true);
        }
        Ok(())
    }

    /// Returns the words for every `ssh` to the destination, and those for a jump host.
    fn ssh_words(&self) -> (Vec<String>, Vec<String>) {
        let mut words = Vec::new();
        let mut jump = Vec::new();
        if let Some(file) = &self.config_file {
            pair(&mut words, "-F", word(file));
            pair(&mut jump, "-F", word(file));
        }
        for (set, flag) in [(self.ipv4, "-4"), (self.ipv6, "-6")] {
            if set {
                words.push(flag.to_owned());
                jump.push(flag.to_owned());
            }
        }
        for (set, flag) in [
            (self.ssh_compression, "-C"),
            (self.gssapi, "-K"),
            (self.no_gssapi, "-k"),
            (self.no_x11, "-x"),
            (self.syslog, "-y"),
        ] {
            if set {
                words.push(flag.to_owned());
            }
        }
        for (value, flag) in [
            (self.bind_interface.clone(), "-B"),
            (self.bind_address.clone(), "-b"),
            (self.ciphers.clone(), "-c"),
            (self.jump.clone(), "-J"),
            (self.macs.clone(), "-m"),
            (self.tag.clone(), "-P"),
            (self.control_path.clone(), "-S"),
            (self.ssh_log_file.as_deref().map(word), "-E"),
            (self.pkcs11.as_deref().map(word), "-I"),
        ] {
            if let Some(value) = value {
                pair(&mut words, flag, value);
            }
        }
        for file in &self.identity {
            pair(&mut words, "-i", word(file));
        }
        for option in &self.option {
            pair(&mut words, "-o", option.clone());
        }
        (words, jump)
    }

    /// Returns the forward options, which `ssh -G` merges with those of the config.
    fn forward_words(&self) -> Vec<String> {
        let mut words = Vec::new();
        if self.gateway_ports {
            words.push("-g".to_owned());
        }
        for (forwards, flag) in [
            (&self.local_forward, "-L"),
            (&self.dynamic_forward, "-D"),
            (&self.remote_forward, "-R"),
        ] {
            for forward in forwards {
                pair(&mut words, flag, forward.clone());
            }
        }
        words
    }
}

impl SsjSsh {
    fn apply(self, args: &mut Args) {
        args.verbose = self.verbose.min(3);
        if let Some(command) = self.ssh_command {
            (args.ssh_command, args.explicit.ssh_command) = (command, true);
        }
    }
}

impl Ssh {
    fn apply(self, args: &mut Args) {
        args.verbose = self.verbose.min(3);
        args.log_file = self.log_file;
        if let Some(command) = self.ssh_command {
            (args.ssh_command, args.explicit.ssh_command) = (command, true);
        }
    }
}

impl Server {
    fn apply(self, args: &mut Args) {
        if let Some(path) = self.server_path {
            args.server_path = ServerPath::Custom(path);
        }
        args.server_args.extend(self.server_arg);
    }
}

impl Upload {
    fn apply(self, args: &mut Args) {
        args.download_url = self.download_url;
        args.server_binary = self.server_binary;
    }
}

impl Session {
    fn apply(self, args: &mut Args) {
        args.quiet = self.quiet;
        if let Some(transport) = self.transport {
            (args.transport, args.explicit.transport) = (transport, true);
        }
        if let Some(relay) = self.relay {
            (args.relay, args.explicit.relay) = (relay, true);
        }
        if let Some(echo) = self.local_echo {
            (args.local_echo, args.explicit.local_echo) = (echo, true);
        }
        args.congestion = self.congestion;
        if let Some(range) = self.port_range {
            args.server_args.extend(["--port-range".to_owned(), range]);
        }
        args.auto_install = match (self.install, self.no_install) {
            (true, _) => Some(AutoInstall::Always),
            (_, true) => Some(AutoInstall::Never),
            _ => None,
        };
        args.udp_host = self.udp_host;
        if let Some(key) = self.detach_key {
            (args.detach_key, args.explicit.detach_key) = (key, true);
        }
    }
}

impl Connection {
    fn apply(self, args: &mut Args) -> Result<(), String> {
        args.name = self.name;
        (args.tty, args.no_tty) = (self.tty, self.no_tty);
        if self.auto_attach || self.no_auto_attach {
            (args.auto_attach, args.explicit.auto_attach) = (self.auto_attach, true);
        }
        // `ssh -G` merges `-A` and `-a` with `ForwardAgent`.
        if self.forward_agent {
            args.forward_options.push("-A".to_owned());
        }
        if self.no_forward_agent {
            args.forward_options.push("-a".to_owned());
        }
        if let Some(timeout) = self.detached_timeout {
            args.server_args
                .extend(["--detached-timeout".to_owned(), timeout]);
        }
        Ok(())
    }
}

/// Name of the server file for this protocol version.
pub fn default_server_file() -> String {
    format!("ssj-server-p{PROTOCOL}")
}
