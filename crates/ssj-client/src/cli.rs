//! Command line of `ssj`.

use std::path::PathBuf;

use clap::FromArgMatches;
use ssj_net::Compress;
use ssj_proto::{EnvFilter, PROTOCOL, SessionName};

use crate::config::AutoInstall;
use crate::options::{
    Cli, CommandLine, Connection, Server, Session, SessionsCli, Ssh, SshOptions, Upload,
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
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    /// UDP first, then the `ssh` channel itself.
    #[default]
    Auto,
    Udp,
    Stdio,
}

/// Whether UDP goes to the first jump host and from there over `ssh`, for a destination behind one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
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
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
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
    /// Edit `client.toml` here, or `server.toml` on the host if there is a destination.
    Edit,
    /// Make `ssh` a link to this program, or remove the link.
    Dropin { enable: bool, dir: Option<PathBuf> },
    /// Run the real `ssh` with these words, for an option that it handles (`-Q`, `-G`, `-s`).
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
    /// Options of `ssh` from the command line (`-i`, `-o`, `-J`, ...), for every `ssh` to the
    /// destination.
    pub ssh_options: Vec<String>,
    /// The ones of `ssh_options` that `ssh -J` passes on to a jump host: `-F`, `-4`, and `-6`.
    pub jump_options: Vec<String>,
    /// The forwards of the command line (`-L`, `-R`, `-D`, and `-g`), which only `ssh -G` gets:
    /// the `ssh` that logs in makes none (see [`crate::tunnel::NO_FORWARDS`]).
    pub forward_options: Vec<String>,
    /// The words of the line without the long options of `ssj`: what the real `ssh` gets when a
    /// setting of the ssh config is not in `ssj` yet.
    pub ssh_words: Vec<String>,
    pub server_path: ServerPath,
    /// Extra arguments for `ssj-server`.
    pub server_args: Vec<String>,
    /// A command to run in the session instead of the shell, as `ssh host command` does.
    pub remote_command: Option<String>,
    /// The session runs without a terminal: its input, output, and errors are pipes, as with
    /// `ssh host command` and no `-t`.
    pub raw: bool,
    /// `-N`: the session runs no command and only carries the forwards. It has no terminal and
    /// reads nothing from stdin.
    pub no_command: bool,
    /// `-f`: `ssj` goes to the background once the session runs (see [`crate::background`]).
    pub fork: bool,
    /// `-s`: the command names a subsystem, which the server runs as sshd would.
    pub subsystem: bool,
    /// `--master`: `ssj` is the master of the clients of the control socket (see
    /// [`crate::master`]). `-M` runs the real `ssh` for now.
    pub master: bool,
    /// The process of `-f` that waits in the foreground, when this is the one that goes to the
    /// background.
    pub foreground_pid: Option<u32>,
    /// `-W`: the target that stdin and stdout are forwarded to, in a session of `no_command`.
    pub stdio_forward: Option<ssj_proto::stream::Target>,
    /// How often `-t` was given: once for a terminal on the host with a command, twice also when
    /// the input is not a terminal.
    pub tty: u8,
    /// No terminal on the host (`-T`).
    pub no_tty: bool,
    /// The input is `/dev/null` (`-n`).
    pub null_input: bool,
    /// Host name or address for the UDP connection when it differs from the destination.
    pub udp_host: Option<String>,
    /// The patterns of the config file. They come on top of the `SendEnv` of `ssh`.
    pub send_env: EnvFilter,
    /// The patterns of `--send-env`, on top of the others.
    pub send_env_add: Vec<String>,
    /// Overrides the setting of the config file.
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
    /// Programs on the host may use the ssh agent of this machine.
    pub forward_agent: bool,
    pub local_echo: LocalEcho,
    /// Compression of input and output; `None` leaves it to the files.
    pub compress: Option<Compress>,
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
    /// Which of `ssh_command` and `detach_key` (and the others below) the command line set, since the
    /// config file only fills in the rest.
    pub explicit: Explicit,
}

/// Marks the options that the command line set, so that the config file does not replace them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Explicit {
    pub ssh_command: bool,
    pub detach_key: bool,
    pub transport: bool,
    pub relay: bool,
    pub auto_attach: bool,
    pub forward_agent: bool,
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
            send_env: EnvFilter::none(),
            send_env_add: Vec::new(),
            auto_install: None,
            download_url: None,
            server_binary: None,
            detach_key: Some(DEFAULT_DETACH_KEY),
            transport: Transport::Auto,
            relay: Relay::Auto,
            auto_attach: false,
            forward_agent: false,
            local_echo: LocalEcho::Off,
            compress: None,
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

    /// Fills in what the command line left open from the config file.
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
        if !self.explicit.forward_agent {
            self.forward_agent = config.forward_agent;
        }
        if self.congestion.is_none() {
            self.congestion = config.congestion;
        }
        if self.compress.is_none() {
            self.compress = config.compress;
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
        self.send_env = config.send_env.clone();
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

/// Options of `ssh` for which the real `ssh` runs in place of `ssj`: the letter, what it is for,
/// and whether it takes a value. The queries `-Q` and `-G` make no connection, sshd chooses the
/// subsystem of `-s` on the host, and the rest are not in `ssj` yet.
pub const PASSED_ON: [(char, &str, bool); 8] = [
    ('Q', "what this ssh supports", true),
    ('G', "the configuration of a host", false),
    ('w', "tunnel devices", true),
    ('X', "X11 forwarding", false),
    ('Y', "X11 forwarding", false),
    ('M', "connection sharing", false),
    ('O', "connection sharing", true),
    ('Z', "listing the keys", false),
];

/// Turns a `clap` error into the message, or ends the program for help and version.
fn clap_error(error: clap::Error) -> String {
    if error.use_stderr() {
        error.render().to_string().trim_end().to_owned()
    } else {
        // help and version go to the output and end the program.
        error.exit()
    }
}

/// The words of `ssj`, split as `ssh` splits them.
struct Line {
    /// The options, as `-xVALUE` and `--long=VALUE`.
    options: Vec<String>,
    destination: Option<String>,
    /// The words of the command on the host.
    command: Vec<String>,
    /// Whether an option of [`PASSED_ON`] makes the line one for the real `ssh`.
    passed_on: bool,
    /// The words without the long options of `ssj`, which `ssh` does not know: what goes to the
    /// real `ssh`.
    ssh_words: Vec<String>,
}

/// Splits the words of `ssj` into the options, the destination, and the command, as `ssh` does:
/// options may stand before and after the destination, and the command begins at the first word
/// after the destination that is no option, or after a `--`. The options come back in the forms
/// `-xVALUE` and `--long=VALUE`, so that a value that starts with a dash stays a value.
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

/// Parses the arguments of `ssj`, which follow the grammar of `ssh`: options, the destination,
/// and the words of a command to run instead of the shell.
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
        // the real `ssh` runs; of the options of `ssj` only the `ssh` command counts.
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

/// Whether the program runs under a name of `ssjs`.
pub fn is_sessions_name(name: &str) -> bool {
    matches!(name, "ssjs" | "ssj-sessions")
}

/// Parses the arguments of `ssjs`: a command for the sessions of a host.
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
        CommandLine::Edit {
            ssh,
            server,
            destination,
        } => {
            ssh.apply(&mut args);
            server.apply(&mut args);
            args.command = Command::Edit;
            destination
        }
        CommandLine::Dropin { action, dir } => {
            let enable = action == crate::options::DropinAction::Enable;
            args.command = Command::Dropin { enable, dir };
            None
        }
    };
    // `ssjs edit` alone is the editor for the local file.
    if let Some(destination) = destination {
        let parsed = ssj_proto::destination::parse(&destination)
            .map_err(|e| format!("invalid destination {destination:?}: {e}"))?;
        (args.destination, args.ssh_port) = (parsed.target(), parsed.port);
    }
    Ok(args)
}

impl SshOptions {
    /// Puts the options for `ssh` into `args`: `-l` and `-p` into the destination, the others as
    /// words.
    fn apply(self, args: &mut Args) -> Result<(), String> {
        if let Some(user) = self.login {
            args.destination = format!("{user}@{}", args.host());
        }
        // as with `ssh`, `-p` wins over the port of an `ssh://` destination.
        if let Some(port) = self.port {
            args.ssh_port = Some(port);
        }
        let mut words = Vec::new();
        let mut jump = Vec::new();
        let pair = |words: &mut Vec<String>, flag: &str, value: String| {
            words.extend([flag.to_owned(), value]);
        };
        if let Some(file) = self.config_file {
            let file = file.to_string_lossy().into_owned();
            pair(&mut words, "-F", file.clone());
            pair(&mut jump, "-F", file);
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
            (self.bind_interface, "-B"),
            (self.bind_address, "-b"),
            (self.ciphers, "-c"),
            (self.jump, "-J"),
            (self.macs, "-m"),
            (self.tag, "-P"),
            (self.control_path, "-S"),
            (
                self.ssh_log_file.map(|p| p.to_string_lossy().into_owned()),
                "-E",
            ),
            (self.pkcs11.map(|p| p.to_string_lossy().into_owned()), "-I"),
        ] {
            if let Some(value) = value {
                pair(&mut words, flag, value);
            }
        }
        for file in self.identity {
            pair(&mut words, "-i", file.to_string_lossy().into_owned());
        }
        for option in self.option {
            pair(&mut words, "-o", option);
        }
        // only `ssh -G` gets the forwards, which prints them with those of the config.
        let mut forwards = Vec::new();
        if self.gateway_ports {
            forwards.push("-g".to_owned());
        }
        for forward in self.local_forward {
            pair(&mut forwards, "-L", forward);
        }
        for forward in self.dynamic_forward {
            pair(&mut forwards, "-D", forward);
        }
        for forward in self.remote_forward {
            pair(&mut forwards, "-R", forward);
        }
        (args.ssh_options, args.jump_options) = (words, jump);
        args.forward_options = forwards;
        // `-f` reads nothing, as with `ssh`.
        args.null_input = self.null_input || self.fork;
        args.no_command = self.no_command;
        (args.fork, args.foreground_pid) = (self.fork, self.foreground_pid);
        args.subsystem = self.subsystem;
        args.master = self.master;
        if self.stdio_forward.len() > 1 {
            return Err("stdio forward already specified".to_owned());
        }
        if let Some(spec) = self.stdio_forward.into_iter().next() {
            let target = crate::forward::parse_stdio_target(&spec)
                .ok_or_else(|| format!("Bad stdio forwarding specification '{spec}'"))?;
            // as with `ssh`, `-W` runs no command, and `ssh -G` turns off the other forwards and
            // turns on `ExitOnForwardFailure`, unless the config says otherwise.
            args.forward_options.extend(["-W".to_owned(), spec]);
            (args.stdio_forward, args.no_command) = (Some(target), true);
        }
        Ok(())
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
        args.compress = self.compress;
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
        if self.forward_agent || self.no_forward_agent {
            (args.forward_agent, args.explicit.forward_agent) = (self.forward_agent, true);
        }
        if let Some(timeout) = self.detached_timeout {
            args.server_args
                .extend(["--detached-timeout".to_owned(), timeout]);
        }
        // only checked here: the patterns are added to the others when the session starts.
        EnvFilter::new(self.send_env.clone()).map_err(|e| format!("--send-env: {e:?}"))?;
        args.send_env_add = self.send_env;
        Ok(())
    }
}

/// Name of the server file for this protocol version.
pub fn default_server_file() -> String {
    format!("ssj-server-p{PROTOCOL}")
}
