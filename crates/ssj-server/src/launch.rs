//! Start of the server: the bootstrap process that `ssh` runs, and the daemon it creates.
//!
//! The bootstrap process reads the pinned client fingerprint from stdin, starts the daemon, waits
//! for the line with port and server fingerprint, prints it, and exits. The daemon then holds no
//! file of the `ssh` channel, so `ssh` ends while the session keeps running.

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use ssj_proto::SessionId;
use ssj_proto::bootstrap::{
    Launch, MAX_START_LINE, Prestart, Program, format_connect, format_pin, format_start,
    parse_connect, parse_pin, parse_start,
};
use ssj_proto::control::{Reply, SessionState, format_reply};
use tokio::net::UnixListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Mutex, mpsc as tokio_mpsc};

use crate::backend::Direct;
use crate::cli::Args;
use crate::config::Config;
use crate::control_cli;
use crate::control_server::{Context, serve_control};
use crate::control_socket;
use crate::control_socket::{SocketFile, agent_path, control_dir, ensure_private_dir, socket_path};
use crate::daemon;
use crate::frontend::Frontend;
use crate::session::{
    Session, SessionCommand, SessionConfig, SessionEnd, SessionEvent, Siblings, SpawnTemplate,
};
use crate::sshd_config::{Login, SshdConfig};

/// Longest line the bootstrap accepts from stdin or from the daemon.
pub(crate) const MAX_LINE: usize = 512;
const PIN_TIMEOUT: Duration = Duration::from_secs(10);
const START_TIMEOUT: Duration = Duration::from_secs(15);
/// Time for the optional second line after the pin line. The client writes both at once, so this
/// only matters for a person who types the pin by hand.
const START_LINE_TIMEOUT: Duration = Duration::from_secs(2);
/// A session that no client joins within this time ends with its shell (see
/// `SessionConfig::first_client_timeout`). The client has to get through `ssh`, UDP that may be
/// blocked, and the transports after it.
const FIRST_CLIENT_TIMEOUT: Duration = Duration::from_secs(120);
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// Silence after which a connection is given up, see `SessionConfig::lost_after`.
const LOST_AFTER: Duration = Duration::from_secs(60);
/// How long a finished session waits for the confirmation of its exit status.
const EXIT_GRACE: Duration = Duration::from_secs(60);
/// How long a program waits for the agent without a client, see `SessionConfig::agent_wait`.
const AGENT_WAIT: Duration = Duration::from_secs(30);

/// Reads one line of at most [`MAX_LINE`] bytes in a thread, so that the wait has a limit.
pub(crate) fn read_line_with_timeout(
    source: impl Read + Send + 'static,
    limit: Duration,
) -> Option<Vec<u8>> {
    read_longer_line_with_timeout(source, limit, MAX_LINE)
}

/// Like [`read_line_with_timeout`] for a line of at most `max` bytes.
pub(crate) fn read_longer_line_with_timeout(
    source: impl Read + Send + 'static,
    limit: Duration,
    max: usize,
) -> Option<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut line = Vec::new();
        let mut reader = BufReader::new(source.take(max as u64));
        let result = reader.read_until(b'\n', &mut line).map(|_| line);
        let _ = tx.send(result);
    });
    rx.recv_timeout(limit).ok()?.ok()
}

/// What the client writes to the stdin of the server: the pin line, and after it the optional line
/// with what the shell of a fresh session needs.
pub(crate) struct BootstrapInput {
    pub pin: [u8; 32],
    /// The line as it came, for the daemon. `None` if it was missing or not valid.
    pub start_line: Option<Vec<u8>>,
    pub start: Option<Prestart>,
}

/// Reads the pin line, then the start line if there is one. The reading runs in a thread, so
/// that the wait has a limit.
pub(crate) fn read_bootstrap_input(
    source: impl Read + Send + 'static,
) -> Result<BootstrapInput, &'static str> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(source);
        let mut pin = Vec::new();
        let first = (&mut reader)
            .take(MAX_LINE as u64)
            .read_until(b'\n', &mut pin)
            .map(|_| pin);
        let failed = first.is_err();
        let _ = tx.send(first);
        if failed {
            return;
        }
        let mut start = Vec::new();
        let second = (&mut reader)
            .take(MAX_START_LINE as u64)
            .read_until(b'\n', &mut start)
            .map(|_| start);
        let _ = tx.send(second);
    });
    let pin_line = rx
        .recv_timeout(PIN_TIMEOUT)
        .ok()
        .and_then(Result::ok)
        .ok_or("no pin line on stdin")?;
    let pin = parse_pin(&pin_line).map_err(|_| "stdin does not hold a valid SSJ PIN line")?;
    let start_line = rx
        .recv_timeout(START_LINE_TIMEOUT)
        .ok()
        .and_then(Result::ok)
        .filter(|line| !line.is_empty());
    // a start line that is wrong only costs the head start of the shell.
    let start = start_line
        .as_deref()
        .and_then(|line| parse_start(line).ok());
    let start_line = start.as_ref().and(start_line);
    Ok(BootstrapInput {
        pin,
        start_line,
        start,
    })
}

/// Returns the program of a new session, its arguments, and whether it runs without a terminal.
/// The client decides them once `ssh -G` has answered, and sends them in the start line: that
/// takes the place of the arguments of the server, which were set before. The arguments of the
/// shell (`--shell-arg`) stay for the shell of the user.
fn program_of(
    args: &Args,
    launch: Option<&Launch>,
    shell: PathBuf,
    subsystem: impl Fn(&str) -> Option<String>,
) -> (PathBuf, Vec<OsString>, bool) {
    let shell_args = if args.shell_args.is_empty() {
        vec!["-l".into()]
    } else {
        args.shell_args.clone()
    };
    let (program, raw) = match launch {
        Some(launch) => (launch.program.clone(), !launch.terminal),
        None if args.no_command => (Program::Nothing, true),
        // the arguments of the server hold the command, if there is one.
        None => (Program::Shell, args.raw),
    };
    match program {
        Program::Shell => (shell, shell_args, raw),
        // as `ssh host command` runs `$SHELL -c command`, without `-l`.
        Program::Command(command) => (shell, vec!["-c".into(), command.into()], raw),
        // as sshd runs a subsystem. The process that `ssh` started has found it already.
        Program::Subsystem(name) => match subsystem(&name) {
            Some(command) => (shell, vec!["-c".into(), command.into()], raw),
            None => ("/bin/sh".into(), vec!["-c".into(), "exit 127".into()], raw),
        },
        // without a command the session waits for its end with a program that does nothing, so
        // that it ends as any other: when the client hangs up, or the session is killed. No shell
        // of the user runs, as with `ssh -N`, so nothing of its startup files reaches the client.
        Program::Nothing => {
            let idle = ["-c", "exec sleep 2147483647"];
            ("/bin/sh".into(), idle.map(OsString::from).to_vec(), raw)
        }
    }
}

fn fail(message: &str, code: u8) -> ExitCode {
    eprintln!("ssj-server: {message}");
    ExitCode::from(code)
}

/// What the arguments ask for among the running sessions.
enum Existing {
    /// Start a new session.
    None,
    /// Join this one.
    Join(control_socket::Found),
    /// Several sessions have no client and the caller wants to choose.
    Choose(Vec<control_socket::Found>),
}

/// The running session that the arguments ask for, if there is one: the one with the name, or with
/// `--reuse` the only session of this protocol that has no client. A name is unique per user.
fn existing_session(args: &Args) -> Result<Existing, String> {
    if args.name.is_none() && !args.reuse {
        return Ok(Existing::None);
    }
    let sessions = control_socket::control_dir()
        .map(|dir| control_socket::find_sessions(&dir))
        .unwrap_or_default();
    if let Some(name) = &args.name {
        let found = sessions
            .into_iter()
            .find(|f| f.info.name.as_ref() == Some(name));
        return match found {
            Some(f) if f.info.protocol != ssj_proto::PROTOCOL => Err(format!(
                "the name {} is used by a session of protocol {}",
                name.as_str(),
                f.info.protocol
            )),
            Some(found) => Ok(Existing::Join(found)),
            None => Ok(Existing::None),
        };
    }
    let mut free: Vec<_> = sessions
        .into_iter()
        .filter(|f| {
            // a session without a terminal belongs to its own client.
            f.info.protocol == ssj_proto::PROTOCOL
                && f.info.state != SessionState::Connected
                && !f.info.raw
        })
        .collect();
    Ok(match free.len() {
        0 => Existing::None,
        1 => Existing::Join(free.pop().expect("one")),
        _ if args.choose => Existing::Choose(free),
        _ => Existing::None,
    })
}

/// The process started by `ssh`.
pub fn run_parent(args: &Args) -> ExitCode {
    daemon::close_inherited_descriptors();
    // the daemon reads the file again; a broken one is reported here, where the client sees it.
    let settings = match Config::load() {
        Ok(settings) => settings.with(&args.settings),
        Err(message) => return fail(&message, 2),
    };
    if daemon::is_root() {
        eprintln!("ssj-server: warning: running as root, the session shell will be a root shell");
    }
    let input = match read_bootstrap_input(std::io::stdin()) {
        Ok(input) => input,
        Err(message) => return fail(message, 2),
    };
    let pin = input.pin;
    // a named session, or the only free one, is joined instead of starting another.
    match existing_session(args) {
        Err(message) => return fail(&message, 1),
        Ok(Existing::Join(found)) => {
            return control_cli::attach_session(&found, pin, !args.no_hold);
        }
        Ok(Existing::Choose(free)) => {
            let mut out = std::io::stdout();
            for found in free {
                let _ = out.write_all(format_reply(&Reply::Info(found.info)).as_bytes());
            }
            return ExitCode::from(ssj_proto::bootstrap::CHOICE_EXIT_CODE);
        }
        Ok(Existing::None) => {}
    }
    // a subsystem that is not there ends here, before a session, and without a word: the client
    // asks sshd, whose answer is the one to show.
    if let Some(Program::Subsystem(name)) = input.start.as_ref().map(|s| &s.launch.program)
        && crate::sshd_config::subsystem(name, &settings.sshd()).is_none()
    {
        return ExitCode::from(ssj_proto::bootstrap::NO_SUBSYSTEM_EXIT_CODE);
    }

    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(err) => return fail(&format!("cannot find the own executable: {err}"), 1),
    };
    // the daemon gets the same arguments, and an id that it shows in `ps` and that the client
    // prints in its log.
    let mut child_args: Vec<OsString> = std::env::args_os().skip(1).collect();
    child_args.push("--daemon-child".into());
    if let Ok(id) = daemon::random_session_id() {
        child_args.extend(["--session-id".into(), id.into()]);
    }
    let child = Command::new(exe)
        .args(child_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(err) => return fail(&format!("cannot start the server process: {err}"), 1),
    };
    let mut stdin = child.stdin.take().expect("piped");
    let written =
        stdin
            .write_all(format_pin(&pin).as_bytes())
            .and_then(|_| match &input.start_line {
                Some(line) => stdin.write_all(line),
                None => Ok(()),
            });
    if written.is_err() {
        return fail("the server process did not start", 1);
    }
    drop(stdin);

    let stdout = child.stdout.take().expect("piped");
    let Some(reply) = read_line_with_timeout(stdout, START_TIMEOUT) else {
        let _ = child.kill();
        return report_child_failure(&mut child);
    };
    let Some(mut connect) = parse_connect(&reply).ok().flatten() else {
        // a child that printed something else may still run, and waiting for it would hang.
        let _ = child.kill();
        return report_child_failure(&mut child);
    };
    // this server made the session, and only it can tell the client so.
    connect.new = true;
    connect.name = args.name.clone();
    let mut out = std::io::stdout();
    if out
        .write_all(format_connect(&connect).as_bytes())
        .and_then(|_| out.flush())
        .is_err()
    {
        return ExitCode::from(1);
    }
    match connect.socket.as_deref() {
        Some(path) if !args.no_hold => control_cli::hold_for_stream(std::path::Path::new(path)),
        _ => ExitCode::SUCCESS,
    }
}

/// Starts a session beside this one for a client of the master that the client of this one is
/// (`ClientFrame::Spawn`), as the process that `ssh` starts does for a login: a daemon with the
/// arguments of this one, a new id, and no name, which gets the pin of the client and a start
/// line. Returns its `SSJ CONNECT` line.
fn spawn_sibling(
    prestart: &Prestart,
    pin: &[u8; 32],
    sshd_config: &Path,
) -> Result<String, String> {
    // a subsystem that is not there fails here, as for a login, and the client asks sshd.
    if let Program::Subsystem(name) = &prestart.launch.program
        && crate::sshd_config::subsystem(name, &SshdConfig::read(sshd_config, &Login::current()))
            .is_none()
    {
        return Err(format!("no subsystem {name:?}"));
    }
    let exe = std::env::current_exe().map_err(|err| format!("cannot find the server: {err}"))?;
    let id = daemon::random_session_id().map_err(|err| format!("no session id: {err}"))?;
    let start = format_start(prestart).ok_or("the start cannot be sent")?;
    let mut child = Command::new(exe)
        .args(sibling_args(std::env::args_os().skip(1), &id))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| format!("cannot start the server process: {err}"))?;
    let mut stdin = child.stdin.take().expect("piped");
    let input = format!("{}{start}", format_pin(pin));
    if stdin.write_all(input.as_bytes()).is_err() {
        let _ = child.kill();
        return Err("the server process did not start".to_owned());
    }
    drop(stdin);
    let stdout = child.stdout.take().expect("piped");
    let connect = read_line_with_timeout(stdout, START_TIMEOUT)
        .and_then(|line| parse_connect(&line).ok().flatten());
    let Some(mut connect) = connect else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("the server process did not start".to_owned());
    };
    // the daemon runs on, detached; its exit is not waited for.
    std::thread::spawn(move || child.wait());
    connect.new = true;
    Ok(format_connect(&connect).trim_end().to_owned())
}

/// The arguments of a daemon for a session beside the one of `own`: the same, with another id,
/// and without the name and the choice of a session to join, which are the business of the first.
fn sibling_args(own: impl Iterator<Item = OsString>, id: &str) -> Vec<OsString> {
    let mut args = Vec::new();
    let mut own = own.peekable();
    while let Some(word) = own.next() {
        let text = word.to_string_lossy();
        match text.as_ref() {
            "--session-id" | "--name" => {
                own.next();
            }
            "--reuse" | "--choose" => {}
            _ if text.starts_with("--session-id=") || text.starts_with("--name=") => {}
            _ => args.push(word),
        }
    }
    args.extend(["--session-id".into(), id.into()]);
    args
}

fn report_child_failure(child: &mut std::process::Child) -> ExitCode {
    let mut message = Vec::new();
    if let Some(stderr) = child.stderr.take() {
        let _ = stderr.take(4096).read_to_end(&mut message);
    }
    let _ = child.wait();
    let _ = std::io::stderr().write_all(&message);
    ExitCode::from(1)
}

/// The variables of the login that started the session which the shell keeps. They name the
/// client and the server of that login, as they do for a shell of `ssh`, which keeps them as well
/// when the client moves.
const KEPT_FROM_LOGIN: [&str; 2] = ["SSH_CONNECTION", "SSH_CLIENT"];

/// Environment of the shell before the variables of the client: the own one without leftovers
/// of the bootstrap session. The other `SSH_*` variables name what ends with the login: its agent
/// socket, its terminal, its command, and the file of `ExposeAuthInfo`. `SSH_TTY` is set again by
/// the backend, to the terminal of the session.
fn base_env() -> Vec<(OsString, OsString)> {
    std::env::vars_os()
        .filter(|(name, _)| {
            let name = name.to_string_lossy();
            KEPT_FROM_LOGIN.contains(&name.as_ref())
                || !(name.starts_with("SSH_")
                    || name.starts_with("XDG_SESSION_")
                    || name.starts_with("SSJ_"))
        })
        .collect()
}

/// The daemon: runs the session until it ends.
pub fn run_child(args: Args) -> ExitCode {
    daemon::close_inherited_descriptors();
    let config = match Config::load() {
        Ok(config) => config.with(&args.settings),
        Err(message) => return fail(&message, 2),
    };
    ssj_net::set_congestion(config.congestion);
    daemon::detach_from_session();
    if let Err(err) = daemon::disable_core_dumps() {
        eprintln!("ssj-server: cannot disable core dumps: {err}");
    }
    let input = match read_bootstrap_input(std::io::stdin()) {
        Ok(input) => input,
        Err(message) => return fail(message, 2),
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => return fail(&format!("cannot start the runtime: {err}"), 1),
    };
    runtime.block_on(run_session(args, config, input))
}

async fn run_session(args: Args, settings: Config, input: BootstrapInput) -> ExitCode {
    let pin = input.pin;
    let id = args.session_id.clone().or_else(|| {
        daemon::random_session_id()
            .ok()
            .and_then(|id| SessionId::parse(&id))
    });
    let Some(id) = id else {
        return fail("cannot create a session id", 1);
    };
    let (conns, conns_rx) = tokio_mpsc::channel(4);
    let mut frontend = Frontend::new(
        id.clone(),
        settings.port_range.clone(),
        conns,
        HELLO_TIMEOUT,
    )
    .with_udp(args.udp);
    let mut connect = match frontend.open(pin).await {
        Ok(connect) => connect,
        Err(err) => return fail(&err.to_string(), 1),
    };

    // the control socket exists before the client hears about the session.
    let socket = match prepare_control_socket(&id) {
        Ok(socket) => socket,
        Err(err) => return fail(&format!("cannot create the control socket: {err}"), 1),
    };
    let (listener, socket_file) = socket;
    connect.socket = control_socket::socket_field(&socket_file.0);

    let mut out = std::io::stdout();
    let _ = out.write_all(format_connect(&connect).as_bytes());
    let _ = out.flush();
    // from here on the daemon holds nothing of the `ssh` channel.
    if let Err(err) = daemon::silence_stdio() {
        eprintln!("ssj-server: cannot release stdio: {err}");
    }

    // the login shell, which sshd puts into `$SHELL` for the login that started the server.
    let shell = args
        .settings
        .shell
        .clone()
        .or_else(|| std::env::var_os("SHELL").map(Into::into))
        .unwrap_or_else(|| "/bin/sh".into());
    let launch = input.start.as_ref().map(|start| &start.launch);
    let sshd = settings.sshd();
    let subsystem = |name: &str| crate::sshd_config::subsystem(name, &sshd);
    let sshd_config = settings.sshd_config().to_owned();
    let (program, shell_args, raw) = program_of(&args, launch, shell, subsystem);
    let config = SessionConfig {
        id: id.clone(),
        template: SpawnTemplate {
            program,
            args: shell_args,
            env: base_env(),
            cwd: None,
        },
        raw,
        accept_env: settings.accept_env(),
        replay_capacity: settings.replay_capacity,
        away_after: settings.away_after,
        slow_client: settings.slow_client,
        live_backlog: settings.live_backlog,
        // the directory exists: the control socket was made in it.
        agent_socket: control_dir().ok().map(|dir| agent_path(&dir, id.as_str())),
        // as `Compression` of the `ssh` of the client says, which the start line carries.
        compress: launch.is_some_and(|launch| launch.compress),
        prestart: input.start,
        first_client_timeout: FIRST_CLIENT_TIMEOUT,
        detached_timeout: settings.detached_timeout,
        max_detached: settings.max_detached,
        hello_timeout: HELLO_TIMEOUT,
        lost_after: LOST_AFTER,
        exit_grace: EXIT_GRACE,
        agent_wait: AGENT_WAIT,
        // as sshd allows forwards to the login: `AllowTcpForwarding`, `PermitOpen`, and others.
        forwarding: crate::sshd_config::forwarding(&sshd),
        // the client of the session is the master of its clients, and so the one to connect.
        siblings: Some(Siblings(Arc::new(move |prestart| {
            spawn_sibling(&prestart, &pin, &sshd_config)
        }))),
    };

    let (events, mut events_rx) = tokio_mpsc::unbounded_channel();
    let (commands, commands_rx) = tokio_mpsc::unbounded_channel();
    let context = Arc::new(Context {
        id,
        name: args.name.clone(),
        started: Instant::now(),
        state: std::sync::Mutex::new(SessionState::Disconnected),
        frontend: Mutex::new(frontend),
        commands: commands.clone(),
        raw,
    });
    tokio::spawn(serve_control(listener, context.clone()));

    let watching = context.clone();
    tokio::spawn(async move {
        while let Some(event) = events_rx.recv().await {
            match event {
                SessionEvent::Connected => watching.set_state(SessionState::Connected),
                SessionEvent::Disconnected => watching.set_state(SessionState::Disconnected),
                SessionEvent::Detached => {
                    watching.set_state(SessionState::Detached);
                    // nobody can connect anymore, and the next attach opens a new endpoint.
                    watching.frontend.lock().await.close();
                }
            }
        }
    });

    // closing like a terminal: the same as `ssjs kill`. SIGHUP is ignored, since the end of the
    // `ssh` channel of the bootstrap can send it.
    for kind in [SignalKind::terminate(), SignalKind::interrupt()] {
        if let Ok(mut signal) = signal(kind) {
            let commands = commands.clone();
            tokio::spawn(async move {
                while signal.recv().await.is_some() {
                    let _ = commands.send(SessionCommand::Kill);
                }
            });
        }
    }
    if let Ok(mut hangup) = signal(SignalKind::hangup()) {
        tokio::spawn(async move { while hangup.recv().await.is_some() {} });
    }

    let end = Session::new(Direct, config)
        .with_events(events)
        .with_commands(commands_rx)
        .run(conns_rx)
        .await;
    if matches!(end, SessionEnd::Killed) {
        // the exit status for a connected client is queued, and needs a moment to leave.
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    context.frontend.lock().await.close_and_flush().await;
    match end {
        SessionEnd::Failed(_) => ExitCode::from(1),
        _ => ExitCode::SUCCESS,
    }
}

/// Binds the socket in the private directory, for this user only.
fn prepare_control_socket(id: &SessionId) -> std::io::Result<(UnixListener, SocketFile)> {
    use std::os::unix::fs::PermissionsExt;
    let dir = control_dir()?;
    ensure_private_dir(&dir)?;
    let path = socket_path(&dir, id.as_str());
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path)?;
    let file = SocketFile(path.clone());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok((listener, file))
}
