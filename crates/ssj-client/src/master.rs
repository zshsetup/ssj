//! Master of shared connections (`-M`), with a control socket in the protocol of `ssh`.
//!
//! Local and dynamic forwards of `-O forward` listen here. Requests that need the session go to
//! it as [`Command`]s.

use std::io::IoSliceMut;
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};

use ssj_proto::bootstrap::{Launch, Program};
use ssj_proto::stream::{ListenAt, Target};
use ssj_proto::{Env, WindowSize};
use tokio::io::Interest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};

use crate::forward::{Accepted, Endpoint, Forward, ListenRules, listen_one};
use crate::mux::{self, ForwardKind, Reply, Request, UNIX_PORT};
use crate::vlog;

/// Request of a master client that the session handles.
pub enum Command {
    /// `-O exit`, which ends the session and the master.
    Terminate,
    /// `-O forward -R`.
    OpenRemote {
        id: u32,
        at: ListenAt,
        target: Target,
        reply: oneshot::Sender<Reply>,
    },
    /// `-O cancel -R`.
    CloseRemote {
        id: u32,
        at: ListenAt,
        target: Target,
        reply: oneshot::Sender<Reply>,
    },
    /// Sibling session for a client, whose connect data goes to `reply`.
    Spawn {
        size: ssj_proto::WindowSize,
        env: ssj_proto::Env,
        launch: ssj_proto::bootstrap::Launch,
        reply: oneshot::Sender<Result<ssj_proto::bootstrap::Connect, String>>,
    },
    /// `-O conninfo` and `-O chaninfo`.
    Describe { reply: oneshot::Sender<Description> },
    /// Stdio forward (`-W`) to `target` on `socket`, with `ended` notified at its end.
    OpenStream {
        target: Target,
        socket: Box<dyn ssj_net::streams::Socket>,
        ended: oneshot::Sender<()>,
    },
}

impl std::fmt::Debug for Command {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Terminate => f.write_str("Terminate"),
            Self::OpenRemote { at, target, .. } => write!(f, "OpenRemote({at:?}, {target:?})"),
            Self::CloseRemote { at, target, .. } => write!(f, "CloseRemote({at:?}, {target:?})"),
            Self::OpenStream { target, .. } => write!(f, "OpenStream({target:?})"),
            Self::Spawn { launch, .. } => write!(f, "Spawn({launch:?})"),
            Self::Describe { .. } => f.write_str("Describe"),
        }
    }
}

/// Container for the session info of `-O conninfo` and `-O chaninfo`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Description {
    pub session: String,
    /// Transport of the current link, if any.
    pub transport: Option<String>,
    /// Address of the peer, if known.
    pub peer: Option<std::net::SocketAddr>,
    /// Number of forwarded streams.
    pub streams: usize,
}

/// Failure to create the control socket.
#[derive(Debug)]
pub enum BindError {
    /// A socket exists at the path already.
    Exists,
    Failed(std::io::Error),
}

/// Container for the control socket, which is removed on drop.
#[derive(Debug)]
pub struct Socket {
    path: PathBuf,
    listener: UnixListener,
}

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Creates the control socket at `path` through a temporary name, as `ssh` does, so an existing
/// socket is never taken over.
pub fn bind(path: &Path) -> Result<Socket, BindError> {
    let mut temporary = path.as_os_str().to_owned();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.subsec_nanos());
    temporary.push(format!(".{}.{nanos}", std::process::id()));
    let temporary = PathBuf::from(temporary);
    let listener = UnixListener::bind(&temporary).map_err(BindError::Failed)?;
    let linked = std::fs::set_permissions(
        &temporary,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .and_then(|()| std::fs::hard_link(&temporary, path));
    let _ = std::fs::remove_file(&temporary);
    match linked {
        Ok(()) => Ok(Socket {
            path: path.to_owned(),
            listener,
        }),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Err(BindError::Exists),
        Err(err) => Err(BindError::Failed(err)),
    }
}

/// Container for what the master needs to start client sessions.
pub struct SessionsOf {
    pub identity: Arc<ssj_net::Identity>,
    pub host: std::net::IpAddr,
}

/// Whether an `ssj` master listens at `path`.
pub fn is_ssj_master(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut stream) = std::os::unix::net::UnixStream::connect(path) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(1)));
    let mut length = [0u8; 4];
    if stream.read_exact(&mut length).is_err() {
        return false;
    }
    let length = u32::from_be_bytes(length) as usize;
    let mut body = vec![0u8; length.min(mux::MAX_PACKET)];
    stream.read_exact(&mut body).is_ok() && mux::is_ssj_hello(&body)
}

/// Local and dynamic forwards of `-O forward`, with their listener tasks.
type Opened = Arc<Mutex<Vec<(mux::Forward, Vec<JoinHandle<()>>)>>>;

/// Container for the state shared by the client tasks.
#[derive(Clone)]
struct Shared {
    accepted: mpsc::Sender<Accepted>,
    rules: ListenRules,
    session: mpsc::Sender<Command>,
    opened: Opened,
    /// Notification of `-O stop`.
    stop: Arc<Notify>,
    /// Number of the next client session.
    next_session: Arc<AtomicU32>,
    /// What client sessions need, or `None` to refuse them.
    sessions_of: Option<Arc<SessionsOf>>,
    /// Whether `-O exit` came, which also ends the client sessions.
    terminated: Arc<AtomicBool>,
    /// Hangup senders of the client sessions.
    hangups: Arc<Mutex<Vec<mpsc::UnboundedSender<()>>>>,
    /// Listeners of the command line forwards.
    listeners: Arc<Mutex<Vec<JoinHandle<()>>>>,
    /// Number of remote forwards that clients added and did not cancel.
    remote_forwards: Arc<AtomicUsize>,
}

/// Behavior of a master after `-O stop`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Idle {
    /// Ends with its last client, since its session runs nothing and carries no forward.
    Ends,
    /// Runs on with its session.
    Stays,
}

/// Serves the master clients until `-O stop`, `-O exit`, or the end of the session.
///
/// Client sessions end with `-O exit`, and otherwise the master waits for them, as with `ssh`.
pub async fn serve(
    socket: Socket,
    accepted: mpsc::Sender<Accepted>,
    rules: ListenRules,
    session: mpsc::Sender<Command>,
    sessions_of: Option<SessionsOf>,
    listeners: Vec<JoinHandle<()>>,
    idle: Idle,
) {
    let shared = Shared {
        accepted,
        rules,
        session: session.clone(),
        opened: Arc::default(),
        stop: Arc::new(Notify::new()),
        next_session: Arc::new(AtomicU32::new(1)),
        sessions_of: sessions_of.map(Arc::new),
        terminated: Arc::new(AtomicBool::new(false)),
        hangups: Arc::default(),
        listeners: Arc::new(Mutex::new(listeners)),
        remote_forwards: Arc::new(AtomicUsize::new(0)),
    };
    let mut clients = JoinSet::new();
    let mut stopped = false;
    loop {
        tokio::select! {
            accepted = socket.listener.accept() => match accepted {
                Ok((stream, _)) => {
                    clients.spawn(client(stream, shared.clone()));
                }
                Err(err) => vlog!(1, "master: cannot take a client: {err}"),
            },
            Some(_) = clients.join_next(), if !clients.is_empty() => {}
            () = shared.stop.notified() => {
                vlog!(1, "master: no more clients (-O stop)");
                stopped = true;
                break;
            }
            () = session.closed() => break,
        }
    }
    drop(socket);
    // with nothing to carry, the master ends with its last client, as an `ssh -N` master does.
    let carries = !shared.opened.lock().expect("not poisoned").is_empty()
        || shared.remote_forwards.load(Ordering::Relaxed) > 0;
    if stopped && idle == Idle::Ends && !carries {
        while clients.join_next().await.is_some() {}
        vlog!(
            1,
            "master: no clients and nothing to carry: ending the session"
        );
        let _ = shared.session.send(Command::Terminate).await;
    }
    // the forwards end with the session, not with `-O stop`.
    session.closed().await;
    for (_, tasks) in shared.opened.lock().expect("not poisoned").drain(..) {
        tasks.iter().for_each(JoinHandle::abort);
    }
    if shared.terminated.load(Ordering::Relaxed) {
        for hangup in shared.hangups.lock().expect("not poisoned").drain(..) {
            let _ = hangup.send(());
        }
    }
    if !clients.is_empty() {
        vlog!(1, "master: waiting for {} clients to end", clients.len());
    }
    while clients.join_next().await.is_some() {}
}

/// Serves one master client until it leaves.
async fn client(mut stream: UnixStream, shared: Shared) {
    if stream
        .write_all(&mux::encode_reply(&Reply::Hello))
        .await
        .is_err()
    {
        return;
    }
    let mut said_hello = false;
    loop {
        let request = match next_request(&mut stream).await {
            Some(Ok(request)) => request,
            Some(Err(mux::Malformed)) => {
                vlog!(1, "master: a client broke the protocol");
                return;
            }
            None => return,
        };
        // the client sends hello first.
        let reply = match request {
            Request::Hello { version } if !said_hello && version == mux::VERSION => {
                said_hello = true;
                continue;
            }
            _ if !said_hello => return,
            Request::NewStdioForward { id, host, port } => {
                return stdio_forward(stream, id, host, port, &shared).await;
            }
            Request::NewSession {
                id,
                tty,
                subsystem,
                term,
                command,
                env,
            } => {
                let asked = Asked {
                    tty,
                    subsystem,
                    term,
                    command,
                    env,
                };
                return new_session(stream, id, asked, &shared).await;
            }
            request => answer(request, &shared).await,
        };
        let Some(reply) = reply else {
            return;
        };
        if stream.write_all(&mux::encode_reply(&reply)).await.is_err() {
            return;
        }
    }
}

/// Reads the next request, or `None` once the client is gone.
///
/// It reads exactly one packet, since a following read must receive the file descriptors.
async fn next_request(stream: &mut UnixStream) -> Option<Result<Request, mux::Malformed>> {
    let mut length = [0u8; 4];
    stream.read_exact(&mut length).await.ok()?;
    let length = u32::from_be_bytes(length) as usize;
    if !(4..=mux::MAX_PACKET).contains(&length) {
        return Some(Err(mux::Malformed));
    }
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).await.ok()?;
    Some(mux::parse_request(&body))
}

/// Handles one request, and returns the answer, or `None` to end the connection.
async fn answer(request: Request, shared: &Shared) -> Option<Reply> {
    let reply = match request {
        Request::Hello { .. } | Request::NewStdioForward { .. } | Request::NewSession { .. } => {
            return None;
        }
        Request::AliveCheck { id } => Reply::Alive {
            id,
            pid: std::process::id(),
        },
        Request::Terminate { id } => {
            vlog!(1, "master: told to end (-O exit)");
            shared.terminated.store(true, Ordering::Relaxed);
            // the ports are free once `ssh -O exit` returns, as with `ssh`.
            for listener in shared.listeners.lock().expect("not poisoned").drain(..) {
                listener.abort();
            }
            for (_, tasks) in shared.opened.lock().expect("not poisoned").drain(..) {
                tasks.iter().for_each(JoinHandle::abort);
            }
            let _ = shared.session.send(Command::Terminate).await;
            Reply::Ok { id }
        }
        Request::StopListening { id } => {
            shared.stop.notify_one();
            Reply::Ok { id }
        }
        Request::Info { id, name } => info(id, &name, shared).await,
        Request::OpenForward { id, forward } => open(id, forward, shared).await,
        Request::CloseForward { id, forward } => close(id, forward, shared).await,
        Request::Other { id, kind } => refused(id, &format!("the request {kind:#010x}")),
    };
    Some(reply)
}

/// Answers `-O conninfo` and `-O chaninfo` with the session and its transport.
async fn info(id: u32, name: &str, shared: &Shared) -> Reply {
    let (reply, described) = oneshot::channel();
    if shared
        .session
        .send(Command::Describe { reply })
        .await
        .is_err()
    {
        return failure(id, "the session has ended");
    }
    let Ok(description) = described.await else {
        return failure(id, "the session has ended");
    };
    let text = match name {
        "connection" => {
            let transport = description
                .transport
                .as_deref()
                .unwrap_or("none, reconnecting");
            let peer = description
                .peer
                .map_or_else(String::new, |peer| format!("\n  -> {peer}"));
            format!(
                concat!(
                    "Connection information of the ssj master of session {}:\n",
                    "  transport {}{}\n",
                ),
                description.session, transport, peer
            )
        }
        "channels" => {
            let clients = shared.hangups.lock().expect("not poisoned").len();
            let forwards = shared.opened.lock().expect("not poisoned").len();
            format!(
                concat!(
                    "Channels of the ssj master of session {}:\n",
                    "  {} streams of forwards\n",
                    "  {} forwards of clients\n",
                    "  {} sessions of clients\n",
                ),
                description.session, description.streams, forwards, clients
            )
        }
        _ => {
            return Reply::Info {
                id,
                known: false,
                text: "info request type not supported".to_owned(),
            };
        }
    };
    Reply::Info {
        id,
        known: true,
        text,
    }
}

fn refused(id: u32, what: &str) -> Reply {
    Reply::Failure {
        id,
        reason: format!("{what} is not supported"),
    }
}

/// Receives a file descriptor that the client sends with one byte (`mm_send_fd`).
async fn receive_descriptor(stream: &UnixStream) -> std::io::Result<OwnedFd> {
    loop {
        stream.readable().await?;
        match stream.try_io(Interest::READABLE, || descriptor_of(stream)) {
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
            received => return received,
        }
    }
}

fn descriptor_of(stream: &UnixStream) -> std::io::Result<OwnedFd> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut byte = [0u8; 1];
    let received = recvmsg(
        stream,
        &mut [IoSliceMut::new(&mut byte)],
        &mut control,
        RecvFlags::empty(),
    )?;
    if received.bytes == 0 {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(mut descriptors) = message
            && let Some(descriptor) = descriptors.next()
        {
            // not inherited by the programs that `ssj` starts.
            rustix::io::fcntl_setfd(&descriptor, rustix::io::FdFlags::CLOEXEC)?;
            return Ok(descriptor);
        }
    }
    Err(std::io::Error::other("no descriptor came with the byte"))
}

/// Container for a session request (`MUX_C_NEW_SESSION`).
struct Asked {
    tty: bool,
    subsystem: bool,
    term: String,
    command: String,
    /// `NAME=VALUE` pairs of `SendEnv` and `SetEnv`.
    env: Vec<String>,
}

/// Container for a sibling session that the server started for a client.
struct Started {
    connect: ssj_proto::bootstrap::Connect,
    port: u16,
    env: Env,
    size: WindowSize,
}

/// Asks the session for a sibling session, or returns the failure for the client.
async fn spawn_sibling(
    id: u32,
    asked: &Asked,
    stdin: &OwnedFd,
    shared: &Shared,
) -> Result<Started, Reply> {
    let size = asked
        .tty
        .then(|| rustix::termios::tcgetwinsize(stdin).ok())
        .flatten()
        .and_then(|ws| WindowSize::new(ws.ws_row, ws.ws_col))
        .or_else(|| WindowSize::new(24, 80))
        .expect("a size");
    let mut vars: Vec<(String, String)> = asked
        .env
        .iter()
        .filter_map(|var| var.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    if asked.tty && !asked.term.is_empty() {
        vars.push(("TERM".to_owned(), asked.term.clone()));
    }
    let env = Env::new(vars).map_err(|_| failure(id, "the environment is too large"))?;
    let program = match (asked.subsystem, asked.command.is_empty()) {
        (true, _) => Program::Subsystem(asked.command.clone()),
        (false, true) => Program::Shell,
        (false, false) => Program::Command(asked.command.clone()),
    };
    // the mux protocol does not carry `Compression`.
    let launch = Launch {
        program,
        terminal: asked.tty,
        compress: false,
    };
    let (answer, answered) = oneshot::channel();
    let spawn = Command::Spawn {
        size,
        env: env.clone(),
        launch,
        reply: answer,
    };
    let ended = || failure(id, "the session has ended");
    shared.session.send(spawn).await.map_err(|_| ended())?;
    let connect = answered
        .await
        .map_err(|_| ended())?
        .map_err(|reason| failure(id, &reason))?;
    let port = connect
        .udp
        .ok_or_else(|| failure(id, "the session has no UDP port"))?;
    Ok(Started {
        connect,
        port,
        env,
        size,
    })
}

/// Runs a sibling session on the file descriptors of the client until it ends.
///
/// A client that leaves hangs the session up.
async fn new_session(mut stream: UnixStream, id: u32, asked: Asked, shared: &Shared) {
    let mut descriptors = Vec::new();
    for _ in 0..3 {
        match receive_descriptor(&stream).await {
            Ok(descriptor) => descriptors.push(descriptor),
            Err(_) => return,
        }
    }
    let [stdin, stdout, stderr] = <[OwnedFd; 3]>::try_from(descriptors).expect("three");
    let Some(sessions_of) = &shared.sessions_of else {
        let refusal = refused(id, "a new session through this ssj master");
        let _ = stream.write_all(&mux::encode_reply(&refusal)).await;
        return;
    };
    let started = match spawn_sibling(id, &asked, &stdin, shared).await {
        Ok(started) => started,
        Err(reply) => {
            let _ = stream.write_all(&mux::encode_reply(&reply)).await;
            return;
        }
    };
    let session = shared.next_session.fetch_add(1, Ordering::Relaxed);
    let opened = mux::encode_reply(&Reply::SessionOpened { id, session });
    if stream.write_all(&opened).await.is_err() {
        return;
    }
    let Started {
        connect,
        port,
        env,
        size,
    } = started;
    vlog!(
        1,
        "master: session {session} for a client ({})",
        connect.id.as_str()
    );
    let (hangup, hangups) = mpsc::unbounded_channel();
    shared
        .hangups
        .lock()
        .expect("not poisoned")
        .push(hangup.clone());
    let sibling = crate::run::Sibling {
        identity: sessions_of.identity.duplicate(),
        addr: std::net::SocketAddr::new(sessions_of.host, port),
        connect,
        env,
        size,
        terminal: asked.tty,
        stdin,
        stdout,
        stderr,
        hangups,
    };
    let finished = run_while_connected(sibling, &mut stream, &hangup, session).await;
    let status = match finished {
        Ok(crate::run::Finished::Exited(code)) => u32::from(code),
        Ok(crate::run::Finished::Forwarded) => 0,
        // as `ssh` exits on its own errors.
        _ => 255,
    };
    let _ = stream
        .write_all(&mux::encode_reply(&Reply::ExitMessage { session, status }))
        .await;
}

/// Runs `sibling` until it ends, and hangs it up once the client leaves.
async fn run_while_connected(
    sibling: crate::run::Sibling,
    stream: &mut UnixStream,
    hangup: &mpsc::UnboundedSender<()>,
    session: u32,
) -> Result<crate::run::Finished, String> {
    let running = crate::run::run_sibling(sibling);
    tokio::pin!(running);
    // the client sends nothing more, so a read returns at its end.
    let mut byte = [0u8; 1];
    loop {
        tokio::select! {
            finished = &mut running => return finished,
            read = stream.read(&mut byte) => {
                if matches!(read, Ok(0) | Err(_)) {
                    vlog!(1, "master: the client of session {session} left: hanging it up");
                    let _ = hangup.send(());
                    return running.await;
                }
            }
        }
    }
}

/// Runs a stdio forward (`ssh -S PATH -W HOST:PORT`) on the file descriptors of the client.
async fn stdio_forward(mut stream: UnixStream, id: u32, host: String, port: u32, shared: &Shared) {
    let (Ok(input), Ok(output)) = (
        receive_descriptor(&stream).await,
        receive_descriptor(&stream).await,
    ) else {
        return;
    };
    let target = if port == UNIX_PORT {
        Target::Unix(host)
    } else {
        match u16::try_from(port) {
            Ok(port) => Target::Tcp { host, port },
            Err(_) => {
                let reply = failure(id, "the port is not valid");
                let _ = stream.write_all(&mux::encode_reply(&reply)).await;
                return;
            }
        }
    };
    let input = tokio::fs::File::from_std(std::fs::File::from(input));
    let output = tokio::fs::File::from_std(std::fs::File::from(output));
    let (ended, end) = oneshot::channel();
    let command = Command::OpenStream {
        target,
        socket: Box::new(tokio::io::join(input, output)),
        ended,
    };
    if shared.session.send(command).await.is_err() {
        let reply = failure(id, "the session has ended");
        let _ = stream.write_all(&mux::encode_reply(&reply)).await;
        return;
    }
    let session = shared.next_session.fetch_add(1, Ordering::Relaxed);
    let opened = Reply::SessionOpened { id, session };
    if stream.write_all(&mux::encode_reply(&opened)).await.is_err() {
        return;
    }
    let _ = end.await;
}

/// Starts a forward of `-O forward`. An existing one is fine, as with `ssh`.
async fn open(id: u32, forward: mux::Forward, shared: &Shared) -> Reply {
    if forward.kind == ForwardKind::Remote {
        let Some((at, target)) = remote_of(&forward) else {
            return failure(id, "the forward is not valid");
        };
        let (reply, answer) = oneshot::channel();
        let command = Command::OpenRemote {
            id,
            at,
            target,
            reply,
        };
        if shared.session.send(command).await.is_err() {
            return failure(id, "the session has ended");
        }
        let answer = answer
            .await
            .unwrap_or_else(|_| failure(id, "the session has ended"));
        if matches!(answer, Reply::Ok { .. } | Reply::RemotePort { .. }) {
            shared.remote_forwards.fetch_add(1, Ordering::Relaxed);
        }
        return answer;
    }
    if shared
        .opened
        .lock()
        .expect("not poisoned")
        .iter()
        .any(|(known, _)| *known == forward)
    {
        return Reply::Ok { id };
    }
    let Some(local) = local_of(&forward) else {
        return failure(id, "the forward is not valid");
    };
    match listen_one(&local, shared.rules, &shared.accepted) {
        Ok(tasks) => {
            vlog!(1, "master: forward {forward:?}");
            let mut opened = shared.opened.lock().expect("not poisoned");
            opened.push((forward, tasks));
            Reply::Ok { id }
        }
        Err(message) => failure(id, &format!("Port forwarding failed: {message}")),
    }
}

/// Ends a forward of `-O cancel`.
async fn close(id: u32, forward: mux::Forward, shared: &Shared) -> Reply {
    if forward.kind == ForwardKind::Remote {
        let Some((at, target)) = remote_of(&forward) else {
            return failure(id, "the forward is not valid");
        };
        let (reply, answer) = oneshot::channel();
        let command = Command::CloseRemote {
            id,
            at,
            target,
            reply,
        };
        if shared.session.send(command).await.is_err() {
            return failure(id, "the session has ended");
        }
        let answer = answer
            .await
            .unwrap_or_else(|_| failure(id, "the session has ended"));
        if matches!(answer, Reply::Ok { .. }) && shared.remote_forwards.load(Ordering::Relaxed) > 0
        {
            // forwards of the command line were never counted.
            shared.remote_forwards.fetch_sub(1, Ordering::Relaxed);
        }
        return answer;
    }
    let found = {
        let mut opened = shared.opened.lock().expect("not poisoned");
        let at = opened
            .iter()
            .position(|(known, _)| same_listener(known, &forward));
        at.map(|at| opened.remove(at))
    };
    let Some((known, tasks)) = found else {
        return failure(id, "port forwarding not found");
    };
    tasks.iter().for_each(JoinHandle::abort);
    // the socket file goes with the listener, as with `ssh`.
    if known.listen_port == UNIX_PORT {
        let _ = std::fs::remove_file(&known.listen_host);
    }
    Reply::Ok { id }
}

/// Whether `-O cancel` names the forward: a dynamic one by its listener, and a local one also by
/// its target.
fn same_listener(known: &mux::Forward, asked: &mux::Forward) -> bool {
    known.kind == asked.kind
        && known.listen_host == asked.listen_host
        && known.listen_port == asked.listen_port
        && (known.kind == ForwardKind::Dynamic
            || (known.connect_host == asked.connect_host
                && known.connect_port == asked.connect_port))
}

fn failure(id: u32, reason: &str) -> Reply {
    Reply::Failure {
        id,
        reason: reason.to_owned(),
    }
}

/// Returns the listen endpoint of a forward.
fn endpoint(host: &str, port: u32) -> Option<Endpoint> {
    if port == UNIX_PORT {
        return (!host.is_empty()).then(|| Endpoint::Unix(PathBuf::from(host)));
    }
    Some(Endpoint::Tcp {
        host: (!host.is_empty()).then(|| host.to_owned()),
        port: u16::try_from(port).ok()?,
    })
}

/// Returns a local or dynamic forward of this side.
fn local_of(forward: &mux::Forward) -> Option<Forward> {
    let listen = endpoint(&forward.listen_host, forward.listen_port)?;
    match forward.kind {
        ForwardKind::Dynamic => Some(Forward::Dynamic { listen }),
        ForwardKind::Local => Some(Forward::Local {
            listen,
            target: endpoint(&forward.connect_host, forward.connect_port)?,
        }),
        ForwardKind::Remote => None,
    }
}

/// Returns the listen address and the local target of a remote forward.
fn remote_of(forward: &mux::Forward) -> Option<(ListenAt, Target)> {
    let at = if forward.listen_port == UNIX_PORT {
        ListenAt::Unix(forward.listen_host.clone())
    } else {
        ListenAt::Tcp {
            host: (!forward.listen_host.is_empty()).then(|| forward.listen_host.clone()),
            port: u16::try_from(forward.listen_port).ok()?,
        }
    };
    let target = if forward.connect_port == UNIX_PORT {
        Target::Unix(forward.connect_host.clone())
    } else {
        Target::Tcp {
            host: forward.connect_host.clone(),
            port: u16::try_from(forward.connect_port).ok()?,
        }
    };
    at.valid().then_some((at, target))
}
