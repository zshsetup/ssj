//! The master of shared connections (`-M`, `ControlMaster yes`): a control socket at the
//! `ControlPath` that speaks the protocol of `ssh` (see [`crate::mux`]), so that any `ssh`, the
//! real one or `ssj`, asks it with `-O check`, `exit`, `stop`, `forward`, and `cancel`, and runs
//! sessions and forwards of stdio through it.
//!
//! The local and the dynamic forwards of `-O forward` listen here, beside those of the command
//! line. A remote forward, a forward of stdio, a new session, and the end of the master need the
//! session, and go to it as [`Command`]s. `-O proxy` is refused for now.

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

/// A request of a client of the master that the session carries out.
pub enum Command {
    /// `-O exit`: the session ends, and the master with it.
    Terminate,
    /// `-O forward -R`: the server listens at `at` for `target`. The answer goes to `reply`.
    OpenRemote {
        id: u32,
        at: ListenAt,
        target: Target,
        reply: oneshot::Sender<Reply>,
    },
    /// `-O cancel -R`: the server stops listening at `at` for `target`.
    CloseRemote {
        id: u32,
        at: ListenAt,
        target: Target,
        reply: oneshot::Sender<Reply>,
    },
    /// A session through the master: the server starts it beside this one, and `reply` gets its
    /// connection data.
    Spawn {
        size: ssj_proto::WindowSize,
        env: ssj_proto::Env,
        launch: ssj_proto::bootstrap::Launch,
        reply: oneshot::Sender<Result<ssj_proto::bootstrap::Connect, String>>,
    },
    /// `-O conninfo` and `-O chaninfo`: what the session says about itself.
    Describe { reply: oneshot::Sender<Description> },
    /// A forward of stdio through the master: a stream to `target` on `socket`. `ended` is told
    /// when the stream is gone.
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

/// Container for what the session of the master says about itself for `-O conninfo` and
/// `-O chaninfo`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Description {
    pub session: String,
    /// The transport of the link, if there is one now.
    pub transport: Option<String>,
    /// The other end of the link, as far as it has an address.
    pub peer: Option<std::net::SocketAddr>,
    /// The streams of the forwards.
    pub streams: usize,
}

/// Why the master has no socket.
#[derive(Debug)]
pub enum BindError {
    /// A socket is at the path, of another master or a stale one, as `ssh` says it.
    Exists,
    Failed(std::io::Error),
}

/// Container for the control socket, which is removed with it.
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

/// Makes the control socket at `path`, as `ssh` does: under a name of its own first, linked to
/// `path` once it is ready, so that a socket at `path` is never taken over. Only the user may
/// connect.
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

/// Container for what the master needs to run the sessions of its clients: the identity of its
/// own session, which the server lets in, and the address of the server for UDP.
pub struct SessionsOf {
    pub identity: Arc<ssj_net::Identity>,
    pub host: std::net::IpAddr,
}

/// Whether an `ssj` master listens at `path`: it names the extension of `ssj` in its hello.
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

/// The local and the dynamic forwards of `-O forward`, with the tasks of their listeners.
type Opened = Arc<Mutex<Vec<(mux::Forward, Vec<JoinHandle<()>>)>>>;

/// Container for what the clients of the master reach.
#[derive(Clone)]
struct Shared {
    accepted: mpsc::Sender<Accepted>,
    rules: ListenRules,
    session: mpsc::Sender<Command>,
    opened: Opened,
    /// `-O stop`: no more clients.
    stop: Arc<Notify>,
    /// The number of the next session of a client.
    next_session: Arc<AtomicU32>,
    /// What the sessions of the clients need, or `None` to refuse them.
    sessions_of: Option<Arc<SessionsOf>>,
    /// `-O exit` came, which ends the sessions of the clients as well.
    terminated: Arc<AtomicBool>,
    /// What hangs up the sessions of the clients.
    hangups: Arc<Mutex<Vec<mpsc::UnboundedSender<()>>>>,
    /// The listeners of the forwards of the command line.
    listeners: Arc<Mutex<Vec<JoinHandle<()>>>>,
    /// The remote forwards that clients added and did not cancel.
    remote_forwards: Arc<AtomicUsize>,
}

/// What a master does once `-O stop` has closed its socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Idle {
    /// It ends with its last client: its own session runs nothing and carries no forward.
    Ends,
    /// It runs on with its session.
    Stays,
}

/// Answers the clients of the master until `-O stop`, `-O exit`, or the end of the session,
/// which drops `session`. The socket goes with the end. The sessions of the clients end with
/// `-O exit`; after another end of the session of the master they run on, and the master waits
/// for them, as an `ssh` master does. Without `sessions_of` a session of a client is refused,
/// and `ssh` makes a connection of its own.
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
    // with nothing else to carry, the master ends with its last client, as an `ssh -N` master
    // ends once its socket and its clients are gone.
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
    // the forwards of the master end with the session, and not with `-O stop`.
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

/// Talks with one client of the master until it leaves.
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
        // the client says hello first, and in the version of the master.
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

/// Reads the next request of a client, or `None` once it has gone. A packet is read exactly, and
/// not a byte after it: the descriptors that may follow ride on the bytes after it, and a plain
/// read of those would drop them.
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

/// Carries out one request, and returns the answer, or `None` to end the talk.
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
            // the ports are free once `ssh -O exit` returns, as with `ssh`, which closes them
            // before the session has ended.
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

/// Answers `-O conninfo` and `-O chaninfo` with what the master has: a session of `ssj` over QUIC
/// or a stream of `ssh`, and no connection of SSH whose algorithms it could name.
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

/// Takes the descriptor that the client sends on one byte (`mm_send_fd` of `ssh`).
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
            // not for the programs that `ssj` starts, such as its logins.
            rustix::io::fcntl_setfd(&descriptor, rustix::io::FdFlags::CLOEXEC)?;
            return Ok(descriptor);
        }
    }
    Err(std::io::Error::other("no descriptor came with the byte"))
}

/// Container for the session that a client asks for (`MUX_C_NEW_SESSION`).
struct Asked {
    tty: bool,
    subsystem: bool,
    term: String,
    command: String,
    /// `NAME=VALUE`, of `SendEnv` and `SetEnv` of the client.
    env: Vec<String>,
}

/// A session through the master (`ssh -S PATH host cmd`): the server starts it beside the session
/// of the master, and the master runs it on the descriptors of the client until it ends, which
/// the exit message tells the client. A client that leaves hangs it up.
async fn new_session(mut stream: UnixStream, id: u32, asked: Asked, shared: &Shared) {
    let mut descriptors = Vec::new();
    for _ in 0..3 {
        match receive_descriptor(&stream).await {
            Ok(descriptor) => descriptors.push(descriptor),
            Err(_) => return,
        }
    }
    let [stdin, stdout, stderr] = <[OwnedFd; 3]>::try_from(descriptors).expect("three");
    let reply = |reply: Reply| mux::encode_reply(&reply);
    let Some(sessions_of) = shared.sessions_of.clone() else {
        let refusal = refused(id, "a new session through this ssj master");
        let _ = stream.write_all(&reply(refusal)).await;
        return;
    };
    let size = asked
        .tty
        .then(|| rustix::termios::tcgetwinsize(&stdin).ok())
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
    let Ok(env) = Env::new(vars) else {
        let _ = stream
            .write_all(&reply(failure(id, "the environment is too large")))
            .await;
        return;
    };
    let program = match (asked.subsystem, asked.command.is_empty()) {
        (true, _) => Program::Subsystem(asked.command),
        (false, true) => Program::Shell,
        (false, false) => Program::Command(asked.command),
    };
    // the protocol of the socket does not carry `Compression` of the client.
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
    if shared.session.send(spawn).await.is_err() {
        let _ = stream
            .write_all(&reply(failure(id, "the session has ended")))
            .await;
        return;
    }
    let connect = match answered.await {
        Ok(Ok(connect)) => connect,
        Ok(Err(reason)) => {
            let _ = stream.write_all(&reply(failure(id, &reason))).await;
            return;
        }
        Err(_) => {
            let _ = stream
                .write_all(&reply(failure(id, "the session has ended")))
                .await;
            return;
        }
    };
    let Some(port) = connect.udp else {
        let _ = stream
            .write_all(&reply(failure(id, "the session has no UDP port")))
            .await;
        return;
    };
    let session = shared.next_session.fetch_add(1, Ordering::Relaxed);
    if stream
        .write_all(&reply(Reply::SessionOpened { id, session }))
        .await
        .is_err()
    {
        return;
    }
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
    let running = crate::run::run_sibling(sibling);
    tokio::pin!(running);
    // the client sends nothing more: the end of its talk is its end.
    let mut byte = [0u8; 1];
    let finished = loop {
        tokio::select! {
            finished = &mut running => break finished,
            read = stream.read(&mut byte) => {
                if matches!(read, Ok(0) | Err(_)) {
                    vlog!(1, "master: the client of session {session} left: hanging it up");
                    let _ = hangup.send(());
                    break running.await;
                }
            }
        }
    };
    let status = match finished {
        Ok(crate::run::Finished::Exited(code)) => u32::from(code),
        Ok(crate::run::Finished::Forwarded) => 0,
        // as `ssh` ends on an error of its own.
        _ => 255,
    };
    let _ = stream
        .write_all(&reply(Reply::ExitMessage { session, status }))
        .await;
}

/// A forward of stdio through the master (`ssh -S PATH -W HOST:PORT`): one stream of the session
/// on the stdin and the stdout of the client, which the master holds until the stream ends. The
/// end of the talk tells the client.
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

/// Starts a forward of `-O forward`. One that runs already is fine, as with `ssh`.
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
            // only a forward that a client added is cancelled by one.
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
    // the socket of a listener goes with it, as with `ssh`.
    if known.listen_port == UNIX_PORT {
        let _ = std::fs::remove_file(&known.listen_host);
    }
    Reply::Ok { id }
}

/// Whether two forwards have the same listener: `-O cancel` names a dynamic forward by it, and a
/// local one by it and its target.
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

/// The listener of a forward: a socket, the loopback addresses for an empty host, or a host.
fn endpoint(host: &str, port: u32) -> Option<Endpoint> {
    if port == UNIX_PORT {
        return (!host.is_empty()).then(|| Endpoint::Unix(PathBuf::from(host)));
    }
    Some(Endpoint::Tcp {
        host: (!host.is_empty()).then(|| host.to_owned()),
        port: u16::try_from(port).ok()?,
    })
}

/// The forward of the listeners of this side, for a local or a dynamic one.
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

/// Where the server listens for a remote forward, and its target on this side.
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
