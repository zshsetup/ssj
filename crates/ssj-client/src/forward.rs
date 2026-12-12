//! The forwards of a connection (`-L`, `-R`, `-D`, and their settings in the ssh config), as
//! `ssh -G` prints them once it has merged the command line, `-o`, and the config.

use std::path::PathBuf;
use std::time::Duration;

use ssj_net::sockets::{listen_tcp, listen_unix};
use ssj_net::streams::Socket;
use ssj_proto::stream::{ListenAt, MAX_HOST_LEN, MAX_LISTENERS, MAX_TEXT_LEN, Target};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

use crate::vlog;

/// One side of a forward: a TCP address, or a Unix socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// A host and a port. `None` is the default address (the loopback one for a listener), and
    /// `*` all of them.
    Tcp {
        host: Option<String>,
        port: u16,
    },
    Unix(PathBuf),
}

/// Container for one forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Forward {
    /// `-L`: the client listens, and the server connects to the target.
    Local { listen: Endpoint, target: Endpoint },
    /// `-R`: the server listens, and the client connects to the target. Without a target the
    /// client answers SOCKS (`-R PORT`).
    Remote {
        listen: Endpoint,
        target: Option<Endpoint>,
    },
    /// `-D`: the client listens and answers SOCKS, and the server connects to what it names.
    Dynamic { listen: Endpoint },
}

/// The host that `ssh -G` prints as the target of a remote forward without one.
const SOCKS_TARGET: &str = "socks";

/// Parses an endpoint of `ssh -G`: `PORT`, `[HOST]:PORT`, or the path of a socket.
pub fn parse_endpoint(text: &str) -> Option<Endpoint> {
    if text.starts_with('/') {
        return Some(Endpoint::Unix(PathBuf::from(text)));
    }
    let Some(rest) = text.strip_prefix('[') else {
        return Some(Endpoint::Tcp {
            host: None,
            port: text.parse().ok()?,
        });
    };
    let (host, port) = rest.split_once("]:")?;
    if host.is_empty() {
        return None;
    }
    Some(Endpoint::Tcp {
        host: Some(host.to_owned()),
        port: port.parse().ok()?,
    })
}

/// Parses the target of `-W`: `HOST:PORT`, `[HOST]:PORT`, or the path of a socket.
pub fn parse_stdio_target(text: &str) -> Option<Target> {
    if text.starts_with('/') {
        return (text.len() <= MAX_TEXT_LEN).then(|| Target::Unix(text.to_owned()));
    }
    let (host, port) = match text.strip_prefix('[') {
        Some(rest) => rest.split_once("]:")?,
        None => text
            .rsplit_once(':')
            .filter(|(host, _)| !host.contains(':'))?,
    };
    let port = port.parse().ok().filter(|port| *port != 0)?;
    (1..=MAX_HOST_LEN)
        .contains(&host.len())
        .then(|| Target::Tcp {
            host: host.to_owned(),
            port,
        })
}

/// Parses one line of `ssh -G` (its lowercase key and its value) when it names a forward.
pub fn parse_forward(key: &str, value: &str) -> Option<Forward> {
    let (listen, target) = match value.split_once(' ') {
        Some((listen, target)) => (parse_endpoint(listen)?, Some(target)),
        None => (parse_endpoint(value)?, None),
    };
    match (key, target) {
        ("localforward", Some(target)) => Some(Forward::Local {
            listen,
            target: parse_endpoint(target)?,
        }),
        ("remoteforward", Some(target)) => {
            let target = parse_endpoint(target)?;
            let socks = matches!(&target, Endpoint::Tcp { host: Some(host), port: 0 } if host == SOCKS_TARGET);
            Some(Forward::Remote {
                listen,
                target: (!socks).then_some(target),
            })
        }
        ("dynamicforward", None) => Some(Forward::Dynamic { listen }),
        _ => None,
    }
}

/// Drops what `ssh -G` prints twice: a `-L` to a socket shows up as a `dynamicforward` of its
/// listen address as well.
pub fn without_echoes(forwards: Vec<Forward>) -> Vec<Forward> {
    let to_sockets: Vec<Endpoint> = forwards
        .iter()
        .filter_map(|forward| match forward {
            Forward::Local {
                listen,
                target: Endpoint::Unix(_),
            } => Some(listen.clone()),
            _ => None,
        })
        .collect();
    forwards
        .into_iter()
        .filter(|forward| !matches!(forward, Forward::Dynamic { listen } if to_sockets.contains(listen)))
        .collect()
}

/// A connection that a listener of a forward took, with the target of its stream.
pub type Accepted = (Target, Box<dyn Socket>);

/// Connections that wait for the client to open their streams. A full queue holds the listeners
/// back.
const ACCEPTED_QUEUE: usize = 64;
/// Pause after a listener failed to take a connection.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);
/// Time a connection to a dynamic forward gets to send its SOCKS request.
const SOCKS_TIMEOUT: Duration = Duration::from_secs(30);

/// Rules for the listeners of the forwards, from `ssh -G`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListenRules {
    /// `GatewayPorts yes`: a listener without an address takes all of them.
    pub gateway_ports: bool,
    /// `StreamLocalBindUnlink yes`: a socket file in the way is removed first.
    pub unlink: bool,
    /// `StreamLocalBindMask`: the bits of the mode of a socket file that are cleared.
    pub mask: u32,
}

impl Default for ListenRules {
    fn default() -> Self {
        Self {
            gateway_ports: false,
            unlink: false,
            mask: 0o177,
        }
    }
}

/// Returns the channel of the connections that the listeners of the forwards take.
pub fn accepted_channel() -> (mpsc::Sender<Accepted>, mpsc::Receiver<Accepted>) {
    mpsc::channel(ACCEPTED_QUEUE)
}

/// Starts the listeners of the local and the dynamic forwards (`-L` and `-D`), which pass the
/// connections that they take to `accepted`. Returns their tasks, which end the listeners when
/// they are aborted, and a message for each forward that cannot listen. A forward listens if one
/// of its addresses works, as with `ssh`.
pub fn listen(
    forwards: &[Forward],
    rules: ListenRules,
    accepted: &mpsc::Sender<Accepted>,
) -> (Vec<tokio::task::JoinHandle<()>>, Vec<String>) {
    let (mut tasks, mut failures) = (Vec::new(), Vec::new());
    for forward in forwards {
        match listen_one(forward, rules, accepted) {
            Ok(started) => tasks.extend(started),
            Err(message) => failures.push(message),
        }
    }
    (tasks, failures)
}

/// Starts the listeners of one local or dynamic forward, which pass their connections to
/// `accepted`, and returns their tasks, which end the listeners when they are aborted. A remote
/// forward has none.
pub fn listen_one(
    forward: &Forward,
    rules: ListenRules,
    accepted: &mpsc::Sender<Accepted>,
) -> Result<Vec<tokio::task::JoinHandle<()>>, String> {
    // `None` is a dynamic forward, whose connections name their targets.
    let (listen, target) = match forward {
        Forward::Local { listen, target } => match target_of(target) {
            Some(target) => (listen, Some(target)),
            None => return Err(format!("{} has no host to forward to", show(listen))),
        },
        Forward::Dynamic { listen } => (listen, None),
        Forward::Remote { .. } => return Ok(Vec::new()),
    };
    let started = match listen {
        Endpoint::Tcp { host, port } => listen_tcp(host.as_deref(), *port, rules.gateway_ports)
            .map(|listeners| {
                listeners
                    .into_iter()
                    .map(|listener| {
                        tokio::spawn(accept_tcp(listener, target.clone(), accepted.clone()))
                    })
                    .collect()
            }),
        Endpoint::Unix(path) => listen_unix(path, rules.unlink, rules.mask).map(|listener| {
            vec![tokio::spawn(accept_unix(
                listener,
                target.clone(),
                accepted.clone(),
            ))]
        }),
    };
    started.map_err(|err| format!("cannot listen on {}: {err}", show(listen)))
}

/// Container for the remote forwards (`-R`) of a connection, which the server listens for.
#[derive(Debug, Clone, Default)]
pub struct Remote {
    /// Where the server listens, and the target of what comes in. The index of a forward in the
    /// list is its number in the frames.
    pub forwards: Vec<(ListenAt, Target)>,
    /// Whether a forward that the server cannot listen for ends `ssj` (`ExitOnForwardFailure`).
    pub exit_on_failure: bool,
    /// Whether the port of a forward of port 0 is left unsaid (`-q`).
    pub quiet: bool,
}

/// Returns the remote forwards that have a target, and a message for each that cannot be made.
/// Those without a target (SOCKS on the server) run the real `ssh`.
pub fn remote(forwards: &[Forward]) -> (Vec<(ListenAt, Target)>, Vec<String>) {
    let (mut remote, mut failures) = (Vec::new(), Vec::new());
    for forward in forwards {
        let Forward::Remote {
            listen,
            target: Some(target),
        } = forward
        else {
            continue;
        };
        let at = match listen {
            Endpoint::Tcp { host, port } => ListenAt::Tcp {
                host: host.clone(),
                port: *port,
            },
            Endpoint::Unix(path) => ListenAt::Unix(path.to_string_lossy().into_owned()),
        };
        match target_of(target) {
            Some(_) if remote.len() >= MAX_LISTENERS as usize => {
                failures.push(format!("too many remote forwards for {}", show(listen)));
            }
            Some(target) if at.valid() => remote.push((at, target)),
            _ => failures.push(format!("cannot forward {} of the host", show(listen))),
        }
    }
    (remote, failures)
}

/// Returns the target of a stream for an endpoint of a forward.
fn target_of(endpoint: &Endpoint) -> Option<Target> {
    match endpoint {
        Endpoint::Tcp {
            host: Some(host),
            port,
        } => Some(Target::Tcp {
            host: host.clone(),
            port: *port,
        }),
        Endpoint::Tcp { host: None, .. } => None,
        Endpoint::Unix(path) => Some(Target::Unix(path.to_string_lossy().into_owned())),
    }
}

/// Writes an endpoint as `ssh` does in its messages.
pub fn show(endpoint: &Endpoint) -> String {
    match endpoint {
        Endpoint::Tcp {
            host: Some(host),
            port,
        } => format!("[{host}]:{port}"),
        Endpoint::Tcp { host: None, port } => format!("port {port}"),
        Endpoint::Unix(path) => path.display().to_string(),
    }
}

async fn accept_tcp(
    listener: TcpListener,
    target: Option<Target>,
    accepted: mpsc::Sender<Accepted>,
) {
    loop {
        let Ok((socket, from)) = listener.accept().await else {
            // out of file descriptors, most likely: a moment may free some.
            sleep(ACCEPT_PAUSE).await;
            continue;
        };
        vlog!(1, "forward: connection from {from}");
        let _ = socket.set_nodelay(true);
        if !pass_on(socket, target.clone(), &accepted).await {
            return;
        }
    }
}

async fn accept_unix(
    listener: UnixListener,
    target: Option<Target>,
    accepted: mpsc::Sender<Accepted>,
) {
    loop {
        let Ok((socket, _)) = listener.accept().await else {
            sleep(ACCEPT_PAUSE).await;
            continue;
        };
        vlog!(1, "forward: connection to a socket");
        if !pass_on(socket, target.clone(), &accepted).await {
            return;
        }
    }
}

/// Passes a connection to the client with its target, or with the target that it names over
/// SOCKS. Returns whether the client still takes connections.
async fn pass_on(
    mut socket: impl Socket,
    target: Option<Target>,
    accepted: &mpsc::Sender<Accepted>,
) -> bool {
    let Some(target) = target else {
        // the request may be slow, and the listener goes on meanwhile.
        let sender = accepted.clone();
        tokio::spawn(async move {
            match timeout(SOCKS_TIMEOUT, crate::socks::request(&mut socket)).await {
                Ok(Ok(target)) => {
                    vlog!(1, "forward: SOCKS to {target:?}");
                    let _ = sender.send((target, Box::new(socket))).await;
                }
                Ok(Err(err)) => vlog!(1, "forward: SOCKS failed: {err}"),
                Err(_) => vlog!(1, "forward: no SOCKS request in time"),
            }
        });
        return !accepted.is_closed();
    };
    vlog!(1, "forward: to {target:?}");
    accepted.send((target, Box::new(socket))).await.is_ok()
}

/// Bytes of the stream of `-W` that wait between the hub and stdout.
const STDIO_PIPE: usize = 64 * 1024;

/// Container for the stream of `-W`: stdin and stdout as one socket.
pub struct Stdio {
    pub target: Target,
    pub socket: Box<dyn Socket>,
    /// Ends once stdout took the last byte of the stream, or failed.
    pub written: tokio::task::JoinHandle<()>,
}

/// Makes the socket of `-W` for `target`. The stream writes into a pipe that a task of its own
/// copies to stdout, so that the last bytes are written even after the hub let the stream go.
pub fn stdio(target: Target) -> Stdio {
    let (stream_side, ours) = tokio::io::duplex(STDIO_PIPE);
    let written = tokio::spawn(async move {
        let (mut ours, mut stdout) = (ours, tokio::io::stdout());
        let _ = tokio::io::copy(&mut ours, &mut stdout).await;
        let _ = tokio::io::AsyncWriteExt::flush(&mut stdout).await;
    });
    Stdio {
        target,
        socket: Box::new(tokio::io::join(tokio::io::stdin(), stream_side)),
        written,
    }
}
