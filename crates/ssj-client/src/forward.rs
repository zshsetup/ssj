//! The forwards of a connection (`-L`, `-R`, `-D`, and their settings in the ssh config), as
//! `ssh -G` prints them once it has merged the command line, `-o`, and the config.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use socket2::{Domain, Socket as Socket2, Type};
use ssj_net::streams::Socket;
use ssj_proto::stream::Target;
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

/// Starts the listeners of the local and the dynamic forwards (`-L` and `-D`). Returns the
/// connections that they take, and a message for each forward that cannot listen. A forward
/// listens if one of its addresses works, as with `ssh`.
pub fn listen(forwards: &[Forward], rules: ListenRules) -> (mpsc::Receiver<Accepted>, Vec<String>) {
    let (accepted, receiver) = mpsc::channel(ACCEPTED_QUEUE);
    let mut failures = Vec::new();
    for forward in forwards {
        // `None` is a dynamic forward, whose connections name their targets.
        let (listen, target) = match forward {
            Forward::Local { listen, target } => match target_of(target) {
                Some(target) => (listen, Some(target)),
                None => {
                    failures.push(format!("{} has no host to forward to", show(listen)));
                    continue;
                }
            },
            Forward::Dynamic { listen } => (listen, None),
            Forward::Remote { .. } => continue,
        };
        let started = match listen {
            Endpoint::Tcp { host, port } => listen_tcp(host.as_deref(), *port, rules.gateway_ports)
                .map(|listeners| {
                    for listener in listeners {
                        tokio::spawn(accept_tcp(listener, target.clone(), accepted.clone()));
                    }
                }),
            Endpoint::Unix(path) => listen_unix(path, rules).map(|listener| {
                tokio::spawn(accept_unix(listener, target.clone(), accepted.clone()));
            }),
        };
        if let Err(err) = started {
            failures.push(format!("cannot listen on {}: {err}", show(listen)));
        }
    }
    (receiver, failures)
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
fn show(endpoint: &Endpoint) -> String {
    match endpoint {
        Endpoint::Tcp {
            host: Some(host),
            port,
        } => format!("[{host}]:{port}"),
        Endpoint::Tcp { host: None, port } => format!("port {port}"),
        Endpoint::Unix(path) => path.display().to_string(),
    }
}

/// Binds a TCP port on the addresses of `host`: the loopback ones without a host, and all of them
/// for `*`, an empty host, or `GatewayPorts`. With port 0 the system picks one, the same on all
/// the addresses.
fn listen_tcp(host: Option<&str>, port: u16, gateway_ports: bool) -> io::Result<Vec<TcpListener>> {
    let addresses: Vec<IpAddr> = match host {
        None if !gateway_ports => vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()],
        None | Some("" | "*") => vec![Ipv4Addr::UNSPECIFIED.into(), Ipv6Addr::UNSPECIFIED.into()],
        Some("localhost") => vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()],
        Some(host) => (host, port)
            .to_socket_addrs()?
            .map(|address| address.ip())
            .collect(),
    };
    let (mut listeners, mut port, mut last_error) = (Vec::new(), port, None);
    for ip in addresses {
        match bind_tcp(SocketAddr::new(ip, port)) {
            Ok(listener) => {
                port = listener.local_addr()?.port();
                listeners.push(listener);
            }
            Err(err) => last_error = Some(err),
        }
    }
    match (listeners.is_empty(), last_error) {
        (true, Some(err)) => Err(err),
        (true, None) => Err(io::Error::other("no address")),
        (false, _) => Ok(listeners),
    }
}

/// Binds one address. A listener on an IPv6 address takes no IPv4 connections, so that it does
/// not collide with the one on the IPv4 address.
fn bind_tcp(address: SocketAddr) -> io::Result<TcpListener> {
    let socket = Socket2::new(Domain::for_address(address), Type::STREAM, None)?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(128)?;
    TcpListener::from_std(socket.into())
}

/// Binds a socket file, and gives it the mode that the mask leaves.
fn listen_unix(path: &Path, rules: ListenRules) -> io::Result<UnixListener> {
    if rules.unlink {
        match std::fs::remove_file(path) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
            _ => {}
        }
    }
    let listener = UnixListener::bind(path)?;
    let mode = 0o666 & !rules.mask;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(listener)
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
