//! The local sockets of forwards: listening on the addresses that a forward names, and connecting
//! to the target of a stream.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use socket2::{Domain, Socket as Socket2, Type};
use ssj_proto::stream::Target;
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::time::timeout;

use crate::streams::Socket;

/// Time a stream gets to reach its target.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Connects to the target of a stream that the other side opened, or says why not. A
/// [`Target::Forward`] is for the client to resolve first.
pub async fn connect(target: &Target) -> Result<Box<dyn Socket>, String> {
    let connecting = async {
        match target {
            Target::Tcp { host, port } => match TcpStream::connect((host.as_str(), *port)).await {
                Ok(socket) => {
                    let _ = socket.set_nodelay(true);
                    Ok(Box::new(socket) as Box<dyn Socket>)
                }
                Err(err) => Err(format!("{host} port {port}: {err}")),
            },
            Target::Unix(path) => match UnixStream::connect(path).await {
                Ok(socket) => Ok(Box::new(socket) as Box<dyn Socket>),
                Err(err) => Err(format!("{path}: {err}")),
            },
            Target::Forward(_) => Err("not a target of this side".to_owned()),
        }
    };
    timeout(CONNECT_TIMEOUT, connecting)
        .await
        .unwrap_or_else(|_| Err("no answer".to_owned()))
}

/// Binds a TCP port on the addresses of `host`: the loopback ones without a host, and all of them
/// for `*`, an empty host, or no host with `all` (`GatewayPorts`). With port 0 the system picks
/// one, the same on all the addresses.
pub fn listen_tcp(host: Option<&str>, port: u16, all: bool) -> io::Result<Vec<TcpListener>> {
    let addresses: Vec<IpAddr> = match host {
        None if !all => vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()],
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

/// Binds a socket file, and gives it the mode that `mask` leaves. With `unlink` a file in the way
/// is removed first.
pub fn listen_unix(path: &Path, unlink: bool, mask: u32) -> io::Result<UnixListener> {
    if unlink {
        match std::fs::remove_file(path) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
            _ => {}
        }
    }
    let listener = UnixListener::bind(path)?;
    let mode = 0o666 & !mask;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(listener)
}
