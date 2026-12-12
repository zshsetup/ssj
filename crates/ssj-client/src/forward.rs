//! The forwards of a connection (`-L`, `-R`, `-D`, and their settings in the ssh config), as
//! `ssh -G` prints them once it has merged the command line, `-o`, and the config.

use std::path::PathBuf;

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
