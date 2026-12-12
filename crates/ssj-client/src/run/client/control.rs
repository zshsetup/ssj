//! What the session does for the clients of its master (see [`crate::master`]): the end of
//! `-O exit`, and the remote forwards of `-O forward -R` and `-O cancel -R`, which the server
//! makes beside those of the command line, with indices after theirs.

use std::collections::HashMap;

use ssj_proto::ClientFrame;
use ssj_proto::bootstrap::{Connect, parse_connect};
use ssj_proto::stream::{ListenAt, MAX_LISTENERS, StreamId, Target};
use tokio::sync::oneshot;

use super::{Client, Link, Pumped};
use crate::master::Command;
use crate::mux::Reply;
use crate::run::Finished;
use crate::vlog;

/// Container for the remote forwards of the clients of the master.
#[derive(Default)]
pub(super) struct Added {
    /// The forwards, by their index after those of the command line. A cancelled one is `None`,
    /// since an index is not used again.
    forwards: Vec<Option<(ListenAt, Target)>>,
    /// The answers that wait for the server, by index: the id of the request, whether it asked
    /// for any port, and where the answer goes.
    waiting: HashMap<u32, (u32, bool, oneshot::Sender<Reply>)>,
    /// The streams of the forwards of stdio through the master, with whom to tell their end.
    streams: Vec<(StreamId, oneshot::Sender<()>)>,
    /// The sessions that the server starts for clients of the master, by request.
    spawns: HashMap<u32, Spawning>,
    next_spawn: u32,
}

/// Where the connection data of a session through the master goes.
type Spawning = oneshot::Sender<Result<Connect, String>>;

impl Client {
    /// The index of the first forward of the master.
    fn first_added(&self) -> usize {
        self.params.remote.forwards.len()
    }

    /// Returns the remote forward of `index`, of the command line or of the master.
    pub(super) fn remote_target(&self, index: u32) -> Option<Target> {
        let i = usize::try_from(index).ok()?;
        match i.checked_sub(self.first_added()) {
            None => self.params.remote.forwards.get(i).map(|(_, t)| t.clone()),
            Some(added) => self
                .added
                .forwards
                .get(added)?
                .as_ref()
                .map(|(_, t)| t.clone()),
        }
    }

    /// Asks the server on a new link for the listeners of the forwards of the master as well. A
    /// session that a client waits for is not asked for again: the server forgets the answers of
    /// a link, and the client makes a connection of its own.
    pub(super) fn listen_again(&mut self, link: &Link) {
        for (_, spawning) in self.added.spawns.drain() {
            let _ = spawning.send(Err("the connection of the master was lost".to_owned()));
        }
        for (added, forward) in self.added.forwards.iter().enumerate() {
            if let Some((at, _)) = forward {
                let index = u32::try_from(self.first_added() + added).expect("below the limit");
                let at = at.clone();
                link.send(ClientFrame::Listen { index, at });
            }
        }
    }

    /// Carries out a request of a client of the master.
    pub(super) fn on_command(&mut self, command: Command, link: &Link) -> Option<Pumped> {
        match command {
            Command::Terminate => {
                vlog!(
                    1,
                    "the master was told to end (-O exit): ending the session"
                );
                link.send(ClientFrame::Hangup);
                return Some(Pumped::Done(Finished::HungUp));
            }
            Command::OpenRemote {
                id,
                at,
                target,
                reply,
            } => {
                let known = self
                    .params
                    .remote
                    .forwards
                    .iter()
                    .chain(self.added.forwards.iter().flatten());
                // one that runs already is fine, as with `ssh`.
                if known.into_iter().any(|(a, t)| *a == at && *t == target) {
                    let _ = reply.send(Reply::Ok { id });
                    return None;
                }
                let index = self.first_added() + self.added.forwards.len();
                let Some(index) = u32::try_from(index).ok().filter(|i| *i < MAX_LISTENERS) else {
                    let reason = "too many remote forwards".to_owned();
                    let _ = reply.send(Reply::Failure { id, reason });
                    return None;
                };
                let any_port = matches!(at, ListenAt::Tcp { port: 0, .. });
                vlog!(1, "master: remote forward {index} at {at:?} to {target:?}");
                self.added.forwards.push(Some((at.clone(), target)));
                self.added.waiting.insert(index, (id, any_port, reply));
                link.send(ClientFrame::Listen { index, at });
            }
            Command::Spawn {
                size,
                env,
                launch,
                reply,
            } => {
                let request = self.added.next_spawn;
                self.added.next_spawn = request.wrapping_add(1);
                vlog!(1, "master: asking the server for a session ({launch:?})");
                self.added.spawns.insert(request, reply);
                link.send(ClientFrame::Spawn {
                    request,
                    size,
                    env,
                    launch,
                });
            }
            Command::Describe { reply } => {
                let tier = &self.params.tiers[self.current];
                let peer = match tier {
                    crate::run::Tier::Udp { addr, .. } => Some(*addr),
                    crate::run::Tier::Relay { addr, .. } => Some(*addr),
                    crate::run::Tier::Stream { .. } => None,
                };
                let description = crate::master::Description {
                    session: self.params.connect.id.as_str().to_owned(),
                    transport: Some(tier.name().to_owned()),
                    peer,
                    streams: self.hub.len(),
                };
                let _ = reply.send(description);
            }
            Command::OpenStream {
                target,
                socket,
                ended,
            } => match self.hub.open(target, socket) {
                Some(id) => self.added.streams.push((id, ended)),
                None => vlog!(1, "master: too many streams, a forward of stdio is closed"),
            },
            Command::CloseRemote {
                id,
                at,
                target,
                reply,
            } => {
                let found = self
                    .added
                    .forwards
                    .iter()
                    .position(|f| f.as_ref().is_some_and(|(a, t)| *a == at && *t == target));
                let answer = match found {
                    Some(added) => {
                        self.added.forwards[added] = None;
                        let index = u32::try_from(self.first_added() + added).expect("below");
                        link.send(ClientFrame::Unlisten { index });
                        Reply::Ok { id }
                    }
                    None => Reply::Failure {
                        id,
                        reason: "port forwarding not found".to_owned(),
                    },
                };
                let _ = reply.send(answer);
            }
        }
        None
    }

    /// Passes the answer of the server for a session through the master to the client.
    pub(super) fn answer_spawn(&mut self, request: u32, answer: Result<String, String>) {
        let Some(spawning) = self.added.spawns.remove(&request) else {
            return;
        };
        // the frame has the line without its newline, which the parser wants.
        let answer = answer.and_then(|line| match parse_connect(format!("{line}\n").as_bytes()) {
            Ok(Some(connect)) => Ok(connect),
            _ => Err("the server answered with a broken connect line".to_owned()),
        });
        let _ = spawning.send(answer);
    }

    /// Tells the clients of the master whose streams have ended.
    pub(super) fn end_streams(&mut self) {
        let hub = &self.hub;
        self.added.streams.retain(|(id, _)| hub.is_open(*id));
    }

    /// Passes the answer of the server for a forward of the master to its client. Returns
    /// whether the index was one of the master.
    pub(super) fn answer_added(&mut self, index: u32, answer: Result<u16, &str>) -> bool {
        let Some(added) = usize::try_from(index)
            .ok()
            .and_then(|i| i.checked_sub(self.first_added()))
        else {
            return false;
        };
        let Some((id, any_port, reply)) = self.added.waiting.remove(&index) else {
            // an answer on a later link, which nobody waits for.
            return true;
        };
        let answer = match answer {
            Ok(port) if any_port => Reply::RemotePort {
                id,
                port: port.into(),
            },
            Ok(_) => Reply::Ok { id },
            Err(reason) => {
                // a forward that does not listen is not asked for again.
                if let Some(forward) = self.added.forwards.get_mut(added) {
                    *forward = None;
                }
                Reply::Failure {
                    id,
                    reason: format!("remote port forwarding failed: {reason}"),
                }
            }
        };
        let _ = reply.send(answer);
        true
    }
}
