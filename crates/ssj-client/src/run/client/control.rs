//! Requests of the master clients that the session handles: `-O exit`, remote forwards, and
//! sibling sessions.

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
    /// Forwards by index after those of the command line. A cancelled one is `None`.
    forwards: Vec<Option<(ListenAt, Target)>>,
    /// Pending answers by index: the request id, whether any port was asked, and the reply
    /// channel.
    waiting: HashMap<u32, (u32, bool, oneshot::Sender<Reply>)>,
    /// Stdio forward streams of master clients, with their end notification.
    streams: Vec<(StreamId, oneshot::Sender<()>)>,
    /// Sibling sessions being started, by request.
    spawns: HashMap<u32, Spawning>,
    next_spawn: u32,
}

/// Reply channel for the connect data of a sibling session.
type Spawning = oneshot::Sender<Result<Connect, String>>;

impl Client {
    /// Returns the index of the first master forward.
    fn first_added(&self) -> usize {
        self.params.remote.forwards.len()
    }

    /// Returns remote forward `index` of the command line or the master.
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

    /// Asks for the listeners of the master forwards on a new link, and fails pending sibling
    /// sessions, whose answers the server forgets.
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

    /// Handles a request of a master client.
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
                self.open_remote(id, at, target, reply, link);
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
                let _ = reply.send(self.describe());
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
                let _ = reply.send(self.close_remote(id, &at, &target, link));
            }
        }
        None
    }

    /// Asks the server to listen for a remote forward of `-O forward`, unless it exists.
    fn open_remote(
        &mut self,
        id: u32,
        at: ListenAt,
        target: Target,
        reply: oneshot::Sender<Reply>,
        link: &Link,
    ) {
        let known = self
            .params
            .remote
            .forwards
            .iter()
            .chain(self.added.forwards.iter().flatten());
        // an existing forward is fine, as with `ssh`.
        if known.into_iter().any(|(a, t)| *a == at && *t == target) {
            let _ = reply.send(Reply::Ok { id });
            return;
        }
        let index = self.first_added() + self.added.forwards.len();
        let Some(index) = u32::try_from(index).ok().filter(|i| *i < MAX_LISTENERS) else {
            let reason = "too many remote forwards".to_owned();
            let _ = reply.send(Reply::Failure { id, reason });
            return;
        };
        let any_port = matches!(at, ListenAt::Tcp { port: 0, .. });
        vlog!(1, "master: remote forward {index} at {at:?} to {target:?}");
        self.added.forwards.push(Some((at.clone(), target)));
        self.added.waiting.insert(index, (id, any_port, reply));
        link.send(ClientFrame::Listen { index, at });
    }

    /// Returns the description of the session for `-O conninfo`.
    fn describe(&self) -> crate::master::Description {
        let tier = &self.params.tiers[self.current];
        let peer = match tier {
            crate::run::Tier::Udp { addr, .. } => Some(*addr),
            crate::run::Tier::Relay { addr, .. } => Some(*addr),
            crate::run::Tier::Stream { .. } => None,
        };
        crate::master::Description {
            session: self.params.connect.id.as_str().to_owned(),
            transport: Some(tier.name().to_owned()),
            peer,
            streams: self.hub.len(),
        }
    }

    /// Stops a remote forward of `-O cancel`, and returns the answer for the client.
    fn close_remote(&mut self, id: u32, at: &ListenAt, target: &Target, link: &Link) -> Reply {
        let found = self
            .added
            .forwards
            .iter()
            .position(|f| f.as_ref().is_some_and(|(a, t)| a == at && t == target));
        match found {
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
        }
    }

    /// Passes the answer for a sibling session to the client.
    pub(super) fn answer_spawn(&mut self, request: u32, answer: Result<String, String>) {
        let Some(spawning) = self.added.spawns.remove(&request) else {
            return;
        };
        // the parser needs the newline that the frame omits.
        let answer = answer.and_then(|line| match parse_connect(format!("{line}\n").as_bytes()) {
            Ok(Some(connect)) => Ok(connect),
            _ => Err("the server answered with a broken connect line".to_owned()),
        });
        let _ = spawning.send(answer);
    }

    /// Notifies master clients whose streams ended.
    pub(super) fn end_streams(&mut self) {
        let hub = &self.hub;
        self.added.streams.retain(|(id, _)| hub.is_open(*id));
    }

    /// Passes the answer for a master forward to its client, and returns whether `index` is one.
    pub(super) fn answer_added(&mut self, index: u32, answer: Result<u16, &str>) -> bool {
        let Some(added) = usize::try_from(index)
            .ok()
            .and_then(|i| i.checked_sub(self.first_added()))
        else {
            return false;
        };
        let Some((id, any_port, reply)) = self.added.waiting.remove(&index) else {
            // a repeated answer on a later link.
            return true;
        };
        let answer = match answer {
            Ok(port) if any_port => Reply::RemotePort {
                id,
                port: port.into(),
            },
            Ok(_) => Reply::Ok { id },
            Err(reason) => {
                // a failed forward is not requested again.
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
