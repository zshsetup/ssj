//! Byte streams between the client and the server that survive a lost connection, for forwarded
//! connections (`-L`, `-R`, and `-D`).
//!
//! [`Streams`] is the state of the streams of one side, without any IO: the caller feeds it what
//! the local sockets send ([`Streams::write`]) and the frames of the other side
//! ([`Streams::handle`]), and takes from it the frames to send ([`Streams::next_frame`]) and what
//! happened to the streams ([`StreamEvent`]).
//!
//! Each side keeps the bytes that the other side has not acknowledged, at most [`WINDOW`] per
//! stream, and sends them again after a reconnect ([`Streams::reconnect`]). A `Data` frame carries
//! its offset, so the receiver drops what it has already, and a gap is a violation. The receiver
//! acknowledges bytes once its local socket has taken them, so a slow socket slows the sender down
//! instead of filling memory.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::frame::MAX_DATA_LEN;

/// Bytes of a stream that may be on their way without an acknowledgement. It is the flow control
/// of a stream, and bounds what each side keeps for a resend.
pub const WINDOW: u64 = 256 * 1024;
/// Streams of a session at once. More are refused.
pub const MAX_STREAMS: usize = 128;
/// Longest host name of a target.
pub const MAX_HOST_LEN: usize = 255;
/// Longest path of a Unix socket, and longest reason of a refusal.
pub const MAX_TEXT_LEN: usize = 1024;

/// Received bytes that are acknowledged before the socket has taken all of them.
const ACK_EVERY: u64 = WINDOW / 4;

/// Number of a stream. The client numbers its streams even and the server odd, from 0 and 1 up.
pub type StreamId = u32;

/// What a stream connects to on the side that did not open it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Target {
    Tcp {
        host: String,
        port: u16,
    },
    Unix(String),
    /// The remote forward (`-R`) of this index, whose target only the client knows.
    Forward(u32),
}

/// Where the server listens for a remote forward (`-R`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ListenAt {
    /// A port, and the address that the client asks for (`None` for the default one).
    Tcp {
        host: Option<String>,
        port: u16,
    },
    Unix(String),
}

impl ListenAt {
    /// Whether the frame that carries it may be sent.
    pub fn valid(&self) -> bool {
        match self {
            Self::Tcp { host, .. } => host.as_ref().is_none_or(|h| h.len() <= MAX_HOST_LEN),
            Self::Unix(path) => (1..=MAX_TEXT_LEN).contains(&path.len()),
        }
    }
}

/// Remote forwards of a session at once.
pub const MAX_LISTENERS: u32 = 64;

/// Frame of a stream, which both sides send.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamFrame {
    /// Opens stream `id` to `target`. Data may follow at once.
    Open { id: StreamId, target: Target },
    /// The side that got `Open` reached the target.
    Opened(StreamId),
    /// The side that got `Open` did not reach the target, and the stream ends.
    Refused { id: StreamId, reason: String },
    /// The bytes of stream `id` from `offset` on.
    Data {
        id: StreamId,
        offset: u64,
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    /// The bytes of stream `id` that the local socket took in all, and whether the end came too.
    Ack {
        id: StreamId,
        received: u64,
        end: bool,
    },
    /// The sender of stream `id` is done after `at` bytes (a half-close).
    End { id: StreamId, at: u64 },
    /// Stream `id` failed, or is unknown to the sender: both sides drop it.
    Close(StreamId),
}

impl StreamFrame {
    /// Whether the values are in range: a frame with data carries some, and texts are bounded.
    pub fn valid(&self) -> bool {
        match self {
            Self::Open { target, .. } => match target {
                Target::Tcp { host, .. } => (1..=MAX_HOST_LEN).contains(&host.len()),
                Target::Unix(path) => (1..=MAX_TEXT_LEN).contains(&path.len()),
                Target::Forward(_) => true,
            },
            Self::Refused { reason, .. } => reason.len() <= MAX_TEXT_LEN,
            Self::Data { data, .. } => (1..=MAX_DATA_LEN).contains(&data.len()),
            _ => true,
        }
    }
}

/// Which side the streams belong to, which decides the numbers of the streams that it opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Client,
    Server,
}

impl Side {
    fn first_id(self) -> StreamId {
        match self {
            Self::Client => 0,
            Self::Server => 1,
        }
    }
}

/// What happened to a stream, for the caller to act on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamEvent {
    /// The other side opens a stream: connect to `target`, then [`Streams::accept`] or
    /// [`Streams::refuse`].
    Open { id: StreamId, target: Target },
    /// A stream that this side opened reached its target.
    Opened(StreamId),
    /// A stream that this side opened did not reach its target, and is gone.
    Refused { id: StreamId, reason: String },
    /// Bytes for the local socket. Once it took them, report it with [`Streams::delivered`].
    Data { id: StreamId, data: Vec<u8> },
    /// The other side is done: shut down the writing half of the local socket.
    End(StreamId),
    /// The stream has room again for [`Streams::write`].
    Room(StreamId),
    /// The stream is gone: both sides are done, or it failed. Close the local socket.
    Closed(StreamId),
}

/// Breach of the rules of the streams by the other side, which ends the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Violation;

/// Container for the state of one stream.
#[derive(Debug, Default)]
struct Stream {
    /// The target, while this side opened the stream and has no answer yet.
    unanswered: Option<Target>,
    /// This side accepted a stream of the other side, and the answer is to be sent again after a
    /// reconnect.
    accepted: bool,
    /// The first byte that the other side has not acknowledged.
    acked: u64,
    /// The bytes from `acked` on, which may still be needed for a resend.
    unacked: VecDeque<u8>,
    /// The first byte not sent on this connection.
    sent: u64,
    /// The local socket is done writing.
    ending: bool,
    end_sent: bool,
    end_acked: bool,
    /// The bytes received in all, and how many of them the local socket took.
    received: u64,
    delivered: u64,
    /// What the last `Ack` of this side said.
    ack_sent: (u64, bool),
    /// Where the other side ends, once it said so.
    end_at: Option<u64>,
    end_reported: bool,
    /// The window was full when the caller wrote, so it waits for [`StreamEvent::Room`].
    waiting: bool,
}

impl Stream {
    fn end(&self) -> u64 {
        self.acked + self.unacked.len() as u64
    }

    fn room(&self) -> usize {
        WINDOW.saturating_sub(self.unacked.len() as u64) as usize
    }

    /// Whether everything is said and acknowledged in both directions.
    fn finished(&self) -> bool {
        self.end_acked
            && self.end_at == Some(self.delivered)
            && self.ack_sent == (self.delivered, true)
    }

    /// The `Ack` that is due: all that the socket took when it took everything, or a quarter of
    /// the window, and the end once it is reached.
    fn due_ack(&self) -> Option<(u64, bool)> {
        let end = self.end_at == Some(self.delivered);
        let (acked, end_acked) = self.ack_sent;
        let idle = self.delivered == self.received;
        ((self.delivered > acked && (idle || self.delivered - acked >= ACK_EVERY))
            || end != end_acked)
            .then_some((self.delivered, end))
    }
}

/// Manager for the streams of one side of a session.
#[derive(Debug)]
pub struct Streams {
    side: Side,
    /// The number of the next stream that this side opens.
    next_id: StreamId,
    /// The lowest number of the other side that it has not opened yet.
    peer_next: StreamId,
    streams: BTreeMap<StreamId, Stream>,
    /// Frames to send before data, in order.
    control: VecDeque<StreamFrame>,
    /// The stream that sent data last, so that the next one gets a turn.
    turn: StreamId,
}

impl Streams {
    pub fn new(side: Side) -> Self {
        let other = match side {
            Side::Client => Side::Server,
            Side::Server => Side::Client,
        };
        Self {
            side,
            next_id: side.first_id(),
            peer_next: other.first_id(),
            streams: BTreeMap::new(),
            control: VecDeque::new(),
            turn: 0,
        }
    }

    /// Opens a stream to `target`, or returns `None` when [`MAX_STREAMS`] run.
    pub fn open(&mut self, target: Target) -> Option<StreamId> {
        if self.streams.len() >= MAX_STREAMS {
            return None;
        }
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(2)?;
        self.control.push_back(StreamFrame::Open {
            id,
            target: target.clone(),
        });
        self.streams.insert(
            id,
            Stream {
                unanswered: Some(target),
                ..Stream::default()
            },
        );
        Some(id)
    }

    /// Answers [`StreamEvent::Open`]: the target is reached.
    pub fn accept(&mut self, id: StreamId) {
        if let Some(stream) = self.streams.get_mut(&id) {
            stream.accepted = true;
            self.control.push_back(StreamFrame::Opened(id));
        }
    }

    /// Answers [`StreamEvent::Open`]: the target is not reached, and the stream is gone.
    pub fn refuse(&mut self, id: StreamId, reason: &str) {
        if self.streams.remove(&id).is_some() {
            let mut reason = reason.to_owned();
            reason.truncate(reason.floor_char_boundary(MAX_TEXT_LEN));
            self.control.push_back(StreamFrame::Refused { id, reason });
        }
    }

    /// How many bytes [`Streams::write`] takes now.
    pub fn room(&self, id: StreamId) -> usize {
        self.streams.get(&id).map_or(0, Stream::room)
    }

    /// Takes bytes that the local socket sent, as many as there is room for, and returns how
    /// many. With fewer than offered, [`StreamEvent::Room`] tells when to go on.
    pub fn write(&mut self, id: StreamId, data: &[u8]) -> usize {
        let Some(stream) = self.streams.get_mut(&id).filter(|s| !s.ending) else {
            return 0;
        };
        let taken = data.len().min(stream.room());
        stream.unacked.extend(&data[..taken]);
        stream.waiting = taken < data.len();
        taken
    }

    /// The local socket is done writing: the other side gets the end after the bytes before it.
    pub fn finish(&mut self, id: StreamId) {
        if let Some(stream) = self.streams.get_mut(&id) {
            stream.ending = true;
        }
    }

    /// Drops a stream whose local socket failed, and tells the other side.
    pub fn reset(&mut self, id: StreamId) {
        if self.streams.remove(&id).is_some() {
            self.control.push_back(StreamFrame::Close(id));
        }
    }

    /// The local socket took `n` more of the bytes of [`StreamEvent::Data`].
    pub fn delivered(&mut self, id: StreamId, n: usize) {
        if let Some(stream) = self.streams.get_mut(&id) {
            stream.delivered = (stream.delivered + n as u64).min(stream.received);
        }
    }

    /// Whether a stream with this number runs.
    pub fn is_open(&self, id: StreamId) -> bool {
        self.streams.contains_key(&id)
    }

    /// How many streams run.
    pub fn len(&self) -> usize {
        self.streams.len()
    }

    pub fn is_empty(&self) -> bool {
        self.streams.is_empty()
    }

    /// Starts over on a new connection: the opens and answers that may be lost go again, each
    /// stream says how far it got, and the bytes after the last acknowledgement go again.
    pub fn reconnect(&mut self) {
        self.control.clear();
        for (&id, stream) in &mut self.streams {
            if let Some(target) = &stream.unanswered {
                self.control.push_back(StreamFrame::Open {
                    id,
                    target: target.clone(),
                });
            }
            if stream.accepted {
                self.control.push_back(StreamFrame::Opened(id));
            }
            let end = stream.end_at == Some(stream.delivered);
            stream.ack_sent = (stream.delivered, end);
            self.control.push_back(StreamFrame::Ack {
                id,
                received: stream.delivered,
                end,
            });
            stream.sent = stream.acked;
            stream.end_sent = false;
        }
    }

    /// Takes a frame of the other side, and returns what it means for the streams.
    pub fn handle(&mut self, frame: StreamFrame) -> Result<Vec<StreamEvent>, Violation> {
        let mut events = Vec::new();
        match frame {
            StreamFrame::Open { id, target } => {
                if self.mine(id) {
                    return Err(Violation);
                }
                if id < self.peer_next {
                    // a resend of a stream that is open already, or gone.
                    if !self.streams.contains_key(&id) {
                        self.control.push_back(StreamFrame::Close(id));
                    }
                    return Ok(events);
                }
                if id != self.peer_next {
                    return Err(Violation);
                }
                self.peer_next = id.checked_add(2).ok_or(Violation)?;
                if self.streams.len() >= MAX_STREAMS {
                    self.control.push_back(StreamFrame::Refused {
                        id,
                        reason: "too many streams".to_owned(),
                    });
                } else {
                    self.streams.insert(id, Stream::default());
                    events.push(StreamEvent::Open { id, target });
                }
            }
            StreamFrame::Opened(id) => {
                self.known(id)?;
                if let Some(stream) = self.streams.get_mut(&id)
                    && stream.unanswered.take().is_some()
                {
                    events.push(StreamEvent::Opened(id));
                }
            }
            StreamFrame::Refused { id, reason } => {
                self.known(id)?;
                if self.streams.remove(&id).is_some() {
                    events.push(StreamEvent::Refused { id, reason });
                }
            }
            StreamFrame::Data { id, offset, data } => {
                self.known(id)?;
                let Some(stream) = self.streams.get_mut(&id) else {
                    return Ok(events);
                };
                let end = offset.checked_add(data.len() as u64).ok_or(Violation)?;
                if offset > stream.received
                    || end > stream.delivered + WINDOW
                    || stream.end_at.is_some_and(|at| end > at)
                {
                    return Err(Violation);
                }
                if end > stream.received {
                    let new = data[(stream.received - offset) as usize..].to_vec();
                    stream.received = end;
                    events.push(StreamEvent::Data { id, data: new });
                }
            }
            StreamFrame::Ack { id, received, end } => {
                self.known(id)?;
                let Some(stream) = self.streams.get_mut(&id) else {
                    // the other side still has a stream that this side dropped.
                    self.control.push_back(StreamFrame::Close(id));
                    return Ok(events);
                };
                if received > stream.end() || (end && !stream.ending) {
                    return Err(Violation);
                }
                if received > stream.acked {
                    let n = (received - stream.acked) as usize;
                    stream.unacked.drain(..n);
                    stream.acked = received;
                    stream.sent = stream.sent.max(received);
                    if std::mem::take(&mut stream.waiting) {
                        events.push(StreamEvent::Room(id));
                    }
                }
                stream.end_acked |= end && received == stream.end();
            }
            StreamFrame::End { id, at } => {
                self.known(id)?;
                if let Some(stream) = self.streams.get_mut(&id) {
                    if at < stream.received || stream.end_at.is_some_and(|known| known != at) {
                        return Err(Violation);
                    }
                    stream.end_at = Some(at);
                }
            }
            StreamFrame::Close(id) => {
                self.known(id)?;
                if self.streams.remove(&id).is_some() {
                    events.push(StreamEvent::Closed(id));
                }
            }
        }
        self.report_ends(&mut events);
        Ok(events)
    }

    /// Whether [`Streams::next_frame`] has a frame.
    pub fn has_frames(&self) -> bool {
        !self.control.is_empty()
            || self.streams.values().any(|s| {
                s.due_ack().is_some()
                    || s.sent < s.end()
                    || (s.ending && !s.end_sent && s.sent == s.end())
            })
    }

    /// The next frame to send: answers and acknowledgements first, then the data of the streams
    /// in turn, then their ends.
    pub fn next_frame(&mut self) -> Option<StreamFrame> {
        if let Some(frame) = self.control.pop_front() {
            return Some(frame);
        }
        for (&id, stream) in &mut self.streams {
            if let Some((received, end)) = stream.due_ack() {
                stream.ack_sent = (received, end);
                return Some(StreamFrame::Ack { id, received, end });
            }
        }
        let after = self.streams.range(self.turn.wrapping_add(1)..);
        let before = self.streams.range(..=self.turn);
        let next = after
            .chain(before)
            .find(|(_, s)| s.sent < s.end())
            .map(|(&id, _)| id);
        if let Some(id) = next {
            let stream = self.streams.get_mut(&id).expect("found above");
            let from = (stream.sent - stream.acked) as usize;
            let len = (stream.unacked.len() - from).min(MAX_DATA_LEN);
            let data: Vec<u8> = stream.unacked.range(from..from + len).copied().collect();
            let offset = stream.sent;
            stream.sent += len as u64;
            self.turn = id;
            return Some(StreamFrame::Data { id, offset, data });
        }
        for (&id, stream) in &mut self.streams {
            if stream.ending && !stream.end_sent && stream.sent == stream.end() {
                stream.end_sent = true;
                return Some(StreamFrame::End {
                    id,
                    at: stream.end(),
                });
            }
        }
        None
    }

    /// Drops the streams that are done in both directions, once their last acknowledgement is
    /// sent, and returns them for the caller to close.
    pub fn take_finished(&mut self) -> Vec<StreamId> {
        let done: Vec<StreamId> = self
            .streams
            .iter()
            .filter(|(_, s)| s.finished())
            .map(|(&id, _)| id)
            .collect();
        for id in &done {
            self.streams.remove(id);
        }
        done
    }

    fn mine(&self, id: StreamId) -> bool {
        id % 2 == self.side.first_id()
    }

    /// Fails for a number that no side has opened yet.
    fn known(&self, id: StreamId) -> Result<(), Violation> {
        let next = if self.mine(id) {
            self.next_id
        } else {
            self.peer_next
        };
        if id < next { Ok(()) } else { Err(Violation) }
    }

    /// Reports the end of the streams whose bytes have all arrived.
    fn report_ends(&mut self, events: &mut Vec<StreamEvent>) {
        for (&id, stream) in &mut self.streams {
            if !stream.end_reported && stream.end_at == Some(stream.received) {
                stream.end_reported = true;
                events.push(StreamEvent::End(id));
            }
        }
    }
}
