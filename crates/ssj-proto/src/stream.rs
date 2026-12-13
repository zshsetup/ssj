//! Byte streams of forwarded connections that survive a lost connection, without IO.
//!
//! Each side keeps unacknowledged bytes, at most [`WINDOW`] per stream, and resends them after a
//! reconnect. `Data` frames carry their offset, so duplicates are dropped and a gap is a violation.
//! The receiver acknowledges bytes once its socket took them, so a slow socket slows the sender.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::frame::MAX_DATA_LEN;

/// Unacknowledged bytes per stream, which bounds both flow and the resend buffer.
pub const WINDOW: u64 = 256 * 1024;
/// Maximum number of open streams per session.
pub const MAX_STREAMS: usize = 128;
/// Maximum length of a target host name.
pub const MAX_HOST_LEN: usize = 255;
/// Maximum length of a socket path and of a refusal reason.
pub const MAX_TEXT_LEN: usize = 1024;

/// Delivered bytes that trigger an acknowledgement before all data is delivered.
const ACK_EVERY: u64 = WINDOW / 4;

/// Stream number: even for streams of the client, odd for those of the server.
pub type StreamId = u32;

/// Destination of a stream on the side that did not open it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Target {
    Tcp {
        host: String,
        port: u16,
    },
    Unix(String),
    /// Remote forward (`-R`) of this index, whose target only the client knows.
    Forward(u32),
}

/// Listen address of a remote forward (`-R`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ListenAt {
    /// Port, and the address to bind (`None` for the default).
    Tcp {
        host: Option<String>,
        port: u16,
    },
    Unix(String),
}

impl ListenAt {
    /// Whether the host or the path has a valid length.
    pub fn valid(&self) -> bool {
        match self {
            Self::Tcp { host, .. } => host.as_ref().is_none_or(|h| h.len() <= MAX_HOST_LEN),
            Self::Unix(path) => (1..=MAX_TEXT_LEN).contains(&path.len()),
        }
    }
}

/// Maximum number of remote forwards per session.
pub const MAX_LISTENERS: u32 = 64;

/// Stream frame that both sides send.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamFrame {
    /// Opens stream `id` to `target`. Data may follow at once.
    Open { id: StreamId, target: Target },
    /// The target is reached.
    Opened(StreamId),
    /// The target is not reached, and the stream ends.
    Refused { id: StreamId, reason: String },
    /// Bytes of stream `id` from `offset` on.
    Data {
        id: StreamId,
        offset: u64,
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    /// Total bytes the receiving socket took, and whether it saw the end.
    Ack {
        id: StreamId,
        received: u64,
        end: bool,
    },
    /// The sender of stream `id` is done after `at` bytes (a half-close).
    End { id: StreamId, at: u64 },
    /// Stream `id` failed or is unknown, and both sides drop it.
    Close(StreamId),
}

impl StreamFrame {
    /// Whether data is not empty and texts are in range.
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

/// Side of the session, which decides the numbers of the streams it opens.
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

/// Change of a stream that the caller acts on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamEvent {
    /// The other side opens a stream. The caller connects to `target` and answers with
    /// [`Streams::accept`] or [`Streams::refuse`].
    Open { id: StreamId, target: Target },
    /// A stream of this side reached its target.
    Opened(StreamId),
    /// A stream of this side did not reach its target, and is gone.
    Refused { id: StreamId, reason: String },
    /// Bytes for the local socket, to be confirmed with [`Streams::delivered`].
    Data { id: StreamId, data: Vec<u8> },
    /// The other side is done, so the caller shuts down writing to the socket.
    End(StreamId),
    /// The stream has room for [`Streams::write`] again.
    Room(StreamId),
    /// The stream is done or failed, so the caller closes the socket.
    Closed(StreamId),
}

/// Protocol breach by the other side, which ends the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Violation;

/// Container for the state of one stream.
#[derive(Debug, Default)]
struct Stream {
    /// Target of a stream of this side, until the answer arrives.
    unanswered: Option<Target>,
    /// Whether this side accepted the stream, so the answer is resent after a reconnect.
    accepted: bool,
    /// First byte the other side has not acknowledged.
    acked: u64,
    /// Bytes from `acked` on, kept for a resend.
    unacked: VecDeque<u8>,
    /// First byte not yet sent on this connection.
    sent: u64,
    /// Whether the local socket is done writing.
    ending: bool,
    end_sent: bool,
    end_acked: bool,
    /// Total bytes received, and how many of them the local socket took.
    received: u64,
    delivered: u64,
    /// Content of the last `Ack` sent.
    ack_sent: (u64, bool),
    /// End offset of the other side, once known.
    end_at: Option<u64>,
    end_reported: bool,
    /// Whether a write found the window full, so the caller waits for [`StreamEvent::Room`].
    waiting: bool,
}

impl Stream {
    fn end(&self) -> u64 {
        self.acked + self.unacked.len() as u64
    }

    fn room(&self) -> usize {
        WINDOW.saturating_sub(self.unacked.len() as u64) as usize
    }

    /// Whether both directions are ended and acknowledged.
    fn finished(&self) -> bool {
        self.end_acked
            && self.end_at == Some(self.delivered)
            && self.ack_sent == (self.delivered, true)
    }

    /// Returns the `Ack` that is due: after all received bytes or a quarter of the window are
    /// delivered, or at the end.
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
    /// Number of the next stream this side opens.
    next_id: StreamId,
    /// Lowest number the other side has not opened yet.
    peer_next: StreamId,
    streams: BTreeMap<StreamId, Stream>,
    /// Frames to send before data, in order.
    control: VecDeque<StreamFrame>,
    /// Stream that sent data last, so the next one gets a turn.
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

    /// Opens a stream to `target`, or returns `None` at [`MAX_STREAMS`].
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

    /// Answers [`StreamEvent::Open`] after the target is reached.
    pub fn accept(&mut self, id: StreamId) {
        if let Some(stream) = self.streams.get_mut(&id) {
            stream.accepted = true;
            self.control.push_back(StreamFrame::Opened(id));
        }
    }

    /// Answers [`StreamEvent::Open`] when the target is not reached, and drops the stream.
    pub fn refuse(&mut self, id: StreamId, reason: &str) {
        if self.streams.remove(&id).is_some() {
            let mut reason = reason.to_owned();
            reason.truncate(reason.floor_char_boundary(MAX_TEXT_LEN));
            self.control.push_back(StreamFrame::Refused { id, reason });
        }
    }

    /// Returns how many bytes [`Streams::write`] takes now.
    pub fn room(&self, id: StreamId) -> usize {
        self.streams.get(&id).map_or(0, Stream::room)
    }

    /// Queues bytes from the local socket as far as there is room, and returns how many.
    /// [`StreamEvent::Room`] follows when it took fewer than offered.
    pub fn write(&mut self, id: StreamId, data: &[u8]) -> usize {
        let Some(stream) = self.streams.get_mut(&id).filter(|s| !s.ending) else {
            return 0;
        };
        let taken = data.len().min(stream.room());
        stream.unacked.extend(&data[..taken]);
        stream.waiting = taken < data.len();
        taken
    }

    /// Ends the stream from this side after the bytes written so far.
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

    /// Records that the local socket took `n` more bytes of [`StreamEvent::Data`].
    pub fn delivered(&mut self, id: StreamId, n: usize) {
        if let Some(stream) = self.streams.get_mut(&id) {
            stream.delivered = (stream.delivered + n as u64).min(stream.received);
        }
    }

    /// Whether stream `id` is open.
    pub fn is_open(&self, id: StreamId) -> bool {
        self.streams.contains_key(&id)
    }

    /// Returns the number of open streams.
    pub fn len(&self) -> usize {
        self.streams.len()
    }

    pub fn is_empty(&self) -> bool {
        self.streams.is_empty()
    }

    /// Prepares a new connection: resends opens, answers, and unacknowledged bytes, and the
    /// progress of each stream.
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

    /// Handles a frame of the other side and returns the resulting events.
    pub fn handle(&mut self, frame: StreamFrame) -> Result<Vec<StreamEvent>, Violation> {
        let mut events = Vec::new();
        match frame {
            StreamFrame::Open { id, target } => {
                if self.mine(id) {
                    return Err(Violation);
                }
                if id < self.peer_next {
                    // a resend of a stream that is open or gone.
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

    /// Whether [`Streams::next_frame`] has a frame to send.
    pub fn has_frames(&self) -> bool {
        !self.control.is_empty()
            || self.streams.values().any(|s| {
                s.due_ack().is_some()
                    || s.sent < s.end()
                    || (s.ending && !s.end_sent && s.sent == s.end())
            })
    }

    /// Returns the next frame: control frames first, then data of each stream in turn, then
    /// ends.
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

    /// Drops the finished streams whose last acknowledgement is sent, and returns them.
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

    /// Fails for a stream number not opened yet.
    fn known(&self, id: StreamId) -> Result<(), Violation> {
        let next = if self.mine(id) {
            self.next_id
        } else {
            self.peer_next
        };
        if id < next { Ok(()) } else { Err(Violation) }
    }

    /// Reports the end of each stream whose bytes have all arrived.
    fn report_ends(&mut self, events: &mut Vec<StreamEvent>) {
        for (&id, stream) in &mut self.streams {
            if !stream.end_reported && stream.end_at == Some(stream.received) {
                stream.end_reported = true;
                events.push(StreamEvent::End(id));
            }
        }
    }
}
