//! Local sockets of the streams of one side, each with a reader and a writer task.
//!
//! A socket is not read while its stream has no room, so a slow connection slows the program at
//! the other end instead of growing a queue.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ssj_proto::stream::{Side, StreamEvent, StreamFrame, StreamId, Streams, Target, Violation};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;

/// Maximum bytes per socket read.
const CHUNK: usize = 32 * 1024;
/// Capacity of the socket event queue, which holds the tasks back when full.
const EVENTS: usize = 64;

/// Interface for the local socket of a stream.
pub trait Socket: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> Socket for T {}

/// Event of a socket task.
#[derive(Debug)]
pub enum SocketEvent {
    /// Bytes read from the socket.
    Read(Vec<u8>),
    /// The socket closed its sending half.
    ReadEnd,
    /// The socket took this many more bytes.
    Wrote(usize),
    /// The socket failed.
    Failed,
}

/// Command for a writer task.
enum Write {
    Data(Vec<u8>),
    End,
}

/// Container for the tasks of one socket.
struct Task {
    to_socket: mpsc::UnboundedSender<Write>,
    /// Flag that stops the reader while the stream has no room.
    paused: Arc<(AtomicBool, Notify)>,
    /// Bytes read while the stream had no room.
    held: Vec<u8>,
    /// Whether the socket ended, which the stream learns after `held`.
    ended: bool,
    reader: JoinHandle<()>,
    /// Writer, aborted with the task unless [`Task::finish`] released it.
    writer: Option<JoinHandle<()>>,
}

impl Task {
    /// Stops the reader, and lets the writer shut the socket down after the queued bytes.
    fn finish(mut self) {
        self.writer = None;
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        self.reader.abort();
        if let Some(writer) = &self.writer {
            writer.abort();
        }
    }
}

/// Container for the results of [`Hub::handle`].
#[derive(Debug, Default)]
pub struct Handled {
    /// Streams that the other side opens, with their targets.
    pub opens: Vec<(StreamId, Target)>,
    /// Streams of this side that the other side refused, with the reasons.
    pub refused: Vec<(StreamId, String)>,
}

/// Manager for the streams of one side and their local sockets.
pub struct Hub {
    streams: Streams,
    tasks: HashMap<StreamId, Task>,
    /// Writes for streams of the other side whose socket is not connected yet.
    early: HashMap<StreamId, Vec<Write>>,
    events: mpsc::Sender<(StreamId, SocketEvent)>,
    events_rx: mpsc::Receiver<(StreamId, SocketEvent)>,
}

impl Hub {
    pub fn new(side: Side) -> Self {
        let (events, events_rx) = mpsc::channel(EVENTS);
        Self {
            streams: Streams::new(side),
            tasks: HashMap::new(),
            early: HashMap::new(),
            events,
            events_rx,
        }
    }

    /// Opens a stream to `target` for an accepted socket, or returns `None` and drops the socket
    /// when too many streams run.
    pub fn open(&mut self, target: Target, socket: impl Socket) -> Option<StreamId> {
        let id = self.streams.open(target)?;
        self.start(id, socket);
        Some(id)
    }

    /// Answers an open from [`Hub::handle`] with the connected socket.
    pub fn connected(&mut self, id: StreamId, socket: impl Socket) {
        if !self.streams.is_open(id) {
            return;
        }
        self.streams.accept(id);
        self.start(id, socket);
        if let Some(task) = self.tasks.get(&id) {
            for write in self.early.remove(&id).unwrap_or_default() {
                let _ = task.to_socket.send(write);
            }
        }
    }

    /// Answers an open from [`Hub::handle`] with the reason it failed.
    pub fn refuse(&mut self, id: StreamId, reason: &str) {
        self.early.remove(&id);
        self.streams.refuse(id, reason);
    }

    /// Handles a frame of the other side.
    ///
    /// The owner connects the returned opens and answers with [`Hub::connected`] or
    /// [`Hub::refuse`].
    pub fn handle(&mut self, frame: StreamFrame) -> Result<Handled, Violation> {
        let mut handled = Handled::default();
        for event in self.streams.handle(frame)? {
            match event {
                StreamEvent::Open { id, target } => handled.opens.push((id, target)),
                StreamEvent::Data { id, data } => self.pass_to_socket(id, Write::Data(data)),
                StreamEvent::End(id) => self.pass_to_socket(id, Write::End),
                StreamEvent::Room(id) => self.resume(id),
                StreamEvent::Refused { id, reason } => {
                    self.drop_stream(id);
                    handled.refused.push((id, reason));
                }
                StreamEvent::Closed(id) => self.drop_stream(id),
                StreamEvent::Opened(_) => {}
            }
        }
        Ok(handled)
    }

    /// Whether stream `id` is open.
    pub fn is_open(&self, id: StreamId) -> bool {
        self.streams.is_open(id)
    }

    /// Waits for the next socket event. Cancel safe.
    pub async fn event(&mut self) -> (StreamId, SocketEvent) {
        self.events_rx.recv().await.expect("the hub holds a sender")
    }

    /// Applies an event of [`Hub::event`].
    pub fn apply(&mut self, id: StreamId, event: SocketEvent) {
        let Some(task) = self.tasks.get_mut(&id) else {
            return;
        };
        match event {
            SocketEvent::Read(data) => {
                task.held.extend_from_slice(&data);
                self.resume(id);
            }
            SocketEvent::ReadEnd => {
                task.ended = true;
                self.resume(id);
            }
            SocketEvent::Wrote(n) => self.streams.delivered(id, n),
            SocketEvent::Failed => {
                self.streams.reset(id);
                self.drop_stream(id);
            }
        }
    }

    /// Whether [`Hub::next_frame`] has a frame to send.
    pub fn has_frames(&self) -> bool {
        self.streams.has_frames()
    }

    /// Returns the next frame for the other side, and drops finished streams.
    pub fn next_frame(&mut self) -> Option<StreamFrame> {
        let frame = self.streams.next_frame();
        for id in self.streams.take_finished() {
            // the writer ends the socket after the last data.
            if let Some(task) = self.tasks.remove(&id) {
                task.finish();
            }
            self.early.remove(&id);
        }
        frame
    }

    /// Prepares a new connection (see `Streams::reconnect`).
    pub fn reconnect(&mut self) {
        self.streams.reconnect();
    }

    /// Returns the number of open streams.
    pub fn len(&self) -> usize {
        self.streams.len()
    }

    pub fn is_empty(&self) -> bool {
        self.streams.is_empty()
    }

    fn start(&mut self, id: StreamId, socket: impl Socket) {
        let (read_half, write_half) = tokio::io::split(socket);
        let paused = Arc::new((AtomicBool::new(false), Notify::new()));
        let (to_socket, from_owner) = mpsc::unbounded_channel();
        let task = Task {
            to_socket,
            paused: paused.clone(),
            held: Vec::new(),
            ended: false,
            reader: tokio::spawn(read(id, read_half, paused, self.events.clone())),
            writer: Some(tokio::spawn(write(
                id,
                write_half,
                from_owner,
                self.events.clone(),
            ))),
        };
        self.tasks.insert(id, task);
    }

    fn pass_to_socket(&mut self, id: StreamId, write: Write) {
        match self.tasks.get(&id) {
            Some(task) => {
                let _ = task.to_socket.send(write);
            }
            // the socket is still connecting.
            None => self.early.entry(id).or_default().push(write),
        }
    }

    /// Passes held bytes to the stream, and resumes the reader while there is room.
    fn resume(&mut self, id: StreamId) {
        let Some(task) = self.tasks.get_mut(&id) else {
            return;
        };
        let taken = self.streams.write(id, &task.held);
        task.held.drain(..taken);
        if task.held.is_empty() && task.ended {
            self.streams.finish(id);
        }
        let (paused, notify) = &*task.paused;
        let full = !task.held.is_empty();
        paused.store(full, Ordering::Release);
        if !full {
            notify.notify_one();
        }
    }

    fn drop_stream(&mut self, id: StreamId) {
        self.tasks.remove(&id);
        self.early.remove(&id);
    }
}

/// Reads a socket until it ends, while its stream has room.
async fn read(
    id: StreamId,
    mut socket: impl AsyncRead + Unpin,
    paused: Arc<(AtomicBool, Notify)>,
    events: mpsc::Sender<(StreamId, SocketEvent)>,
) {
    let mut buf = vec![0u8; CHUNK];
    loop {
        let (is_paused, notify) = &*paused;
        while is_paused.load(Ordering::Acquire) {
            notify.notified().await;
        }
        let event = match socket.read(&mut buf).await {
            Ok(0) => SocketEvent::ReadEnd,
            Ok(n) => SocketEvent::Read(buf[..n].to_vec()),
            Err(_) => SocketEvent::Failed,
        };
        let last = !matches!(event, SocketEvent::Read(_));
        // pause before sending, since the owner may resume as soon as it gets the event.
        is_paused.store(true, Ordering::Release);
        if events.send((id, event)).await.is_err() || last {
            return;
        }
    }
}

/// Writes the commands of the owner to a socket, and reports the bytes written.
async fn write(
    id: StreamId,
    mut socket: impl AsyncWrite + Unpin,
    mut from_owner: mpsc::UnboundedReceiver<Write>,
    events: mpsc::Sender<(StreamId, SocketEvent)>,
) {
    while let Some(write) = from_owner.recv().await {
        let result = match write {
            Write::Data(data) => socket.write_all(&data).await.map(|()| data.len()),
            Write::End => socket.shutdown().await.map(|()| 0),
        };
        let event = match result {
            Ok(0) => continue,
            Ok(n) => SocketEvent::Wrote(n),
            Err(_) => SocketEvent::Failed,
        };
        let failed = matches!(event, SocketEvent::Failed);
        if events.send((id, event)).await.is_err() || failed {
            return;
        }
    }
}
