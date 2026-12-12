//! The local sockets of the streams of one side (see `ssj_proto::stream`): a task reads each socket
//! and another writes it, and [`Hub`] passes their bytes to the state of the streams and back.
//!
//! The owner (the session on the server, the client) calls [`Hub::event`] in its loop and
//! [`Hub::apply`] with what it returns, gives [`Hub::handle`] the frames of the other side, and
//! sends what [`Hub::next_frame`] returns. A socket stops being read while its stream has no room,
//! so a slow connection slows the program at the other end of the socket, and no queue grows.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ssj_proto::stream::{Side, StreamEvent, StreamFrame, StreamId, Streams, Target, Violation};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;

/// Bytes read from a socket at once.
const CHUNK: usize = 32 * 1024;
/// Events of the sockets that may wait for the owner. A full queue holds the tasks back.
const EVENTS: usize = 64;

/// A local socket of a stream: a TCP connection, or a Unix socket.
pub trait Socket: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> Socket for T {}

/// What the task of a socket reports.
#[derive(Debug)]
pub enum SocketEvent {
    /// Bytes that the socket sent.
    Read(Vec<u8>),
    /// The socket is done sending.
    ReadEnd,
    /// The socket took this many more bytes.
    Wrote(usize),
    /// The socket failed.
    Failed,
}

/// What a writer task gets.
enum Write {
    Data(Vec<u8>),
    End,
}

/// Container for the tasks of one socket.
struct Task {
    to_socket: mpsc::UnboundedSender<Write>,
    /// Set while the stream has no room, which stops the reader.
    paused: Arc<(AtomicBool, Notify)>,
    /// Bytes that were read when the stream had no room for them.
    held: Vec<u8>,
    /// The socket ended its sending, which the stream hears after `held`.
    ended: bool,
    reader: JoinHandle<()>,
    /// The writer, which is stopped with the task unless it was let go by [`Task::finish`].
    writer: Option<JoinHandle<()>>,
}

impl Task {
    /// Lets the writer shut the socket down after what it was given, and stops the reader.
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

/// What [`Hub::handle`] found in a frame.
#[derive(Debug, Default)]
pub struct Handled {
    /// Streams that the other side opens, with their targets.
    pub opens: Vec<(StreamId, Target)>,
    /// Streams of this side that the other side could not connect, with the reasons.
    pub refused: Vec<(StreamId, String)>,
}

/// Manager for the streams of one side and their local sockets.
pub struct Hub {
    streams: Streams,
    tasks: HashMap<StreamId, Task>,
    /// What arrived for a stream of the other side before its socket was connected.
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

    /// Opens a stream to `target` for a socket that this side accepted. `None` when too many
    /// streams run, and the socket is closed.
    pub fn open(&mut self, target: Target, socket: impl Socket) -> Option<StreamId> {
        let id = self.streams.open(target)?;
        self.start(id, socket);
        Some(id)
    }

    /// Answers a request of [`Hub::handle`] to open a stream with the socket to its target.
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

    /// Answers a request of [`Hub::handle`] to open a stream with the reason it failed.
    pub fn refuse(&mut self, id: StreamId, reason: &str) {
        self.early.remove(&id);
        self.streams.refuse(id, reason);
    }

    /// Takes a frame of the other side. Returns the streams that the other side opens, for the
    /// owner to connect and answer with [`Hub::connected`] or [`Hub::refuse`], and those of this
    /// side that the other side refused.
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

    /// Whether the stream of `id` still runs.
    pub fn is_open(&self, id: StreamId) -> bool {
        self.streams.is_open(id)
    }

    /// Waits for the next event of a socket. It is safe to cancel.
    pub async fn event(&mut self) -> (StreamId, SocketEvent) {
        self.events_rx.recv().await.expect("the hub holds a sender")
    }

    /// Acts on an event of [`Hub::event`].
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

    /// Whether [`Hub::next_frame`] has a frame.
    pub fn has_frames(&self) -> bool {
        self.streams.has_frames()
    }

    /// Returns the next frame for the other side, and drops the streams that are done.
    pub fn next_frame(&mut self) -> Option<StreamFrame> {
        let frame = self.streams.next_frame();
        for id in self.streams.take_finished() {
            // the socket took all the data, and its writer ends it on its own.
            if let Some(task) = self.tasks.remove(&id) {
                task.finish();
            }
            self.early.remove(&id);
        }
        frame
    }

    /// Starts over on a new connection (see `Streams::reconnect`).
    pub fn reconnect(&mut self) {
        self.streams.reconnect();
    }

    /// Returns how many streams run.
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
            // the socket of a stream of the other side is still being connected.
            None => self.early.entry(id).or_default().push(write),
        }
    }

    /// Gives the stream what the socket read, and reads on while there is room.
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
        // the owner decides whether there is room for more before the next read, and it may do so
        // as soon as the event is sent.
        is_paused.store(true, Ordering::Release);
        if events.send((id, event)).await.is_err() || last {
            return;
        }
    }
}

/// Writes what the owner sends to a socket, and reports how much it took.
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
