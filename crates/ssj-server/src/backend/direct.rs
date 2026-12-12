//! Backend that runs the program on a pseudo terminal of its own, or on pipes for a session without
//! a terminal.

use std::io;
use std::pin::Pin;
use std::process::Stdio;
use std::task::{Context, Poll};

use pty_process::Size;
use ssj_proto::pipes::{Channel, encode};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout};

use super::{Backend, Parts, SessionId, Shell, ShellWriter, SpawnSpec, WindowSize};

/// Bytes read from one pipe for one record.
const PIPE_CHUNK: usize = 64 * 1024;

/// Backend that runs the shell as a child of the server, which ends with the server.
#[derive(Clone, Copy, Debug, Default)]
pub struct Direct;

/// Shell on a PTY owned by the server process, or on pipes.
pub enum DirectShell {
    Pty { pty: pty_process::Pty, child: Child },
    Pipes(Child),
}

/// Output side of a [`DirectShell`]: the terminal, or the records of the pipes.
pub enum DirectReader {
    Pty(pty_process::OwnedReadPty),
    Pipes(Box<PipeReader>),
}

/// Input side of a [`DirectShell`]. A pipe is `None` once its end was sent.
pub enum DirectWriter {
    Pty(pty_process::OwnedWritePty),
    Pipe(Option<ChildStdin>),
}

fn to_size(size: WindowSize) -> Size {
    Size::new_with_pixel(size.rows(), size.cols(), size.xpixel(), size.ypixel())
}

fn to_io(err: pty_process::Error) -> io::Error {
    io::Error::other(err)
}

impl Backend for Direct {
    type Shell = DirectShell;

    const SURVIVES_SERVER_RESTART: bool = false;

    async fn spawn(&self, _id: &SessionId, spec: SpawnSpec) -> io::Result<DirectShell> {
        if spec.raw {
            return spawn_on_pipes(&spec).map(DirectShell::Pipes);
        }
        let (pty, pts) = pty_process::open().map_err(to_io)?;
        pty.resize(to_size(spec.size)).map_err(to_io)?;
        let mut command = pty_process::Command::new(&spec.program)
            .args(&spec.args)
            .env_clear()
            .envs(spec.env.iter().map(|(k, v)| (k, v)))
            .kill_on_drop(true);
        // the terminal of the session, as sshd names the one of a login.
        if let Ok(name) = rustix::termios::ttyname(&pts, Vec::new()) {
            use std::os::unix::ffi::OsStrExt;
            command = command.env("SSH_TTY", std::ffi::OsStr::from_bytes(name.as_bytes()));
        }
        if let Some(cwd) = &spec.cwd {
            command = command.current_dir(cwd);
        }
        let child = command.spawn(pts).map_err(to_io)?;
        Ok(DirectShell::Pty { pty, child })
    }

    async fn attach(&self, _id: &SessionId) -> io::Result<Option<DirectShell>> {
        Ok(None)
    }
}

/// Starts the program with pipes for its input and output, in a process group of its own, which
/// the hangup of the session reaches.
fn spawn_on_pipes(spec: &SpawnSpec) -> io::Result<Child> {
    let mut command = tokio::process::Command::new(&spec.program);
    command
        .args(&spec.args)
        .env_clear()
        .envs(spec.env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
    if let Some(cwd) = &spec.cwd {
        command.current_dir(cwd);
    }
    command.spawn()
}

impl Shell for DirectShell {
    type Reader = DirectReader;
    type Writer = DirectWriter;

    fn split(self) -> Parts<Self::Reader, Self::Writer> {
        match self {
            Self::Pty { pty, mut child } => {
                let (reader, writer) = pty.into_split();
                Parts {
                    reader: DirectReader::Pty(reader),
                    writer: DirectWriter::Pty(writer),
                    exit: Box::pin(async move { child.wait().await }),
                    group: None,
                }
            }
            Self::Pipes(mut child) => {
                let reader = PipeReader {
                    stdout: child.stdout.take(),
                    stderr: child.stderr.take(),
                    pending: Vec::new(),
                    pos: 0,
                    scratch: vec![0; PIPE_CHUNK],
                    stderr_first: false,
                };
                let group = child.id().and_then(|id| i32::try_from(id).ok());
                Parts {
                    reader: DirectReader::Pipes(Box::new(reader)),
                    writer: DirectWriter::Pipe(child.stdin.take()),
                    exit: Box::pin(async move { child.wait().await }),
                    group,
                }
            }
        }
    }
}

/// Stream of records from the standard output and error of a program. It ends when both pipes
/// have ended.
pub struct PipeReader {
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    /// An encoded record, of which `pos` bytes were handed out.
    pending: Vec<u8>,
    pos: usize,
    scratch: Vec<u8>,
    /// Which pipe is asked first, alternating, so that neither starves the other.
    stderr_first: bool,
}

impl PipeReader {
    /// Reads one pipe into a record. `Ready(true)` means a record is pending, `Ready(false)` that
    /// the pipe ended or is absent.
    fn poll_pipe(&mut self, cx: &mut Context<'_>, channel: Channel) -> Poll<bool> {
        let mut buf = ReadBuf::new(&mut self.scratch);
        let polled = match channel {
            Channel::Stdout => match self.stdout.as_mut() {
                Some(pipe) => Pin::new(pipe).poll_read(cx, &mut buf),
                None => return Poll::Ready(false),
            },
            Channel::Stderr => match self.stderr.as_mut() {
                Some(pipe) => Pin::new(pipe).poll_read(cx, &mut buf),
                None => return Poll::Ready(false),
            },
        };
        match polled {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) if !buf.filled().is_empty() => {
                encode(channel, buf.filled(), &mut self.pending).expect("a chunk fits a record");
                Poll::Ready(true)
            }
            // the end of the pipe, or an error, which ends it as well.
            Poll::Ready(_) => {
                match channel {
                    Channel::Stdout => self.stdout = None,
                    Channel::Stderr => self.stderr = None,
                }
                Poll::Ready(false)
            }
        }
    }
}

impl AsyncRead for PipeReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.pos == this.pending.len() {
            this.pending.clear();
            this.pos = 0;
            let order = if this.stderr_first {
                [Channel::Stderr, Channel::Stdout]
            } else {
                [Channel::Stdout, Channel::Stderr]
            };
            let mut waiting = false;
            let mut got = false;
            for channel in order {
                match this.poll_pipe(cx, channel) {
                    Poll::Ready(true) => {
                        got = true;
                        break;
                    }
                    Poll::Ready(false) => {}
                    Poll::Pending => waiting = true,
                }
            }
            if !got {
                // both ended: the end of the stream; otherwise a waker is registered.
                return if waiting {
                    Poll::Pending
                } else {
                    Poll::Ready(Ok(()))
                };
            }
            this.stderr_first = !this.stderr_first;
        }
        let n = buf.remaining().min(this.pending.len() - this.pos);
        buf.put_slice(&this.pending[this.pos..this.pos + n]);
        this.pos += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for DirectReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Pty(pty) => Pin::new(pty).poll_read(cx, buf),
            Self::Pipes(pipes) => Pin::new(pipes.as_mut()).poll_read(cx, buf),
        }
    }
}

impl ShellWriter for DirectWriter {
    fn resize(&self, size: WindowSize) -> io::Result<()> {
        match self {
            Self::Pty(pty) => pty.resize(to_size(size)).map_err(to_io),
            Self::Pipe(_) => Ok(()),
        }
    }

    fn close_input(&mut self) {
        if let Self::Pipe(stdin) = self {
            *stdin = None;
        }
    }
}

fn closed() -> io::Error {
    io::Error::from(io::ErrorKind::BrokenPipe)
}

impl AsyncWrite for DirectWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Pty(pty) => Pin::new(pty).poll_write(cx, buf),
            Self::Pipe(Some(stdin)) => Pin::new(stdin).poll_write(cx, buf),
            Self::Pipe(None) => Poll::Ready(Err(closed())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Pty(pty) => Pin::new(pty).poll_flush(cx),
            Self::Pipe(Some(stdin)) => Pin::new(stdin).poll_flush(cx),
            Self::Pipe(None) => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Pty(pty) => Pin::new(pty).poll_shutdown(cx),
            Self::Pipe(Some(stdin)) => Pin::new(stdin).poll_shutdown(cx),
            Self::Pipe(None) => Poll::Ready(Ok(())),
        }
    }
}

#[cfg(test)]
mod tests {
    use rustix::termios::Winsize;
    use ssj_proto::pipes::Parser;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[test]
    fn the_pixel_size_reaches_the_terminal_of_the_shell() {
        let size = WindowSize::new(57, 94).unwrap().with_pixels(752, 913);
        let winsize = Winsize::from(to_size(size));
        assert_eq!(
            (
                winsize.ws_row,
                winsize.ws_col,
                winsize.ws_xpixel,
                winsize.ws_ypixel
            ),
            (57, 94, 752, 913)
        );
    }

    fn spec(script: &str) -> SpawnSpec {
        SpawnSpec {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), script.into()],
            env: vec![("PATH".into(), "/usr/bin:/bin".into())],
            cwd: None,
            size: WindowSize::new(24, 80).unwrap(),
            raw: true,
        }
    }

    #[tokio::test]
    async fn a_program_on_pipes_has_its_streams_apart_and_reads_the_end_of_its_input() {
        let id = SessionId::parse("abcdefgh").unwrap();
        let shell = Direct.spawn(&id, spec("cat; echo oops >&2")).await.unwrap();
        let mut parts = shell.split();
        assert!(parts.group.is_some());
        parts.writer.write_all(b"\0binary\r\n").await.unwrap();
        parts.writer.close_input();
        let mut stream = Vec::new();
        parts.reader.read_to_end(&mut stream).await.unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        Parser::new()
            .feed(&stream, |channel, data| match channel {
                Channel::Stdout => out.extend_from_slice(data),
                Channel::Stderr => err.extend_from_slice(data),
            })
            .unwrap();
        assert_eq!(out, b"\0binary\r\n");
        assert_eq!(err, b"oops\n");
        assert!(parts.exit.await.unwrap().success());
    }
}
