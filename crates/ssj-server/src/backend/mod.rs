//! Places where the shell of a session can live.
//!
//! The session logic only talks to [`Backend`] and [`Shell`]. A backend that keeps the shell alive
//! when the server process ends (such as a holder process or a multiplexer) can be added without
//! touching the session logic.

mod direct;

use std::ffi::OsString;
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::ExitStatus;

use tokio::io::{AsyncRead, AsyncWrite};

pub use direct::Direct;
pub use ssj_proto::{SessionId, WindowSize};

/// Command, environment, and terminal size of a shell to start.
///
/// The environment is complete: backends must not add variables of the server process.
#[derive(Clone, Debug)]
pub struct SpawnSpec {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub env: Vec<(OsString, OsString)>,
    pub cwd: Option<PathBuf>,
    pub size: WindowSize,
    /// Run the program on pipes instead of a terminal, with its output as records (see
    /// `ssj_proto::pipes`).
    pub raw: bool,
}

/// Future that resolves when the shell has exited. Dropping it ends the shell.
pub type ExitFuture = Pin<Box<dyn Future<Output = io::Result<ExitStatus>> + Send>>;

/// Input side of a shell with its terminal controls.
pub trait ShellWriter: AsyncWrite + Send + Unpin + 'static {
    /// Changes the terminal size seen by the shell.
    fn resize(&self, size: WindowSize) -> io::Result<()>;

    /// Closes the input of a program without a terminal, which then reads its end. A terminal has
    /// no end of input, and keeps it open.
    fn close_input(&mut self) {}
}

/// Independent parts of a running shell, so that output and input never wait for each other.
///
/// Reading yields the output of the shell and ends when the shell has closed its terminal.
pub struct Parts<R, W> {
    pub reader: R,
    pub writer: W,
    pub exit: ExitFuture,
    /// The process group that gets `SIGHUP` when the session is hung up. A terminal does that by
    /// itself when it closes, and needs none.
    pub group: Option<i32>,
}

/// Running shell that can be taken apart into its [`Parts`].
pub trait Shell: Send + 'static {
    type Reader: AsyncRead + Send + Unpin + 'static;
    type Writer: ShellWriter;

    fn split(self) -> Parts<Self::Reader, Self::Writer>;
}

/// Interface for creating shells and finding ones that outlived the server process.
pub trait Backend: Send + Sync + 'static {
    type Shell: Shell;

    /// Whether shells of this backend keep running when the server process ends.
    const SURVIVES_SERVER_RESTART: bool;

    /// Starts a shell for session `id`.
    fn spawn(
        &self,
        id: &SessionId,
        spec: SpawnSpec,
    ) -> impl Future<Output = io::Result<Self::Shell>> + Send;

    /// Reconnects to the shell of session `id` that outlived a previous server process.
    ///
    /// Returns `None` if there is no such shell, which is always the case for backends with
    /// `SURVIVES_SERVER_RESTART` set to `false`.
    fn attach(
        &self,
        id: &SessionId,
    ) -> impl Future<Output = io::Result<Option<Self::Shell>>> + Send;
}
