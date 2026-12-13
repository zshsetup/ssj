//! `-f`: going to the background once the session runs, as `ssh -f` does.
//!
//! A `fork` would not keep the threads, so `ssj` starts itself again with `--foreground-pid` and
//! waits. The second process makes the session, leaves the terminal session, and signals the
//! first, which exits with 0, or with the exit code of the second if it ends earlier.

use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::process::{ExitCode, Stdio};

use rustix::process::{Pid, Signal, getppid, kill_process, setsid};
use tokio::signal::unix::{SignalKind, signal};

/// Container for the link from the background process to the waiting foreground process.
#[derive(Debug)]
pub struct Background {
    foreground: u32,
}

impl Background {
    pub fn new(foreground: u32) -> Self {
        Self { foreground }
    }

    /// Leaves the terminal session, and lets the foreground process end.
    pub fn detach(self) {
        let Some(foreground) = i32::try_from(self.foreground).ok().and_then(Pid::from_raw) else {
            return;
        };
        if getppid() != Some(foreground) {
            return;
        }
        let _ = setsid();
        let _ = kill_process(foreground, Signal::USR1);
    }
}

/// Starts the background process and waits until it is ready or ends, and returns the exit
/// code.
pub fn wait_in_foreground() -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("ssj: cannot start the runtime: {err}");
            return ExitCode::from(255);
        }
    };
    ExitCode::from(runtime.block_on(wait()))
}

async fn wait() -> u8 {
    // the handler is set before the other process can signal.
    let mut ready = match signal(SignalKind::user_defined1()) {
        Ok(ready) => ready,
        Err(err) => {
            eprintln!("ssj: cannot wait for the background: {err}");
            return 255;
        }
    };
    let mut words: Vec<OsString> = std::env::args_os().collect();
    let name = words.remove(0);
    let program = match std::env::current_exe() {
        Ok(program) => program,
        Err(err) => {
            eprintln!("ssj: cannot find this program: {err}");
            return 255;
        }
    };
    let mut command = std::process::Command::new(program);
    command
        .arg0(name)
        .arg("--foreground-pid")
        .arg(std::process::id().to_string())
        .args(words)
        .stdin(Stdio::null());
    let mut child = match tokio::process::Command::from(command).spawn() {
        Ok(child) => child,
        Err(err) => {
            eprintln!("ssj: cannot go to the background: {err}");
            return 255;
        }
    };
    tokio::select! {
        _ = ready.recv() => 0,
        status = child.wait() => match status.ok().and_then(|status| status.code()) {
            Some(code) => u8::try_from(code).unwrap_or(255),
            // as `ssh` exits on its own errors.
            None => 255,
        },
    }
}
