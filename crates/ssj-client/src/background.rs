//! `-f`: going to the background once the session runs, after any password, as `ssh -f` does.
//!
//! `ssj` runs on threads by then, which a `fork` would not take along. So the `ssj` of the command
//! line starts itself again at once, with `--foreground-pid`, and waits. The second one asks for
//! passwords on the terminal as any `ssj` does, makes the session, then leaves the session of the
//! terminal and tells the first one, which ends with 0. A second one that ends before that ends
//! the first one with its exit code.

use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::process::{ExitCode, Stdio};

use rustix::process::{Pid, Signal, getppid, kill_process, setsid};
use tokio::signal::unix::{SignalKind, signal};

/// Container for the link of the `ssj` in the background to the one that waits in the foreground.
#[derive(Debug)]
pub struct Background {
    foreground: u32,
}

impl Background {
    pub fn new(foreground: u32) -> Self {
        Self { foreground }
    }

    /// Leaves the session of the terminal, so that its end no longer reaches `ssj`, and lets the
    /// `ssj` in the foreground end. A foreground that is gone already is not looked for.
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

/// Starts `ssj` again with the same words for the background, and waits until it is there or
/// ends. Returns the exit code of the `ssj` in the foreground.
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
    // the signal is taken before the other `ssj` can send it.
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
            // as `ssh`, which ends with 255 on an error of its own.
            None => 255,
        },
    }
}
