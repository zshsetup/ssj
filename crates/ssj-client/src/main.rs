//! Entry point of `ssj`. The name it runs under picks the command line: `ssjs` and
//! `ssj-sessions` have the commands for the sessions of a host, and every other name (`ssj`,
//! `ssh`) has the one of `ssh`.

use std::path::Path;
use std::process::ExitCode;

use ssj_client::{cli, run};

fn main() -> ExitCode {
    let mut words = std::env::args();
    let name = words
        .next()
        .and_then(|first| {
            Path::new(&first)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .unwrap_or_default();
    let (program, parsed) = if cli::is_sessions_name(&name) {
        ("ssjs", cli::parse_sessions(words))
    } else {
        ("ssj", cli::parse(words))
    };
    match parsed {
        Err(message) => {
            eprintln!("{program}: {message}");
            ExitCode::from(2)
        }
        Ok(args) => run::run(args),
    }
}
