//! The man pages and the shell completions of `ssj` and `ssjs`, made from their command lines.
//! The release workflow writes them with `cargo run -p ssj-assets -- DIR`.

use std::{io, path::Path};

use confique::Config as _;
use confique::meta::{FieldKind, LeafKind, Meta};

mod ssj;
mod ssjs;

/// The ENVIRONMENT and FILES sections around the variables of `ssj` and the keys of the config file
/// of the server, which come from their definitions.
const FILES: &str = r#".SH ENVIRONMENT
Settings of \fBssj\fR, which the options of the command line override. An empty variable counts as
one that is not set, and a bad value is an error.
VARIABLES.SH FILES
.TP
\fI$XDG_CONFIG_HOME/ssj/server.toml\fR
Settings of \fBssj-server\fR, read on the host. They are flat \fIkey = value\fR lines of TOML,
without tables. A typo in a key is an error with the line number, and a file that others can write
is refused. \fBssjs edit\fR \fIhost\fR opens it with every key as a comment.
SERVER_KEYS.TP
\fI$XDG_CACHE_HOME/ssj/sessions/\fR
The session names last seen on each host, for tab completion. Written by \fBssjs list\fR and
refreshed in the background.
"#;

/// The ENVIRONMENT and FILES sections of `ssjs`, which reads the variables and the files that
/// `ssj` reads.
const FILES_SEE_SSJ: &str = r#".SH ENVIRONMENT
The variables of \fBssj\fR(1).
.SH FILES
The files of \fBssj\fR(1): the config file of the server, and the cache of the session names.
.SH SEE ALSO
\fBssj\fR(1)
"#;

/// The keys of a config file for the man page: the doc comment and the default of each field.
fn keys(meta: &Meta) -> String {
    let mut out = String::from(".RS\n");
    for field in meta.fields {
        let default = match field.kind {
            FieldKind::Leaf {
                kind:
                    LeafKind::Required {
                        default: Some(value),
                    },
                ..
            } => format!(
                " (default {})",
                serde_json::to_string(&value).expect("plain values")
            ),
            _ => String::new(),
        };
        let doc: Vec<&str> = field.doc.iter().map(|line| line.trim()).collect();
        let doc = doc.join(" ").replace('\\', "\\\\");
        out.push_str(&format!(".TP\n\\fB{}\\fR{default}\n{doc}\n", field.name));
    }
    out.push_str(".RE\n");
    out
}

/// The variables of `ssj` for the man page, with their values.
fn variables() -> String {
    let mut out = String::new();
    for (name, values, doc) in ssj_client::config::VARIABLES {
        let doc = doc.replace('\\', "\\\\");
        out.push_str(&format!(".TP\n\\fB{name}\\fR ({values})\n{doc}\n"));
    }
    out
}

/// The ENVIRONMENT and FILES sections of `ssj`, with its variables and the keys of the config file
/// of the server.
fn files() -> String {
    FILES
        .replace("VARIABLES", &variables())
        .replace("SERVER_KEYS", &keys(&ssj_server::config::Config::META))
}

/// Writes the man pages and the completions of both programs to `out`: `ssj.1`, `ssjs.1`, and for
/// each program a file for bash (`ssj.bash`), zsh (`_ssj`), and fish (`ssj.fish`).
pub fn write(out: &Path) -> io::Result<()> {
    ssj::write(out)?;
    ssjs::write(out)
}

/// The options that take a value, spelled as typed: the word after one is not a destination.
fn value_options<'a>(args: impl IntoIterator<Item = &'a clap::Arg>) -> String {
    args.into_iter()
        .filter(|arg| arg.get_action().takes_values() && !arg.is_positional())
        .flat_map(|arg| {
            let long = arg.get_long().map(|long| format!("--{long}"));
            let short = arg.get_short().map(|short| format!("-{short}"));
            long.into_iter().chain(short)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whether an option takes a free text: no fixed values, no file or host, and not a session name.
fn is_free(arg: &clap::Arg) -> bool {
    arg.get_action().takes_values()
        && !arg.is_positional()
        && arg.get_possible_values().is_empty()
        && !matches!(
            arg.get_value_hint(),
            clap::ValueHint::FilePath | clap::ValueHint::AnyPath | clap::ValueHint::Hostname
        )
        && arg.get_long() != Some("name")
}

/// The long names of the options with a free text.
fn free_options<'a>(args: impl IntoIterator<Item = &'a clap::Arg>) -> Vec<String> {
    args.into_iter()
        .filter(|arg| is_free(arg))
        .filter_map(clap::Arg::get_long)
        .map(str::to_owned)
        .collect()
}
