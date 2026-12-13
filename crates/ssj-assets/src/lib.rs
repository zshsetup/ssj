//! Man pages and shell completions of `ssj` and `ssjs`, generated from their command lines.

use std::{io, path::Path};

use confique::Config as _;
use confique::meta::{FieldKind, LeafKind, Meta};

mod ssj;
mod ssjs;

/// Template of the ENVIRONMENT and FILES sections of `ssj`.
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

/// ENVIRONMENT and FILES sections of `ssjs`, which refer to `ssj`.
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

/// Returns the man page entries of the `SSJ_*` variables.
fn variables() -> String {
    let mut out = String::new();
    for variable in &ssj_client::config::VARIABLES {
        let doc = variable.description.replace('\\', "\\\\");
        let (name, values) = (variable.name, variable.values);
        out.push_str(&format!(".TP\n\\fB{name}\\fR ({values})\n{doc}\n"));
    }
    out
}

/// Returns the ENVIRONMENT and FILES sections of `ssj`.
fn files() -> String {
    FILES
        .replace("VARIABLES", &variables())
        .replace("SERVER_KEYS", &keys(&ssj_server::config::Config::META))
}

/// Writes the man pages and the bash, zsh, and fish completions of both programs to `out`.
pub fn write(out: &Path) -> io::Result<()> {
    ssj::write(out)?;
    ssjs::write(out)
}

/// Returns the options that take a value, as typed, for skipping their values.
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

/// Whether an option takes free text rather than values, files, hosts, or session names.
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

/// Returns the long names of the options with free text.
fn free_options<'a>(args: impl IntoIterator<Item = &'a clap::Arg>) -> Vec<String> {
    args.into_iter()
        .filter(|arg| is_free(arg))
        .filter_map(clap::Arg::get_long)
        .map(str::to_owned)
        .collect()
}
