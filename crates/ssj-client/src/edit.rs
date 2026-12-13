//! `ssjs edit host`: change `server.toml` on a host in `$EDITOR`.
//!
//! The text is edited in a private temporary file and judged as soon as the editor ends, by
//! `ssj-server --check-config` on the host, since only the server knows its own keys and defaults.
//! A file that is not valid is never saved: the error is shown and the editor can be opened again,
//! as `visudo` does.
//!
//! Two editors at the same time must not lose each other's work. The save is a compare and swap: it
//! happens only if the file still has the content that the editor started from (compared by its
//! SHA-256), under a lock directory on the host that makes the comparison and the replacement one
//! step. If the file changed meanwhile, nothing is overwritten, and the edited text is kept in a
//! file whose name is shown.

use std::io::{BufRead, Write};
use std::path::PathBuf;

use crate::bootstrap::{run_remote, run_remote_command, sh_command};
use crate::cli::Args;
use crate::install::sha256_hex;
use crate::vlog;

/// The editor to run: `$EDITOR`, else `$VISUAL`, else `vi`.
pub fn editor() -> String {
    ["EDITOR", "VISUAL"]
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .find(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "vi".to_owned())
}

/// Whether to open the editor again after an error. Anything but `d` or `n` means yes.
fn ask_again() -> bool {
    eprint!("Edit again? [Y/n] (n discards the changes) ");
    let _ = std::io::stderr().flush();
    let mut answer = String::new();
    if std::io::stdin().lock().read_line(&mut answer).is_err() || answer.is_empty() {
        return false;
    }
    !matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "n" | "no" | "d"
    )
}

/// The loop: edit, judge, and ask again if the text is not valid. `Ok(None)` if nothing changed or
/// the user gave up.
async fn edit_text<F, Fut>(initial: &str, mut judge: F) -> Result<Option<String>, String>
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let editor = editor();
    let mut text = initial.to_owned();
    loop {
        vlog!(1, "running the editor {editor:?}");
        // the text is judged here, so the editor needs no check of whether the file was saved.
        let Some(edited) = dialoguer::Editor::new()
            .executable(&editor)
            .extension(".toml")
            .require_save(false)
            .trim_newlines(false)
            .edit(&text)
            .map_err(|e| format!("cannot run the editor {editor:?}: {e}"))?
        else {
            return Ok(None);
        };
        if edited == initial {
            return Ok(None);
        }
        match judge(edited.clone()).await {
            Ok(()) => return Ok(Some(edited)),
            Err(message) => {
                eprintln!("ssj: the file is not valid, and not saved: {message}");
                if !ask_again() {
                    return Ok(None);
                }
                text = edited;
            }
        }
    }
}

/// Keeps the edited text in a private file of its own, so that a refused save loses nothing.
fn keep_copy(text: &str) -> Option<PathBuf> {
    let mut file = tempfile::Builder::new()
        .prefix("ssj-edit-kept-")
        .suffix(".toml")
        .tempfile()
        .ok()?;
    file.write_all(text.as_bytes()).ok()?;
    file.keep().ok().map(|(_, path)| path)
}

/// The message for a save that was refused because the file changed, with the place of the copy.
fn changed_message(what: &str, text: &str) -> String {
    match keep_copy(text) {
        Some(copy) => format!(
            "{what} changed while you were editing, so it was not overwritten. Your text is in {}; \
             run the command again and apply it by hand",
            copy.display()
        ),
        None => format!("{what} changed while you were editing, so it was not overwritten"),
    }
}

/// `ssjs edit user@host`. Returns the exit code.
pub async fn run(args: &Args) -> u8 {
    match edit_remote(args).await {
        Ok(message) => {
            println!("{message}");
            0
        }
        Err(message) => {
            eprintln!("ssj: {message}");
            1
        }
    }
}

/// Reads `server.toml` on the host, in the directory that the server reads it from.
const READ_SCRIPT: &str =
    r#"cat "${XDG_CONFIG_HOME:-$HOME/.config}/ssj/server.toml" 2>/dev/null; exit 0"#;

/// Writes stdin to `server.toml` if the file still has the content that the editor started from.
/// The first line of stdin is its SHA-256, the rest is the new text. A lock directory (`mkdir` is
/// atomic) makes the comparison and the replacement one step. The exit codes: 3 no tool for the
/// digest, 4 the lock is held, 5 the file changed.
const WRITE_SCRIPT: &str = r#"set -e
umask 077
dir="${XDG_CONFIG_HOME:-$HOME/.config}/ssj"
mkdir -p "$dir"
file="$dir/server.toml"
lock="$dir/.server.toml.lock"
IFS= read -r want
tries=0
until mkdir "$lock" 2>/dev/null; do
  tries=$((tries+1))
  if [ "$tries" -gt 5 ]; then
    echo "another ssjs edit holds $lock; remove that directory if no editor runs" >&2
    exit 4
  fi
  sleep 1
done
tmp="$dir/.server.toml.$$"
trap 'rm -rf "$tmp" "$lock"' EXIT
trap 'exit 1' HUP INT TERM
cat > "$tmp"
if command -v sha256sum >/dev/null 2>&1; then
  got=$(cat "$file" 2>/dev/null | sha256sum | cut -d' ' -f1)
elif command -v shasum >/dev/null 2>&1; then
  got=$(cat "$file" 2>/dev/null | shasum -a 256 | cut -d' ' -f1)
else
  echo 'neither sha256sum nor shasum is available' >&2
  exit 3
fi
if [ "$got" != "$want" ]; then
  exit 5
fi
mv -f "$tmp" "$file"
echo "SSJ SAVED $file""#;

async fn edit_remote(args: &Args) -> Result<String, String> {
    let current = run_remote_command(args, &sh_command(READ_SCRIPT, &[]), Vec::new()).await?;
    if !current.status.success() {
        return Err(format!(
            "could not read the file on {}: {}",
            args.destination,
            current.error_text()
        ));
    }
    // the digest is of the bytes as they are on the host.
    let original_digest = sha256_hex(&current.stdout);
    let original = String::from_utf8_lossy(&current.stdout).into_owned();
    let initial = if original.trim().is_empty() {
        // the server of the host knows its own keys and defaults.
        let template = run_remote(args, &["--config-template".to_owned()], "").await?;
        if template.server_missing() {
            return Err(format!(
                "ssj-server is not installed on {}; run `ssjs install {}` first",
                args.destination, args.destination
            ));
        }
        if !template.status.success() {
            return Err(format!(
                "could not get the template from {}: {}",
                args.destination,
                template.error_text()
            ));
        }
        String::from_utf8_lossy(&template.stdout).into_owned()
    } else {
        original.clone()
    };
    // the server of the host judges the text, before anything is saved.
    let edited = edit_text(&initial, |text| {
        let args = args.clone();
        async move {
            let checked = run_remote(&args, &["--check-config".to_owned()], &text).await?;
            if checked.server_missing() {
                return Err(format!(
                    "ssj-server is not installed on {}; run `ssjs install {}` first",
                    args.destination, args.destination
                ));
            }
            if checked.status.success() {
                Ok(())
            } else {
                Err(checked.error_text())
            }
        }
    })
    .await?;
    let Some(text) = edited else {
        return Ok("no changes".to_owned());
    };
    let mut stdin = format!("{original_digest}\n").into_bytes();
    stdin.extend_from_slice(text.as_bytes());
    let saved = run_remote_command(args, &sh_command(WRITE_SCRIPT, &[]), stdin).await?;
    if saved.status.code() == Some(5) {
        return Err(changed_message(
            &format!("server.toml on {}", args.destination),
            &text,
        ));
    }
    if !saved.status.success() {
        return Err(format!(
            "could not save the file on {}: {}",
            args.destination,
            saved.error_text()
        ));
    }
    Ok(format!(
        "saved server.toml on {} (running sessions keep their settings; new ones use the file)",
        args.destination
    ))
}
