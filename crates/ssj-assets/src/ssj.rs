//! The man page and the completions of `ssj`, which takes the command line of `ssh`.

use std::{fs, io, path::Path};

use clap_complete::Shell;
use ssj_client::{cli::PASSED_ON, options};

use crate::{files, is_free, value_options};

/// What the options cannot show: the command on the host, the terminal, and the names.
const COMMAND: &str = r#".SH RUNNING A COMMAND
\fBssj\fR \fIDESTINATION\fR \fICOMMAND\fR... runs the command in the session instead of the shell,
as \fBssh\fR does, and ends with its exit code. The shell of the host runs it with \fB-c\fR (not as
a login shell, as with \fBssh\fR), so pipes, \fB&&\fR, and \fBcd\fR work.
.PP
Options may stand before or after the destination, up to the first word of the command, as with
\fBssh\fR: \fBssj host \-p 2222 ls \-la\fR runs \fBls \-la\fR on port 2222.
.SH TERMINAL
A shell gets a terminal on the host when the input is a terminal. A command gets one only with
\fB\-t\fR, and \fB\-tt\fR gives it one even when the input is not a terminal. \fB\-T\fR gives none.
.PP
Without a terminal the session passes every byte unchanged, keeps stdout and stderr apart, and
passes on the end of the input, so \fBgit\fR, \fBrsync\fR, and pipes work. It still survives a lost
connection, but only its own client can resume it, so \fBssjs attach\fR does not join it. Ctrl-C
ends it, and so does a closed output (with exit code 141).
.SH NAMES
The program reads the command line of \fBssh\fR when its name is \fBssj\fR or \fBssh\fR, and that of
\fBssjs\fR(1) when its name is \fBssjs\fR or \fBssj-sessions\fR. When the first \fBssh\fR in the
PATH is this program, \fBssj\fR runs the next one in the PATH.
"#;

/// The section on the options of `ssh` for which the real `ssh` runs, from the list that the
/// parser reads.
fn passed_on() -> String {
    let mut out = String::from(
        ".SH OPTIONS FOR THE REAL SSH\nWith one of these options \\fBssj\\fR runs the real \
         \\fBssh\\fR with the words of the line, without its own long options, so such a \
         connection does not survive a lost network. \\fB\\-Q\\fR and \\fB\\-G\\fR make no \
         connection, sshd chooses the subsystem of \\fB\\-s\\fR (\\fBsftp\\fR, which \
         \\fBsftp\\fR, \\fBscp\\fR, and sshfs use) on the host, and the others are not in \
         \\fBssj\\fR yet.\n.RS\n",
    );
    for (letter, what, _) in PASSED_ON {
        out.push_str(&format!(".TP\n\\fB\\-{letter}\\fR\n{what}\n"));
    }
    out.push_str(".RE\n");
    out
}

/// Writes `ssj.1`, `ssj.bash`, `_ssj`, and `ssj.fish` to `out`.
pub(crate) fn write(out: &Path) -> io::Result<()> {
    let command = options::command();
    let mut page = Vec::new();
    clap_mangen::Man::new(command.clone()).render(&mut page)?;
    page.extend_from_slice(COMMAND.as_bytes());
    page.extend_from_slice(passed_on().as_bytes());
    page.extend_from_slice(files().as_bytes());
    page.extend_from_slice(b".SH SEE ALSO\n\\fBssjs\\fR(1), \\fBssh\\fR(1)\n");
    fs::write(out.join("ssj.1"), page)?;

    let value_options = value_options(command.get_arguments());
    // the options with a free text, spelled as typed
    let free: Vec<String> = command
        .get_arguments()
        .filter(|arg| is_free(arg))
        .flat_map(|arg| {
            let long = arg.get_long().map(|long| format!("--{long}"));
            let short = arg.get_short().map(|short| format!("-{short}"));
            long.into_iter().chain(short)
        })
        .collect();
    for (shell, file) in [
        (Shell::Bash, "ssj.bash"),
        (Shell::Zsh, "_ssj"),
        (Shell::Fish, "ssj.fish"),
    ] {
        let mut text = Vec::new();
        clap_complete::generate(shell, &mut visible(&command), "ssj", &mut text);
        let text = String::from_utf8(text).expect("the completions are text");
        let text = match shell {
            Shell::Bash => bash(&text, &value_options, &free),
            Shell::Zsh => zsh(&text, &free),
            Shell::Fish => fish(&text, &value_options, &free),
            _ => text,
        };
        fs::write(out.join(file), text)?;
    }
    Ok(())
}

/// The command line without its hidden options (such as `--foreground-pid` of `-f`), which the
/// generators of `clap_complete` would offer too.
fn visible(command: &clap::Command) -> clap::Command {
    let mut copy =
        clap::Command::new(command.get_name().to_owned()).version(env!("CARGO_PKG_VERSION"));
    if let Some(about) = command.get_about() {
        copy = copy.about(about.clone());
    }
    for arg in command.get_arguments().filter(|arg| !arg.is_hide_set()) {
        copy = copy.arg(arg.clone());
    }
    copy
}

/// The functions that the zsh file adds to what `clap` writes.
const ZSH_HELPERS: &str = r#"
# the hosts of ~/.ssh/config are known to `_ssh_hosts`, not to `_hosts`.
_ssj_hosts() { if (( $+functions[_ssh_hosts] )); then _ssh_hosts; else _hosts; fi; }
# a word that nothing completes
_ssj_nothing() { return 1; }
# the session names of all hosts
_ssj_sessions() { local -a s; s=(${(f)"$(ssjs --complete 2>/dev/null)"}); compadd -a s; }
"#;

/// The zsh file: the function of `clap` with the hosts of the ssh config and the session names.
fn zsh(text: &str, free: &[String]) -> String {
    let text = text
        .replace(":_hosts'", ":_ssj_hosts'")
        .replace(":NAME:_default'", ":NAME:_ssj_sessions'");
    // an option with a free text completes nothing, where the default would offer files.
    let text = text
        .lines()
        .map(|line| {
            let is_free = free.iter().any(|flag| {
                let mark = if flag.starts_with("--") { '=' } else { '+' };
                line.starts_with(&format!("'{flag}{mark}["))
            });
            if is_free {
                format!("{}\n", line.replace(":_default'", ":_ssj_nothing'"))
            } else {
                format!("{line}\n")
            }
        })
        .collect::<String>();
    // `#compdef` must stay the first line, or the completion is not found.
    match text.split_once('\n') {
        Some((first, rest)) => format!("{first}\n{ZSH_HELPERS}{rest}"),
        None => format!("{ZSH_HELPERS}{text}"),
    }
}

/// The bash file: the function of `clap` and, in front of it, the one that is registered. It
/// offers the hosts to the destination and the files to the command, and leaves the options and
/// their values to `clap`.
fn bash(text: &str, value_options: &str, free: &[String]) -> String {
    let wrapper = BASH_WRAPPER
        .replace("__FREE_OPTIONS__", &free.join(" "))
        .replace("__VALUE_OPTIONS__", value_options);
    format!("{text}{wrapper}")
}

/// The function that bash calls for `ssj`.
const BASH_WRAPPER: &str = r#"
_ssj_destination() {
    local current=${COMP_WORDS[COMP_CWORD]}
    local previous=${COMP_WORDS[COMP_CWORD-1]}
    local value_options=" __VALUE_OPTIONS__ "
    # `--option=value`: bash splits the word at the `=`, and the value is a word of its own
    if [[ $current == = ]]; then
        current=
        # bash 3 does not pass the word to the function and reads it from here.
        COMP_WORDS[COMP_CWORD]=
    elif [[ $previous == = ]]; then
        previous=${COMP_WORDS[COMP_CWORD-2]}
    fi
    # the words before this one that are neither options nor the values of options
    local -a pos=()
    local word skip= i
    for ((i = 1; i < COMP_CWORD; i++)); do
        word=${COMP_WORDS[i]}
        if [[ -n $skip ]]; then
            [[ $word == = ]] || skip=
        elif [[ ${#pos[@]} -lt 2 && $word == -* ]]; then
            [[ $value_options == *" $word "* ]] && skip=1
        else
            pos+=("$word")
        fi
    done
    COMPREPLY=()
    # the words of the command: files, as bash completes them
    [[ ${#pos[@]} -ge 2 ]] && return
    if [[ $value_options == *" $previous "* ]]; then
        if [[ " __FREE_OPTIONS__ " == *" $previous "* ]]; then
            # a free text has nothing to offer, and no files.
            compopt +o default +o bashdefault 2>/dev/null
        elif [[ $previous == --name ]]; then
            COMPREPLY=($(compgen -W "$(ssjs --complete 2>/dev/null)" -- "$current"))
        elif [[ $previous == -J || $previous == --udp-host ]]; then
            declare -F _known_hosts_real >/dev/null && _known_hosts_real -- "$current"
        else
            _ssj "$1" "$current" "$previous"
        fi
        return
    fi
    if [[ $current == -* ]]; then
        _ssj "$1" "$current" "$previous"
        return
    fi
    # the destination, or the first word of the command
    if [[ ${#pos[@]} -eq 0 ]]; then
        # the aliases of the ssh config are known to `_known_hosts_real` of bash-completion, as
        # for ssh.
        declare -F _known_hosts_real >/dev/null && _known_hosts_real -- "$current"
        [[ ${#COMPREPLY[@]} -gt 0 ]] || compopt +o default 2>/dev/null
    fi
}
complete -F _ssj_destination -o bashdefault -o default ssj
"#;

/// The fish file: the rules of `clap`, which hold up to the destination, and the rules for the
/// hosts and the session names.
fn fish(text: &str, value_options: &str, free: &[String]) -> String {
    let text = text
        .lines()
        .map(|line| {
            // the options with a free text complete nothing, files included.
            let is_free = line.ends_with(" -r")
                && free.iter().any(|flag| {
                    let spelled = match flag.strip_prefix("--") {
                        Some(long) => format!(" -l {long} "),
                        None => format!(" -s {} ", &flag[1..]),
                    };
                    line.contains(&spelled)
                });
            // the options stand before the command.
            let line = line.replacen(
                "complete -c ssj ",
                "complete -c ssj -n '__ssj_before_command' ",
                1,
            );
            if is_free {
                format!("{line} -f\n")
            } else {
                format!("{line}\n")
            }
        })
        .collect::<String>();
    let rules = FISH_RULES.replace("__VALUE_OPTIONS__", value_options);
    format!("{text}{rules}")
}

/// What the fish file adds.
const FISH_RULES: &str = r#"
# the words that are neither options nor the values of options, without the one being typed;
# from the first word of the command on, every word is one.
function __ssj_words
    set -l tokens (commandline -opc)
    set -e tokens[1]
    set -l skip 0
    set -l count 0
    for word in $tokens
        if test $skip = 1
            set skip 0
            continue
        end
        if test $count -ge 2
            printf '%s\n' $word
            continue
        end
        switch $word
            case __VALUE_OPTIONS__
                set skip 1
            case '-*'
            case '*'
                printf '%s\n' $word
                set count (math $count + 1)
        end
    end
end
function __ssj_value_pending
    set -l tokens (commandline -opc)
    contains -- $tokens[-1] __VALUE_OPTIONS__
end
# the options of ssj and ssh stand before the command.
function __ssj_before_command
    test (count (__ssj_words)) -le 1
end
function __ssj_wants_host
    not __ssj_value_pending; and test (count (__ssj_words)) -eq 0
end
complete -c ssj -n '__ssj_wants_host' -f -a '(__fish_print_hostnames)'
# no files before the command, but for the values of options
complete -c ssj -n 'test (count (__ssj_words)) -le 1; and not __ssj_value_pending' -f
complete -c ssj -n '__ssj_before_command' -l name -x -a '(ssjs --complete 2>/dev/null)'
"#;
