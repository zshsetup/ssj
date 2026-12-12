use std::process::Command;

use ssj_client::bootstrap::{remote_command, shell_quote};
use ssj_client::cli::{Args, ServerPath, parse, parse_sessions};

fn args(list: &[&str]) -> Result<Args, String> {
    parse(list.iter().map(|s| s.to_string()))
}

fn ssjs(list: &[&str]) -> Result<Args, String> {
    parse_sessions(list.iter().map(|s| s.to_string()))
}

#[test]
fn destination_and_options_are_parsed() {
    let parsed = args(&[
        "--port-range",
        "50000:50010",
        "--ssh-command",
        "ssh -J jump",
        "me@host",
    ])
    .unwrap();
    assert_eq!(parsed.destination, "me@host");
    assert_eq!(parsed.host(), "host");
    assert_eq!(parsed.ssh_command, ["ssh", "-J", "jump"]);
    assert_eq!(parsed.server_args, ["--port-range", "50000:50010"]);
    assert_eq!(parsed.server_path, ServerPath::Default);
    assert_eq!(args(&["host"]).unwrap().host(), "host");
}

#[test]
fn bad_command_lines_are_refused() {
    for bad in [
        vec![],
        vec!["--bogus", "host"],
        vec!["--ssh-command"],
        vec!["--ssh-command", "  ", "host"],
        vec!["host with space"],
        vec!["--send-env", "A-B", "host"],
    ] {
        assert!(args(&bad).is_err(), "{bad:?}");
    }
}

// the destination is passed after `--`, but an option-like word must not get that far at all.
#[test]
fn destination_that_looks_like_an_option_is_refused() {
    assert!(args(&["-oProxyCommand=touch /tmp/x"]).is_err());
}

// whatever the user types for the server path or its arguments must reach the server
// unchanged and must never be run as shell syntax.
#[test]
fn remote_command_survives_the_remote_shell_unchanged() {
    let nasty = [
        "plain",
        "it's",
        "a b",
        "$(touch /tmp/ssj-injected)",
        "`touch /tmp/ssj-injected`",
        "x; touch /tmp/ssj-injected",
        "line\nbreak",
        "\"quoted\"",
        "back\\slash",
        "",
    ];
    for text in nasty {
        let output = Command::new("sh")
            .arg("-c")
            .arg(format!("printf '%s' {}", shell_quote(text)))
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&output.stdout), text, "{text:?}");
    }
    assert!(!std::path::Path::new("/tmp/ssj-injected").exists());

    let parsed = args(&[
        "--server-path",
        "/opt/it's/ssj-server",
        "--server-arg",
        "a b",
        "host",
    ])
    .unwrap();
    assert_eq!(
        remote_command(&parsed, &[]),
        r"'/opt/it'\''s/ssj-server' 'a b'"
    );
}

// the default command is run by the remote login shell like this, so the test uses a real shell.
#[test]
fn default_command_runs_the_installed_file_or_reports_it_missing() {
    use std::os::unix::fs::PermissionsExt;

    let data = std::path::PathBuf::from(format!("/tmp/ssjt-cli-{}", std::process::id()));
    let bin = data.join("ssj/bin");
    std::fs::create_dir_all(&bin).unwrap();
    let run = |args: &Args| {
        Command::new("sh")
            .arg("-c")
            .arg(remote_command(args, &["--attach".to_owned()]))
            .env("XDG_DATA_HOME", &data)
            .output()
            .unwrap()
    };
    let mut parsed = args(&["--server-arg", "a b; touch /tmp/ssj-injected", "host"]).unwrap();
    assert_eq!(parsed.server_path, ServerPath::Default);

    // nothing installed: a marker and a code that the client can tell apart from other failures.
    let missing = run(&parsed);
    assert_eq!(missing.status.code(), Some(66));
    assert_eq!(String::from_utf8_lossy(&missing.stdout), "SSJ MISSING\n");

    // installed: the file runs, and every argument arrives as one word.
    let file = bin.join(format!("ssj-server-p{}", ssj_proto::PROTOCOL));
    std::fs::write(
        &file,
        "#!/bin/sh\nfor a in \"$@\"; do echo \"arg:$a\"; done\n",
    )
    .unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
    let ran = run(&parsed);
    assert_eq!(
        String::from_utf8_lossy(&ran.stdout),
        "arg:a b; touch /tmp/ssj-injected\narg:--attach\n"
    );
    assert!(!std::path::Path::new("/tmp/ssj-injected").exists());

    // a file that is not executable counts as missing.
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(run(&parsed).status.code(), Some(66));

    // a path given by the user is used as it is, without the wrapper.
    parsed.server_path = ServerPath::Custom("/nonexistent/ssj-server".to_owned());
    assert_eq!(run(&parsed).status.code(), Some(127));
    std::fs::remove_dir_all(&data).unwrap();
}

#[test]
fn the_commands_of_ssjs_need_a_destination_after_them() {
    use ssj_client::cli::Command;
    let id = "abcdef012345".to_owned();
    let cases: Vec<(Vec<&str>, Command, &str)> = vec![
        (vec!["list", "me@host"], Command::List, "me@host"),
        (vec!["attach", "host"], Command::Attach(None), "host"),
        (
            vec!["attach", "host", "abcdef012345"],
            Command::Attach(Some(id.clone())),
            "host",
        ),
        (vec!["kill", "host"], Command::Kill(Vec::new()), "host"),
        (
            vec!["kill", "host", "abcdef012345"],
            Command::Kill(vec![id]),
            "host",
        ),
        // a name works where an id does.
        (
            vec!["attach", "host", "work"],
            Command::Attach(Some("work".to_owned())),
            "host",
        ),
        (
            vec!["kill", "host", "My-Session"],
            Command::Kill(vec!["My-Session".to_owned()]),
            "host",
        ),
        (
            vec!["kill", "host", "one", "two", "three"],
            Command::Kill(vec!["one".to_owned(), "two".to_owned(), "three".to_owned()]),
            "host",
        ),
        (vec!["detach", "host"], Command::Detach(Vec::new()), "host"),
        (
            vec!["detach", "host", "work", "other"],
            Command::Detach(vec!["work".to_owned(), "other".to_owned()]),
            "host",
        ),
        // the options that the command reads may stand after the destination too
        (vec!["list", "host", "-v", "--json"], Command::List, "host"),
    ];
    for (words, command, destination) in cases {
        let parsed = ssjs(&words).unwrap_or_else(|e| panic!("{words:?}: {e}"));
        assert_eq!(parsed.command, command, "{words:?}");
        assert_eq!(parsed.destination, destination, "{words:?}");
    }
    for bad in [
        // a host is no command, and options stand after the command word
        vec!["host"],
        vec!["-v", "list", "host"],
        vec!["list"],
        vec!["kill"],
        vec!["list", "a", "b"],
        vec!["kill", "host", "../../x"],
        vec!["kill", "host", "a b"],
        vec!["attach", "a", "b", "id"],
    ] {
        assert!(ssjs(&bad).is_err(), "{bad:?}");
    }
    assert!(ssjs(&["connect", "host"]).is_err());
}

#[test]
fn dropin_takes_what_it_does_and_no_host() {
    use ssj_client::cli::Command;
    let enable = ssjs(&["dropin", "enable"]).unwrap();
    assert_eq!(
        enable.command,
        Command::Dropin {
            enable: true,
            dir: None
        }
    );
    let disable = ssjs(&["dropin", "disable", "--dir", "/opt/bin"]).unwrap();
    assert_eq!(
        disable.command,
        Command::Dropin {
            enable: false,
            dir: Some("/opt/bin".into())
        }
    );
    for bad in [
        vec!["dropin"],
        vec!["dropin", "host"],
        vec!["dropin", "enable", "host"],
    ] {
        assert!(ssjs(&bad).is_err(), "{bad:?}");
    }
}

#[test]
fn a_command_refuses_the_options_of_the_connection() {
    let message = ssjs(&["list", "--send-env=LC_THEME", "host"]).unwrap_err();
    assert!(message.contains("--send-env"), "{message}");
    assert!(ssjs(&["list", "--detach-key", "none", "host"]).is_err());
    assert!(ssjs(&["kill", "host", "--json"]).is_err());
    assert!(ssjs(&["list", "host", "--force"]).is_err());
    // the commands that read them
    assert!(args(&["--send-env=LC_THEME", "host"]).is_ok());
    assert!(ssjs(&["attach", "--detach-key", "none", "host"]).is_ok());
    assert!(ssjs(&["kill", "--force", "host"]).is_ok());
}

#[test]
fn ssj_reaches_any_host_and_edit_alone_is_the_local_editor() {
    use ssj_client::cli::Command;

    // the commands of `ssjs` are hosts for `ssj`.
    let parsed = args(&["list"]).unwrap();
    assert_eq!(parsed.command, Command::Connect);
    assert_eq!(parsed.destination, "list");
    let parsed = args(&["host", "ls", "-l"]).unwrap();
    assert_eq!(parsed.command, Command::Connect);
    assert_eq!(parsed.destination, "host");
    assert_eq!(parsed.remote_command.as_deref(), Some("ls -l"));
    assert_eq!(ssjs(&["edit"]).unwrap().command, Command::Edit);
    assert_eq!(ssjs(&["edit", "edit"]).unwrap().destination, "edit");
    // a destination is needed
    assert!(args(&[]).is_err());
    assert!(args(&["-v"]).is_err());
}

#[test]
fn age_is_shown_in_the_largest_fitting_unit() {
    use ssj_client::run::format_age;

    for (seconds, text) in [
        (0, "0s"),
        (59, "59s"),
        (60, "1m"),
        (3599, "59m"),
        (3600, "1h"),
        (86399, "23h"),
        (86400, "1d"),
        (864000, "10d"),
    ] {
        assert_eq!(format_age(seconds), text);
    }
}

#[test]
fn the_transport_is_a_choice_with_a_default_and_a_file_setting() {
    use ssj_client::cli::Transport;
    use ssj_client::config::Config;

    assert_eq!(args(&["host"]).unwrap().transport, Transport::Auto);
    for (word, transport) in [
        ("auto", Transport::Auto),
        ("udp", Transport::Udp),
        ("stdio", Transport::Stdio),
    ] {
        let parsed = args(&["--transport", word, "host"]).unwrap();
        assert_eq!(parsed.transport, transport);
        assert!(parsed.explicit.transport);
    }
    // the socket and TCP were transports of earlier versions.
    for bad in ["", "UDP", "quic", "ssh", "socket", "tcp"] {
        assert!(args(&["--transport", bad, "host"]).is_err(), "{bad:?}");
    }
    assert!(args(&["--transport"]).is_err());
    assert!(args(&["--transport", "x", "host"]).is_err());

    // the file fills in what the command line leaves open.
    let config = Config::from_text("transport = \"stdio\"\n").unwrap();
    let mut open = args(&["host"]).unwrap();
    open.apply_config(&config);
    assert_eq!(open.transport, Transport::Stdio);
    let mut set = args(&["--transport", "udp", "host"]).unwrap();
    set.apply_config(&config);
    assert_eq!(set.transport, Transport::Udp);
    assert!(Config::from_text("transport = \"x\"\n").is_err());
}

#[test]
fn the_destination_gives_the_argument_for_ssh_and_its_port() {
    for (text, target, port) in [
        ("host", "host", None),
        ("tim@host:2222", "tim@host", Some(2222)),
        ("ssh://tim@host:22", "tim@host", Some(22)),
        ("[2001:db8::1]:2200", "2001:db8::1", Some(2200)),
        ("tim@2001:db8::1", "tim@2001:db8::1", None),
    ] {
        let parsed = args(&[text]).unwrap();
        assert_eq!(parsed.destination, target, "{text}");
        assert_eq!(parsed.ssh_port, port, "{text}");
        assert_eq!(
            parsed.ssh_port_args(),
            port.map_or(vec![], |p| vec!["-p".to_owned(), p.to_string()]),
            "{text}"
        );
    }
    // the host part is what DNS gets.
    assert_eq!(args(&["tim@host:2222"]).unwrap().host(), "host");
    assert_eq!(args(&["[::1]:22"]).unwrap().host(), "::1");
    // an option or a command in place of a destination.
    for bad in ["-oProxyCommand=id", "host;id", "a b", "$(id)", "host:0", ""] {
        assert!(args(&[bad]).is_err(), "{bad:?}");
    }
    // an option is no destination even after the other arguments.
    assert!(args(&["--", "-x"]).is_err());
}

#[test]
fn a_name_and_auto_attach_are_settings_with_flags_and_a_file_key() {
    use ssj_client::config::Config;

    let plain = args(&["host"]).unwrap();
    assert!(plain.name.is_none() && !plain.auto_attach);
    let named = args(&["--name", "work", "host"]).unwrap();
    assert_eq!(named.name.as_ref().map(|n| n.as_str()), Some("work"));
    for bad in ["", "-x", "a b", "a/b", &"n".repeat(33)] {
        assert!(args(&["--name", bad, "host"]).is_err(), "{bad:?}");
    }
    assert!(args(&["--name"]).is_err());

    let config = Config::from_text("auto_attach = true\n").unwrap();
    let mut open = args(&["host"]).unwrap();
    open.apply_config(&config);
    assert!(open.auto_attach);
    let mut off = args(&["--no-auto-attach", "host"]).unwrap();
    off.apply_config(&config);
    assert!(!off.auto_attach);
    let mut on = args(&["--auto-attach", "host"]).unwrap();
    on.apply_config(&Config::default());
    assert!(on.auto_attach);
    assert!(Config::from_text("auto_attach = \"yes\"\n").is_err());
}

#[test]
fn congestion_is_a_flag_and_a_file_key() {
    use ssj_client::config::Config;
    use ssj_net::Congestion;

    assert_eq!(args(&["host"]).unwrap().congestion, None);
    assert_eq!(
        args(&["--congestion", "cubic", "host"]).unwrap().congestion,
        Some(Congestion::Cubic)
    );
    assert!(args(&["--congestion", "reno", "host"]).is_err());
    let config = Config::from_text("congestion = \"cubic\"\n").unwrap();
    let mut from_file = args(&["host"]).unwrap();
    from_file.apply_config(&config);
    assert_eq!(from_file.congestion, Some(Congestion::Cubic));
    let mut flag_wins = args(&["--congestion", "bbr", "host"]).unwrap();
    flag_wins.apply_config(&config);
    assert_eq!(flag_wins.congestion, Some(Congestion::Bbr));
    assert!(Config::from_text("congestion = \"reno\"\n").is_err());
}

#[test]
fn agent_forwarding_is_off_unless_the_flag_or_the_file_turns_it_on() {
    use ssj_client::config::Config;

    assert!(!args(&["host"]).unwrap().forward_agent);
    assert!(args(&["-A", "host"]).unwrap().forward_agent);
    assert!(args(&["--forward-agent", "host"]).unwrap().forward_agent);
    let config = Config::from_text("forward_agent = true\n").unwrap();
    let mut from_file = args(&["host"]).unwrap();
    from_file.apply_config(&config);
    assert!(from_file.forward_agent);
    let mut off = args(&["--no-forward-agent", "host"]).unwrap();
    off.apply_config(&config);
    assert!(!off.forward_agent);
    assert!(Config::from_text("forward_agent = \"yes\"\n").is_err());
}

#[test]
fn the_flags_of_the_listing_and_the_completion() {
    use ssj_client::cli::Command;

    let json = ssjs(&["list", "--json", "host"]).unwrap();
    assert!(json.json && json.command == Command::List);
    assert!(!ssjs(&["list", "host"]).unwrap().json);
    // the completion needs no destination, and takes a host or none.
    assert_eq!(
        ssjs(&["--complete"]).unwrap().command,
        Command::Complete {
            host: None,
            connected: false
        }
    );
    assert_eq!(
        ssjs(&["--complete", "me@host"]).unwrap().command,
        Command::Complete {
            host: Some("me@host".to_owned()),
            connected: false
        }
    );
    assert_eq!(
        ssjs(&["--complete", "me@host", "--connected"])
            .unwrap()
            .command,
        Command::Complete {
            host: Some("me@host".to_owned()),
            connected: true
        }
    );
    assert!(ssjs(&["list", "--batch", "host"]).unwrap().batch);
    // an option given twice: the last one counts, and the lists collect.
    assert_eq!(
        args(&["--udp-host", "a", "--udp-host", "b", "h"])
            .unwrap()
            .udp_host
            .as_deref(),
        Some("b")
    );
    assert_eq!(
        args(&["--server-arg", "--x", "--server-arg", "y", "h"])
            .unwrap()
            .server_args,
        ["--x", "y"]
    );
}

#[test]
fn local_echo_is_off_unless_the_flag_or_the_file_turns_it_on() {
    use ssj_client::cli::LocalEcho;
    use ssj_client::config::Config;

    assert_eq!(args(&["host"]).unwrap().local_echo, LocalEcho::Off);
    assert_eq!(
        args(&["--local-echo", "auto", "host"]).unwrap().local_echo,
        LocalEcho::Auto
    );
    assert!(args(&["--local-echo", "on", "host"]).is_err());
    assert!(args(&["--local-echo", "", "host"]).is_err());

    let config = Config::from_text("local_echo = \"auto\"\n").unwrap();
    let mut open = args(&["host"]).unwrap();
    open.apply_config(&config);
    assert_eq!(open.local_echo, LocalEcho::Auto);
    let mut off = args(&["--local-echo", "off", "host"]).unwrap();
    off.apply_config(&config);
    assert_eq!(off.local_echo, LocalEcho::Off);
    assert!(Config::from_text("local_echo = \"yes\"\n").is_err());
}

#[test]
fn a_flag_and_its_counterpart_override_each_other() {
    assert!(args(&["--auto-attach", "h"]).unwrap().auto_attach);
    assert!(
        !args(&["--auto-attach", "--no-auto-attach", "h"])
            .unwrap()
            .auto_attach
    );
    assert!(args(&["--install", "h"]).is_ok() && args(&["--no-install", "h"]).is_ok());
}

#[test]
fn verbose_counts_up_to_three_and_the_log_file_is_a_path() {
    assert_eq!(args(&["h"]).unwrap().verbose, 0);
    assert_eq!(args(&["-v", "h"]).unwrap().verbose, 1);
    assert_eq!(args(&["-vv", "h"]).unwrap().verbose, 2);
    assert_eq!(args(&["-v", "-v", "-v", "h"]).unwrap().verbose, 3);
    assert_eq!(args(&["-vvvvv", "h"]).unwrap().verbose, 3);
    assert_eq!(args(&["--verbose", "h"]).unwrap().verbose, 1);
    let with_file = args(&["--log-file", "/tmp/ssj.log", "h"]).unwrap();
    assert_eq!(
        with_file.log_file.as_deref(),
        Some(std::path::Path::new("/tmp/ssj.log"))
    );
    assert!(args(&["--log-file"]).is_err());
}

#[test]
fn edit_alone_is_the_local_editor_and_with_a_host_the_remote_one() {
    use ssj_client::cli::Command;
    let local = ssjs(&["edit"]).unwrap();
    assert_eq!(
        (local.command, local.destination.as_str()),
        (Command::Edit, "")
    );
    let remote = ssjs(&["edit", "me@host:2222"]).unwrap();
    assert_eq!(remote.command, Command::Edit);
    assert_eq!(
        (remote.destination.as_str(), remote.ssh_port),
        ("me@host", Some(2222))
    );
    assert!(ssjs(&["edit", "a", "b"]).is_err());
}

#[test]
fn a_command_after_the_destination_runs_in_the_session_as_with_ssh() {
    let cases: Vec<(Vec<&str>, &str, Option<&str>)> = vec![
        (vec!["host"], "host", None),
        (vec!["host", "ls"], "host", Some("ls")),
        (
            vec!["host", "echo", "hi", "there"],
            "host",
            Some("echo hi there"),
        ),
        // the command begins at its first word, and its options are its own.
        (vec!["host", "ls", "-l"], "host", Some("ls -l")),
        (
            vec!["--local-echo", "auto", "host", "make", "-j4"],
            "host",
            Some("make -j4"),
        ),
        (vec!["a", "b", "--", "ls"], "a", Some("b -- ls")),
        // options between the destination and the command are options, as with `ssh`.
        (vec!["host", "--name", "x"], "host", None),
        (vec!["host", "-v", "ls", "-v"], "host", Some("ls -v")),
        // a `--` ends the options, before or after the destination.
        (vec!["host", "--", "ls", "-l"], "host", Some("ls -l")),
        (vec!["host", "--", "--install"], "host", Some("--install")),
        (vec!["--", "host", "-v"], "host", Some("-v")),
        (
            vec!["me@host:2222", "--", "uptime"],
            "me@host",
            Some("uptime"),
        ),
        // a shell command in one word is passed as it is.
        (
            vec!["host", "--", "cd /tmp && ls | wc -l"],
            "host",
            Some("cd /tmp && ls | wc -l"),
        ),
    ];
    for (words, destination, remote) in cases {
        let parsed = args(&words).unwrap_or_else(|e| panic!("{words:?}: {e}"));
        assert_eq!(parsed.destination, destination, "{words:?}");
        assert_eq!(parsed.remote_command.as_deref(), remote, "{words:?}");
    }
    assert!(args(&["host", "--name", "x"]).unwrap().name.is_some());
    assert_eq!(args(&["host", "-v", "ls", "-v"]).unwrap().verbose, 1);
    for bad in [
        // an empty command
        vec!["host", "--", ""],
        vec!["host", "--", " "],
        // an existing session would not run it.
        vec!["--name", "work", "host", "--", "ls"],
        vec!["--auto-attach", "host", "ls"],
        vec!["host", "--name", "work", "ls"],
    ] {
        assert!(args(&bad).is_err(), "{bad:?}");
    }
    // the commands of `ssjs` run nothing on the host.
    assert!(ssjs(&["list", "host", "--", "ls"]).is_err());
}

#[test]
fn the_options_of_ssh_go_to_ssh_and_the_jump_host_gets_its_share() {
    let parsed = args(&[
        "-4Ci",
        "key one",
        "-o",
        "ServerAliveInterval=5",
        "-oUser=x",
        "-J",
        "jump",
        "-F",
        "cfg",
        "host",
        "-i",
        "-key",
    ])
    .unwrap();
    assert_eq!(
        parsed.ssh_options,
        [
            "-F",
            "cfg",
            "-4",
            "-C",
            "-J",
            "jump",
            "-i",
            "key one",
            "-i",
            "-key",
            "-o",
            "ServerAliveInterval=5",
            "-o",
            "User=x"
        ]
    );
    assert_eq!(parsed.jump_options, ["-F", "cfg", "-4"]);
    assert_eq!(parsed.remote_command, None);
    // `-l` and `-p` go into the destination, and win over what it says.
    let parsed = args(&["-l", "me", "-p", "2222", "other@host:22"]).unwrap();
    assert_eq!(
        (parsed.destination.as_str(), parsed.ssh_port),
        ("me@host", Some(2222))
    );
    assert!(args(&["-n", "host"]).unwrap().null_input);
    assert!(args(&["-e", "none", "host"]).is_ok());
    assert!(args(&["-e", "~", "host"]).is_err());
    let parsed = args(&["-tt", "-a", "host"]).unwrap();
    assert_eq!(parsed.tty, 2);
    assert!(!parsed.forward_agent);
    assert!(args(&["-T", "host"]).unwrap().no_tty);
}

#[test]
fn an_option_that_ssj_does_not_take_runs_the_real_ssh_without_the_options_of_ssj() {
    use ssj_client::cli::Command;
    let words = |line: &[&str]| -> Vec<String> { line.iter().map(|w| (*w).to_owned()).collect() };
    for (line, passed) in [
        (vec!["-Q", "cipher"], vec!["-Q", "cipher"]),
        (vec!["-Qkex"], vec!["-Qkex"]),
        // the long options are those of ssj, which ssh does not know.
        (
            vec!["--transport", "udp", "-G", "-p", "22", "host"],
            vec!["-G", "-p", "22", "host"],
        ),
        (vec!["host", "-G", "--relay=none"], vec!["host", "-G"]),
        (
            vec!["-L", "1:a:2", "-G", "host"],
            vec!["-L", "1:a:2", "-G", "host"],
        ),
        // the value of -w and -O is no destination, and the line goes on.
        (
            vec!["-w", "0:1", "--transport=udp", "host", "top"],
            vec!["-w", "0:1", "host", "top"],
        ),
        (vec!["-fNM", "host"], vec!["-fNM", "host"]),
        (vec!["host", "-w", "any"], vec!["host", "-w", "any"]),
        (vec!["-4X", "host"], vec!["-4X", "host"]),
        (vec!["-O", "check", "host"], vec!["-O", "check", "host"]),
        (vec!["-vG", "host", "ls"], vec!["-vG", "host", "ls"]),
    ] {
        let parsed = args(&line).unwrap_or_else(|e| panic!("{line:?}: {e}"));
        assert_eq!(parsed.command, Command::Ssh(words(&passed)), "{line:?}");
    }
    let replaced = args(&["--ssh-command", "ssh -F cfg", "-G", "host"]).unwrap();
    assert_eq!(replaced.ssh_command, ["ssh", "-F", "cfg"]);
    // the query word belongs to -Q and is no destination.
    assert!(args(&["-Q"]).is_err());
    // a word of the command is not an option of ssh.
    let command = args(&["host", "ssh", "-L", "1:a:2", "other"]).unwrap();
    assert!(!matches!(command.command, Command::Ssh(_)));
}

#[test]
fn the_forwards_go_only_to_ssh_g_which_merges_them_with_the_config() {
    let line = [
        "-gL",
        "8080:db:5432",
        "host",
        "-L",
        "/tmp/s:db:1",
        "-D1080",
        "-R",
        "9000:localhost:22",
        "top",
    ];
    let parsed = args(&line).unwrap();
    assert_eq!(parsed.command, ssj_client::cli::Command::Connect);
    assert_eq!(
        parsed.forward_options,
        [
            "-g",
            "-L",
            "8080:db:5432",
            "-L",
            "/tmp/s:db:1",
            "-D",
            "1080",
            "-R",
            "9000:localhost:22"
        ]
    );
    assert!(parsed.ssh_options.is_empty(), "{:?}", parsed.ssh_options);
    assert_eq!(parsed.destination, "host");
}

#[test]
fn stdio_forward_makes_a_session_without_a_command_and_asks_ssh_g_about_it() {
    use ssj_proto::stream::Target;
    let parsed = args(&["-W", "db:5432", "host", "ignored"]).unwrap();
    assert_eq!(parsed.command, ssj_client::cli::Command::Connect);
    assert!(parsed.no_command);
    let db = Target::Tcp {
        host: "db".to_owned(),
        port: 5432,
    };
    assert_eq!(parsed.stdio_forward, Some(db));
    // `ssh -G` says what `-W` turns off and on, and what the config says against it.
    assert_eq!(parsed.forward_options, ["-W", "db:5432"]);
    let error = args(&["-W", "db", "host"]).unwrap_err();
    assert_eq!(error, "Bad stdio forwarding specification 'db'");
    assert!(args(&["-W", "a:1", "-W", "b:2", "host"]).is_err());
    assert!(args(&["-W", "a:1", "--name", "work", "host"]).is_err());
}

#[test]
fn no_command_makes_a_session_that_only_carries_the_forwards() {
    let parsed = args(&["-NL", "8080:db:5432", "host"]).unwrap();
    assert_eq!(parsed.command, ssj_client::cli::Command::Connect);
    assert!(parsed.no_command);
    assert_eq!(parsed.forward_options, ["-L", "8080:db:5432"]);
    // a session without a terminal cannot be joined, so it has no name to join it by.
    assert!(args(&["-N", "--name", "work", "host"]).is_err());
}

#[test]
fn the_line_of_sftp_names_a_subsystem_for_the_session() {
    let line = [
        "-oForwardX11 no",
        "-oRequestTTY no",
        "-l",
        "me",
        "-s",
        "--",
        "host",
        "sftp",
    ];
    let parsed = args(&line).unwrap();
    assert_eq!(parsed.command, ssj_client::cli::Command::Connect);
    assert!(parsed.subsystem);
    assert_eq!(parsed.remote_command.as_deref(), Some("sftp"));
}

#[test]
fn master_is_taken_and_o_goes_to_the_real_ssh() {
    let parsed = args(&["--master", "-fN", "-S", "/tmp/ctl", "host"]).unwrap();
    assert_eq!(parsed.command, ssj_client::cli::Command::Connect);
    assert!(parsed.master && parsed.fork);
    // `-M` runs the real ssh until the master answers all of `-O`.
    let parsed = args(&["-fNM", "-S", "/tmp/ctl", "host"]).unwrap();
    let words = ["-fNM", "-S", "/tmp/ctl", "host"]
        .map(str::to_owned)
        .to_vec();
    assert_eq!(parsed.command, ssj_client::cli::Command::Ssh(words));
    // `ssh -O` speaks the protocol of the socket, which an `ssj` master answers.
    let parsed = args(&["-S", "/tmp/ctl", "-O", "check", "host"]).unwrap();
    let words = ["-S", "/tmp/ctl", "-O", "check", "host"]
        .map(str::to_owned)
        .to_vec();
    assert_eq!(parsed.command, ssj_client::cli::Command::Ssh(words));
}

#[test]
fn fork_goes_to_the_background_and_reads_nothing() {
    let parsed = args(&["-fN", "-L", "8080:db:5432", "host"]).unwrap();
    assert_eq!(parsed.command, ssj_client::cli::Command::Connect);
    assert!(parsed.fork && parsed.no_command && parsed.null_input);
    assert_eq!(parsed.foreground_pid, None);
    // the `ssj` that goes to the background is told the one that waits in the foreground.
    let parsed = args(&["--foreground-pid", "42", "-f", "host", "sleep 9"]).unwrap();
    assert_eq!(parsed.foreground_pid, Some(42));
    assert_eq!(parsed.remote_command.as_deref(), Some("sleep 9"));
    // with an option that the real ssh takes, its line goes on without that of ssj.
    let parsed = args(&["--foreground-pid", "42", "-fX", "host"]).unwrap();
    let words = vec!["-fX".to_owned(), "host".to_owned()];
    assert_eq!(parsed.command, ssj_client::cli::Command::Ssh(words));
}

#[test]
fn send_env_is_kept_for_the_session_to_add_to_the_patterns_of_ssh() {
    let parsed = args(&["--send-env", "LC_THEME", "--send-env", "EDITOR", "host"]).unwrap();
    assert_eq!(parsed.send_env_add, ["LC_THEME", "EDITOR"]);
    assert!(parsed.send_env.patterns().is_empty());
    assert!(args(&["--send-env", "A-B", "host"]).is_err());
}

#[test]
fn protocol_2_is_accepted_as_by_ssh() {
    let parsed = args(&["-Nn2", "host"]).unwrap();
    assert_eq!(parsed.command, ssj_client::cli::Command::Connect);
    assert!(parsed.no_command && parsed.null_input);
}
