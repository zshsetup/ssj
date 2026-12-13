use ssj_client::launch::{RequestTty, decide};
use ssj_client::tunnel::{SshConfig, parse_ssh_config};
use ssj_proto::bootstrap::{Launch, Program};

fn args(words: &[&str]) -> ssj_client::cli::Args {
    ssj_client::cli::parse(words.iter().map(|w| (*w).to_owned())).unwrap()
}

fn launch(program: Program, terminal: bool) -> Launch {
    Launch {
        program,
        terminal,
        compress: false,
    }
}

fn command(text: &str) -> Program {
    Program::Command(text.to_owned())
}

#[test]
fn the_terminal_follows_the_rules_of_ssh_for_the_line() {
    let none = None;
    for (words, input_terminal, wanted) in [
        (vec!["host"], true, launch(Program::Shell, true)),
        (vec!["host"], false, launch(Program::Shell, false)),
        (vec!["host", "ls"], true, launch(command("ls"), false)),
        (
            vec!["-t", "host", "top"],
            true,
            launch(command("top"), true),
        ),
        (
            vec!["-tt", "host", "top"],
            false,
            launch(command("top"), true),
        ),
        (vec!["-T", "host"], true, launch(Program::Shell, false)),
        (vec!["-N", "host"], true, launch(Program::Nothing, false)),
    ] {
        let (decided, warning) = decide(&args(&words), none, input_terminal).unwrap();
        assert_eq!(decided, wanted, "{words:?}");
        assert_eq!(warning, None, "{words:?}");
    }
    // `-t` without a terminal to give gets the warning of `ssh`, and no terminal.
    let (decided, warning) = decide(&args(&["-t", "host", "top"]), none, false).unwrap();
    assert_eq!(decided, launch(command("top"), false));
    assert!(warning.is_some());
}

#[test]
fn the_config_adds_a_command_a_session_without_one_and_the_wish_for_a_terminal() {
    let config = |text: &str| -> SshConfig { parse_ssh_config(text) };
    let tmux = config("remotecommand tmux new -A\nrequesttty yes\n");
    assert_eq!(tmux.remote_command.as_deref(), Some("tmux new -A"));
    assert_eq!(tmux.request_tty, RequestTty::Yes);
    let decided = decide(&args(&["host"]), Some(&tmux), true).unwrap().0;
    assert_eq!(decided, launch(command("tmux new -A"), true));
    // the line wins over the config, as with `ssh`.
    let decided = decide(&args(&["-T", "host"]), Some(&tmux), true).unwrap().0;
    assert_eq!(decided, launch(command("tmux new -A"), false));
    // a command of the config is a command: no terminal unless one is asked for.
    let plain = config("remotecommand uptime\nrequesttty auto\n");
    let decided = decide(&args(&["host"]), Some(&plain), true).unwrap().0;
    assert_eq!(decided, launch(command("uptime"), false));
    let forced = config("requesttty force\n");
    let decided = decide(&args(&["host"]), Some(&forced), false).unwrap().0;
    assert_eq!(decided, launch(Program::Shell, true));
    let none = config("sessiontype none\nremotecommand uptime\n");
    let decided = decide(&args(&["host"]), Some(&none), true).unwrap().0;
    assert_eq!(decided, launch(Program::Nothing, false));
    assert_eq!(config("remotecommand none\n").remote_command, None);
}

#[test]
fn a_subsystem_is_named_by_the_command_of_the_line_or_of_the_config() {
    let subsystem = |name: &str| Program::Subsystem(name.to_owned());
    let decided = decide(&args(&["-s", "host", "sftp"]), None, true)
        .unwrap()
        .0;
    assert_eq!(decided, launch(subsystem("sftp"), false));
    let config = parse_ssh_config("sessiontype subsystem\nremotecommand backup\n");
    let decided = decide(&args(&["host"]), Some(&config), true).unwrap().0;
    assert_eq!(decided, launch(subsystem("backup"), false));
    assert!(decide(&args(&["-s", "host"]), None, true).is_err());
}

#[test]
fn a_command_on_the_line_and_one_in_the_config_are_refused_as_by_ssh() {
    let config = parse_ssh_config("remotecommand uptime\n");
    let refused = decide(&args(&["host", "ls"]), Some(&config), true).unwrap_err();
    assert_eq!(refused, "Cannot execute command-line and remote command.");
    // a session that may run already cannot run the command of the config.
    assert!(decide(&args(&["--name", "work", "host"]), Some(&config), true).is_err());
}

#[test]
fn compression_of_ssh_goes_with_the_launch_for_the_server() {
    let on = parse_ssh_config("compression yes\n");
    assert!(
        decide(&args(&["host"]), Some(&on), true)
            .unwrap()
            .0
            .compress
    );
    assert!(
        decide(&args(&["-N", "host"]), Some(&on), true)
            .unwrap()
            .0
            .compress
    );
    let off = parse_ssh_config("compression no\n");
    assert!(
        !decide(&args(&["host"]), Some(&off), true)
            .unwrap()
            .0
            .compress
    );
    // without an answer of `ssh -G`, nothing is compressed, as the default of `ssh`.
    assert!(!decide(&args(&["host"]), None, true).unwrap().0.compress);
}
