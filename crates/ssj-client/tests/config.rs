use ssj_client::cli::parse;
use ssj_client::config::{AutoInstall, Config};

fn args(words: &[&str]) -> ssj_client::cli::Args {
    parse(words.iter().map(|w| w.to_string())).unwrap()
}

#[test]
fn defaults_apply_without_a_file_or_with_an_empty_one() {
    assert_eq!(Config::from_text("").unwrap(), Config::default());
    assert_eq!(
        Config::from_text("# only a comment\n\n   \n").unwrap(),
        Config::default()
    );
    let defaults = Config::default();
    assert_eq!(defaults.auto_install, AutoInstall::Ask);
    assert_eq!(defaults.detach_key, Some(0x1c));
    assert_eq!(defaults.ssh_command, ["ssh"]);
}

#[test]
fn every_key_is_read() {
    let config = Config::from_text(
        "auto_install = \"never\"  # no uploads\n\
         detach_key = \"ctrl-a\"\n\
         ssh_command = \"ssh -J jump -o ForwardAgent=no\"\n",
    )
    .unwrap();
    assert_eq!(config.auto_install, AutoInstall::Never);
    assert_eq!(config.detach_key, Some(0x01));
    assert_eq!(
        config.ssh_command,
        ["ssh", "-J", "jump", "-o", "ForwardAgent=no"]
    );
    assert_eq!(
        Config::from_text("detach_key = \"none\"")
            .unwrap()
            .detach_key,
        None
    );
    // the variables and the agent follow SendEnv and ForwardAgent of ssh, and have no key.
    for gone in ["send_env = []", "forward_agent = true"] {
        assert!(Config::from_text(gone).is_err(), "{gone}");
    }
}

#[test]
fn mistakes_are_errors_that_name_the_problem() {
    for (text, expected) in [
        (
            "auto_instal = \"never\"",
            "line 1: unknown field `auto_instal`",
        ),
        ("\n\nauto_install = never", "line 3:"),
        ("auto_install = true", "line 1: auto_install: wanted string"),
        (
            "auto_install = \"sometimes\"",
            "auto_install: unknown variant `sometimes`",
        ),
        (
            "auto_install = \"never\"\nauto_install = \"always\"",
            "line 2: duplicate key",
        ),
        ("ssh_command = \"   \"", "ssh_command: is empty"),
        (
            "ssh_command = [\"ssh\"]",
            "line 1: ssh_command: invalid type",
        ),
        ("[section]", "line 1:"),
    ] {
        let error = Config::from_text(text).unwrap_err();
        assert!(error.contains(expected), "{text:?}: {error}");
    }
}

#[test]
fn the_command_line_wins_over_the_file_and_the_file_over_the_defaults() {
    let config = Config::from_text(
        "auto_install = \"always\"\ndetach_key = \"ctrl-a\"\nssh_command = \"my-ssh\"\n",
    )
    .unwrap();

    // nothing on the command line: the file decides.
    let mut plain = args(&["host"]);
    plain.apply_config(&config);
    assert_eq!(plain.ssh_command, ["my-ssh"]);
    assert_eq!(plain.detach_key, Some(0x01));
    assert_eq!(plain.auto_install, Some(AutoInstall::Always));

    // each flag beats its key, and leaves the other keys alone.
    let mut flags = args(&[
        "--ssh-command",
        "other-ssh",
        "--detach-key",
        "none",
        "--no-install",
        "host",
    ]);
    flags.apply_config(&config);
    assert_eq!(flags.ssh_command, ["other-ssh"]);
    assert_eq!(flags.detach_key, None);
    assert_eq!(flags.auto_install, Some(AutoInstall::Never));

    let mut one = args(&["--detach-key", "ctrl-b", "host"]);
    one.apply_config(&config);
    assert_eq!(
        (one.detach_key, one.ssh_command),
        (Some(0x02), vec!["my-ssh".to_owned()])
    );
}

#[test]
fn the_detach_key_is_a_control_key_or_none() {
    assert_eq!(Config::default().detach_key, Some(0x1c));
    for (text, byte) in [
        ("ctrl-]", 0x1d),
        ("CTRL-]", 0x1d),
        ("^]", 0x1d),
        ("ctrl-a", 0x01),
        ("^Z", 0x1a),
        ("ctrl-\\\\", 0x1c),
        ("ctrl-_", 0x1f),
    ] {
        let config = Config::from_text(&format!("detach_key = \"{text}\"")).unwrap();
        assert_eq!(config.detach_key, Some(byte), "{text}");
    }
    assert_eq!(
        Config::from_text("detach_key = \"none\"")
            .unwrap()
            .detach_key,
        None
    );
    for bad in [
        "", "]", "ctrl-", "ctrl-ab", "ctrl-1", "ctrl-i", "ctrl-m", "ctrl-j", "x",
    ] {
        let error = Config::from_text(&format!("detach_key = \"{bad}\"")).unwrap_err();
        assert!(error.contains("detach_key: "), "{bad}: {error}");
    }
}
