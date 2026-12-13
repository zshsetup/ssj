use ssj_client::cli::{LocalEcho, Relay, Transport, parse};
use ssj_client::config::{AutoInstall, Config, VARIABLES};
use ssj_net::Congestion;

fn args(words: &[&str]) -> ssj_client::cli::Args {
    parse(words.iter().map(|w| w.to_string())).unwrap()
}

/// The settings from these variables, and no others.
fn vars(pairs: &[(&str, &str)]) -> Result<Config, String> {
    Config::from_vars(|name| {
        pairs
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| (*v).to_owned())
    })
}

#[test]
fn defaults_apply_without_variables() {
    let defaults = vars(&[]).unwrap();
    assert_eq!(defaults, Config::default());
    assert_eq!(defaults.auto_install, AutoInstall::Ask);
    assert_eq!(defaults.detach_key, Some(0x1c));
    assert_eq!(defaults.ssh_command, ["ssh"]);
    assert_eq!(defaults.transport, Transport::Auto);
    assert_eq!(defaults.relay, Relay::Auto);
    assert!(!defaults.auto_attach);
    assert_eq!(defaults.local_echo, LocalEcho::Off);
    assert_eq!(defaults.congestion, None);
}

#[test]
fn every_variable_is_read() {
    let config = vars(&[
        ("SSJ_AUTO_INSTALL", "never"),
        ("SSJ_DETACH_KEY", "ctrl-a"),
        ("SSJ_SSH_COMMAND", "ssh -J jump -o ForwardAgent=no"),
        ("SSJ_TRANSPORT", "stdio"),
        ("SSJ_RELAY", "first"),
        ("SSJ_AUTO_ATTACH", "yes"),
        ("SSJ_LOCAL_ECHO", "auto"),
        ("SSJ_CONGESTION", "bbr"),
    ])
    .unwrap();
    assert_eq!(config.auto_install, AutoInstall::Never);
    assert_eq!(config.detach_key, Some(0x01));
    assert_eq!(
        config.ssh_command,
        ["ssh", "-J", "jump", "-o", "ForwardAgent=no"]
    );
    assert_eq!(config.transport, Transport::Stdio);
    assert_eq!(config.relay, Relay::First);
    assert!(config.auto_attach);
    assert_eq!(config.local_echo, LocalEcho::Auto);
    assert_eq!(config.congestion, Some(Congestion::Bbr));
    assert_eq!(VARIABLES.len(), 8);
    assert!(!vars(&[("SSJ_AUTO_ATTACH", "no")]).unwrap().auto_attach);
    assert_eq!(
        vars(&[("SSJ_DETACH_KEY", "none")]).unwrap().detach_key,
        None
    );
}

#[test]
fn mistakes_are_errors_that_name_the_variable_and_the_problem() {
    for (name, value, expected) in [
        (
            "SSJ_AUTO_INSTALL",
            "sometimes",
            "SSJ_AUTO_INSTALL=\"sometimes\": expected ask, always, never",
        ),
        ("SSJ_TRANSPORT", "tcp", "expected auto, udp, stdio"),
        ("SSJ_AUTO_ATTACH", "true", "expected yes or no"),
        ("SSJ_CONGESTION", "reno", "SSJ_CONGESTION"),
        ("SSJ_SSH_COMMAND", "   ", "SSJ_SSH_COMMAND=\"\": is empty"),
        ("SSJ_DETACH_KEY", "x", "SSJ_DETACH_KEY"),
    ] {
        let error = vars(&[(name, value)]).unwrap_err();
        assert!(error.contains(expected), "{name}={value:?}: {error}");
    }
}

#[test]
fn the_command_line_wins_over_the_variables_and_they_over_the_defaults() {
    let config = vars(&[
        ("SSJ_AUTO_INSTALL", "always"),
        ("SSJ_DETACH_KEY", "ctrl-a"),
        ("SSJ_SSH_COMMAND", "my-ssh"),
        ("SSJ_TRANSPORT", "stdio"),
        ("SSJ_AUTO_ATTACH", "yes"),
        ("SSJ_LOCAL_ECHO", "auto"),
        ("SSJ_CONGESTION", "cubic"),
    ])
    .unwrap();

    // nothing on the command line: the variables decide.
    let mut plain = args(&["host"]);
    plain.apply_config(&config);
    assert_eq!(plain.ssh_command, ["my-ssh"]);
    assert_eq!(plain.detach_key, Some(0x01));
    assert_eq!(plain.auto_install, Some(AutoInstall::Always));
    assert_eq!(plain.transport, Transport::Stdio);
    assert!(plain.auto_attach);
    assert_eq!(plain.local_echo, LocalEcho::Auto);
    assert_eq!(plain.congestion, Some(Congestion::Cubic));

    // each flag beats its variable, and leaves the other variables alone.
    let mut flags = args(&[
        "--ssh-command",
        "other-ssh",
        "--detach-key",
        "none",
        "--no-install",
        "--transport",
        "udp",
        "--no-auto-attach",
        "--local-echo",
        "off",
        "--congestion",
        "bbr",
        "host",
    ]);
    flags.apply_config(&config);
    assert_eq!(flags.ssh_command, ["other-ssh"]);
    assert_eq!(flags.detach_key, None);
    assert_eq!(flags.auto_install, Some(AutoInstall::Never));
    assert_eq!(flags.transport, Transport::Udp);
    assert!(!flags.auto_attach);
    assert_eq!(flags.local_echo, LocalEcho::Off);
    assert_eq!(flags.congestion, Some(Congestion::Bbr));

    let mut one = args(&["--detach-key", "ctrl-b", "host"]);
    one.apply_config(&config);
    assert_eq!(
        (one.detach_key, one.ssh_command),
        (Some(0x02), vec!["my-ssh".to_owned()])
    );
}

#[test]
fn the_detach_key_is_a_control_key_or_none() {
    for (text, byte) in [
        ("ctrl-]", 0x1d),
        ("CTRL-]", 0x1d),
        ("^]", 0x1d),
        ("ctrl-a", 0x01),
        ("^Z", 0x1a),
        ("ctrl-\\", 0x1c),
        ("ctrl-_", 0x1f),
    ] {
        let config = vars(&[("SSJ_DETACH_KEY", text)]).unwrap();
        assert_eq!(config.detach_key, Some(byte), "{text}");
    }
    for bad in [
        "]", "ctrl-", "ctrl-ab", "ctrl-1", "ctrl-i", "ctrl-m", "ctrl-j", "x",
    ] {
        let error = vars(&[("SSJ_DETACH_KEY", bad)]).unwrap_err();
        assert!(error.contains("SSJ_DETACH_KEY="), "{bad}: {error}");
    }
}
