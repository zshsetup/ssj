use ssj_client::cli::Transport;
use ssj_client::tunnel::{
    Kind, SshConfig, jump_in_config, login_options, login_overrides, parse_ssh_config, tier_order,
};

#[test]
fn a_jump_host_or_proxy_command_is_found_in_the_ssh_configuration() {
    let config =
        |extra: &str| format!("host example\nhostname 192.0.2.7\nport 22\n{extra}user tim\n");
    assert!(!jump_in_config(&config("")));
    assert!(!jump_in_config(&config("proxyjump none\n")));
    assert!(!jump_in_config(&config("proxycommand none\n")));
    assert!(jump_in_config(&config("proxyjump bastion.example.com\n")));
    assert!(jump_in_config(&config("proxyjump tim@bastion:2222\n")));
    assert!(jump_in_config(&config(
        "proxycommand nc -X 5 -x proxy %h %p\n"
    )));
    // only whole keys count.
    assert!(!jump_in_config(&config("identityfile ~/.ssh/proxyjump\n")));
    assert!(!jump_in_config("proxyjumper bastion\n"));
    assert!(!jump_in_config("proxyjump \n"));
    assert!(!jump_in_config(""));
}

#[test]
fn the_order_of_transports_follows_the_choice_the_path_and_the_server() {
    use Kind::{Stdio, Udp};

    // automatic: the fastest first, the one that always works last.
    assert_eq!(tier_order(Transport::Auto, false, true), [Udp, Stdio]);
    // a jump host leaves out UDP.
    assert_eq!(tier_order(Transport::Auto, true, true), [Stdio]);
    // what the server does not offer is left out.
    assert_eq!(tier_order(Transport::Auto, false, false), [Stdio]);

    // a choice is kept, and an unavailable one gives nothing.
    assert_eq!(tier_order(Transport::Udp, true, true), [Udp]);
    assert_eq!(tier_order(Transport::Stdio, false, true), [Stdio]);
    assert!(tier_order(Transport::Udp, false, false).is_empty());
}

#[test]
fn the_host_name_is_taken_from_the_ssh_configuration() {
    let config = parse_ssh_config(
        "host work\nuser tim\nhostname server.example.org\nport 22\nproxyjump none\n\
         hostname second.example.org\n",
    );
    assert_eq!(
        config,
        SshConfig {
            hostname: Some("server.example.org".to_owned()),
            user: Some("tim".to_owned()),
            port: Some(22),
            ..SshConfig::default()
        }
    );
    let jump = parse_ssh_config("hostname 10.0.0.5\nproxyjump bastion\n");
    assert!(jump.jump);
    assert_eq!(jump.hostname.as_deref(), Some("10.0.0.5"));
    assert_eq!(parse_ssh_config(""), SshConfig::default());
    // no value, no host.
    assert_eq!(parse_ssh_config("hostname \nhostname\n").hostname, None);
}

#[test]
fn the_sendenv_lines_of_ssh_are_the_patterns() {
    let text = "host example\nsendenv LC_THEME\nsendenv LANG\nsendenv LC_*\nsendenv bad-name\n\
                setenv A=b\nsendenv  \n";
    assert_eq!(
        parse_ssh_config(text).send_env,
        ["LC_THEME", "LANG", "LC_*"]
    );
}

#[test]
fn the_jump_hosts_user_port_and_agent_are_taken_from_the_ssh_configuration() {
    let config = parse_ssh_config(
        "user tim\nport 2222\nproxyjump a@jump:22, b@second\nforwardagent yes\n\
         user other\n",
    );
    assert_eq!(config.proxy_jump, ["a@jump:22", "b@second"]);
    assert!(config.jump && !config.proxy_command && config.forward_agent);
    assert_eq!(
        (config.user.as_deref(), config.port),
        (Some("tim"), Some(2222))
    );

    let command = parse_ssh_config("proxycommand nc %h %p\nforwardagent no\n");
    assert!(command.jump && command.proxy_command && !command.forward_agent);
    assert!(command.proxy_jump.is_empty());
    assert_eq!(parse_ssh_config("port x\n").port, None);
}

#[test]
fn forward_agent_may_name_the_socket_of_the_agent() {
    use ssj_client::tunnel::named_agent_socket;
    use std::ffi::OsString;
    for (line, forward, socket) in [
        ("forwardagent yes\n", true, None),
        ("forwardagent no\n", false, None),
        (
            "forwardagent /run/agent.sock\n",
            true,
            Some("/run/agent.sock"),
        ),
        ("forwardagent $FW_SOCK\n", true, Some("$FW_SOCK")),
    ] {
        let config = parse_ssh_config(line);
        assert_eq!(config.forward_agent, forward, "{line:?}");
        assert_eq!(config.agent_socket.as_deref(), socket, "{line:?}");
    }
    let var = |name: &str| match name {
        "FW_SOCK" => Some(OsString::from("/tmp/fw.sock")),
        "HOME" => Some(OsString::from("/home/me")),
        _ => None,
    };
    assert_eq!(
        named_agent_socket("$FW_SOCK", var),
        Some("/tmp/fw.sock".into())
    );
    assert_eq!(
        named_agent_socket("~/a.sock", var),
        Some("/home/me/a.sock".into())
    );
    assert_eq!(
        named_agent_socket("/run/a.sock", var),
        Some("/run/a.sock".into())
    );
    // an unset variable names no agent.
    assert_eq!(named_agent_socket("$UNSET", var), None);
}

#[test]
fn a_setting_that_ssj_does_not_take_yet_is_named_for_the_real_ssh() {
    for (lines, setting) in [
        // ssj makes the local forwards itself.
        ("localforward 8080 [localhost]:80\n", None),
        ("remoteforward 9000 [localhost]:22\n", None),
        // a remote forward without a target answers SOCKS on the host, which ssj does not.
        ("remoteforward 9000 [socks]:0\n", Some("RemoteForward")),
        // and the dynamic ones.
        ("localforward 1 [a]:2\ndynamicforward 1080\n", None),
        ("forwardx11 yes\n", Some("ForwardX11")),
        // ssj is the master of `-M` and `ControlMaster yes` itself (see `ssj_client::master`).
        ("controlmaster true\n", None),
        ("forwardx11 no\nsessiontype default\ntunnel false\n", None),
        // a subsystem runs in ssj as well (see `ssj_client::launch`).
        ("sessiontype subsystem\n", None),
        // `-N` and `-W` make it, and the config alone is decided with the command line.
        ("sessiontype none\n", None),
        // ssj runs the command of the config itself (see `ssj_client::launch`).
        ("remotecommand tmux attach\n", None),
        ("remotecommand none\nforkafterauthentication no\n", None),
        // `-f` on the line is in ssj, and so the config alone is decided where the line is known.
        ("forkafterauthentication yes\n", None),
    ] {
        assert_eq!(parse_ssh_config(lines).for_real_ssh, setting, "{lines:?}");
    }
}

#[test]
fn a_session_without_a_command_is_known_apart_from_the_settings_for_the_real_ssh() {
    assert!(parse_ssh_config("sessiontype none\n").no_session);
    assert!(parse_ssh_config("forkafterauthentication yes\n").fork);
    for (lines, master) in [
        ("controlmaster true\n", true),
        ("controlmaster ask\n", true),
        ("controlmaster auto\n", false),
        ("controlmaster false\n", false),
    ] {
        assert_eq!(parse_ssh_config(lines).control_master, master, "{lines:?}");
    }
    let path = parse_ssh_config("controlpath /home/me/.ssh/cm-host-22\n").control_path;
    assert_eq!(
        path.as_deref(),
        Some(std::path::Path::new("/home/me/.ssh/cm-host-22"))
    );
    assert!(!parse_ssh_config("sessiontype default\n").no_session);
}

#[test]
fn a_login_after_the_session_ran_goes_past_a_shared_connection() {
    let words = [
        "-S",
        "/tmp/master",
        "-o",
        "ServerAliveInterval=5",
        "-i",
        "key",
        "host",
    ];
    let args = ssj_client::cli::parse(words.map(str::to_owned)).unwrap();
    // the first login may use a master, which is as fresh as the network.
    assert_eq!(login_options(&args, false), args.ssh_options);
    assert!(args.ssh_options.contains(&"-S".to_owned()));
    // a reconnect follows a lost network, which a master may not have noticed. `ssh` takes the
    // first value of an option, so the setting comes before those of the user.
    assert_eq!(
        login_options(&args, true),
        [
            "-o",
            "ControlPath=none",
            "-i",
            "key",
            "-o",
            "ServerAliveInterval=5"
        ]
    );
}

#[test]
fn the_logins_of_ssj_turn_off_what_the_config_would_run_in_their_place() {
    let overrides = |text: &str| login_overrides(&parse_ssh_config(text));
    // an `ssh` before `RemoteCommand` and `SessionType` would refuse the options.
    assert!(overrides("sessiontype default\nrequesttty auto\n").is_empty());
    assert_eq!(
        overrides("remotecommand tmux\nsessiontype none\n"),
        ["-o", "RemoteCommand=none", "-o", "SessionType=default"]
    );
    assert_eq!(
        overrides("sessiontype subsystem\n"),
        ["-o", "SessionType=default"]
    );
    // a master of ssj listens on the socket, which its logins would take.
    assert_eq!(
        overrides("controlmaster true\ncontrolpath /tmp/ctl\n"),
        ["-o", "ControlMaster=no", "-o", "ControlPath=none"]
    );
}
